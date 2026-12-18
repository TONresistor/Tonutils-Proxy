package transport

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/rs/zerolog/log"
	"github.com/xssnick/tonutils-go/adnl/rldp"
	"github.com/xssnick/tonutils-go/tl"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const _RoundTripMaxRetries = 2
const _RLDPContinuationDelay = 5 * time.Millisecond

// blockedResponseHeaders prevents malicious TON sites from injecting
// dangerous headers into the HTTP response sent to the user's browser.
var blockedResponseHeaders = map[string]bool{
	"X-Forwarded-For":             true, // proxy topology
	"X-Forwarded-Host":            true,
	"X-Forwarded-Proto":           true,
	"X-Real-Ip":                   true,
	"Forwarded":                   true,
	"Via":                         true,
	"Connection":                  true, // hop-by-hop
	"Keep-Alive":                  true,
	"Proxy-Authenticate":          true,
	"Proxy-Authorization":         true,
	"Transfer-Encoding":           true,
	"Upgrade":                     true,
	"Public-Key-Pins":             true, // security policy injection
	"Public-Key-Pins-Report-Only": true,
}

func isBlockedResponseHeader(name string) bool {
	return blockedResponseHeaders[http.CanonicalHeaderKey(name)]
}

// Both transports issue queries. Only RLDP accepts reverse-initiated body pulls.
type httpPeer interface {
	DoQuery(ctx context.Context, maxAnswerSize uint64, query, result tl.Serializable) error
}

func (t *Transport) dispatchRLDPQuery(r RLDP) func([]byte, *rldp.Query) error {
	handle := t.getRLDPQueryHandler(r)
	return func(transferID []byte, query *rldp.Query) error {
		req, ok := query.Data.(GetNextPayloadPart)
		if !ok {
			return handle(transferID, query)
		}
		t.mx.RLock()
		stream := t.activeRequests[hex.EncodeToString(req.ID)]
		t.mx.RUnlock()
		if stream == nil || stream.queries == nil {
			return handle(transferID, query)
		}
		owned := *query
		owned.ID = append([]byte(nil), query.ID...)
		req.ID = append([]byte(nil), req.ID...)
		owned.Data = req
		pending := &tunnelQuery{transferID: append([]byte(nil), transferID...), query: owned}
		return stream.queries.enqueue(pending)
	}
}

func (t *Transport) getRLDPQueryHandler(r RLDP) func(transferId []byte, query *rldp.Query) error {
	return func(transferId []byte, query *rldp.Query) error {
		switch req := query.Data.(type) {
		case GetNextPayloadPart:
			reqID := hex.EncodeToString(req.ID)

			t.mx.Lock()
			stream := t.activeRequests[reqID]
			if stream == nil {
				t.mx.Unlock()
				return fmt.Errorf("unknown request id %s", reqID)
			}
			t.mx.Unlock()

			part, err := handleGetPart(req, stream)
			if err != nil {
				if stream.onFinish != nil {
					stream.onFinish(err)
				}
				return fmt.Errorf("handle part err: %w", err)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			err = r.SendAnswer(ctx, query.MaxAnswerSize, query.Timeout, query.ID, transferId, part)
			cancel()
			if err != nil {
				if stream.onFinish != nil {
					stream.onFinish(err)
				}
				return fmt.Errorf("failed to send answer: %w", err)
			}

			if part.IsLast {
				t.mx.Lock()
				delete(t.activeRequests, reqID)
				t.mx.Unlock()
				_ = stream.Data.Close()
				if stream.onFinish != nil {
					stream.onFinish(nil)
				}
			}

			return nil
		}
		return fmt.Errorf("unexpected query type %s", reflect.TypeOf(query.Data))
	}
}

const _MaxAllowedChunkSize = _ChunkSize * 100 // 16MB hard cap for incoming RLDP requests

func handleGetPart(req GetNextPayloadPart, stream *payloadStream) (*PayloadPart, error) {
	stream.mx.Lock()
	defer stream.mx.Unlock()

	if req.Seqno < 0 || req.MaxChunkSize <= 0 || req.MaxChunkSize > _MaxAllowedChunkSize {
		return nil, fmt.Errorf("invalid MaxChunkSize %d for stream %s", req.MaxChunkSize, hex.EncodeToString(req.ID))
	}

	offset := int64(req.Seqno) * int64(req.MaxChunkSize)
	if (!stream.Tunnel && offset != int64(stream.nextOffset)) || (stream.Tunnel && req.Seqno != stream.nextSeqno) {
		return nil, fmt.Errorf("failed to get part for stream %s, incorrect offset %d, should be %d", hex.EncodeToString(req.ID), offset, stream.nextOffset)
	}

	var last bool
	data := make([]byte, req.MaxChunkSize)
	n, err := stream.Data.Read(data)
	if err != nil {
		if err != io.EOF {
			return nil, fmt.Errorf("failed to read chunk %d, err: %w", req.Seqno, err)
		}
		last = true
	}
	stream.nextOffset += n
	stream.nextSeqno++

	return &PayloadPart{
		Data:    data[:n],
		Trailer: nil, // TODO: trailer
		IsLast:  last,
	}, nil
}

type siteResponseBody struct {
	io.ReadCloser
	release func()
}

func (b *siteResponseBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if errors.Is(err, io.EOF) {
		b.release()
	}
	return n, err
}

func (b *siteResponseBody) Close() error {
	err := b.ReadCloser.Close()
	b.release()
	return err
}

func holdSiteUntilResponseClose(response *http.Response, release func()) *http.Response {
	if response.Body == nil {
		release()
		return response
	}
	response.Body = &siteResponseBody{ReadCloser: response.Body, release: release}
	return response
}

func canRetryRequest(request *http.Request) bool {
	if request.Body != nil && request.Body != http.NoBody {
		return false
	}
	return request.Method == http.MethodGet || request.Method == http.MethodHead
}

func (t *Transport) RoundTrip(request *http.Request) (_ *http.Response, err error) {
	if err := request.Context().Err(); err != nil {
		return nil, err
	}

	// For multi-chain domains, the proxy sets URL.Host to the resolved .adnl
	// address while keeping Host as the original domain (e.g. "tonnet.eth").
	// Use URL.Host for routing/resolution when it differs from Host.
	host := request.URL.Host
	if host == "" {
		host = request.Host
	}

	site := t.acquireSite(host)
	releaseSite := sync.OnceFunc(func() { t.releaseSite(site) })
	defer func() {
		if err != nil {
			releaseSite()
		}
	}()

	maxAttempts := 1
	if canRetryRequest(request) {
		maxAttempts += _RoundTripMaxRetries
	}

	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			log.Info().Int("attempt", attempt+1).Str("host", host).Err(err).Msg("retrying connection")
		}

		tm := time.Now()
		prepared, prepareErr := t.prepareSite(site, request)
		err = prepareErr
		log.Info().Str("host", host).Dur("took", time.Since(tm)).Msg("prepare took")

		if err != nil {
			if requestErr := request.Context().Err(); requestErr != nil {
				return nil, requestErr
			}
			continue
		}

		if prepared.client != nil {
			selected, flight := t.selectHTTPClient(site, prepared.rldp, prepared.client, requestHasBody(request))
			var resp *http.Response
			logHTTPTransport(host, request.Method, selected)
			resp, err = t.doHTTPRequest(selected, host, request)
			if flight != nil {
				if err != nil {
					flight.release()
				} else {
					resp.Body = &quicResponseBody{ReadCloser: resp.Body, flight: flight}
				}
			}
			if err != nil && flight != nil {
				return nil, err
			}
			if err != nil {
				if requestErr := request.Context().Err(); requestErr != nil {
					if requestErr == context.DeadlineExceeded {
						prepared.rldp.refreshAddress.Store(true)
					}
					return nil, requestErr
				}
				if prepared.rldp.destroyClient(prepared.client, prepared.addr) {
					t.clearActor(site, prepared.rldp)
				}
				continue
			}
			atomic.StoreInt64(&site.LastSuccess, time.Now().Unix())
			return holdSiteUntilResponseClose(resp, releaseSite), nil
		}

		if prepared.bag == nil {
			err = fmt.Errorf("site actor is unavailable for %s", host)
			continue
		}
		var resp *http.Response
		logHTTPTransport(host, request.Method, nil)
		resp, err = t.doTorrent(prepared.bag, request, site)
		if err != nil {
			if requestErr := request.Context().Err(); requestErr != nil {
				return nil, requestErr
			}
			t.clearActor(site, prepared.bag)
			continue
		}
		atomic.StoreInt64(&site.LastSuccess, time.Now().Unix())
		return holdSiteUntilResponseClose(resp, releaseSite), nil
	}

	if err == nil {
		err = fmt.Errorf("no response from site")
	}
	return nil, fmt.Errorf("failed to connect to site after %d attempts: %w", maxAttempts, err)
}

type requestPayload struct {
	body      io.ReadCloser
	stream    *dataStreamer
	done      chan struct{}
	closeBody sync.Once
}

func newRequestPayload(body io.ReadCloser) *requestPayload {
	payload := &requestPayload{
		body:   body,
		stream: newDataStreamer(),
		done:   make(chan struct{}),
	}
	go payload.pump()
	return payload
}

func (p *requestPayload) pump() {
	defer close(p.done)
	defer p.closeRequestBody()
	if _, err := io.Copy(p.stream, p.body); err != nil {
		_ = p.stream.Close()
		return
	}
	p.stream.Finish()
}

func (p *requestPayload) closeRequestBody() {
	p.closeBody.Do(func() {
		_ = p.body.Close()
	})
}

func (p *requestPayload) close() {
	_ = p.stream.Close()
	p.closeRequestBody()
}

func requestHasBody(request *http.Request) bool {
	return request.Body != nil && request.Body != http.NoBody
}

func buildHTTPRequest(qid []byte, host string, request *http.Request) Request {
	requestHost := request.Host
	if requestHost == "" {
		requestHost = host
	}

	req := Request{
		ID:      qid,
		Method:  request.Method,
		URL:     request.URL.String(),
		Version: "HTTP/1.1",
		Headers: []Header{{Name: "Host", Value: requestHost}},
	}

	if requestHasBody(request) {
		if request.ContentLength > 0 {
			req.Headers = append(req.Headers, Header{Name: "Content-Length", Value: strconv.FormatInt(request.ContentLength, 10)})
		} else {
			req.Headers = append(req.Headers, Header{Name: "Transfer-Encoding", Value: "chunked"})
		}
	}

	for name, values := range request.Header {
		switch http.CanonicalHeaderKey(name) {
		case "Host", "Content-Length", "Transfer-Encoding":
			continue
		}
		for _, value := range values {
			req.Headers = append(req.Headers, Header{Name: name, Value: value})
		}
	}
	return req
}

type payloadResponseBody struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *payloadResponseBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		b.cancel()
	}
	return n, err
}

func (b *payloadResponseBody) Close() error {
	b.cancel()
	return b.ReadCloser.Close()
}

func transportName(peer httpPeer) string {
	switch peer.(type) {
	case *quicRequest:
		return "quic"
	case nil:
		return "storage"
	default:
		return "rldp2"
	}
}

func logHTTPTransport(host, method string, peer httpPeer) {
	log.Debug().Str("transport", transportName(peer)).Str("host", host).Str("method", method).Msg("HTTP transport selected")
}

func (t *Transport) doHTTPRequest(client httpPeer, host string, request *http.Request) (*http.Response, error) {
	qid := make([]byte, 32)
	_, err := rand.Read(qid)
	if err != nil {
		return nil, err
	}

	req := buildHTTPRequest(qid, host, request)

	var wireRequest tl.Serializable = req
	queryCtx := request.Context()
	var uploadDone <-chan error
	var stopUpload context.CancelFunc
	defer func() {
		if stopUpload != nil {
			stopUpload()
		}
	}()
	if flight, ok := client.(*quicRequest); ok && requestHasBody(request) {
		closeBody := sync.OnceFunc(func() { _ = request.Body.Close() })
		select {
		case flight.client.uploads <- struct{}{}:
		case <-queryCtx.Done():
			closeBody()
			return nil, queryCtx.Err()
		}
		// Keep the permit until both the initial request and its upload finish.
		var pending atomic.Int32
		pending.Store(2)
		releaseUpload := func() {
			if pending.Add(-1) == 0 {
				<-flight.client.uploads
			}
		}
		defer releaseUpload()
		wireRequest = PushRequest{Request: req}
		ctx, cancel := context.WithCancel(queryCtx)
		queryCtx = ctx
		stopClose := context.AfterFunc(ctx, closeBody)
		stopUpload = sync.OnceFunc(func() {
			cancel()
			stopClose()
			closeBody()
		})
		done := make(chan error, 1)
		uploadDone = done
		flight.retain()
		go func() {
			defer releaseUpload()
			defer flight.release()
			defer closeBody()
			err := flight.pushUpload(ctx, qid, request.Body, true)
			done <- err
			if err != nil {
				cancel()
			}
		}()
	} else if requestHasBody(request) {
		payload := newRequestPayload(request.Body)
		stream := &payloadStream{Data: payload.stream}
		requestID := hex.EncodeToString(qid)
		t.mx.Lock()
		t.activeRequests[requestID] = stream
		t.mx.Unlock()
		defer func() {
			t.mx.Lock()
			if t.activeRequests[requestID] == stream {
				delete(t.activeRequests, requestID)
			}
			t.mx.Unlock()
			payload.close()
		}()
	}

	var res Response
	err = client.DoQuery(queryCtx, _RLDPMaxAnswerSize, wireRequest, &res)
	if err != nil {
		if requestErr := request.Context().Err(); requestErr != nil {
			return nil, requestErr
		}
		select {
		case uploadErr := <-uploadDone:
			if uploadErr != nil {
				return nil, fmt.Errorf("failed to push HTTP upload: %w", uploadErr)
			}
		default:
		}
		return nil, fmt.Errorf("failed to query HTTP peer over %s: %w", transportName(client), err)
	}

	httpResp := &http.Response{
		Status:        res.Reason,
		StatusCode:    int(res.StatusCode),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        map[string][]string{},
		ContentLength: -1,
		Trailer:       map[string][]string{},
		Request:       request,
	}

	for _, header := range res.Headers {
		if isBlockedResponseHeader(header.Name) {
			continue
		}
		httpResp.Header.Add(header.Name, header.Value)
	}

	if contentLength := httpResp.Header.Get("Content-Length"); contentLength != "" {
		httpResp.ContentLength, err = strconv.ParseInt(contentLength, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("failed to parse content length: %w", err)
		}
	}

	withPayload := request.Method != http.MethodHead && !res.NoPayload && (httpResp.StatusCode < 300 || httpResp.StatusCode >= 400)

	dr := newDataStreamer()
	httpResp.Body = dr

	if withPayload {
		ctx, cancel := context.WithCancel(request.Context())
		httpResp.Body = &payloadResponseBody{ReadCloser: dr, cancel: cancel}
		dr.returnPartial = true

		var flight *quicRequest
		if q, ok := client.(*quicRequest); ok {
			flight = q
			flight.retain()
		}
		go func() {
			defer cancel()
			if flight != nil {
				defer flight.release()
			}
			if err := fetchResponsePayload(ctx, client, qid, httpResp, dr, _RLDPContinuationDelay); err != nil {
				_ = dr.Close()
				log.Warn().Err(err).Str("host", host).Msg("Response stream failed")
			}
		}()
	} else {
		dr.Finish()
	}

	if stopUpload != nil {
		// Returning response headers must leave the request body open.
		httpResp.Body = &payloadResponseBody{ReadCloser: httpResp.Body, cancel: stopUpload}
		stopUpload = nil
	}
	return httpResp, nil
}

func fetchResponsePayload(ctx context.Context, client httpPeer, qid []byte, httpResp *http.Response, dr *dataStreamer, continuationDelay time.Duration) error {
	chunkSize := int32(_ChunkSize * 100)
	maxAnswerSize := uint64(_RLDPMaxAnswerSize * 1000)
	flight, quic := client.(*quicRequest)
	adaptive := quic && flight.resumePeer != nil
	if quic {
		chunkSize = _ChunkSize
		maxAnswerSize = _RLDPMaxAnswerSize
		continuationDelay = 0
	}
	for seqno := int32(0); ; seqno++ {
		if seqno > 0 && continuationDelay > 0 {
			timer := time.NewTimer(continuationDelay)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			}
		}

		var part PayloadPart
		query := GetNextPayloadPart{ID: qid, Seqno: seqno, MaxChunkSize: chunkSize}
		var err error
		if flight, ok := client.(*quicRequest); ok && flight.resumePeer != nil && httpResp.Request.Method != http.MethodConnect {
			part, client, err = flight.readResponsePart(ctx, query, maxAnswerSize)
		} else {
			err = client.DoQuery(ctx, maxAnswerSize, query, &part)
		}
		if err != nil {
			return fmt.Errorf("failed to fetch response part %d over %s: %w", seqno, transportName(client), err)
		}

		for _, tr := range part.Trailer {
			httpResp.Trailer[tr.Name] = []string{tr.Value}
		}

		if _, err := dr.Write(part.Data); err != nil {
			return err
		}
		if part.IsLast {
			dr.Finish()
			return nil
		}
		// Legacy peers may derive offsets from seqno * size. Only resumable
		// streams support varying the next size and replaying the same part.
		if adaptive {
			chunkSize = nextQUICChunk(chunkSize, len(part.Data))
			maxAnswerSize = quicPartLimit(chunkSize)
		}
	}
}
