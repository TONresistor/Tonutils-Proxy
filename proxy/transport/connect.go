package transport

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/xssnick/tonutils-go/adnl/rldp"
	"github.com/xssnick/tonutils-go/tl"
)

type tunnelQuery struct {
	transferID []byte
	query      rldp.Query
	fail       func(error)
	failOnce   sync.Once
}

func (q *tunnelQuery) failWith(err error) {
	if q.fail != nil {
		q.failOnce.Do(func() { q.fail(err) })
	}
}

// Admission and closure share a lock so a dispatcher holding an old stream
// reference cannot enqueue after its CONNECT worker has exited.
type tunnelQueryQueue struct {
	mx      sync.Mutex
	ready   chan *tunnelQuery
	pending map[*tunnelQuery]struct{}
	closed  bool
}

func newTunnelQueryQueue() *tunnelQueryQueue {
	return &tunnelQueryQueue{ready: make(chan *tunnelQuery, 1), pending: make(map[*tunnelQuery]struct{})}
}

func (q *tunnelQueryQueue) enqueue(query *tunnelQuery) error {
	q.mx.Lock()
	defer q.mx.Unlock()
	if q.closed {
		return context.Canceled
	}
	select {
	case q.ready <- query:
		q.pending[query] = struct{}{}
		return nil
	default:
		return fmt.Errorf("CONNECT upload query already pending")
	}
}

func (q *tunnelQueryQueue) complete(query *tunnelQuery, err error) {
	q.mx.Lock()
	delete(q.pending, query)
	q.mx.Unlock()
	if err != nil {
		query.failWith(err)
	}
}

func (q *tunnelQueryQueue) close(err error) {
	if err == nil {
		err = context.Canceled
	}
	q.mx.Lock()
	if q.closed {
		q.mx.Unlock()
		return
	}
	q.closed = true
	pending := make([]*tunnelQuery, 0, len(q.pending))
	for query := range q.pending {
		pending = append(pending, query)
		delete(q.pending, query)
	}
	select {
	case <-q.ready:
	default:
	}
	q.mx.Unlock()
	for _, query := range pending {
		query.failWith(err)
	}
}

// Tunnel is a duplex TON HTTP CONNECT stream. CloseWrite sends an upload EOF
// while allowing the peer's remaining response bytes to be read.
type Tunnel struct {
	reader     *io.PipeReader
	writer     net.Conn
	close      func()
	ctx        context.Context
	uploadDone chan struct{}
	uploadOnce sync.Once
	uploadErr  error
}

func (t *Tunnel) Read(p []byte) (int, error)  { return t.reader.Read(p) }
func (t *Tunnel) Write(p []byte) (int, error) { return t.writer.Write(p) }

// CloseWrite waits until the final upload answer has been accepted by the transport.
func (t *Tunnel) CloseWrite() error {
	if err := t.writer.Close(); err != nil {
		return err
	}
	select {
	case <-t.uploadDone:
		return t.uploadErr
	case <-t.ctx.Done():
		select {
		case <-t.uploadDone:
			return t.uploadErr
		default:
			return t.ctx.Err()
		}
	}
}
func (t *Tunnel) Close() error { t.close(); return nil }

func (t *Tunnel) finishUpload(err error) {
	t.uploadOnce.Do(func() { t.uploadErr = err; close(t.uploadDone) })
	if err != nil {
		t.close()
	}
}

type tunnelReader struct{ net.Conn }

func (r tunnelReader) Read(p []byte) (int, error) {
	// Return an idle part before RLDP's default 15-second query deadline.
	_ = r.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := r.Conn.Read(p)
	if e, ok := err.(net.Error); ok && e.Timeout() {
		return n, nil
	}
	return n, err
}

// Connect opens a tunnel to authority through the TON site identified by host.
func (t *Transport) Connect(ctx context.Context, host, authority string) (*Tunnel, error) {
	_, port, err := net.SplitHostPort(authority)
	if err != nil {
		return nil, fmt.Errorf("invalid CONNECT authority: %w", err)
	}
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 {
		return nil, fmt.Errorf("invalid CONNECT port")
	}
	ctx, cancel := context.WithCancel(ctx)
	request := &http.Request{Method: http.MethodConnect, URL: &url.URL{Scheme: "http", Host: host}, Host: authority, Header: make(http.Header)}
	request = request.WithContext(ctx)
	site := t.acquireSite(host)
	prepared, err := t.prepareSite(site, request)
	if err != nil {
		t.releaseSite(site)
		cancel()
		return nil, err
	}
	if prepared.client == nil {
		t.releaseSite(site)
		cancel()
		return nil, fmt.Errorf("CONNECT requires an ADNL site")
	}
	selected, flight := t.selectHTTPClient(site, prepared.rldp, prepared.client, true)
	prepared.client = selected
	id := make([]byte, 32)
	if _, err = rand.Read(id); err != nil {
		if flight != nil {
			flight.release()
		}
		t.releaseSite(site)
		cancel()
		return nil, err
	}
	// Keep construction alive if cancellation closes the root reference before
	// the upload and download goroutines have both retained their references.
	if flight != nil {
		flight.retain()
		defer flight.release()
	}
	upload, uploadReader := net.Pipe()
	downloadReader, download := io.Pipe()
	key := hex.EncodeToString(id)
	tunnel := &Tunnel{reader: downloadReader, writer: upload, ctx: ctx, uploadDone: make(chan struct{})}
	queries := newTunnelQueryQueue()
	stopTransport := context.AfterFunc(t.globalCtx, cancel)
	closeTunnel := sync.OnceFunc(func() {
		stopTransport()
		cancel()
		queries.close(ctx.Err())
		_ = upload.Close()
		_ = uploadReader.Close()
		_ = download.CloseWithError(ctx.Err())
		t.mx.Lock()
		delete(t.activeRequests, key)
		t.mx.Unlock()
		t.releaseSite(site)
		if flight != nil {
			flight.release()
		}
	})
	tunnel.close = closeTunnel
	requestMessage := Request{ID: id, Method: http.MethodConnect, URL: authority, Version: "HTTP/1.1", Headers: []Header{{Name: "Host", Value: authority}}}
	var wireRequest tl.Serializable = requestMessage
	if flight != nil {
		wireRequest = PushRequest{Request: requestMessage}
	} else {
		t.mx.Lock()
		t.activeRequests[key] = &payloadStream{Data: tunnelReader{uploadReader}, Tunnel: true, onFinish: func(err error) {
			if err != nil {
				queries.close(err)
			}
			tunnel.finishUpload(err)
		}, queries: queries}
		t.mx.Unlock()
		// An upload read must not block the RLDP receive loop handling downloads.
		go func() {
			defer func() { queries.close(ctx.Err()) }()
			handle := t.getRLDPQueryHandler(prepared.client)
			for {
				select {
				case <-ctx.Done():
					return
				case pending := <-queries.ready:
					if err := ctx.Err(); err != nil {
						queries.complete(pending, err)
						return
					}
					err := handle(pending.transferID, &pending.query)
					queries.complete(pending, err)
					if err != nil {
						tunnel.finishUpload(err)
						return
					}
				}
			}
		}()
	}
	context.AfterFunc(ctx, closeTunnel)
	var response Response
	err = prepared.client.DoQuery(ctx, _RLDPMaxAnswerSize, wireRequest, &response)
	if err != nil {
		closeTunnel()
		return nil, err
	}
	if response.StatusCode != http.StatusOK || response.NoPayload {
		closeTunnel()
		return nil, fmt.Errorf("CONNECT rejected: %d %s", response.StatusCode, response.Reason)
	}
	if flight != nil {
		flight.retain()
		go func() {
			defer flight.release()
			err := flight.pushUpload(ctx, id, uploadReader, false)
			if err != nil {
				_ = download.CloseWithError(err)
			}
			tunnel.finishUpload(err)
		}()
		flight.retain()
	}
	go func() {
		if flight != nil {
			defer flight.release()
		}
		defer download.Close()
		size := int32(_ChunkSize)
		for seq := int32(0); ; seq++ {
			var part PayloadPart
			err := prepared.client.DoQuery(ctx, quicPartLimit(size), GetNextPayloadPart{ID: id, Seqno: seq, MaxChunkSize: size}, &part)
			if err != nil {
				_ = download.CloseWithError(err)
				closeTunnel()
				return
			}
			if _, err = download.Write(part.Data); err != nil {
				closeTunnel()
				return
			}
			if part.IsLast {
				return
			}
			if flight != nil {
				size = nextQUICChunk(size, len(part.Data))
			}
		}
	}()
	return tunnel, nil
}
