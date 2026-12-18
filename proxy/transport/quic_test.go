package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/xssnick/tonutils-proxy/internal/quicwire"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sigurn/crc16"
	"github.com/xssnick/tonutils-go/adnl"
	"github.com/xssnick/tonutils-go/adnl/address"
	"github.com/xssnick/tonutils-go/adnl/quic"
	"github.com/xssnick/tonutils-go/adnl/rldp"
	"github.com/xssnick/tonutils-go/tl"
)

type quicTestDHT struct {
	addresses address.List
	key       ed25519.PublicKey
	findErr   error
}

func (d *quicTestDHT) FindAddresses(context.Context, []byte) (*address.List, ed25519.PublicKey, error) {
	return &d.addresses, d.key, d.findErr
}

func (*quicTestDHT) StoreAddress(context.Context, address.List, time.Duration, ed25519.PrivateKey) (int, []byte, error) {
	return 0, nil, fmt.Errorf("unexpected DHT write")
}

func (*quicTestDHT) Close() {}

type quicTestPeer struct {
	adnl.Peer
	version *atomic.Int32
}

func (p quicTestPeer) SetCustomMessageHandler(handler func(*adnl.MessageCustom) error) {
	p.Peer.SetCustomMessageHandler(func(msg *adnl.MessageCustom) error {
		switch msg.Data.(type) {
		case rldp.MessagePart:
			p.version.Store(1)
		case rldp.MessagePartV2:
			p.version.Store(2)
		}
		return handler(msg)
	})
}

type quicFixture struct {
	serverPeers        chan *quic.Peer
	transport          *Transport
	host               string
	serverKey          ed25519.PrivateKey
	clientKey          ed25519.PublicKey
	quicSocket         net.PacketConn
	clientQUICSocket   net.PacketConn
	bodies             sync.Map
	offsets            sync.Map
	capQueries         atomic.Int32
	ignoreCapabilities atomic.Bool
	streamError        atomic.Bool
	dropLast           atomic.Bool
	holdPayload        atomic.Bool
	payloadStarted     chan struct{}
	payloadResume      chan struct{}
	connections        atomic.Int32
	quicRequests       atomic.Int32
	rldpRequests       atomic.Int32
	pulls              atomic.Int32
	version            atomic.Int32
	badAnswer          atomic.Bool
}

func newQUICFixture(t *testing.T, capabilities int64, ready bool, enableQUIC ...bool) *quicFixture {
	t.Helper()
	serverPub, serverKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	clientPub, clientKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	f := &quicFixture{serverPeers: make(chan *quic.Peer, 8), serverKey: serverKey, clientKey: clientPub, payloadStarted: make(chan struct{}, 1), payloadResume: make(chan struct{})}
	var adnlSocket net.PacketConn
	for {
		adnlSocket, err = net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := adnlSocket.LocalAddr().(*net.UDPAddr).Port
		if port <= 64535 {
			f.quicSocket, err = net.ListenPacket("udp4", fmt.Sprintf("127.0.0.1:%d", port+1000))
			if err == nil {
				break
			}
		}
		_ = adnlSocket.Close()
	}
	t.Cleanup(func() { _ = adnlSocket.Close(); _ = f.quicSocket.Close() })
	server := adnl.NewGatewayWithNetManager(serverKey, adnl.NewSingleNetReader(func(string) (net.PacketConn, error) {
		return adnlSocket, nil
	}))
	t.Cleanup(func() { _ = server.Close() })
	server.SetConnectionHandler(func(peer adnl.Peer) error {
		wrapped := quicTestPeer{Peer: peer, version: &f.version}
		rl := rldp.NewClientV2(wrapped)
		peer.SetQueryHandler(func(query *adnl.MessageQuery) error {
			if _, ok := query.Data.(GetCapabilities); !ok {
				return fmt.Errorf("unexpected ADNL query %T", query.Data)
			}
			f.capQueries.Add(1)
			if f.ignoreCapabilities.Load() {
				return nil
			}
			return peer.Answer(context.Background(), query.ID, Capabilities{Value: capabilities})
		})
		rl.SetOnQuery(func(transferID []byte, query *rldp.Query) error {
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if _, ok := query.Data.(Request); ok {
					f.rldpRequests.Add(1)
				}
				answer, err := f.answer(query.Data, func(req GetNextPayloadPart) (part PayloadPart, err error) {
					err = rl.DoQuery(ctx, _RLDPMaxAnswerSize, req, &part)
					return
				})
				if err == nil {
					_ = rl.SendAnswer(ctx, query.MaxAnswerSize, query.Timeout, query.ID, transferID, answer)
				}
			}()
			return nil
		})
		return nil
	})
	if err = server.StartServer(adnlSocket.LocalAddr().String()); err != nil {
		t.Fatal(err)
	}
	if ready {
		f.startQUIC(t)
	}
	gate := adnl.NewGatewayWithNetManager(clientKey, adnl.NewSingleNetReader(func(string) (net.PacketConn, error) {
		return net.ListenPacket("udp4", "127.0.0.1:0")
	}))
	if err = gate.StartClient(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gate.Close() })
	// Ownership tests need a ready ADNL path, without pre-probing HTTP capabilities.
	peer, err := gate.RegisterClient(adnlSocket.LocalAddr().String(), serverPub)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err = peer.Ping(ctx); err != nil {
		t.Fatalf("ADNL fixture readiness: %v", err)
	}
	enabled := true
	if len(enableQUIC) > 0 {
		enabled = enableQUIC[0]
	}
	f.transport = NewTransport(gate, &quicTestDHT{addresses: server.GetAddressList(), key: serverPub}, nil, nil, nil, nil)
	if enabled {
		// Match the fixture's IPv4 listeners: Darwin's dual-stack ephemeral
		// allocator can reuse their ports and misdeliver handshake replies.
		f.clientQUICSocket, err = net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.clientQUICSocket.Close() })
		if err := f.transport.EnableQUICWithConn(clientKey, f.clientQUICSocket); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(f.transport.Stop)
	if f.transport.quicGate != nil && !bytes.Equal(f.transport.quicGate.PublicKey(), gate.GetPublicKey()) {
		t.Fatal("QUIC identity differs from the ADNL identity")
	}
	raw := append([]byte{0x2d}, server.GetID()...)
	raw = binary.BigEndian.AppendUint16(raw, crc16.Checksum(raw, crc16table))
	f.host = strings.ToLower(base32.StdEncoding.EncodeToString(raw)[1:]) + ".adnl"
	return f
}

func (f *quicFixture) startQUIC(t *testing.T) {
	t.Helper()
	g, err := quic.NewGateway(f.serverKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.Close() })
	g.SetConnectionHandler(func(peer *quic.Peer) error {
		if !bytes.Equal(peer.PeerKey(), f.clientKey) {
			return fmt.Errorf("unexpected QUIC client identity")
		}
		f.connections.Add(1)
		var uploads sync.Map
		peer.SetQueryHandler(func(ctx context.Context, payload []byte) ([]byte, error) {
			var query any
			if err := parseQUICAnswer(payload, &query); err != nil {
				return nil, err
			}
			if _, ok := query.(GetNextPayloadPart); ok && f.holdPayload.Load() {
				select {
				case f.payloadStarted <- struct{}{}:
				default:
				}
				select {
				case <-f.payloadResume:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			if _, ok := query.(Request); ok {
				f.quicRequests.Add(1)
				if f.streamError.Load() {
					return nil, fmt.Errorf("test stream error")
				}
				if f.badAnswer.Load() {
					return []byte{1, 2, 3}, nil
				}
			}
			switch req := query.(type) {
			case PushRequest:
				f.quicRequests.Add(1)
				chunks := make(chan PushPayloadPart)
				uploads.Store(string(req.Request.ID), chunks)
				defer uploads.Delete(string(req.Request.ID))
				var body []byte
				for {
					select {
					case part := <-chunks:
						body = append(body, part.Data...)
						if part.Last {
							f.bodies.Store(string(req.Request.ID), body)
							return tl.Serialize(Response{Version: "HTTP/1.1", StatusCode: 200, Reason: "OK"}, true)
						}
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
			case PushPayloadPart:
				value, ready := uploads.Load(string(req.ID))
				if ready && req.Seqno != uploadReadySequence {
					select {
					case value.(chan PushPayloadPart) <- req:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				return tl.Serialize(UploadAck{Ready: ready}, true)
			}
			answer, err := f.answer(query, func(req GetNextPayloadPart) (part PayloadPart, err error) {
				f.pulls.Add(1)
				data, err := tl.Serialize(req, true)
				if err != nil {
					return part, err
				}
				data, err = peer.Query(ctx, data, quic.DefaultMaxObjectSize)
				if err == nil {
					err = parseQUICAnswer(data, &part)
				}
				return part, err
			})
			if err != nil {
				return nil, err
			}
			if part, ok := answer.(PayloadPart); ok && part.IsLast && f.dropLast.CompareAndSwap(true, false) {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-f.payloadResume:
					return nil, errors.New("dropped final response")
				}
			}
			return tl.Serialize(answer, true)
		})
		f.serverPeers <- peer
		return nil
	})
	go func() { _ = g.Serve(f.quicSocket) }()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err = g.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
}

func (f *quicFixture) answer(query any, pull func(GetNextPayloadPart) (PayloadPart, error)) (any, error) {
	switch req := query.(type) {
	case Request:
		body := []byte("hello QUIC")
		if req.Method == http.MethodPost {
			body = nil
			for seqno := int32(0); ; seqno++ {
				part, err := pull(GetNextPayloadPart{ID: req.ID, Seqno: seqno, MaxChunkSize: 16 * 1024})
				if err != nil {
					return nil, err
				}
				body = append(body, part.Data...)
				if part.IsLast {
					break
				}
			}
		}
		f.bodies.Store(string(req.ID), body)
		return Response{Version: "HTTP/1.1", StatusCode: 200, Reason: "OK"}, nil
	case GetNextPayloadPart:
		body, ok := f.bodies.Load(string(req.ID))
		if !ok {
			return nil, fmt.Errorf("unknown response")
		}
		data := body.([]byte)
		// The reverse consumes a stream by sequence and replays the same offset
		// when RLDP retries a QUIC fragment.
		type position struct {
			id  string
			seq int32
		}
		key := position{string(req.ID), req.Seqno}
		offset := 0
		if req.Seqno != 0 {
			v, ok := f.offsets.Load(key)
			if !ok {
				return nil, fmt.Errorf("unexpected sequence %d", req.Seqno)
			}
			offset = v.(int)
		}
		end := min(offset+int(req.MaxChunkSize), len(data))
		f.offsets.Store(position{key.id, key.seq + 1}, end)
		return PayloadPart{Data: data[offset:end], IsLast: end == len(data)}, nil
	default:
		return nil, fmt.Errorf("unexpected HTTP query %T", query)
	}
}

func (f *quicFixture) request(method string, body []byte) ([]byte, error) {
	return f.requestHost(f.host, method, body)
}

func (f *quicFixture) requestHost(host, method string, body []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+host+"/", reader)
	if err != nil {
		return nil, err
	}
	response, err := f.transport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %d", response.StatusCode)
	}
	return io.ReadAll(response.Body)
}

func waitForQUIC(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("background QUIC state did not become ready")
}

func (f *quicFixture) site(t *testing.T) *siteInfo {
	t.Helper()
	f.transport.mx.RLock()
	site := f.transport.activeSites[f.host]
	f.transport.mx.RUnlock()
	if site == nil {
		t.Fatal("site is missing")
	}
	return site
}

func (f *quicFixture) ready(t *testing.T) *quicConnection {
	t.Helper()
	var client *quicConnection
	waitForQUIC(t, func() bool {
		site := f.site(t)
		site.mx.RLock()
		info := site.Actor.(*rldpInfo)
		site.mx.RUnlock()
		info.mx.Lock()
		defer info.mx.Unlock()
		client = info.quicClient
		return client != nil && !client.failed.Load()
	})
	return client
}

func TestQUICHTTPGetAndPost(t *testing.T) {
	f := newQUICFixture(t, CapabilityRLDP2|CapabilityQUIC|CapabilityPushUpload, true)
	if f.clientQUICSocket == nil {
		t.Fatal("fixture must reserve its QUIC client socket")
	}
	clientAddr := f.clientQUICSocket.LocalAddr().(*net.UDPAddr)
	if clientAddr.IP.To4() == nil || !clientAddr.IP.IsLoopback() || clientAddr.Port == f.quicSocket.LocalAddr().(*net.UDPAddr).Port {
		t.Fatalf("QUIC client needs a separate IPv4 loopback socket: %s", clientAddr)
	}
	if body, err := f.request(http.MethodGet, nil); err != nil || string(body) != "hello QUIC" {
		t.Fatalf("first GET: %q, %v", body, err)
	}
	if f.rldpRequests.Load() != 1 || f.quicRequests.Load() != 0 {
		t.Fatal("first request did not use RLDP2")
	}
	f.ready(t)
	if body, err := f.request(http.MethodGet, nil); err != nil || string(body) != "hello QUIC" {
		t.Fatalf("QUIC GET: %q, %v", body, err)
	}
	select {
	case peer := <-f.serverPeers:
		if peer.RemoteAddr() != clientAddr.String() {
			t.Fatalf("QUIC source %s, want reserved client socket %s", peer.RemoteAddr(), clientAddr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("QUIC server did not accept the fixture client")
	}
	post := bytes.Repeat([]byte("QUIC POST"), 16384)
	if body, err := f.request(http.MethodPost, post); err != nil || !bytes.Equal(body, post) {
		t.Fatalf("POST: %d bytes, %v", len(body), err)
	}
	if f.pulls.Load() != 0 || f.quicRequests.Load() != 2 || f.rldpRequests.Load() != 1 || f.capQueries.Load() != 1 || f.connections.Load() != 1 {
		t.Fatalf("pulls=%d QUIC=%d RLDP=%d probes=%d connections=%d", f.pulls.Load(), f.quicRequests.Load(), f.rldpRequests.Load(), f.capQueries.Load(), f.connections.Load())
	}
}

func TestQUICUploadFallsBackBeforeSendingToLegacyPeer(t *testing.T) {
	f := newQUICFixture(t, CapabilityRLDP2|CapabilityQUIC, true)
	if _, err := f.request(http.MethodGet, nil); err != nil {
		t.Fatal(err)
	}
	f.ready(t)
	body := []byte("legacy upload")
	got, err := f.request(http.MethodPost, body)
	if err != nil || !bytes.Equal(got, body) || f.quicRequests.Load() != 0 || f.rldpRequests.Load() != 2 {
		t.Fatalf("POST: %q, %v, QUIC=%d RLDP=%d", got, err, f.quicRequests.Load(), f.rldpRequests.Load())
	}
}

func TestPayloadBoundsAndOverflow(t *testing.T) {
	stream := &payloadStream{Data: io.NopCloser(bytes.NewReader(nil))}
	for _, req := range []GetNextPayloadPart{{Seqno: -1, MaxChunkSize: 1}, {MaxChunkSize: 0}, {MaxChunkSize: -1}, {MaxChunkSize: _MaxAllowedChunkSize + 1}, {Seqno: 1 << 30, MaxChunkSize: 4}} {
		if _, err := handleGetPart(req, stream); err == nil {
			t.Fatalf("invalid bounds accepted: %+v", req)
		}
	}
}

func (f *quicFixture) info(t *testing.T) *rldpInfo {
	t.Helper()
	site := f.site(t)
	site.mx.RLock()
	defer site.mx.RUnlock()
	return site.Actor.(*rldpInfo)
}

func TestQUICBackgroundProbeAndFallback(t *testing.T) {
	for _, mode := range []string{"legacy", "unanswered", "dial failure"} {
		t.Run(mode, func(t *testing.T) {
			caps := int64(3)
			if mode == "legacy" {
				caps = 1
			}
			f := newQUICFixture(t, caps, true)
			if mode == "unanswered" {
				f.ignoreCapabilities.Store(true)
			}
			var failures atomic.Int32
			if mode == "dial failure" {
				f.transport.dialQUIC = func(context.Context, ed25519.PublicKey, string) (*quic.Peer, error) {
					failures.Add(1)
					return nil, fmt.Errorf("test handshake failure")
				}
			}
			started := time.Now()
			for range 3 {
				if body, err := f.request(http.MethodGet, nil); err != nil || string(body) != "hello QUIC" {
					t.Fatalf("GET: %q %v", body, err)
				}
			}
			if time.Since(started) > time.Second {
				t.Fatal("probe blocked request path")
			}
			if f.version.Load() != 2 || f.quicRequests.Load() != 0 {
				t.Fatal("expected RLDP2 while QUIC is unavailable")
			}
			if mode == "dial failure" {
				waitForQUIC(t, func() bool { return failures.Load() > 0 })
				info := f.info(t)
				info.mx.Lock()
				info.retryQUICAt = time.Time{}
				wake := info.quicWake
				info.mx.Unlock()
				// The failed attempt has finished before replacing the injected dial function.
				f.transport.dialQUIC = f.transport.quicGate.DialDefault
				notifyQUIC(wake)
				f.ready(t)
				if _, err := f.request(http.MethodGet, nil); err != nil {
					t.Fatal(err)
				}
				if f.capQueries.Load() != 1 {
					t.Fatal("answered capabilities were probed again")
				}
			}
		})
	}
}

func TestQUICStreamFailureDoesNotClosePeer(t *testing.T) {
	f := newQUICFixture(t, 3, true)
	if _, err := f.request(http.MethodGet, nil); err != nil {
		t.Fatal(err)
	}
	c := f.ready(t)
	before := f.rldpRequests.Load()
	f.streamError.Store(true)
	if _, err := f.request(http.MethodGet, nil); err == nil {
		t.Fatal("expected stream error")
	}
	if c.failed.Load() {
		t.Fatal("stream error closed shared peer")
	}
	if f.rldpRequests.Load() != before {
		t.Fatal("failed QUIC request was replayed")
	}
	f.streamError.Store(false)
	if _, err := f.request(http.MethodGet, nil); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var response Response
	if err := c.DoQuery(ctx, _RLDPMaxAnswerSize, Request{ID: make([]byte, 32), Method: "GET", URL: "/", Version: "HTTP/1.1"}, &response); err == nil {
		t.Fatal("expected cancellation")
	}
	if c.failed.Load() {
		t.Fatal("cancellation closed shared peer")
	}
}

func TestQUICSharedPeerSurvivesActiveIdleSweep(t *testing.T) {
	f := newQUICFixture(t, 3, true)
	if _, err := f.request(http.MethodGet, nil); err != nil {
		t.Fatal(err)
	}
	c := f.ready(t)
	alias := strings.ToUpper(strings.TrimSuffix(f.host, ".adnl")) + ".adnl"
	if _, err := f.requestHost(alias, http.MethodGet, nil); err != nil {
		t.Fatal(err)
	}
	f.transport.mx.RLock()
	other := f.transport.activeSites[alias]
	f.transport.mx.RUnlock()
	other.mx.RLock()
	otherInfo := other.Actor.(*rldpInfo)
	other.mx.RUnlock()
	if otherInfo != f.info(t) {
		t.Fatal("hosts with same key did not share peer record")
	}
	f.transport.quicMx.Lock()
	owners := len(f.transport.quicPeers)
	f.transport.quicMx.Unlock()
	if owners != 1 {
		t.Fatalf("owners %d", owners)
	}
	f.transport.mx.Lock()
	f.transport.quicIdleTimeout = 10 * time.Millisecond
	f.transport.mx.Unlock()
	f.holdPayload.Store(true)
	done := make(chan error, 1)
	go func() { _, err := f.request(http.MethodGet, nil); done <- err }()
	var once sync.Once
	release := func() { once.Do(func() { close(f.payloadResume) }) }
	defer release()
	select {
	case <-f.payloadStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("payload not started")
	}
	time.Sleep(30 * time.Millisecond)
	for range 5 {
		f.transport.cleanIdleQUIC(time.Now())
	}
	if c.failed.Load() || c.inFlight.Load() == 0 {
		t.Fatal("idle cleaner closed active transfer")
	}
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	waitForQUIC(t, func() bool { return c.inFlight.Load() == 0 })
	c.lastUsed.Store(time.Now().Add(-time.Second).UnixNano())
	f.transport.cleanIdleQUIC(time.Now())
	if !c.failed.Load() {
		t.Fatal("idle peer not closed")
	}
	if _, err := f.request(http.MethodGet, nil); err != nil {
		t.Fatal(err)
	}
	next := f.ready(t)
	if next == c {
		t.Fatal("closed peer was reused")
	}
}

func TestQUICConnectEchoAndHalfClose(t *testing.T) {
	f := newQUICFixture(t, CapabilityRLDP2|CapabilityQUIC|CapabilityPushUpload, true)
	if _, err := f.request(http.MethodGet, nil); err != nil {
		t.Fatal(err)
	}
	c := f.ready(t)
	peer := <-f.serverPeers
	echo := newDataStreamer()
	echo.returnPartial = true
	defer echo.Close()
	peer.SetQueryHandler(func(ctx context.Context, data []byte) ([]byte, error) {
		var query any
		if err := parseQUICAnswer(data, &query); err != nil {
			return nil, err
		}
		switch req := query.(type) {
		case PushRequest:
			if req.Request.Method != http.MethodConnect {
				return nil, fmt.Errorf("unexpected method %s", req.Request.Method)
			}
			return tl.Serialize(Response{Version: "HTTP/1.1", StatusCode: 200}, true)
		case PushPayloadPart:
			if len(req.Data) > maxQUICChunk {
				return nil, fmt.Errorf("oversized upload")
			}
			if _, err := echo.Write(req.Data); err != nil {
				return nil, err
			}
			if req.Last {
				echo.Finish()
			}
			return tl.Serialize(UploadAck{Ready: true}, true)
		case GetNextPayloadPart:
			buf := make([]byte, req.MaxChunkSize)
			n, err := echo.Read(buf)
			if err != nil && err != io.EOF {
				return nil, err
			}
			return tl.Serialize(PayloadPart{Data: buf[:n], IsLast: err == io.EOF}, true)
		}
		return nil, fmt.Errorf("unexpected query %T", query)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tunnel, err := f.transport.Connect(ctx, f.host, "example.ton:443")
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	body := bytes.Repeat([]byte("CONNECT over QUIC"), 65536)
	uploaded := make(chan error, 1)
	go func() {
		_, err := tunnel.Write(body)
		if err == nil {
			err = tunnel.CloseWrite()
		}
		uploaded <- err
	}()
	got, err := io.ReadAll(tunnel)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("echo bytes=%d err=%v", len(got), err)
	}
	if err := <-uploaded; err != nil {
		t.Fatal(err)
	}
	_ = tunnel.Close()
	waitForQUIC(t, func() bool { return c.inFlight.Load() == 0 })
}

func TestQUICSocketFailureKeepsRLDP(t *testing.T) {
	f := newQUICFixture(t, 3, true, false)
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, key, _ := ed25519.GenerateKey(nil)
	if err = f.transport.EnableQUICWithConn(key, conn); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	waitForQUIC(t, func() bool { return f.transport.quicDisabled.Load() })
	if f.transport.globalCtx.Err() != nil {
		t.Fatal("QUIC failure stopped RLDP transport")
	}
	if b, err := f.request(http.MethodGet, nil); err != nil || string(b) != "hello QUIC" {
		t.Fatalf("RLDP fallback: %q %v", b, err)
	}
	if f.quicRequests.Load() != 0 {
		t.Fatal("tunnel failure opened a direct QUIC path")
	}
}

func TestQUICChangedEndpointWaitsForInflightPeer(t *testing.T) {
	f := newQUICFixture(t, 3, true)
	if _, err := f.request(http.MethodGet, nil); err != nil {
		t.Fatal(err)
	}
	c := f.ready(t)
	f.holdPayload.Store(true)
	done := make(chan error, 1)
	go func() { _, err := f.request(http.MethodGet, nil); done <- err }()
	var once sync.Once
	release := func() { once.Do(func() { close(f.payloadResume) }) }
	defer release()
	select {
	case <-f.payloadStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("payload not started")
	}
	info := f.info(t)
	info.mx.Lock()
	info.stopQUICWorker()
	retired := info.quicUse
	info.quicUse = nil
	info.quicClient = nil
	info.quicAddr = "127.0.0.1:1"
	info.mx.Unlock()
	f.transport.releaseQUIC(retired)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if use, err := f.transport.acquireQUIC(ctx, info.ID, "127.0.0.1:1", nil, false); err == nil {
		f.transport.releaseQUIC(use)
		t.Fatal("changed endpoint reused the old peer")
	}
	if c.failed.Load() {
		t.Fatal("endpoint handover interrupted active request")
	}
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	waitForQUIC(t, func() bool { return c.failed.Load() && c.inFlight.Load() == 0 })
}

func TestTunneledClientKeepsRLDP2ForNativeOnlyPeer(t *testing.T) {
	f := newQUICFixture(t, CapabilityRLDP2|CapabilityQUIC, true, false)
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	plain, framed := quicwire.Split(pc)
	defer plain.Close()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.transport.EnableQUICTunnel(key, framed); err != nil {
		t.Fatal(err)
	}
	if _, err = f.request(http.MethodGet, nil); err != nil {
		t.Fatal(err)
	}
	info := f.info(t)
	waitForQUIC(t, func() bool {
		info.mx.Lock()
		defer info.mx.Unlock()
		return info.capabilitiesReceived && !info.inProgress
	})
	body := bytes.Repeat([]byte("P"), 1<<20)
	got, err := f.request(http.MethodPost, body)
	if err != nil || !bytes.Equal(got, body) || f.version.Load() != 2 || f.rldpRequests.Load() != 2 || f.quicRequests.Load() != 0 {
		t.Fatalf("fallback POST: bytes=%d RLDP=%d QUIC=%d err=%v", len(got), f.rldpRequests.Load(), f.quicRequests.Load(), err)
	}
}
