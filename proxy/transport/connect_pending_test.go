package transport

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xssnick/tonutils-go/adnl/quic"
	"github.com/xssnick/tonutils-go/tl"
)

func pendingConnectFixture(t *testing.T) (*quicFixture, *quicConnection, *quic.Peer, *Tunnel, Request, context.CancelFunc) {
	t.Helper()
	f := newQUICFixture(t, 3, true)
	if _, err := f.request("GET", nil); err != nil {
		t.Fatal(err)
	}
	c := f.ready(t)
	waitForQUIC(t, func() bool { return c.inFlight.Load() == 0 })
	peer := <-f.serverPeers
	requests := make(chan Request, 1)
	peer.SetQueryHandler(func(ctx context.Context, data []byte) ([]byte, error) {
		var query any
		if err := parseQUICAnswer(data, &query); err != nil {
			return nil, err
		}
		switch req := query.(type) {
		case Request:
			if req.Method == "CONNECT" {
				requests <- req
				return tl.Serialize(Response{Version: "HTTP/1.1", StatusCode: 200, NoPayload: false}, true)
			}
			return tl.Serialize(Response{Version: "HTTP/1.1", StatusCode: 200, NoPayload: true}, true)
		case GetNextPayloadPart:
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("unexpected query %T", query)
	})
	ctx, cancel := context.WithCancel(context.Background())
	tunnel, err := f.transport.Connect(ctx, f.host, "example.ton:443")
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tunnel.Close(); cancel() })
	select {
	case request := <-requests:
		return f, c, peer, tunnel, request, cancel
	case <-time.After(3 * time.Second):
		t.Fatal("CONNECT did not reach the QUIC handler")
		return nil, nil, nil, nil, Request{}, nil
	}
}

func requireQUICQueryError(t *testing.T, ctx context.Context, result <-chan error) {
	t.Helper()
	select {
	case err := <-result:
		var timeout net.Error
		if err == nil || errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout()) || ctx.Err() != nil {
			t.Fatalf("expected prompt stream error before caller deadline, got %v (ctx=%v)", err, ctx.Err())
		}
	case <-ctx.Done():
		t.Fatal("query waited for caller deadline")
	}
}

func TestQUICConnectAsyncErrorCompletesPending(t *testing.T) {
	f, c, peer, _, req, _ := pendingConnectFixture(t)
	data, err := tl.Serialize(GetNextPayloadPart{ID: req.ID, Seqno: -1, MaxChunkSize: 1}, true)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() { _, err := peer.Query(ctx, data, 1024); result <- err }()
	requireQUICQueryError(t, ctx, result)
	waitForQUIC(t, func() bool { c.mx.Lock(); defer c.mx.Unlock(); return len(c.pending) == 0 })
	waitForQUIC(t, func() bool { return c.inFlight.Load() == 0 })
	f.transport.mx.RLock()
	requests := len(f.transport.activeRequests)
	f.transport.mx.RUnlock()
	if requests != 0 {
		t.Fatalf("CONNECT upload retained after error: %d", requests)
	}
	if _, err := f.request("GET", nil); err != nil {
		t.Fatalf("GET on same peer: %v", err)
	}
	if c.failed.Load() {
		t.Fatal("one stream error closed the shared peer")
	}
}

func TestQUICConnectCloseCompletesActiveAndQueuedQueries(t *testing.T) {
	for _, mode := range []string{"close", "request cancel", "transport stop"} {
		t.Run(mode, func(t *testing.T) {
			f, c, peer, tunnel, req, cancelTunnel := pendingConnectFixture(t)
			f.transport.mx.RLock()
			stream := f.transport.activeRequests[hex.EncodeToString(req.ID)]
			f.transport.mx.RUnlock()
			if stream == nil {
				t.Fatal("missing CONNECT upload")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			send := func(seqno int32) <-chan error {
				t.Helper()
				data, err := tl.Serialize(GetNextPayloadPart{ID: req.ID, Seqno: seqno, MaxChunkSize: 1}, true)
				if err != nil {
					t.Fatal(err)
				}
				result := make(chan error, 1)
				go func() { _, err := peer.Query(ctx, data, 1024); result <- err }()
				return result
			}
			first := send(0)
			waitForQUIC(t, func() bool {
				stream.queries.mx.Lock()
				defer stream.queries.mx.Unlock()
				return len(stream.queries.pending) == 1 && len(stream.queries.ready) == 0
			})
			second := send(1)
			waitForQUIC(t, func() bool {
				stream.queries.mx.Lock()
				defer stream.queries.mx.Unlock()
				return len(stream.queries.pending) == 2
			})
			switch mode {
			case "close":
				_ = tunnel.Close()
			case "request cancel":
				cancelTunnel()
			case "transport stop":
				f.transport.Stop()
			}
			requireQUICQueryError(t, ctx, first)
			requireQUICQueryError(t, ctx, second)
			waitForQUIC(t, func() bool { c.mx.Lock(); defer c.mx.Unlock(); return len(c.pending) == 0 })
			waitForQUIC(t, func() bool { return c.inFlight.Load() == 0 })
			if mode != "transport stop" {
				if _, err := f.request("GET", nil); err != nil {
					t.Fatalf("GET on same peer: %v", err)
				}
				if c.failed.Load() {
					t.Fatal("CONNECT cancellation closed the shared peer")
				}
			}
		})
	}
}

func TestTunnelQueueCloseAndAdmission(t *testing.T) {
	// Closing also rejects a dispatcher that retained the stream before removal.
	queue := newTunnelQueryQueue()
	queue.close(context.Canceled)
	if err := queue.enqueue(&tunnelQuery{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("late admission: %v", err)
	}
	for range 200 {
		queue := newTunnelQueryQueue()
		var failed atomic.Int32
		query := &tunnelQuery{fail: func(err error) {
			if !errors.Is(err, context.Canceled) {
				t.Errorf("unexpected completion error: %v", err)
			}
			queue.mx.Lock()
			queue.mx.Unlock()
			failed.Add(1)
		}}
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		var admitted error
		go func() { defer wg.Done(); <-start; admitted = queue.enqueue(query) }()
		go func() { defer wg.Done(); <-start; queue.close(context.Canceled) }()
		close(start)
		wg.Wait()
		if admitted == nil && failed.Load() != 1 {
			t.Fatalf("accepted query not completed: %d", failed.Load())
		}
		if admitted != nil && failed.Load() != 0 {
			t.Fatalf("rejected query completed twice: %d", failed.Load())
		}
		if admitted == nil {
			queue.complete(query, context.Canceled)
			queue.close(context.Canceled)
			if failed.Load() != 1 {
				t.Fatalf("query completed more than once: %d", failed.Load())
			}
		}
	}
}

func TestTunnelQueueAcknowledgedQueryIsNotFailedOnClose(t *testing.T) {
	queue := newTunnelQueryQueue()
	var failed atomic.Int32
	query := &tunnelQuery{fail: func(error) { failed.Add(1) }}
	if err := queue.enqueue(query); err != nil {
		t.Fatal(err)
	}
	active := <-queue.ready
	queue.complete(active, nil)
	queue.close(context.Canceled)
	if failed.Load() != 0 {
		t.Fatal("acknowledged query was failed on closure")
	}
}

func TestQUICConnectCancellationDuringConstructionKeepsReferencesBalanced(t *testing.T) {
	for _, mode := range []string{"already cancelled", "waiting for handshake"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				tr := NewTransport(nil, nil, nil, nil, nil, nil)
				defer tr.Stop()
				adapter := &quicClient{pending: make(map[string]chan quicResult), done: make(chan struct{})}
				connection := &quicConnection{quicClient: adapter, peer: new(quic.Peer), transport: tr, owner: &quicOwner{key: "construction"}}
				info := &rldpInfo{ActiveClient: &lifecycleTestRLDP{}, quicClient: connection, LastUsed: time.Now().Unix()}
				site := &siteInfo{Actor: info, LastSuccess: time.Now().Unix()}
				tr.activeSites["example.ton"] = site
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if mode == "already cancelled" {
					cancel()
				}
				result := make(chan error, 1)
				go func() {
					tunnel, err := tr.Connect(ctx, "example.ton", "example.ton:443")
					if tunnel != nil {
						_ = tunnel.Close()
					}
					result <- err
				}()
				if mode == "waiting for handshake" {
					synctest.Wait()
					if connection.inFlight.Load() != 1 {
						t.Fatal("CONNECT did not reach the pending handshake")
					}
					cancel()
				}
				if err := <-result; !errors.Is(err, context.Canceled) {
					t.Fatalf("Connect cancellation: %v", err)
				}
				synctest.Wait()
				if connection.inFlight.Load() != 0 || site.quicInFlight != 0 || site.inFlight != 0 {
					t.Fatalf("unbalanced references: peer=%d siteQUIC=%d site=%d", connection.inFlight.Load(), site.quicInFlight, site.inFlight)
				}
				if len(tr.activeRequests) != 0 || len(adapter.pending) != 0 {
					t.Fatal("cancelled construction retained an upload or pending query")
				}
			})
		})
	}
}
