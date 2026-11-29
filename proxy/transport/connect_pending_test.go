package transport

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xssnick/tonutils-go/adnl/quic"
	"github.com/xssnick/tonutils-go/tl"
)

func pendingConnectFixture(t *testing.T, rejectUpload bool) (*quicFixture, *quicConnection, *Tunnel, context.CancelFunc) {
	t.Helper()
	f := newQUICFixture(t, CapabilityRLDP2|CapabilityQUIC|CapabilityPushUpload, true)
	if _, err := f.request("GET", nil); err != nil {
		t.Fatal(err)
	}
	c := f.ready(t)
	peer := <-f.serverPeers
	uploadStarted := make(chan struct{})
	peer.SetQueryHandler(func(ctx context.Context, data []byte) ([]byte, error) {
		var query any
		if err := parseQUICAnswer(data, &query); err != nil {
			return nil, err
		}
		switch query.(type) {
		case PushRequest:
			return tl.Serialize(Response{Version: "HTTP/1.1", StatusCode: 200}, true)
		case Request:
			return tl.Serialize(Response{Version: "HTTP/1.1", StatusCode: 200, NoPayload: true}, true)
		case PushPayloadPart:
			close(uploadStarted)
			if rejectUpload {
				return nil, fmt.Errorf("upload rejected")
			}
		case GetNextPayloadPart:
		default:
			return nil, fmt.Errorf("unexpected query %T", query)
		}
		<-ctx.Done()
		return nil, ctx.Err()
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	tunnel, err := f.transport.Connect(ctx, f.host, "example.ton:443")
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tunnel.Close(); cancel() })
	if _, err := tunnel.Write([]byte("upload")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-uploadStarted:
	case <-ctx.Done():
		t.Fatal("CONNECT upload did not reach QUIC peer")
	}
	return f, c, tunnel, cancel
}

func TestQUICConnectAsyncErrorCompletesPending(t *testing.T) {
	f, c, tunnel, _ := pendingConnectFixture(t, true)
	if err := tunnel.CloseWrite(); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected prompt upload error, got %v", err)
	}
	waitForQUIC(t, func() bool { return c.inFlight.Load() == 0 })
	if _, err := f.request("GET", nil); err != nil || c.failed.Load() {
		t.Fatalf("shared peer unusable after one stream failed: %v", err)
	}
}

func TestQUICConnectCloseCompletesActiveStreams(t *testing.T) {
	for _, mode := range []string{"close", "request cancel", "transport stop"} {
		t.Run(mode, func(t *testing.T) {
			f, c, tunnel, cancelTunnel := pendingConnectFixture(t, false)
			switch mode {
			case "close":
				_ = tunnel.Close()
			case "request cancel":
				cancelTunnel()
			case "transport stop":
				f.transport.Stop()
			}
			waitForQUIC(t, func() bool { return c.inFlight.Load() == 0 })
			if mode != "transport stop" {
				if _, err := f.request("GET", nil); err != nil || c.failed.Load() {
					t.Fatalf("shared peer unusable after CONNECT cancellation: %v", err)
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
			failed.Add(1)
			queue.mx.Unlock()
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
				info := &rldpInfo{ActiveClient: &lifecycleTestRLDP{}, quicClient: connection, capabilities: CapabilityPushUpload, LastUsed: time.Now().Unix()}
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
