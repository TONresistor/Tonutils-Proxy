package transport

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/xssnick/tonutils-go/tl"
)

type waitingUploadReader struct {
	io.ReadCloser
	started chan struct{}
	once    sync.Once
}

func (r *waitingUploadReader) Read(p []byte) (int, error) {
	r.once.Do(func() { close(r.started) })
	return r.ReadCloser.Read(p)
}

func TestQUICUploadPullCancellationReleasesStream(t *testing.T) {
	for _, mode := range []string{"timeout", "sender cancel"} {
		t.Run(mode, func(t *testing.T) {
			f := newQUICFixture(t, 3, true)
			if _, err := f.request("GET", nil); err != nil {
				t.Fatal(err)
			}
			connection := f.ready(t)
			peer := <-f.serverPeers
			timeout := 150 * time.Millisecond
			if mode == "sender cancel" {
				timeout = 3 * time.Second
			}
			// Install the shortened deadline before publishing the handler.
			adapter := &quicClient{peer: connection.peer, pending: make(map[string]chan quicResult), done: make(chan struct{}), queryTimeout: timeout}
			adapter.setOnQueryContext(f.transport.dispatchQUICQuery(adapter))
			connection.peer.SetQueryHandler(adapter.handleQuery)
			defer adapter.disconnect()
			body := newDataStreamer()
			defer body.Close()
			reader := &waitingUploadReader{ReadCloser: body, started: make(chan struct{})}
			id := make([]byte, 32)
			id[0] = 77
			key := hex.EncodeToString(id)
			f.transport.mx.Lock()
			f.transport.activeRequests[key] = &payloadStream{Data: reader}
			f.transport.mx.Unlock()
			defer func() {
				f.transport.mx.Lock()
				delete(f.transport.activeRequests, key)
				f.transport.mx.Unlock()
			}()
			wire, err := tl.Serialize(GetNextPayloadPart{ID: id, MaxChunkSize: 128}, true)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			result := make(chan error, 1)
			go func() { _, err := peer.Query(ctx, wire, 1024); result <- err }()
			select {
			case <-reader.started:
			case <-ctx.Done():
				t.Fatal("upload read did not start")
			}
			if mode == "sender cancel" {
				cancel()
			}
			select {
			case err := <-result:
				if err == nil || errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("body pull did not fail before the caller deadline: %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("canceled body pull kept the stream open")
			}
			select {
			case <-body.closer:
			case <-time.After(time.Second):
				t.Fatal("canceled body pull retained the blocked upload reader")
			}
			waitForQUIC(t, func() bool {
				adapter.mx.Lock()
				defer adapter.mx.Unlock()
				return len(adapter.pending) == 0
			})
			if _, err := f.request("GET", nil); err != nil {
				t.Fatalf("shared peer unusable after canceled upload: %v", err)
			}
			if connection.failed.Load() || f.connections.Load() != 1 {
				t.Fatal("one body pull closed or replaced the shared peer")
			}
		})
	}
}
