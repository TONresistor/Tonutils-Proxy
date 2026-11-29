package transport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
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

func TestQUICPushUploadCancellationReleasesBody(t *testing.T) {
	f := newQUICFixture(t, CapabilityRLDP2|CapabilityQUIC|CapabilityPushUpload, true)
	if _, err := f.request(http.MethodGet, nil); err != nil {
		t.Fatal(err)
	}
	connection := f.ready(t)
	peer := <-f.serverPeers
	peer.SetQueryHandler(func(ctx context.Context, data []byte) ([]byte, error) {
		var query any
		if err := parseQUICAnswer(data, &query); err != nil {
			return nil, err
		}
		switch query := query.(type) {
		case PushRequest:
			<-ctx.Done()
			return nil, ctx.Err()
		case PushPayloadPart:
			if query.Seqno == uploadReadySequence {
				return tl.Serialize(UploadAck{Ready: true}, true)
			}
		case Request:
			return tl.Serialize(Response{StatusCode: http.StatusOK, NoPayload: true}, true)
		}
		return nil, fmt.Errorf("unexpected query %T", query)
	})

	body, writer := io.Pipe()
	defer writer.Close()
	reader := &waitingUploadReader{ReadCloser: body, started: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+f.host+"/", reader)
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		_, err := f.transport.RoundTrip(request)
		result <- err
	}()
	select {
	case <-reader.started:
	case <-time.After(3 * time.Second):
		t.Fatal("upload was not started")
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled upload: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("canceled upload was retained")
	}
	waitForQUIC(t, func() bool { return connection.inFlight.Load() == 0 })
	if _, err := f.request(http.MethodGet, nil); err != nil || connection.failed.Load() {
		t.Fatalf("shared peer unusable after canceled upload: %v", err)
	}
}
