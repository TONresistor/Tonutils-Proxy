package transport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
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

func TestQUICUploadBatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		body, writer := io.Pipe()
		defer body.Close()
		defer writer.Close()
		b := new(uploadBatch)
		b.changed = sync.NewCond(&b.mu)
		defer b.stop()
		go b.read(body)
		// The writer stays open. No second read should be required to send.
		if _, err := writer.Write([]byte("hi")); err != nil {
			t.Fatal(err)
		}
		data, err := b.take(nil)
		if err != nil || string(data) != "hi" {
			t.Fatalf("short write: %q, %v", data, err)
		}

		// Simulate an outstanding ACK while the TCP relay delivers 32 KiB writes.
		block := bytes.Repeat([]byte{7}, 32<<10)
		for i := 0; i < maxQUICChunk/len(block); i++ {
			if _, err := writer.Write(block); err != nil {
				t.Fatal(err)
			}
		}
		done := make(chan error, 1)
		go func() { _, err := writer.Write([]byte("tail")); done <- err }()
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("reader exceeded one pending fragment")
		default:
		}
		data, err = b.take(data)
		if err != nil || !bytes.Equal(data, bytes.Repeat(block, maxQUICChunk/len(block))) {
			t.Fatalf("batch: %d bytes, %v", len(data), err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		writer.Close()
		synctest.Wait()
		data, err = b.take(data)
		if err != io.EOF || string(data) != "tail" {
			t.Fatalf("last write: %q, %v", data, err)
		}
	})
}
