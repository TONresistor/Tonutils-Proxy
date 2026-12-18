package transport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xssnick/tonutils-go/tl"
)

func TestQUICPayloadContinuationsDoNotWaitForRLDPDelay(t *testing.T) {
	f := newQUICFixture(t, 3, true)
	if _, err := f.request(http.MethodGet, nil); err != nil {
		t.Fatal(err)
	}
	client := f.ready(t)
	peer := <-f.serverPeers
	id := bytes.Repeat([]byte{1}, 32)
	body := bytes.Repeat([]byte("QUIC payload"), _ChunkSize/4)
	f.bodies.Store(string(id), body)
	var parts atomic.Int32
	peer.SetQueryHandler(func(_ context.Context, data []byte) ([]byte, error) {
		var query any
		if err := parseQUICAnswer(data, &query); err != nil {
			return nil, err
		}
		req, ok := query.(GetNextPayloadPart)
		if !ok || !bytes.Equal(req.ID, id) || req.MaxChunkSize != 128*1024 || req.Seqno != parts.Load() {
			return nil, fmt.Errorf("unexpected payload query: %+v", query)
		}
		parts.Add(1)
		answer, err := f.answer(req, nil)
		if err != nil {
			return nil, err
		}
		return tl.Serialize(answer, true)
	})

	flight := client.beginRequest(f.site(t))
	defer flight.release()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	stream := newDataStreamer()
	response := &http.Response{Trailer: make(http.Header)}
	done := make(chan error, 1)
	go func() {
		// This delay belongs to RLDP's continuation release. A QUIC stream must
		// complete independently of it, including after the first payload part.
		err := fetchResponsePayload(ctx, flight, id, response, stream, time.Hour)
		if err != nil {
			_ = stream.Close()
		}
		done <- err
	}()
	got, readErr := io.ReadAll(stream)
	if err := <-done; err != nil {
		t.Fatalf("fetch after %d payload parts: %v", parts.Load(), err)
	}
	if readErr != nil || !bytes.Equal(got, body) {
		t.Fatalf("payload bytes=%d, expected=%d: %v", len(got), len(body), readErr)
	}
	if n := parts.Load(); n != 3 {
		t.Fatalf("payload parts=%d, expected=3", n)
	}
}

func TestQUICResponseBodyReleasesFetch(t *testing.T) {
	for _, finish := range []string{"close", "cancel", "eof"} {
		t.Run(finish, func(t *testing.T) {
			f := newQUICFixture(t, 3, true)
			if _, err := f.request(http.MethodGet, nil); err != nil {
				t.Fatal(err)
			}
			peer := f.ready(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f.holdPayload.Store(finish != "eof")
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+f.host+"/", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := f.transport.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if finish != "eof" {
				select {
				case <-f.payloadStarted:
				case <-time.After(2 * time.Second):
					t.Fatal("continuation query did not start")
				}
			}
			switch finish {
			case "close":
				if err := resp.Body.Close(); err != nil {
					t.Fatal(err)
				}
			case "cancel":
				cancel()
				if _, err := io.ReadAll(resp.Body); err == nil {
					t.Fatal("canceled response returned success")
				}
			case "eof":
				data, err := io.ReadAll(resp.Body)
				if err != nil || string(data) != "hello QUIC" {
					t.Fatalf("response %q: %v", data, err)
				}
			}
			waitForQUIC(t, func() bool { return peer.inFlight.Load() == 0 })
			if n := atomic.LoadInt64(&f.site(t).quicInFlight); n != 0 {
				t.Fatalf("site has %d in-flight requests", n)
			}
			if finish != "cancel" && ctx.Err() != nil {
				t.Fatal("response completion canceled the caller's context")
			}
			if err := resp.Body.Close(); err != nil {
				t.Fatal(err)
			}
			if peer.inFlight.Load() != 0 || peer.failed.Load() {
				t.Fatal("response cleanup corrupted references or closed the shared peer")
			}
			f.holdPayload.Store(false)
			if _, err := f.request(http.MethodGet, nil); err != nil {
				t.Fatalf("shared peer unusable after response completion: %v", err)
			}
			if f.ready(t) != peer || f.connections.Load() != 1 {
				t.Fatal("response completion replaced the shared peer")
			}
		})
	}
}

func TestPOSTResumesOnlyMissingResponsePart(t *testing.T) {
	f := newQUICFixture(t, CapabilityRLDP2|CapabilityQUIC|CapabilityBodyResume|CapabilityPushUpload, true)
	if _, err := f.request(http.MethodGet, nil); err != nil {
		t.Fatal(err)
	}
	f.ready(t)
	defer close(f.payloadResume)
	f.dropLast.Store(true)
	body := make([]byte, 2*maxQUICChunk+73)
	for i := range body {
		body[i] = byte(i*17 + i/31)
	}
	got, err := f.request(http.MethodPost, body)
	if err != nil || len(got) != len(body) || sha256.Sum256(got) != sha256.Sum256(body) {
		t.Fatalf("resumed response: %d bytes, %v", len(got), err)
	}
	if f.dropLast.Load() || f.rldpRequests.Load() != 1 || f.quicRequests.Load() != 1 {
		t.Fatalf("lost final fragment or HTTP request counts: armed=%t RLDP=%d QUIC=%d", f.dropLast.Load(), f.rldpRequests.Load(), f.quicRequests.Load())
	}
}

func TestAdaptiveQUICChunks(t *testing.T) {
	size := int32(_ChunkSize)
	for _, tc := range []struct {
		read int
		want int32
	}{
		{12, 128 << 10}, {128 << 10, 512 << 10}, {512 << 10, 1 << 20},
		{1 << 20, 1 << 20}, {0, 128 << 10},
	} {
		size = nextQUICChunk(size, tc.read)
		if size != tc.want {
			t.Fatalf("read %d: next size %d, want %d", tc.read, size, tc.want)
		}
	}
}
