package transport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xssnick/tonutils-go/adnl/rldp"
	"github.com/xssnick/tonutils-go/tl"
)

type connectTestClient struct {
	lifecycleTestRLDP
	request chan Request
	answer  *PayloadPart
}

func (c *connectTestClient) DoQuery(ctx context.Context, _ uint64, query, result tl.Serializable) error {
	if req, ok := query.(Request); ok {
		c.request <- req
		*result.(*Response) = Response{StatusCode: 200, NoPayload: false}
		return nil
	}
	<-ctx.Done()
	return ctx.Err()
}

func (c *connectTestClient) SendAnswer(_ context.Context, _ uint64, _ uint32, _, _ []byte, answer tl.Serializable) error {
	c.answer = answer.(*PayloadPart)
	return nil
}

func TestConnectRetainsUploadUntilTunnelClose(t *testing.T) {
	tr := NewTransport(nil, nil, nil, nil, nil, nil)
	defer tr.Stop()
	client := &connectTestClient{request: make(chan Request, 1)}
	host := "example.ton"
	tr.activeSites[host] = &siteInfo{Actor: &rldpInfo{ActiveClient: client}, LastSuccess: time.Now().Unix()}
	tunnel, err := tr.Connect(context.Background(), host, host+":443")
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	req := <-client.request
	tr.mx.RLock()
	count := len(tr.activeRequests)
	tr.mx.RUnlock()
	if count != 1 {
		t.Fatalf("upload removed after CONNECT headers: %d streams", count)
	}
	if req.URL != host+":443" || req.Method != "CONNECT" {
		t.Fatalf("incorrect CONNECT request: %+v", req)
	}
	tr.mx.RLock()
	stream := tr.activeRequests[fmt.Sprintf("%x", req.ID)]
	tr.mx.RUnlock()
	written := make(chan error, 1)
	go func() { _, err := tunnel.Write([]byte("TLS")); written <- err }()
	part, err := handleGetPart(GetNextPayloadPart{Seqno: 0, MaxChunkSize: 8192}, stream)
	if err != nil || string(part.Data) != "TLS" {
		t.Fatalf("upload after headers: part=%+v err=%v", part, err)
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	closed := make(chan error, 1)
	go func() { closed <- tunnel.CloseWrite() }()
	if err := tr.getRLDPQueryHandler(client)(nil, &rldp.Query{ID: make([]byte, 32), MaxAnswerSize: 1024, Data: GetNextPayloadPart{ID: req.ID, Seqno: 1, MaxChunkSize: 8192}}); err != nil {
		t.Fatal(err)
	}
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	if !client.answer.IsLast {
		t.Fatal("missing upload EOF")
	}

	_ = tunnel.Close()
	tr.mx.RLock()
	count = len(tr.activeRequests)
	tr.mx.RUnlock()
	if count != 0 {
		t.Fatal("CONNECT upload leaked after close")
	}
}

func TestTunnelPayloadAcceptsShortParts(t *testing.T) {
	stream := &payloadStream{Data: io.NopCloser(strings.NewReader("TLS")), Tunnel: true}
	part, err := handleGetPart(GetNextPayloadPart{Seqno: 0, MaxChunkSize: 8192}, stream)
	if err != nil || string(part.Data) != "TLS" {
		t.Fatalf("first part=%+v err=%v", part, err)
	}
	part, err = handleGetPart(GetNextPayloadPart{Seqno: 1, MaxChunkSize: 8192}, stream)
	if err != nil || !part.IsLast {
		t.Fatalf("EOF after short part=%+v err=%v", part, err)
	}
}

type eofAnswerClient struct {
	lifecycleTestRLDP
	request Request
	entered chan struct{}
	release chan struct{}
	sendErr error
}

func (c *eofAnswerClient) DoQuery(_ context.Context, _ uint64, query, result tl.Serializable) error {
	if request, ok := query.(Request); ok {
		c.request = request
		*result.(*Response) = Response{StatusCode: 200}
	} else {
		*result.(*PayloadPart) = PayloadPart{IsLast: true}
	}
	return nil
}

func (c *eofAnswerClient) SendAnswer(_ context.Context, _ uint64, _ uint32, _, _ []byte, answer tl.Serializable) error {
	if !answer.(*PayloadPart).IsLast {
		return fmt.Errorf("expected upload EOF")
	}
	close(c.entered)
	<-c.release
	return c.sendErr
}

func TestConnectCloseWriteWaitsForEOFAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := NewTransport(nil, nil, nil, nil, nil, nil)
		defer tr.Stop()
		client := &eofAnswerClient{entered: make(chan struct{}), release: make(chan struct{})}
		release := sync.OnceFunc(func() { close(client.release) })
		defer release()
		host := "manifesto.ton"
		tr.activeSites[host] = &siteInfo{Actor: &rldpInfo{ActiveClient: client}, LastSuccess: time.Now().Unix()}
		tunnel, err := tr.Connect(context.Background(), host, host+":443")
		if err != nil {
			t.Fatal(err)
		}
		defer tunnel.Close()
		if data, err := io.ReadAll(tunnel); err != nil || len(data) != 0 {
			t.Fatalf("download EOF: %v", err)
		}
		closed := make(chan error, 1)
		go func() { closed <- tunnel.CloseWrite() }()
		answered := make(chan error, 1)
		go func() {
			answered <- tr.getRLDPQueryHandler(client)(nil, &rldp.Query{ID: make([]byte, 32), MaxAnswerSize: 1024, Data: GetNextPayloadPart{ID: client.request.ID, MaxChunkSize: 1024}})
		}()
		<-client.entered
		synctest.Wait()
		select {
		case err := <-closed:
			t.Fatalf("CloseWrite returned before EOF answer was accepted: %v", err)
		default:
		}
		release()
		if err := <-answered; err != nil {
			t.Fatal(err)
		}
		if err := <-closed; err != nil {
			t.Fatal(err)
		}
	})
}

func TestConnectEOFAnswerFailureCleansUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := NewTransport(nil, nil, nil, nil, nil, nil)
		defer tr.Stop()
		client := &eofAnswerClient{entered: make(chan struct{}), release: make(chan struct{}), sendErr: io.ErrUnexpectedEOF}
		release := sync.OnceFunc(func() { close(client.release) })
		defer release()
		host := "manifesto.ton"
		tr.activeSites[host] = &siteInfo{Actor: &rldpInfo{ActiveClient: client}, LastSuccess: time.Now().Unix()}
		tunnel, err := tr.Connect(context.Background(), host, host+":443")
		if err != nil {
			t.Fatal(err)
		}
		defer tunnel.Close()
		closed := make(chan error, 1)
		go func() { closed <- tunnel.CloseWrite() }()
		answered := make(chan error, 1)
		go func() {
			answered <- tr.getRLDPQueryHandler(client)(nil, &rldp.Query{ID: make([]byte, 32), MaxAnswerSize: 1024, Data: GetNextPayloadPart{ID: client.request.ID, MaxChunkSize: 1024}})
		}()
		<-client.entered
		release()
		if err := <-answered; !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("send error: %v", err)
		}
		if err := <-closed; !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("CloseWrite error: %v", err)
		}
		synctest.Wait()
		if len(tr.activeRequests) != 0 {
			t.Fatal("failed EOF answer leaked upload")
		}
	})
}

func TestConnectCancellationCleansUp(t *testing.T) {
	for _, mode := range []string{"request", "transport", "close"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				tr := NewTransport(nil, nil, nil, nil, nil, nil)
				defer tr.Stop()
				client := &connectTestClient{request: make(chan Request, 1)}
				host := "manifesto.ton"
				site := &siteInfo{Actor: &rldpInfo{ActiveClient: client}, LastSuccess: time.Now().Unix()}
				tr.activeSites[host] = site
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				tunnel, err := tr.Connect(ctx, host, host+":443")
				if err != nil {
					t.Fatal(err)
				}
				defer tunnel.Close()
				closed := make(chan error, 1)
				go func() { closed <- tunnel.CloseWrite() }()
				synctest.Wait()
				switch mode {
				case "request":
					cancel()
				case "transport":
					tr.Stop()
				case "close":
					_ = tunnel.Close()
				}
				if err := <-closed; !errors.Is(err, context.Canceled) {
					t.Fatalf("cancel: %v", err)
				}
				synctest.Wait()
				if len(tr.activeRequests) != 0 || site.inFlight != 0 {
					t.Fatal("cancelled CONNECT leaked resources")
				}
			})
		})
	}
}
