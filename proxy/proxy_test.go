package proxy

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/xssnick/tonutils-go/address"
	"github.com/xssnick/tonutils-go/adnl/dht"
	"github.com/xssnick/tonutils-go/liteclient"
	"github.com/xssnick/tonutils-go/tl"
	"github.com/xssnick/tonutils-go/ton"
	"github.com/xssnick/tonutils-go/ton/dns"
	"github.com/xssnick/tonutils-go/tvm/cell"
	"github.com/xssnick/tonutils-proxy/resolver"
)

type contenthashResolver struct {
	raw []byte
}

func (r *contenthashResolver) Resolve(string) (string, error) {
	return "", fmt.Errorf("unexpected legacy ADNL resolution")
}

func (r *contenthashResolver) ResolveSite(string) (resolver.SiteTarget, error) {
	target, ok, err := resolver.ExtractSiteFromContenthash(r.raw)
	if err == nil && !ok {
		err = fmt.Errorf("unsupported contenthash")
	}
	return target, err
}

func (r *contenthashResolver) Close() {}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestENSContenthashRouting(t *testing.T) {
	const idHex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	id, err := resolver.ParseADNLAddress(idHex)
	if err != nil {
		t.Fatal(err)
	}
	adnl, err := resolver.SerializeADNLAddress(id[:])
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		raw  []byte
		host string
	}{
		{name: "ADNL", raw: resolver.EncodeContenthash(resolver.MulticodecADNL, id[:]), host: adnl + ".adnl"},
		{name: "storage", raw: resolver.EncodeContenthash(resolver.MulticodecTONStorage, id[:]), host: idHex + ".bag"},
		{name: "malformed storage", raw: resolver.EncodeContenthash(resolver.MulticodecTONStorage, id[:31])},
		{name: "unsupported codec", raw: resolver.EncodeContenthash(0xe3, id[:])},
	} {
		for _, blockHTTP := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/blockHTTP=%v", tc.name, blockHTTP), func(t *testing.T) {
				multi := resolver.NewMultiResolver()
				defer multi.Close()
				multi.Register(".eth", &contenthashResolver{raw: tc.raw})
				p := &proxy{multiResolver: multi, blockHttp: blockHTTP}
				previousClient, previousDefault := client, http.DefaultClient
				t.Cleanup(func() { client, http.DefaultClient = previousClient, previousDefault })
				http.DefaultClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					t.Fatal("ENS request escaped to the HTTP transport")
					return nil, fmt.Errorf("unexpected HTTP request")
				})}
				calls := 0
				client = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					calls++
					if req.URL.Host != tc.host || req.Host != "site.eth:80" {
						t.Fatalf("routing host=%q, original host=%q", req.URL.Host, req.Host)
					}
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     make(http.Header),
						Body:       io.NopCloser(strings.NewReader(req.URL.RequestURI())),
					}, nil
				})}

				for _, path := range []string{"/", "/assets/app.js?v=1"} {
					rec := httptest.NewRecorder()
					p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://site.eth:80"+path, nil))
					if tc.host == "" {
						if rec.Code != http.StatusBadGateway || calls != 0 {
							t.Fatalf("invalid contenthash: status=%d, transport calls=%d", rec.Code, calls)
						}
					} else if rec.Code != http.StatusOK || rec.Body.String() != path {
						t.Fatalf("status=%d, body=%q, want path %q", rec.Code, rec.Body.String(), path)
					}
				}
				if tc.host != "" && calls != 2 {
					t.Fatalf("TON transport calls=%d, want 2", calls)
				}
			})
		}
	}
}

func TestIncompleteTONResponseAbortsHTTPStream(t *testing.T) {
	previous := client
	t.Cleanup(func() { client = previous })
	client = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(iotest.ErrReader(io.ErrUnexpectedEOF))}, nil
	})}
	recorder := httptest.NewRecorder()
	defer func() {
		if got := recover(); got != http.ErrAbortHandler || recorder.Code != http.StatusOK {
			t.Fatalf("truncated response: status=%d panic=%v", recorder.Code, got)
		}
	}()
	(&proxy{}).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://test.ton/", nil))
}

type dnsTestAPI struct {
	ton.APIClientWrapped
	calls    []*address.Address
	failItem bool
}

func (a *dnsTestAPI) WaitForBlock(uint32) ton.APIClientWrapped { return a }

func (a *dnsTestAPI) CurrentMasterchainInfo(context.Context) (*ton.BlockIDExt, error) {
	return &ton.BlockIDExt{SeqNo: 123}, nil
}

func (a *dnsTestAPI) RunGetMethod(_ context.Context, _ *ton.BlockIDExt, addr *address.Address, method string, args ...any) (*ton.ExecutionResult, error) {
	a.calls = append(a.calls, addr)
	if a.failItem && addr.Workchain() == 0 {
		return nil, dns.ErrNoSuchRecord
	}
	name := args[0].(*cell.Slice)
	bits := name.BitsLeft()
	if method != "dnsresolve" || (addr.Workchain() == 0 && (bits != 8 || name.MustLoadUInt(8) != 0)) {
		return nil, fmt.Errorf("unexpected DNS call")
	}
	key := sha256.Sum256([]byte("site"))
	records := cell.NewDict(256)
	rec := cell.BeginCell().MustStoreUInt(0xad01, 16).MustStoreBigUInt(big.NewInt(1), 256).MustStoreUInt(0, 8).EndCell()
	if err := records.Set(cell.BeginCell().MustStoreSlice(key[:], 256).EndCell(), cell.BeginCell().MustStoreRef(rec).EndCell()); err != nil {
		return nil, err
	}
	return ton.NewExecutionResult([]any{big.NewInt(int64(bits)), records.AsCell()}), nil
}

func TestDirectSiteDNS(t *testing.T) {
	snap := &dnsSnapshot{collection: address.NewAddress(0, 0, make([]byte, 32)), itemCode: cell.BeginCell().EndCell(), block: &ton.BlockIDExt{SeqNo: 123}, fetched: time.Now(), checkAfter: time.Now().Add(time.Minute)}
	item := snap.itemAddress("example.ton")
	if item == nil || fmt.Sprintf("%x", item.Data()) != "12a47d37fc4ff377d69b74a756d452348466450caa09faa1610f9836cb566b52" {
		t.Fatalf("unexpected item %v", item)
	}
	for _, name := range []string{"www.ton", "sub.example.ton", "test.t.me", "bad\x00label.ton", strings.Repeat("a", 123) + ".ton"} {
		if snap.itemAddress(name) != nil {
			t.Errorf("expected delegation for %q", name)
		}
	}
	root := address.NewAddress(0, 255, make([]byte, 32))
	for _, fail := range []bool{false, true} {
		api := &dnsTestAPI{failItem: fail}
		r := &siteDNS{api: api, root: root, fallback: dns.NewDNSClient(api, root)}
		r.current.Store(snap)
		d, err := r.Resolve(t.Context(), "example.ton")
		if err != nil {
			t.Fatal(err)
		}
		id, storage := d.GetSiteRecord()
		if len(id) != 32 || id[31] != 1 || storage {
			t.Fatal("wrong site record")
		}
		if len(api.calls) == 0 || !api.calls[0].Equals(item) || (!fail && len(api.calls) != 1) || (fail && (len(api.calls) != 2 || !api.calls[1].Equals(root))) {
			t.Fatalf("unexpected DNS path %v", api.calls)
		}
	}
}

func TestDHTWarmupCoverage(t *testing.T) {
	seed := make([]byte, 32)
	ids := warmupKeys(seed)
	if len(ids) != 4 || string(seed) != string(make([]byte, 32)) {
		t.Fatalf("warmup returned %d keys, seed %x", len(ids), seed)
	}
	var quarters [4]bool
	for _, id := range ids {
		h, err := tl.Hash(&dht.Key{ID: id, Name: []byte("address")})
		if err != nil {
			t.Fatal(err)
		}
		if quarters[h[0]>>6] {
			t.Fatal("duplicate DHT search region")
		}
		quarters[h[0]>>6] = true
	}
}

func TestFlushTONHeaders(t *testing.T) {
	original := client
	t.Cleanup(func() { client = original })
	for _, contentType := range []string{"text/html", ""} {
		client = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			headers := make(http.Header)
			if contentType != "" {
				headers.Set("Content-Type", contentType)
			}
			return &http.Response{StatusCode: 200, Header: headers, ContentLength: 4, Body: io.NopCloser(strings.NewReader("body"))}, nil
		})}
		rec := httptest.NewRecorder()
		(&proxy{}).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.ton/", nil))
		if rec.Flushed != (contentType != "") || rec.Body.String() != "body" {
			t.Fatalf("content type %q, flushed=%v body=%q", contentType, rec.Flushed, rec.Body.String())
		}
	}
}

func TestDirectStartupDNSFailure(t *testing.T) {
	err := RunProxyWithConfig(context.Background(), "127.0.0.1:0", nil, nil, true, "test", &liteclient.GlobalConfig{}, nil, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "failed to init TON DNS resolver") {
		t.Fatalf("unexpected startup result: %v", err)
	}
}

type countingResponse struct {
	*httptest.ResponseRecorder
	n int64
}

func (w *countingResponse) Write(b []byte) (int, error) { w.n += int64(len(b)); return len(b), nil }

type fillReader struct{}

func (fillReader) Read(b []byte) (int, error) { return len(b), nil }

func TestLargeTONResponse(t *testing.T) {
	original := client
	t.Cleanup(func() { client = original })
	const size = 101 << 20
	for _, tc := range []struct {
		method       string
		status       int
		length, want int64
	}{
		{http.MethodGet, 200, size, size},
		{http.MethodGet, 200, -1, size},
		{http.MethodGet, 206, size, size},
		{http.MethodHead, 200, size, 0},
	} {
		client = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			h := make(http.Header)
			if tc.length >= 0 {
				h.Set("Content-Length", fmt.Sprint(tc.length))
			}
			return &http.Response{StatusCode: tc.status, Header: h, ContentLength: tc.length, Body: io.NopCloser(io.LimitReader(fillReader{}, size))}, nil
		})}
		w := &countingResponse{ResponseRecorder: httptest.NewRecorder()}
		(&proxy{}).ServeHTTP(w, httptest.NewRequest(tc.method, "http://example.ton/", nil))
		if w.Code != tc.status || w.n != tc.want {
			t.Fatalf("%+v: got %d, %d bytes", tc, w.Code, w.n)
		}
	}
}

type deadlineResponse struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (w *deadlineResponse) SetWriteDeadline(t time.Time) error {
	w.deadline = t
	return nil
}

func TestResponseDeadlineFollowsProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dst := &deadlineResponse{ResponseRecorder: httptest.NewRecorder()}
		w := idleResponseWriter{dst: dst, controller: http.NewResponseController(dst), timeout: responseWriteTimeout}
		if err := w.renew(); err != nil {
			t.Fatal(err)
		}
		initial := dst.deadline
		for range 3 {
			time.Sleep(50 * time.Second)
			if !time.Now().Before(dst.deadline) {
				t.Fatal("active response expired")
			}
			if _, err := w.Write([]byte("part")); err != nil {
				t.Fatal(err)
			}
		}
		if !time.Now().After(initial) || time.Until(dst.deadline) != responseWriteTimeout {
			t.Fatal("deadline did not follow writes")
		}
		last := dst.deadline
		time.Sleep(time.Second)
		if _, err := w.Write(nil); err != nil || !dst.deadline.Equal(last) {
			t.Fatal("empty write extended deadline")
		}
	})
}

func TestResponseDeadlineStopsBlockedWrite(t *testing.T) {
	result := make(chan error, 1)
	server := httptest.NewServer(http.HandlerFunc(func(dst http.ResponseWriter, _ *http.Request) {
		w := idleResponseWriter{dst: dst, controller: http.NewResponseController(dst), timeout: 200 * time.Millisecond}
		if err := w.renew(); err != nil {
			result <- err
			return
		}
		_, err := io.Copy(w, fillReader{})
		result <- err
	}))
	defer server.Close()
	conn, err := net.Dial("tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: example.ton\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
			t.Fatalf("expected write timeout, got %v", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("writer remained blocked")
	}
}

func TestShutdownWaitsForHTTPResponse(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	release := make(chan struct{})
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "first")
		w.(http.Flusher).Flush()
		select {
		case <-release:
			_, _ = io.WriteString(w, "last")
		case <-r.Context().Done():
		}
	})}
	stopped := make(chan struct{})
	server.RegisterOnShutdown(func() { close(stopped) })
	done := make(chan error, 1)
	go func() { done <- serveHTTP(ctx, server, listener) }()
	c := http.Client{Timeout: 4 * time.Second}
	resp, err := c.Get("http://" + listener.Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	cancel()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown did not start")
	}
	select {
	case err := <-done:
		t.Fatalf("returned before the response finished: %v", err)
	default:
	}
	close(release)
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != "firstlast" {
		t.Fatalf("truncated response %q: %v", body, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
