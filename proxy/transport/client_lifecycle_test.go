package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xssnick/tonutils-go/adnl/address"
	"github.com/xssnick/tonutils-go/adnl/keys"
	"github.com/xssnick/tonutils-go/adnl/rldp"
	"github.com/xssnick/tonutils-go/liteclient"
	"github.com/xssnick/tonutils-go/tl"
	"github.com/xssnick/tonutils-go/ton/dns"
	"github.com/xssnick/tonutils-storage/storage"
)

func TestStorageByteRanges(t *testing.T) {
	for _, tc := range []struct {
		name     string
		rangeHdr string
		size     uint64
		partial  bool
		from, to uint64
		wantErr  bool
	}{
		{name: "full file", size: 3640, to: 3639},
		{name: "prefix", rangeHdr: "bytes=0-99", size: 3640, partial: true, to: 99},
		{name: "oversized prefix", rangeHdr: "bytes=0-65535", size: 3640, partial: true, to: 3639},
		{name: "exact end", rangeHdr: "bytes=0-3639", size: 3640, partial: true, to: 3639},
		{name: "open end", rangeHdr: "bytes=100-", size: 3640, partial: true, from: 100, to: 3639},
		{name: "suffix", rangeHdr: "bytes=-100", size: 3640, partial: true, from: 3540, to: 3639},
		{name: "oversized suffix", rangeHdr: "bytes=-65535", size: 3640, partial: true, to: 3639},
		{name: "maximum suffix integer", rangeHdr: "bytes=-18446744073709551615", size: 3640, partial: true, to: 3639},
		{name: "maximum end integer", rangeHdr: "bytes=0-18446744073709551615", size: 3640, partial: true, to: 3639},
		{name: "one byte", rangeHdr: "bytes=0-65535", size: 1, partial: true},
		{name: "empty file", size: 0},
		{name: "empty file with range", rangeHdr: "bytes=0-65535", size: 0},
		{name: "start at EOF", rangeHdr: "bytes=3640-65535", size: 3640, wantErr: true},
		{name: "reversed", rangeHdr: "bytes=100-99", size: 3640, wantErr: true},
		{name: "zero suffix", rangeHdr: "bytes=-0", size: 3640, wantErr: true},
		{name: "missing suffix", rangeHdr: "bytes=-", size: 3640, wantErr: true},
		{name: "malformed", rangeHdr: "bytes=x-100", size: 3640, wantErr: true},
		{name: "overflowing end", rangeHdr: "bytes=0-18446744073709551616", size: 3640, wantErr: true},
		{name: "overflowing suffix", rangeHdr: "bytes=-18446744073709551616", size: 3640, wantErr: true},
		{name: "multiple ranges", rangeHdr: "bytes=0-1,3-4", size: 3640, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://site.bag/", nil)
			req.Header.Set("Range", tc.rangeHdr)
			partial, from, to, err := (&Transport{}).parseRange(req, tc.size)
			if (err != nil) != tc.wantErr {
				t.Fatalf("error=%v, want error=%v", err, tc.wantErr)
			}
			if !tc.wantErr && (partial != tc.partial || from != tc.from || to != tc.to) {
				t.Fatalf("got partial=%v range=%d-%d, want partial=%v range=%d-%d", partial, from, to, tc.partial, tc.from, tc.to)
			}
		})
	}
}

func TestStorageEmptyAndUnsatisfiableResponses(t *testing.T) {
	for _, tc := range []struct {
		name, rangeHdr string
		size           uint64
		status         int
		contentRange   string
	}{
		{name: "empty file", status: http.StatusOK},
		{name: "empty file with range", rangeHdr: "bytes=0-65535", status: http.StatusOK},
		{name: "empty file with suffix", rangeHdr: "bytes=-100", status: http.StatusOK},
		{name: "unsatisfiable", rangeHdr: "bytes=16-65535", size: 16, status: http.StatusRequestedRangeNotSatisfiable, contentRange: "bytes */16"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const name = "index.html"
			torrent := storage.NewTorrent("", NewVirtualStorage(), nil)
			torrent.Info = &storage.TorrentInfo{PieceSize: 1024, FileSize: tc.size}
			torrent.Header = &storage.TorrentHeader{
				FilesCount: 1, TotalNameSize: uint64(len(name)),
				NameIndex: []uint64{uint64(len(name))}, DataIndex: []uint64{tc.size}, Names: []byte(name),
			}
			if _, err := torrent.GetFileOffsets(name); err != nil {
				t.Fatalf("invalid test metadata: %v", err)
			}
			req := httptest.NewRequest(http.MethodGet, "http://site.bag/", nil)
			req.Header.Set("Range", tc.rangeHdr)
			resp, err := (&Transport{}).doTorrent(&bagInfo{torrent: torrent}, req, &siteInfo{})
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != tc.status || resp.ContentLength != 0 || resp.Header.Get("Content-Range") != tc.contentRange {
				t.Fatalf("status=%d length=%d Content-Range=%q", resp.StatusCode, resp.ContentLength, resp.Header.Get("Content-Range"))
			}
			if tc.status == http.StatusOK {
				body, err := io.ReadAll(resp.Body)
				if err != nil || len(body) != 0 || resp.Header.Get("Content-Length") != strconv.Itoa(len(body)) {
					t.Fatalf("empty response: body=%q error=%v", body, err)
				}
				resp.Body.Close()
			}
		})
	}
}

type continuationTestRLDP struct {
	nextAllowed time.Time
	releaseWait time.Duration
}

func (r *continuationTestRLDP) Close() {}
func (r *continuationTestRLDP) DoQuery(_ context.Context, _ uint64, query, result tl.Serializable) error {
	if _, ok := query.(Request); ok {
		*result.(*Response) = Response{StatusCode: 200}
		return nil
	}
	req := query.(GetNextPayloadPart)
	part := result.(*PayloadPart)
	switch req.Seqno {
	case 0:
		part.Data = []byte("first")
		r.nextAllowed = time.Now().Add(r.releaseWait)
		return nil
	case 1:
		if time.Now().Before(r.nextAllowed) {
			return errors.New("previous continuation is still being released")
		}
		part.Data = []byte("second")
		part.IsLast = true
		return nil
	default:
		return errors.New("unexpected continuation")
	}
}
func (r *continuationTestRLDP) SetOnQuery(func([]byte, *rldp.Query) error) {}
func (r *continuationTestRLDP) SetOnDisconnect(func())                     {}
func (r *continuationTestRLDP) SendAnswer(context.Context, uint64, uint32, []byte, []byte, tl.Serializable) error {
	return nil
}
func (r *continuationTestRLDP) GetADNL() rldp.ADNL { return nil }

type lifecycleTestRLDP struct {
	closed  chan struct{}
	once    sync.Once
	onQuery func(context.Context) error
}

func (r *lifecycleTestRLDP) Close() {
	r.once.Do(func() { close(r.closed) })
}

func (r *lifecycleTestRLDP) DoQuery(ctx context.Context, _ uint64, _, _ tl.Serializable) error {
	if r.onQuery != nil {
		return r.onQuery(ctx)
	}
	return nil
}

func (r *lifecycleTestRLDP) SetOnQuery(func([]byte, *rldp.Query) error) {}
func (r *lifecycleTestRLDP) SetOnDisconnect(func())                     {}
func (r *lifecycleTestRLDP) SendAnswer(context.Context, uint64, uint32, []byte, []byte, tl.Serializable) error {
	return nil
}
func (r *lifecycleTestRLDP) GetADNL() rldp.ADNL { return nil }

type lifecycleTestDownloader struct {
	ctx        context.Context
	closed     atomic.Bool
	closeCount atomic.Int32
}

func (d *lifecycleTestDownloader) Close() {
	d.closed.Store(true)
	d.closeCount.Add(1)
}
func (d *lifecycleTestDownloader) IsActive() bool { return !d.closed.Load() && d.ctx.Err() == nil }

type payloadTestBody struct {
	started chan struct{}
	closed  chan struct{}
	once    sync.Once
}

func (b *payloadTestBody) Read(p []byte) (int, error) {
	b.once.Do(func() { close(b.started) })
	for i := range p {
		p[i] = 'x'
	}
	return len(p), nil
}

func (b *payloadTestBody) Close() error {
	select {
	case <-b.closed:
	default:
		close(b.closed)
	}
	return nil
}

func TestOrderedRLDPAddressesContinueAfterLastUsed(t *testing.T) {
	addresses := []string{"192.0.2.1:1234", "192.0.2.2:1234", "[2001:db8::1]:1234"}
	got := orderedRLDPAddresses(addresses, addresses[0])
	want := []string{addresses[1], addresses[2], addresses[0]}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected address order: got %v, want %v", got, want)
	}
}

func TestRLDPAddressesAcceptOnlyDialableUDPRecords(t *testing.T) {
	records := []address.Address{
		address.UDP{IP: net.ParseIP("192.0.2.1"), Port: 1234},
		address.UDP6{IP: net.ParseIP("2001:db8::1"), Port: 1234},
		address.QUIC{IP: net.ParseIP("192.0.2.2"), Port: 1234},
		address.UDP{IP: net.ParseIP("192.0.2.1"), Port: 1234},
		address.UDP{IP: net.IPv4zero, Port: 1234},
		address.UDP{IP: net.ParseIP("192.0.2.3"), Port: 0},
	}

	got := rldpAddresses(records)
	want := []string{"192.0.2.1:1234", "[2001:db8::1]:1234"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected dialable addresses: got %v, want %v", got, want)
	}
}

func requestHeader(request Request, name string) string {
	for _, header := range request.Headers {
		if http.CanonicalHeaderKey(header.Name) == http.CanonicalHeaderKey(name) {
			return header.Value
		}
	}
	return ""
}

func TestBuildRLDPRequestSignalsKnownAndStreamingBodies(t *testing.T) {
	known := &http.Request{
		Method:        http.MethodPost,
		URL:           &url.URL{Host: "site.ton", Path: "/upload"},
		Host:          "site.ton",
		Header:        http.Header{"Content-Length": {"999"}, "Transfer-Encoding": {"gzip"}},
		Body:          io.NopCloser(strings.NewReader("abc")),
		ContentLength: 3,
	}
	knownRequest := buildHTTPRequest(make([]byte, 32), "site.ton", known)
	if got := requestHeader(knownRequest, "Content-Length"); got != "3" {
		t.Fatalf("unexpected content length %q", got)
	}
	if got := requestHeader(knownRequest, "Transfer-Encoding"); got != "" {
		t.Fatalf("unexpected transfer encoding %q", got)
	}

	streaming := known.Clone(context.Background())
	streaming.Body = io.NopCloser(strings.NewReader("abc"))
	streaming.ContentLength = -1
	streamingRequest := buildHTTPRequest(make([]byte, 32), "site.ton", streaming)
	if got := requestHeader(streamingRequest, "Transfer-Encoding"); got != "chunked" {
		t.Fatalf("unexpected transfer encoding %q", got)
	}
	if got := requestHeader(streamingRequest, "Content-Length"); got != "" {
		t.Fatalf("unexpected content length %q", got)
	}

	empty := known.Clone(context.Background())
	empty.Body = http.NoBody
	empty.ContentLength = 0
	emptyRequest := buildHTTPRequest(make([]byte, 32), "site.ton", empty)
	if requestHeader(emptyRequest, "Content-Length") != "" || requestHeader(emptyRequest, "Transfer-Encoding") != "" {
		t.Fatal("empty request advertised a payload")
	}
}

func TestRequestPayloadCloseUnblocksPump(t *testing.T) {
	body := &payloadTestBody{started: make(chan struct{}), closed: make(chan struct{})}
	payload := newRequestPayload(body)
	<-body.started

	deadline := time.Now().Add(time.Second)
	for len(payload.stream.parts) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(payload.stream.parts) == 0 {
		t.Fatal("payload pump did not fill the stream")
	}

	payload.close()
	select {
	case <-payload.done:
	case <-time.After(time.Second):
		t.Fatal("payload pump did not stop")
	}
	select {
	case <-body.closed:
	default:
		t.Fatal("request body was not closed")
	}
}

func TestRetryPolicyRejectsRequestBodies(t *testing.T) {
	if !canRetryRequest(&http.Request{Method: http.MethodGet, Body: http.NoBody}) {
		t.Fatal("bodyless GET should be retryable")
	}
	if !canRetryRequest(&http.Request{Method: http.MethodHead}) {
		t.Fatal("bodyless HEAD should be retryable")
	}
	if canRetryRequest(&http.Request{Method: http.MethodPost, Body: http.NoBody}) {
		t.Fatal("POST should not be retryable")
	}
	if canRetryRequest(&http.Request{Method: http.MethodGet, Body: io.NopCloser(strings.NewReader("body"))}) {
		t.Fatal("request with a body should not be retryable")
	}
}

func TestFetchRLDPPayloadWaitsForPreviousContinuationRelease(t *testing.T) {
	stream := newDataStreamer()
	response := &http.Response{Trailer: make(http.Header)}
	done := make(chan error, 1)
	go func() {
		err := fetchResponsePayload(context.Background(), &continuationTestRLDP{releaseWait: _RLDPContinuationDelay * 3 / 4}, make([]byte, 32), response, stream, _RLDPContinuationDelay)
		if err != nil {
			_ = stream.Close()
		}
		done <- err
	}()

	got, readErr := io.ReadAll(stream)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte("firstsecond")) {
		t.Fatalf("unexpected streamed payload %q", got)
	}
}

func TestSnapshotActiveSitesSupportsConcurrentMutation(t *testing.T) {
	transport := &Transport{activeSites: map[string]*siteInfo{}}

	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			transport.mx.Lock()
			transport.activeSites["site.ton"] = &siteInfo{}
			delete(transport.activeSites, "site.ton")
			transport.mx.Unlock()
		}()
		go func() {
			defer wg.Done()
			_ = transport.snapshotActiveSites()
		}()
	}
	wg.Wait()
}

func TestIdleSiteCleanupWaitsForResponseBody(t *testing.T) {
	now := time.Now().Unix()
	transport := &Transport{activeSites: map[string]*siteInfo{}}
	site := transport.acquireSite("site.ton")
	atomic.StoreInt64(&site.LastUsed, now-600)

	transport.cleanIdleSites(now)
	if transport.activeSites["site.ton"] != site {
		t.Fatal("in-flight site was evicted")
	}

	response := &http.Response{Body: io.NopCloser(strings.NewReader("ok"))}
	release := sync.OnceFunc(func() { transport.releaseSite(site) })
	response = holdSiteUntilResponseClose(response, release)
	if _, err := io.ReadAll(response.Body); err != nil {
		t.Fatal(err)
	}
	atomic.StoreInt64(&site.LastUsed, now-600)
	transport.cleanIdleSites(now)
	if _, ok := transport.activeSites["site.ton"]; ok {
		t.Fatal("idle site was not evicted after response completion")
	}
}

func TestIdleNilActorIsEvicted(t *testing.T) {
	now := time.Now().Unix()
	transport := &Transport{activeSites: map[string]*siteInfo{
		"idle.ton": {LastUsed: now - 600},
	}}
	transport.cleanIdleSites(now)
	if _, ok := transport.activeSites["idle.ton"]; ok {
		t.Fatal("idle site without an actor was not evicted")
	}
}

func TestIdleStorageActorIsClosedAndRemoved(t *testing.T) {
	now := time.Now().Unix()
	store := NewVirtualStorage()
	torrent := storage.NewTorrent("", store, nil)
	torrent.BagID = bytes.Repeat([]byte{1}, 32)
	if err := store.SetTorrent(torrent); err != nil {
		t.Fatal(err)
	}
	downloaderCtx, stop := context.WithCancel(context.Background())
	downloader := &lifecycleTestDownloader{ctx: downloaderCtx}
	bag := &bagInfo{
		key:        "storage",
		torrent:    torrent,
		downloader: downloader,
		stop:       stop,
		references: 1,
		lastUsed:   now - 600,
	}
	transport := &Transport{
		store: store,
		storageBags: map[string]*bagInfo{
			bag.key: bag,
		},
		activeSites: map[string]*siteInfo{
			"storage.ton": {Actor: bag, LastUsed: now - 600},
		},
	}

	transport.cleanIdleSites(now)
	transport.cleanIdleStorageBags(now)
	bag.close()
	if downloader.closeCount.Load() != 1 {
		t.Fatalf("storage downloader closed %d times", downloader.closeCount.Load())
	}
	if len(store.GetAll()) != 0 {
		t.Fatal("idle torrent remained registered")
	}
}

func TestStorageBagIsSharedByBagID(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		globalCtx, cancelGlobal := context.WithCancel(t.Context())
		defer cancelGlobal()

		started := make(chan struct{})
		release := make(chan struct{})
		var startedOnce sync.Once
		var creates atomic.Int32
		transport := &Transport{
			globalCtx:    globalCtx,
			storageBags:  map[string]*bagInfo{},
			storageLoads: map[string]*bagLoad{},
			createBagFn: func(context.Context, []byte, string) (*bagInfo, error) {
				creates.Add(1)
				startedOnce.Do(func() { close(started) })
				<-release
				return &bagInfo{}, nil
			},
		}
		bagID := bytes.Repeat([]byte{1}, 32)
		type result struct {
			bag *bagInfo
			err error
		}
		results := make(chan result, 2)
		go func() {
			bag, err := transport.getOrCreateStorageBag(t.Context(), bagID, "first.ton")
			results <- result{bag: bag, err: err}
		}()
		<-started
		go func() {
			bag, err := transport.getOrCreateStorageBag(t.Context(), bagID, "second.ton")
			results <- result{bag: bag, err: err}
		}()
		synctest.Wait()
		close(release)
		synctest.Wait()

		first := <-results
		second := <-results
		if first.err != nil || second.err != nil {
			t.Fatalf("storage bag acquisition failed: %v, %v", first.err, second.err)
		}
		if first.bag != second.bag {
			t.Fatal("the same BagID created multiple storage bags")
		}
		if creates.Load() != 1 {
			t.Fatalf("storage bag was created %d times", creates.Load())
		}
		first.bag.mx.Lock()
		references := first.bag.references
		first.bag.mx.Unlock()
		if references != 2 {
			t.Fatalf("shared storage bag has %d references", references)
		}
	})
}

func TestStorageActorIsNotClosedWhileAnotherResponseUsesIt(t *testing.T) {
	downloader := &lifecycleTestDownloader{ctx: context.Background()}
	bag := &bagInfo{key: "storage", downloader: downloader, references: 1}
	site := &siteInfo{Actor: bag, inFlight: 2}
	transport := &Transport{storageBags: map[string]*bagInfo{bag.key: bag}}

	transport.clearActor(site, bag)
	if site.Actor != bag || downloader.closeCount.Load() != 0 {
		t.Fatal("storage actor was retired while another response was active")
	}

	atomic.StoreInt64(&site.inFlight, 1)
	transport.clearActor(site, bag)
	if site.Actor != nil || downloader.closeCount.Load() != 1 {
		t.Fatal("unused storage actor was not retired")
	}
}

func TestCleanerClosesIdleRLDP(t *testing.T) {
	now := time.Now().Unix()
	client := &lifecycleTestRLDP{closed: make(chan struct{})}
	shared := &rldpInfo{
		ActiveClient: client,
		LastUsed:     now - 600,
		references:   1,
	}
	transport := &Transport{
		activeSites: map[string]*siteInfo{
			"idle.ton": {
				Actor:    shared,
				LastUsed: now - 600,
			},
		},
		rldpClients: map[string]*rldpInfo{"server": shared},
	}

	transport.cleanIdleSites(now)
	transport.cleanIdleRLDPClients(now)
	select {
	case <-client.closed:
	default:
		t.Fatal("idle RLDP client was not closed")
	}

	if _, ok := transport.activeSites["idle.ton"]; ok {
		t.Fatal("idle RLDP site was not evicted")
	}
}

func TestSharedRLDPClientIsReusedByServerKey(t *testing.T) {
	var dials atomic.Int32
	client := &lifecycleTestRLDP{closed: make(chan struct{})}
	serverKey := ed25519.PublicKey(make([]byte, ed25519.PublicKeySize))

	transport := &Transport{
		rldpClients: map[string]*rldpInfo{},
		connectRLDPFn: func(ed25519.PublicKey, string, RLDP) (RLDP, error) {
			dials.Add(1)
			return client, nil
		},
	}

	first, err := transport.getOrConnectRLDP(serverKey, "127.0.0.1:12336")
	if err != nil {
		t.Fatal(err)
	}
	second, err := transport.getOrConnectRLDP(serverKey, "127.0.0.1:12336")
	if err != nil {
		t.Fatal(err)
	}

	if first != second {
		t.Fatal("domains sharing one ADNL server received different RLDP pools")
	}
	if dials.Load() != 1 {
		t.Fatalf("expected one RLDP client for one server key, got %d", dials.Load())
	}
}

func TestPrepareSiteUsesCurrentPooledRLDPInfo(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	now := time.Now().Unix()
	serverKey := ed25519.PublicKey(make([]byte, ed25519.PublicKeySize))
	id, err := tl.Hash(&keys.PublicKeyED25519{Key: serverKey})
	if err != nil {
		t.Fatal(err)
	}
	old := &rldpInfo{ID: serverKey, Addr: "127.0.0.1:12336", LastUsed: now, references: 1}
	client := &lifecycleTestRLDP{closed: make(chan struct{})}
	current := &rldpInfo{ID: serverKey, Addr: "127.0.0.1:12336", ActiveClient: client, LastUsed: now}
	site := &siteInfo{Actor: old, LastUsed: now, LastSuccess: now}
	transport := &Transport{
		activeSites: map[string]*siteInfo{"site.ton": site},
		rldpClients: map[string]*rldpInfo{string(id): current},
		globalCtx:   ctx,
	}
	request := &http.Request{
		Method: http.MethodGet,
		URL:    &url.URL{Host: "site.ton", Path: "/"},
		Host:   "site.ton",
		Header: make(http.Header),
		Body:   http.NoBody,
	}

	prepared, err := transport.prepareSite(site, request)
	if err != nil {
		t.Fatal(err)
	}
	if prepared.rldp != current || prepared.client != client {
		t.Fatal("site kept an orphaned RLDP pool entry")
	}
	if site.Actor != current {
		t.Fatal("site actor was not updated to the pooled RLDP entry")
	}
	if atomic.LoadInt64(&old.references) != 0 || atomic.LoadInt64(&current.references) != 1 {
		t.Fatal("RLDP actor references were not transferred")
	}
}

func TestRoundTripDoesNotRetryRequestBody(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var queries atomic.Int32
	client := &lifecycleTestRLDP{
		closed: make(chan struct{}),
		onQuery: func(context.Context) error {
			queries.Add(1)
			return errors.New("query failed")
		},
	}
	now := time.Now().Unix()
	shared := &rldpInfo{ActiveClient: client, LastUsed: now, references: 1}
	transport := &Transport{
		activeSites: map[string]*siteInfo{
			"site.ton": {Actor: shared, LastUsed: now, LastSuccess: now},
		},
		rldpClients:    map[string]*rldpInfo{"server": shared},
		activeRequests: map[string]*payloadStream{},
		globalCtx:      ctx,
	}
	request := &http.Request{
		Method:        http.MethodPost,
		URL:           &url.URL{Host: "site.ton", Path: "/upload"},
		Host:          "site.ton",
		Header:        make(http.Header),
		Body:          io.NopCloser(strings.NewReader("payload")),
		ContentLength: 7,
	}

	_, err := transport.RoundTrip(request)
	if err == nil {
		t.Fatal("expected request failure")
	}
	if queries.Load() != 1 {
		t.Fatalf("request body was queried %d times", queries.Load())
	}
}

func TestCreatePersistentDownloaderCancelsPendingCreationWithRequest(t *testing.T) {
	requestCtx, cancelRequest := context.WithCancel(context.Background())
	globalCtx, cancelGlobal := context.WithCancel(context.Background())
	defer cancelGlobal()

	started := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		_, _, err := createPersistentDownloader(requestCtx, globalCtx, func(ctx context.Context) (storage.TorrentDownloader, error) {
			close(started)
			<-ctx.Done()
			return nil, ctx.Err()
		})
		result <- err
	}()

	<-started
	cancelRequest()

	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected request cancellation, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("pending downloader creation did not stop with the request")
	}
}

func TestCreatePersistentDownloaderSurvivesCompletedRequest(t *testing.T) {
	requestCtx, cancelRequest := context.WithCancel(context.Background())
	globalCtx, cancelGlobal := context.WithCancel(context.Background())
	defer cancelGlobal()

	var downloaderCtx context.Context
	downloader, stop, err := createPersistentDownloader(requestCtx, globalCtx, func(ctx context.Context) (storage.TorrentDownloader, error) {
		downloaderCtx = ctx
		return &lifecycleTestDownloader{ctx: ctx}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer downloader.Close()

	cancelRequest()
	select {
	case <-downloaderCtx.Done():
		t.Fatal("completed request canceled the cached downloader")
	default:
	}

	stop()
	select {
	case <-downloaderCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("cached downloader did not stop")
	}
}

func TestCreatePersistentDownloaderClosesLateSuccessAfterCancellation(t *testing.T) {
	requestCtx, cancelRequest := context.WithCancel(context.Background())
	globalCtx, cancelGlobal := context.WithCancel(context.Background())
	defer cancelGlobal()

	started := make(chan struct{})
	release := make(chan struct{})
	downloader := &lifecycleTestDownloader{ctx: globalCtx}
	result := make(chan error, 1)
	go func() {
		_, _, err := createPersistentDownloader(requestCtx, globalCtx, func(context.Context) (storage.TorrentDownloader, error) {
			close(started)
			<-release
			return downloader, nil
		})
		result <- err
	}()

	<-started
	cancelRequest()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected request cancellation, got %v", err)
	}
	close(release)

	deadline := time.After(time.Second)
	for !downloader.closed.Load() {
		select {
		case <-deadline:
			t.Fatal("late downloader success was not closed")
		default:
			time.Sleep(time.Millisecond)
		}
	}
}

func TestCanceledRequestDoesNotCloseSharedRLDPClient(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()

	requestCtx, cancelRequest := context.WithCancel(context.Background())
	client := &lifecycleTestRLDP{
		closed: make(chan struct{}),
		onQuery: func(ctx context.Context) error {
			cancelRequest()
			return ctx.Err()
		},
	}
	now := time.Now().Unix()
	shared := &rldpInfo{ActiveClient: client, LastUsed: now, references: 1}
	transport := &Transport{
		activeSites: map[string]*siteInfo{
			"site.ton": {Actor: shared, LastUsed: now, LastSuccess: now},
		},
		rldpClients: map[string]*rldpInfo{"server": shared},
		globalCtx:   ctx,
	}

	request := &http.Request{
		Method: http.MethodGet,
		URL:    &url.URL{Host: "site.ton", Path: "/"},
		Host:   "site.ton",
		Header: make(http.Header),
	}
	request = request.WithContext(requestCtx)

	_, err := transport.RoundTrip(request)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected request cancellation, got %v", err)
	}
	select {
	case <-client.closed:
		t.Fatal("request cancellation closed a shared RLDP client")
	default:
	}
}

func TestRetryDoesNotCloseReplacementSharedRLDPClient(t *testing.T) {
	globalCtx, cancelGlobal := context.WithCancel(context.Background())
	defer cancelGlobal()

	replacement := &lifecycleTestRLDP{closed: make(chan struct{})}
	var shared *rldpInfo
	failed := &lifecycleTestRLDP{
		closed: make(chan struct{}),
		onQuery: func(context.Context) error {
			shared.mx.Lock()
			shared.ActiveClient = replacement
			shared.mx.Unlock()
			cancelGlobal()
			return errors.New("stale request failed")
		},
	}
	now := time.Now().Unix()
	shared = &rldpInfo{ActiveClient: failed, LastUsed: now, references: 1}
	transport := &Transport{
		activeSites: map[string]*siteInfo{
			"site.ton": {Actor: shared, LastUsed: now, LastSuccess: now},
		},
		rldpClients: map[string]*rldpInfo{"server": shared},
		globalCtx:   globalCtx,
	}

	request := &http.Request{
		Method: http.MethodGet,
		URL:    &url.URL{Host: "site.ton", Path: "/"},
		Host:   "site.ton",
		Header: make(http.Header),
	}

	_, _ = transport.RoundTrip(request)
	select {
	case <-replacement.closed:
		t.Fatal("retry closed a replacement shared RLDP client")
	default:
	}
}

type failingSiteResolver struct {
	calls atomic.Int32
	err   error
}

func (r *failingSiteResolver) Resolve(context.Context, string) (*dns.Domain, error) {
	r.calls.Add(1)
	return nil, r.err
}

func TestResolveDomainExhausted(t *testing.T) {
	pool := liteclient.NewConnectionPool()
	defer pool.Stop()
	for want, attempts := range map[error]int32{io.ErrUnexpectedEOF: 5, dns.ErrNoSuchRecord: 1} {
		r := &failingSiteResolver{err: want}
		tr := &Transport{pool: pool, resolver: r}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		_, err := tr.resolveDomain(ctx, "example.ton")
		cancel()
		if !errors.Is(err, want) || r.calls.Load() != attempts {
			t.Fatalf("error=%v calls=%d, want %v after %d", err, r.calls.Load(), want, attempts)
		}
	}
}

func TestHTTPBodyReturnsFirstPart(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://example.ton/", nil)
	resp, err := (&Transport{}).doHTTPRequest(&continuationTestRLDP{}, req.Host, req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 32)
	n, err := resp.Body.Read(buf)
	if err != nil || string(buf[:n]) != "first" {
		t.Fatalf("first read %q, err=%v", buf[:n], err)
	}
	rest, err := io.ReadAll(resp.Body)
	if err != nil || string(rest) != "second" {
		t.Fatalf("remainder %q, err=%v", rest, err)
	}
}

func TestSharedDHTRoute(t *testing.T) {
	f := newQUICFixture(t, CapabilityRLDP2, false, false)
	d := f.transport.dht.(*quicTestDHT)
	expiry := time.Now().Add(30 * time.Second).Unix()
	d.addresses.ExpireAt = int32(expiry)
	first, err := f.transport.resolve(context.Background(), f.host)
	if err != nil {
		t.Fatal(err)
	}
	peer := first.(*rldpInfo)
	d.findErr = errors.New("DHT unavailable")
	second, err := f.transport.resolve(context.Background(), f.host)
	if err != nil || second != first {
		t.Fatalf("route not reused: %v", err)
	}
	peer.mx.Lock()
	until := peer.addressUntil
	peer.mx.Unlock()
	if until.Unix() != expiry {
		t.Fatalf("unexpected expiration %v", until)
	}
	peer.refreshAddress.Store(true)
	if _, err = f.transport.resolve(context.Background(), f.host); !errors.Is(err, d.findErr) {
		t.Fatalf("refresh skipped: %v", err)
	}
	peer.refreshAddress.Store(false)
	peer.mx.Lock()
	peer.addressUntil = time.Now().Add(-time.Second)
	peer.mx.Unlock()
	if _, err = f.transport.resolve(context.Background(), f.host); !errors.Is(err, d.findErr) {
		t.Fatalf("expired route reused: %v", err)
	}
}

func TestStorageHeadUsesMetadataOnly(t *testing.T) {
	const name = "index.html"
	torrent := storage.NewTorrent("", NewVirtualStorage(), nil)
	torrent.Info = &storage.TorrentInfo{PieceSize: 1024, FileSize: 7079}
	torrent.Header = &storage.TorrentHeader{FilesCount: 1, TotalNameSize: uint64(len(name)), NameIndex: []uint64{uint64(len(name))}, DataIndex: []uint64{7079}, Names: []byte(name)}
	for _, rng := range []string{"", "bytes=100-199"} {
		req := httptest.NewRequest(http.MethodHead, "http://site.bag/", nil)
		req.Header.Set("Range", rng)
		resp, err := (&Transport{}).doTorrent(&bagInfo{torrent: torrent}, req, &siteInfo{})
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != 200 || resp.Body != http.NoBody || resp.Header.Get("Content-Length") != "7079" || resp.ContentLength != 7079 || resp.Header.Get("Accept-Ranges") != "bytes" {
			t.Fatalf("HEAD: %+v", resp)
		}
	}
}
