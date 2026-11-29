package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"github.com/xssnick/tonutils-go/adnl/address"
	"github.com/xssnick/tonutils-go/adnl/quic"
	"github.com/xssnick/tonutils-go/tl"
	"net"
	"net/http"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestQUICDisconnectDuringOwnerAttachmentKeepsRLDP(t *testing.T) {
	for _, before := range []bool{true, false} {
		t.Run(fmt.Sprintf("disconnected before attachment=%v", before), func(t *testing.T) {
			transport := &Transport{}
			owner := &quicOwner{users: make(map[*quicReference]chan struct{})}
			adapter := newQUICClient(new(quic.Peer), 30*time.Second)
			defer adapter.disconnect()
			if before {
				// The SDK has already delivered its one disconnect callback.
				adapter.disconnect()
			}
			client := transport.newQUICConnection(adapter, owner)
			if !before {
				wake := make(chan struct{}, 1)
				owner.users[&quicReference{client: client}] = wake
				adapter.disconnect()
				select {
				case <-wake:
				default:
					t.Fatal("disconnect did not wake the peer owner")
				}
			}
			if !client.failed.Load() {
				t.Fatal("closed adapter was published as a usable QUIC client")
			}
			fallback := &lifecycleTestRLDP{}
			site := &siteInfo{}
			selected, flight := transport.selectHTTPClient(site, &rldpInfo{quicClient: client}, fallback, false)
			if selected != fallback || flight != nil || client.inFlight.Load() != 0 || atomic.LoadInt64(&site.quicInFlight) != 0 {
				t.Fatal("closed QUIC client displaced the RLDP fallback")
			}
		})
	}
}

func TestQUICDisconnectBeforeAdapterRegistrationKeepsRLDP(t *testing.T) {
	for _, mode := range []string{"disconnect", "dial error after initialization"} {
		t.Run(mode, func(t *testing.T) {
			f := newQUICFixture(t, CapabilityRLDP2|CapabilityQUIC, true)
			gateway := f.transport.quicGate
			dial := f.transport.dialQUIC
			finished := make(chan error, 1)
			dialed := make(chan *quic.Peer, 2)
			resume := make(chan struct{})
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(resume) }) }
			defer release()
			dialErr := errors.New("dial failed after peer initialization")
			var attempts atomic.Int32
			f.transport.dialQUIC = func(ctx context.Context, key ed25519.PublicKey, addr string) (*quic.Peer, error) {
				first := attempts.Add(1) == 1
				peer, err := dial(ctx, key, addr)
				if err == nil {
					dialed <- peer
				}
				if first {
					if err == nil {
						if mode == "disconnect" {
							// The old path created its adapter only after this dial returned.
							err = peer.Close()
						} else {
							peer, err = nil, dialErr
						}
					}
					finished <- err
					<-resume
				}
				return peer, err
			}
			if body, err := f.request(http.MethodGet, nil); err != nil || string(body) != "hello QUIC" {
				t.Fatalf("first RLDP GET: %q, %v", body, err)
			}
			select {
			case err := <-finished:
				if (mode == "disconnect" && err != nil) || (mode != "disconnect" && !errors.Is(err, dialErr)) {
					t.Fatal(err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("QUIC dial did not complete")
			}
			firstPeer := <-dialed
			info := f.info(t)
			info.mx.Lock()
			info.retryQUICAt = time.Time{}
			info.mx.Unlock()
			release()
			waitForQUIC(t, func() bool {
				info.mx.Lock()
				defer info.mx.Unlock()
				return (info.quicClient != nil && !info.quicClient.failed.Load()) ||
					(info.quicClient == nil && !info.retryQUICAt.IsZero())
			})
			info.mx.Lock()
			usable := info.quicClient != nil && !info.quicClient.failed.Load()
			info.mx.Unlock()
			if usable {
				t.Fatal("peer closed before adapter registration was published as ready")
			}
			if body, err := f.request(http.MethodGet, nil); err != nil || string(body) != "hello QUIC" {
				t.Fatalf("RLDP fallback after early failure: %q, %v", body, err)
			}
			if f.rldpRequests.Load() != 2 || f.quicRequests.Load() != 0 {
				t.Fatal("failed QUIC initialization displaced the RLDP fallback")
			}
			info.mx.Lock()
			info.retryQUICAt = time.Time{}
			wake := info.quicWake
			info.mx.Unlock()
			notifyQUIC(wake)
			client := f.ready(t)
			if client.peer == firstPeer {
				t.Fatal("background retry reused the peer from the failed initialization")
			}
			if body, err := f.request(http.MethodGet, nil); err != nil || string(body) != "hello QUIC" {
				t.Fatalf("QUIC GET after retry: %q, %v", body, err)
			}
			if f.transport.quicGate != gateway || attempts.Load() != 2 || f.capQueries.Load() != 1 ||
				f.rldpRequests.Load() != 2 || f.quicRequests.Load() != 1 {
				t.Fatalf("retry changed gateway or renegotiated: attempts=%d probes=%d RLDP=%d QUIC=%d",
					attempts.Load(), f.capQueries.Load(), f.rldpRequests.Load(), f.quicRequests.Load())
			}
		})
	}
}

func TestQUICRefreshKeepsUnchangedEndpoints(t *testing.T) {
	f := newQUICFixture(t, CapabilityRLDP2|CapabilityQUIC, true)
	alternative, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer alternative.Close()
	addr := alternative.LocalAddr().(*net.UDPAddr)
	dht := f.transport.dht.(*quicTestDHT)
	// Publish both candidates before the first resolution. Refresh rotates the
	// second candidate first, even though the cached ADNL client remains usable.
	dht.addresses.Addresses = append(dht.addresses.Addresses, &address.UDP{IP: addr.IP, Port: int32(addr.Port)})
	record, err := tl.Serialize(dht.addresses, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.request(http.MethodGet, nil); err != nil {
		t.Fatal(err)
	}
	peer := f.ready(t)
	if _, err := f.request(http.MethodGet, nil); err != nil {
		t.Fatal(err)
	}
	info := f.info(t)
	info.mx.Lock()
	adnlAddr, quicAddr, client := info.Addr, info.quicAddr, info.ActiveClient
	generation := info.quicGeneration
	info.mx.Unlock()
	if f.quicRequests.Load() != 1 {
		t.Fatal("QUIC was not used before the refresh")
	}

	atomic.StoreInt64(&f.site(t).LastSuccess, time.Now().Add(-2*time.Minute).Unix())
	if _, err := f.request(http.MethodGet, nil); err != nil {
		t.Fatal(err)
	}
	after, err := tl.Serialize(dht.addresses, true)
	if err != nil || !bytes.Equal(record, after) {
		t.Fatalf("DHT record changed during refresh: %v", err)
	}
	info.mx.Lock()
	unchanged := info.Addr == adnlAddr && info.quicAddr == quicAddr && info.ActiveClient == client &&
		info.quicClient == peer && info.quicGeneration == generation && info.capabilitiesReceived &&
		info.capabilities == CapabilityRLDP2|CapabilityQUIC
	info.mx.Unlock()
	if !unchanged || peer.failed.Load() {
		t.Fatal("refresh retired healthy QUIC despite unchanged effective endpoints")
	}
	if f.rldpRequests.Load() != 1 || f.quicRequests.Load() != 2 || f.capQueries.Load() != 1 || f.connections.Load() != 1 {
		t.Fatalf("refresh renegotiated or fell back: RLDP=%d QUIC=%d probes=%d connections=%d",
			f.rldpRequests.Load(), f.quicRequests.Load(), f.capQueries.Load(), f.connections.Load())
	}
}

func TestQUICADNLReconnectCommitsEndpoint(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprintf("dial failure=%v", fail), func(t *testing.T) {
			f := newQUICFixture(t, CapabilityRLDP2|CapabilityQUIC, true)
			if _, err := f.request(http.MethodGet, nil); err != nil {
				t.Fatal(err)
			}
			peer := f.ready(t)
			info := f.info(t)
			info.mx.Lock()
			key, oldAddr, quicAddr := append(ed25519.PublicKey(nil), info.ID...), info.Addr, info.quicAddr
			generation := info.quicGeneration
			info.ActiveClient = nil
			info.mx.Unlock()
			replacement := &lifecycleTestRLDP{closed: make(chan struct{})}
			dialErr := errors.New("ADNL reconnect failed")
			f.transport.connectRLDPFn = func(ed25519.PublicKey, string, RLDP) (RLDP, error) {
				if fail {
					return nil, dialErr
				}
				return replacement, nil
			}
			newQUICAddr := quicAddr
			if fail {
				newQUICAddr = "127.0.0.1:1"
			}
			_, err := f.transport.getOrConnectHTTP(key, "127.0.0.1:2", newQUICAddr)
			info.mx.Lock()
			if fail {
				unchanged := info.Addr == oldAddr && info.ActiveClient == nil && info.quicAddr == quicAddr &&
					info.quicClient == peer && info.quicGeneration == generation && info.capabilitiesReceived
				info.mx.Unlock()
				if !errors.Is(err, dialErr) || !unchanged || peer.failed.Load() {
					t.Fatalf("failed reconnect changed working QUIC state: %v", err)
				}
				return
			}
			adopted := info.Addr == "127.0.0.1:2" && info.ActiveClient == replacement &&
				info.quicClient == nil && info.quicUse == nil && !info.capabilitiesReceived
			info.mx.Unlock()
			if err != nil || !adopted {
				t.Fatalf("adopted ADNL endpoint did not retire old QUIC: %v", err)
			}
			waitForQUIC(t, peer.failed.Load)
		})
	}
}

func TestQUICWorkerEndpointUpdateRace(t *testing.T) {
	f := newQUICFixture(t, 3, true)
	f.transport.dialQUIC = func(ctx context.Context, _ ed25519.PublicKey, _ string) (*quic.Peer, error) {
		runtime.Gosched()
		return nil, fmt.Errorf("simulated handshake failure")
	}
	if _, err := f.request("GET", nil); err != nil {
		t.Fatal(err)
	}
	site := f.site(t)
	info := f.info(t)
	info.mx.Lock()
	info.stopQUICWorker()
	info.mx.Unlock()
	for i := 0; i < 4000; i++ {
		_, err := f.transport.getOrConnectHTTP(info.ID, info.Addr, fmt.Sprintf("127.0.0.1:%d", 22000+i%2))
		if err != nil {
			t.Fatal(err)
		}
		// Preset an answered probe to isolate the real worker's dial stage.
		info.mx.Lock()
		info.capabilitiesReceived = true
		info.capabilities = CapabilityRLDP2 | CapabilityQUIC
		info.retryQUICAt = time.Time{}
		info.mx.Unlock()
		f.transport.selectHTTPClient(site, info, info.ActiveClient, false)
		runtime.Gosched()
	}
}

func TestQUICCancelledGenerationCannotPublishPeer(t *testing.T) {
	f := newQUICFixture(t, 3, true)
	dial := f.transport.dialQUIC
	entered := make(chan struct{})
	resume := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(resume) }) }
	defer release()
	f.transport.dialQUIC = func(ctx context.Context, key ed25519.PublicKey, addr string) (*quic.Peer, error) {
		peer, err := dial(ctx, key, addr)
		if err == nil {
			close(entered)
			<-resume
		}
		// Deliberately return a successful result after cancellation.
		return peer, err
	}
	if _, err := f.request("GET", nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("dial did not start")
	}
	info := f.info(t)
	info.mx.Lock()
	key := append(ed25519.PublicKey(nil), info.ID...)
	adnlAddr := info.Addr
	info.mx.Unlock()
	if _, err := f.transport.getOrConnectHTTP(key, adnlAddr, "127.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	release()
	waitForQUIC(t, func() bool {
		f.transport.quicMx.Lock()
		defer f.transport.quicMx.Unlock()
		return len(f.transport.quicPeers) == 0
	})
	info.mx.Lock()
	defer info.mx.Unlock()
	if info.quicClient != nil || info.quicUse != nil {
		t.Fatal("cancelled generation published its old peer")
	}
}

func TestDHTReplacesLiveRLDPExit(t *testing.T) {
	f := newQUICFixture(t, CapabilityRLDP2|CapabilityQUIC, true)
	record := f.transport.dht.(*quicTestDHT)
	old := record.addresses.Addresses[0].(*address.UDP)
	server := &net.UDPAddr{IP: old.IP, Port: int(old.Port)}
	// Keep the QUIC endpoint constant: the ADNL move alone must trigger a new probe.
	q := f.quicSocket.LocalAddr().(*net.UDPAddr)
	record.addresses.Addresses = append(record.addresses.Addresses, &address.QUIC{IP: q.IP, Port: int32(q.Port)})
	if _, err := f.request(http.MethodGet, nil); err != nil {
		t.Fatal(err)
	}
	conn := f.ready(t)
	info := f.info(t)
	info.mx.Lock()
	original := info.ActiveClient
	info.mx.Unlock()

	// B forwards UDP to the same live server and counts actual client writes.
	exit, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var writes atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		var client *net.UDPAddr
		var buf [2048]byte
		for {
			n, from, err := exit.ReadFromUDP(buf[:])
			if err != nil {
				return
			}
			to := server
			if from.Port == server.Port && from.IP.Equal(server.IP) {
				to = client
			} else {
				client = from
				writes.Add(1)
			}
			if to != nil {
				if _, err = exit.WriteToUDP(buf[:n], to); err != nil {
					return
				}
			}
		}
	}()
	defer func() { exit.Close(); <-done }()
	b := exit.LocalAddr().(*net.UDPAddr)
	record.addresses.Addresses[0] = &address.UDP{IP: b.IP, Port: int32(b.Port)}
	if err := conn.peer.Close(); err != nil {
		t.Fatal(err)
	}
	waitForQUIC(t, info.refreshAddress.Load)
	body := []byte("once at the new exit")
	got, err := f.request(http.MethodPost, body)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("POST after refresh: %q %v", got, err)
	}
	if writes.Load() == 0 {
		t.Fatal("refreshed POST never used the new exit")
	}
	if info.destroyClient(original, server.String()) {
		t.Fatal("failure from the old exit closed the retargeted client")
	}
	f.ready(t)
	info.mx.Lock()
	defer info.mx.Unlock()
	if info.Addr != b.String() || info.ActiveClient != original || f.capQueries.Load() != 2 || f.rldpRequests.Load() != 2 || f.quicRequests.Load() != 0 {
		t.Fatalf("endpoint=%s reused=%v probes=%d RLDP=%d QUIC=%d", info.Addr, info.ActiveClient == original, f.capQueries.Load(), f.rldpRequests.Load(), f.quicRequests.Load())
	}
}

func TestQUICDisconnectWithUnavailableDHTKeepsRLDP(t *testing.T) {
	f := newQUICFixture(t, CapabilityRLDP2|CapabilityQUIC, true)
	if _, err := f.request(http.MethodGet, nil); err != nil {
		t.Fatal(err)
	}
	c := f.ready(t)
	info := f.info(t)
	f.transport.dht.(*quicTestDHT).findErr = errors.New("DHT unavailable")
	if err := c.peer.Close(); err != nil {
		t.Fatal(err)
	}
	waitForQUIC(t, info.refreshAddress.Load)
	got, err := f.request(http.MethodGet, nil)
	if err != nil || string(got) != "hello QUIC" || f.rldpRequests.Load() != 2 {
		t.Fatalf("cached RLDP fallback: %q %v", got, err)
	}
}
