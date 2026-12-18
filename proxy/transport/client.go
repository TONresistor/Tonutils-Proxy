package transport

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"github.com/rs/zerolog/log"
	"github.com/xssnick/tonutils-go/adnl"
	"github.com/xssnick/tonutils-go/adnl/keys"
	"github.com/xssnick/tonutils-go/adnl/quic"
	"github.com/xssnick/tonutils-go/adnl/rldp"
	"github.com/xssnick/tonutils-go/liteclient"
	"github.com/xssnick/tonutils-go/tl"
	"github.com/xssnick/tonutils-proxy/internal/quicwire"
	"github.com/xssnick/tonutils-storage/storage"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

const _ChunkSize = 1 << 17
const _RLDPMaxAnswerSize = 2*_ChunkSize + 1024

type RLDP interface {
	Close()
	DoQuery(ctx context.Context, maxAnswerSize uint64, query, result tl.Serializable) error
	SetOnQuery(handler func(transferId []byte, query *rldp.Query) error)
	SetOnDisconnect(handler func())
	SendAnswer(ctx context.Context, maxAnswerSize uint64, timeoutAt uint32, queryId, transferId []byte, answer tl.Serializable) error
	GetADNL() rldp.ADNL
}

type ADNL interface {
	RemoteAddr() string
	GetID() []byte
	Query(ctx context.Context, req, result tl.Serializable) error
	SetCustomMessageHandler(handler func(msg *adnl.MessageCustom) error)
	SetDisconnectHandler(handler func(addr string, key ed25519.PublicKey))
	GetDisconnectHandler() func(addr string, key ed25519.PublicKey)
	SendCustomMessage(ctx context.Context, req tl.Serializable) error
	GetCloserCtx() context.Context
	Close()
}

var newRLDP = func(a ADNL) RLDP {
	return rldp.NewClientV2(a)
}

type siteInfo struct {
	Actor any

	LastUsed     int64
	LastSuccess  int64
	inFlight     int64
	quicInFlight int64
	mx           sync.RWMutex
}

type rldpInfo struct {
	mx sync.Mutex

	refreshAddress atomic.Bool
	addressUntil   time.Time // fixed deadline from the last successful DHT lookup
	ActiveClient   RLDP
	LastUsed       int64
	references     int64

	ID                   ed25519.PublicKey
	Addr                 string
	quicAddr             string
	quicClient           *quicConnection
	quicUse              *quicReference
	capabilities         int64
	capabilitiesReceived bool
	retryQUICAt          time.Time
	inProgress           bool
	quicCancel           context.CancelFunc
	quicGeneration       uint64
	quicWake             chan struct{}
}

type Transport struct {
	dht              DHT
	resolver         Resolver
	pool             *liteclient.ConnectionPool
	storageConnector storage.NetConnector
	store            *VirtualStorage
	gate             *adnl.Gateway
	quicGate         *quic.Gateway
	envelopeGate     *quic.Gateway
	quicDisabled     atomic.Bool
	quicMx           sync.Mutex
	quicPeers        map[string]*quicOwner
	quicIdleTimeout  time.Duration
	dialQUIC         func(context.Context, ed25519.PublicKey, string) (*quic.Peer, error)

	activeSites   map[string]*siteInfo
	rldpClients   map[string]*rldpInfo
	connectRLDPFn func(key ed25519.PublicKey, addr string, active RLDP) (RLDP, error)
	storageBags   map[string]*bagInfo
	storageLoads  map[string]*bagLoad
	createBagFn   func(ctx context.Context, id []byte, host string) (*bagInfo, error)

	activeRequests map[string]*payloadStream
	globalCtx      context.Context
	stop           func()
	mx             sync.RWMutex
}

func NewTransport(gate *adnl.Gateway, dht DHT, resolver Resolver, pool *liteclient.ConnectionPool, storeConn storage.NetConnector, store *VirtualStorage) *Transport {
	t := &Transport{
		gate:             gate,
		dht:              dht,
		resolver:         resolver,
		pool:             pool,
		storageConnector: storeConn,
		store:            store,
		activeRequests:   map[string]*payloadStream{},
		activeSites:      map[string]*siteInfo{},
		rldpClients:      map[string]*rldpInfo{},
		quicPeers:        make(map[string]*quicOwner),
		quicIdleTimeout:  _QUICIdleTimeout,
		storageBags:      map[string]*bagInfo{},
		storageLoads:     map[string]*bagLoad{},
	}
	t.globalCtx, t.stop = context.WithCancel(context.Background())
	go t.cleaner()
	return t
}

func (t *Transport) Stop() {
	t.stop()
	if t.quicGate != nil {
		_ = t.quicGate.Close()
	}
	if t.envelopeGate != nil {
		_ = t.envelopeGate.Close()
	}
}

func (t *Transport) acquireSite(host string) *siteInfo {
	now := time.Now().Unix()
	t.mx.Lock()
	site := t.activeSites[host]
	if site == nil {
		site = &siteInfo{}
		t.activeSites[host] = site
	}
	atomic.StoreInt64(&site.LastUsed, now)
	atomic.AddInt64(&site.inFlight, 1)
	t.mx.Unlock()
	return site
}

func (t *Transport) releaseSite(site *siteInfo) {
	atomic.StoreInt64(&site.LastUsed, time.Now().Unix())
	atomic.AddInt64(&site.inFlight, -1)
}

func retainActor(actor any) {
	if info, ok := actor.(*rldpInfo); ok && info != nil {
		atomic.AddInt64(&info.references, 1)
	}
}

func releaseActor(actor any) *bagInfo {
	switch info := actor.(type) {
	case *rldpInfo:
		if info != nil {
			atomic.AddInt64(&info.references, -1)
		}
	case *bagInfo:
		if info != nil {
			info.mx.Lock()
			info.references--
			closeBag := info.invalid && info.references == 0
			info.mx.Unlock()
			if closeBag {
				return info
			}
		}
	}
	return nil
}

func swapActorLocked(site *siteInfo, next any) *bagInfo {
	if site.Actor == next {
		return nil
	}
	retainActor(next)
	previous := site.Actor
	site.Actor = next
	return releaseActor(previous)
}

func (t *Transport) clearActor(site *siteInfo, expected any) {
	site.mx.Lock()
	if site.Actor != expected {
		site.mx.Unlock()
		return
	}
	if _, isBag := expected.(*bagInfo); isBag && atomic.LoadInt64(&site.inFlight) > 1 {
		site.mx.Unlock()
		return
	}
	bag := swapActorLocked(site, nil)
	site.mx.Unlock()
	t.closeBag(bag)
	if failedBag, ok := expected.(*bagInfo); ok {
		t.invalidateBag(failedBag)
	}
}

func (t *Transport) snapshotActiveSites() map[string]*siteInfo {
	t.mx.RLock()
	defer t.mx.RUnlock()

	sites := make(map[string]*siteInfo, len(t.activeSites))
	for host, info := range t.activeSites {
		sites[host] = info
	}
	return sites
}

func (t *Transport) cleaner() {
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-t.globalCtx.Done():
			return
		case <-ticker.C:
		}

		now := time.Now().Unix()
		t.cleanIdleQUIC(time.Now())
		t.cleanIdleSites(now)
		t.cleanIdleStorageBags(now)
		t.cleanIdleRLDPClients(now)
	}
}

func (t *Transport) cleanIdleSites(now int64) {
	for host, site := range t.snapshotActiveSites() {
		if atomic.LoadInt64(&site.inFlight) != 0 || atomic.LoadInt64(&site.quicInFlight) != 0 || atomic.LoadInt64(&site.LastUsed)+300 >= now {
			continue
		}

		if !site.mx.TryLock() {
			continue
		}
		t.mx.Lock()
		remove := t.activeSites[host] == site && atomic.LoadInt64(&site.inFlight) == 0 && atomic.LoadInt64(&site.quicInFlight) == 0 && atomic.LoadInt64(&site.LastUsed)+300 < now
		if remove {
			delete(t.activeSites, host)
		}
		t.mx.Unlock()
		var bag *bagInfo
		if remove {
			bag = swapActorLocked(site, nil)
		}
		site.mx.Unlock()

		t.closeBag(bag)
	}
}

func (t *Transport) cleanIdleRLDPClients(now int64) {
	t.mx.RLock()
	clients := make(map[string]*rldpInfo, len(t.rldpClients))
	for id, info := range t.rldpClients {
		clients[id] = info
	}
	t.mx.RUnlock()

	for id, info := range clients {
		if !info.mx.TryLock() {
			continue
		}
		if atomic.LoadInt64(&info.references) != 0 || atomic.LoadInt64(&info.LastUsed)+300 >= now {
			info.mx.Unlock()
			continue
		}

		t.mx.Lock()
		remove := t.rldpClients[id] == info && atomic.LoadInt64(&info.references) == 0 && atomic.LoadInt64(&info.LastUsed)+300 < now
		if remove {
			delete(t.rldpClients, id)
		}
		t.mx.Unlock()
		if !remove {
			info.mx.Unlock()
			continue
		}

		client := info.ActiveClient
		info.ActiveClient = nil
		info.stopQUICWorker()
		retired := info.quicUse
		info.quicUse = nil
		info.quicClient = nil
		info.mx.Unlock()
		if retired != nil {
			t.releaseQUIC(retired)
		}
		if client != nil {
			client.Close()
		}
	}
}

// EnableQUIC must be called before the transport serves requests.
func (t *Transport) EnableQUIC(key ed25519.PrivateKey) error {
	conn, err := net.ListenPacket("udp", ":0")
	if err != nil {
		return err
	}
	return t.EnableQUICWithConn(key, conn)
}

// EnableQUICWithConn supports native and encapsulated peers on the supplied socket.
func (t *Transport) EnableQUICWithConn(key ed25519.PrivateKey, conn net.PacketConn) error {
	if conn == nil {
		return fmt.Errorf("QUIC has no packet connection")
	}
	native, framed := quicwire.Split(conn)
	gate, err := t.serveQUIC(key, native, false)
	if err != nil {
		_ = framed.Close()
		return err
	}
	t.quicGate = gate
	t.dialQUIC = gate.DialDefault
	t.envelopeGate, err = t.serveQUIC(key, framed, true)
	if err != nil {
		_ = gate.Close()
		t.quicDisabled.Store(true)
	}
	return err
}

// EnableQUICTunnel takes the encapsulated view returned by quicwire.Split.
// Only this path may carry QUIC when an ADNL tunnel is configured.
func (t *Transport) EnableQUICTunnel(key ed25519.PrivateKey, framed net.PacketConn) error {
	if framed == nil {
		return fmt.Errorf("QUIC tunnel has no packet connection")
	}
	gate, err := t.serveQUIC(key, framed, true)
	if err != nil {
		return err
	}
	t.envelopeGate = gate
	return nil
}

func (t *Transport) serveQUIC(key ed25519.PrivateKey, conn net.PacketConn, framed bool) (*quic.Gateway, error) {
	limits := quic.DefaultLimits()
	limits.MaxIncomingStreams = -1
	gate, err := quic.NewGatewayWithLimits(limits, key)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	gate.SetConnectionHandler(func(peer *quic.Peer) error { return t.initQUICPeer(peer, framed) })
	go func() {
		defer conn.Close()
		if err := gate.Serve(conn); err != nil && t.globalCtx.Err() == nil {
			t.quicDisabled.Store(true)
			_ = gate.Close()
			log.Warn().Err(err).Msg("QUIC stopped, continuing with RLDP2")
		}
	}()
	ctx, cancel := context.WithTimeout(t.globalCtx, 5*time.Second)
	defer cancel()
	if err := gate.WaitReady(ctx); err != nil {
		_ = gate.Close()
		_ = conn.Close()
		return nil, fmt.Errorf("start QUIC transport: %w", err)
	}
	return gate, nil
}

func (t *Transport) connectRLDP(key ed25519.PublicKey, addr string, active RLDP) (RLDP, error) {
	a, err := t.gate.RegisterClient(addr, key)
	if err != nil {
		return nil, fmt.Errorf("failed to register ADNL peer %s: %w", addr, err)
	}
	// RegisterClient updates the UDP destination of an existing peer in place.
	// Keep its RLDP transfers and handlers when only the exit has changed.
	if active != nil && active.GetADNL() == a {
		return active, nil
	}
	r := newRLDP(a)
	r.SetOnQuery(t.dispatchRLDPQuery(r))
	return r, nil
}

func (t *Transport) getOrConnectRLDP(key ed25519.PublicKey, addr string) (*rldpInfo, error) {
	return t.getOrConnectHTTP(key, addr, "")
}

func (t *Transport) getOrConnectHTTP(key ed25519.PublicKey, addr, quicAddr string, advertised ...string) (*rldpInfo, error) {
	peerID, err := tl.Hash(&keys.PublicKeyED25519{Key: key})
	if err != nil {
		return nil, err
	}
	id := string(peerID)
	t.mx.Lock()
	if t.rldpClients == nil {
		t.rldpClients = map[string]*rldpInfo{}
	}
	info := t.rldpClients[id]
	if info == nil {
		info = &rldpInfo{ID: append(ed25519.PublicKey(nil), key...)}
		t.rldpClients[id] = info
	}
	atomic.StoreInt64(&info.LastUsed, time.Now().Unix())
	t.mx.Unlock()

	info.mx.Lock()
	var retired *quicReference
	var replaced RLDP
	defer func() {
		info.mx.Unlock()
		if retired != nil {
			t.releaseQUIC(retired)
		}
		if replaced != nil {
			replaced.Close()
		}
	}()
	previousAddr := info.Addr
	// A changed ordering is not a move if the active exit is still advertised.
	moved := len(advertised) > 0 && !slices.Contains(advertised, previousAddr)
	if info.ActiveClient == nil || moved {
		dial := t.connectRLDPFn
		if dial == nil {
			dial = t.connectRLDP
		}
		client, err := dial(key, addr, info.ActiveClient)
		if err != nil {
			return nil, err
		}
		if client != info.ActiveClient {
			client.SetOnDisconnect(t.removeRLDP(info, client))
			replaced = info.ActiveClient
			info.ActiveClient = client
		}
		info.Addr = addr
	}
	hasQUICEndpoint := quicAddr != "" || len(advertised) > 0
	if (previousAddr != "" && previousAddr != info.Addr) || (hasQUICEndpoint && info.quicAddr != quicAddr) {
		info.stopQUICWorker()
		retired = info.quicUse
		info.quicUse = nil
		info.quicClient = nil
		info.capabilitiesReceived = false
		info.capabilities = 0
		info.retryQUICAt = time.Time{}
	}
	if hasQUICEndpoint {
		info.quicAddr = quicAddr
	}
	return info, nil
}

func (t *Transport) pooledPeer(id []byte) *rldpInfo {
	t.mx.RLock()
	info := t.rldpClients[string(id)]
	t.mx.RUnlock()
	return info
}

func (t *Transport) removeRLDP(info *rldpInfo, rl RLDP) func() {
	return func() {
		info.mx.Lock()
		if info.ActiveClient == rl {
			info.ActiveClient = nil
			info.addressUntil = time.Time{}
		}
		info.mx.Unlock()
	}
}

func (r *rldpInfo) destroyClient(rl RLDP, addr string) bool {
	r.mx.Lock()
	// A failure from the previous exit must not close the retargeted peer.
	if r.ActiveClient != rl || r.Addr != addr {
		r.mx.Unlock()
		return false
	}
	r.ActiveClient = nil
	r.addressUntil = time.Time{}
	r.mx.Unlock()
	rl.Close()
	return true
}

type preparedSite struct {
	addr   string
	rldp   *rldpInfo
	client RLDP
	bag    *bagInfo
}

func (t *Transport) prepareSite(site *siteInfo, request *http.Request) (preparedSite, error) {
	select {
	case <-t.globalCtx.Done():
		return preparedSite{}, t.globalCtx.Err()
	default:
	}

	host := request.URL.Host
	if host == "" {
		host = request.Host
	}

	var retired *bagInfo
	site.mx.Lock()
	inFlight := atomic.LoadInt64(&site.inFlight)
	shouldRefresh := atomic.LoadInt64(&site.LastSuccess)+90 < time.Now().Unix() && inFlight <= 1
	if bag, ok := site.Actor.(*bagInfo); ok && inFlight <= 1 {
		bag.mx.Lock()
		shouldRefresh = shouldRefresh || bag.invalid
		bag.mx.Unlock()
	}
	// Losing a live route can mean that the exit moved. Recheck on demand
	// without waiting for normal cache expiry or replaying the failed request.
	info, _ := site.Actor.(*rldpInfo)
	var recheck bool
	if info != nil && info.refreshAddress.Load() {
		info.mx.Lock()
		recheck = info.refreshAddress.Swap(false)
		if recheck {
			info.addressUntil = time.Time{}
		}
		info.mx.Unlock()
	}
	if site.Actor == nil || shouldRefresh || recheck {
		next, err := t.resolve(request.Context(), host)
		if err != nil {
			// A transient DHT failure need not displace a cached RLDP fallback.
			if !recheck || shouldRefresh || request.Context().Err() != nil {
				site.mx.Unlock()
				return preparedSite{}, err
			}
		} else {
			if bag, ok := next.(*bagInfo); ok {
				retired = swapRetainedBagLocked(site, bag)
			} else {
				retired = swapActorLocked(site, next)
			}
			now := time.Now().Unix()
			atomic.StoreInt64(&site.LastSuccess, now)
			atomic.StoreInt64(&site.LastUsed, now)
		}
	}

	var prepared preparedSite
	switch actor := site.Actor.(type) {
	case *bagInfo:
		actor.mx.Lock()
		actor.lastUsed = time.Now().Unix()
		actor.mx.Unlock()
		prepared.bag = actor
	case *rldpInfo:
		actor.mx.Lock()
		client := actor.ActiveClient
		addr := actor.Addr
		lastUsed := atomic.LoadInt64(&actor.LastUsed)
		actor.mx.Unlock()

		if client != nil && lastUsed+30 < time.Now().Unix() {
			if peer, ok := client.GetADNL().(adnl.Peer); ok {
				peer.Reinit()
			}
		}

		if client == nil {
			connected, err := t.getOrConnectRLDP(actor.ID, addr)
			if err != nil {
				swapActorLocked(site, nil)
				site.mx.Unlock()
				t.closeBag(retired)
				return preparedSite{}, err
			}
			if connected != actor {
				swapActorLocked(site, connected)
				actor = connected
			}
			actor.mx.Lock()
			client = actor.ActiveClient
			addr = actor.Addr
			actor.mx.Unlock()
		}

		if client == nil {
			swapActorLocked(site, nil)
			site.mx.Unlock()
			t.closeBag(retired)
			return preparedSite{}, fmt.Errorf("RLDP client is unavailable for %s", host)
		}
		now := time.Now().Unix()
		atomic.StoreInt64(&site.LastUsed, now)
		atomic.StoreInt64(&actor.LastUsed, now)
		prepared.addr = addr
		prepared.rldp = actor
		prepared.client = client
	default:
		site.mx.Unlock()
		t.closeBag(retired)
		return preparedSite{}, fmt.Errorf("site actor is unavailable for %s", host)
	}
	site.mx.Unlock()
	t.closeBag(retired)
	return prepared, nil
}
