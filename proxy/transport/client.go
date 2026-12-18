package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/rs/zerolog/log"
	"github.com/xssnick/tonutils-go/adnl"
	"github.com/xssnick/tonutils-go/adnl/address"
	"github.com/xssnick/tonutils-go/adnl/keys"
	"github.com/xssnick/tonutils-go/adnl/quic"
	"github.com/xssnick/tonutils-go/adnl/rldp"
	"github.com/xssnick/tonutils-go/liteclient"
	"github.com/xssnick/tonutils-go/tl"
	"github.com/xssnick/tonutils-go/ton/dns"
	"github.com/xssnick/tonutils-proxy/internal/quicwire"
	"github.com/xssnick/tonutils-storage/storage"
	"io"
	"net"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const _ChunkSize = 1 << 17
const _RLDPMaxAnswerSize = 2*_ChunkSize + 1024

const _DHTFindTimeout = 10 * time.Second
const _RoundTripMaxRetries = 2
const _RLDPContinuationDelay = 5 * time.Millisecond

// blockedResponseHeaders prevents malicious TON sites from injecting
// dangerous headers into the HTTP response sent to the user's browser.
var blockedResponseHeaders = map[string]bool{
	"X-Forwarded-For":             true, // proxy topology
	"X-Forwarded-Host":            true,
	"X-Forwarded-Proto":           true,
	"X-Real-Ip":                   true,
	"Forwarded":                   true,
	"Via":                         true,
	"Connection":                  true, // hop-by-hop
	"Keep-Alive":                  true,
	"Proxy-Authenticate":          true,
	"Proxy-Authorization":         true,
	"Transfer-Encoding":           true,
	"Upgrade":                     true,
	"Public-Key-Pins":             true, // security policy injection
	"Public-Key-Pins-Report-Only": true,
}

func isBlockedResponseHeader(name string) bool {
	return blockedResponseHeaders[http.CanonicalHeaderKey(name)]
}

type DHT interface {
	StoreAddress(ctx context.Context, addresses address.List, ttl time.Duration, ownerKey ed25519.PrivateKey) (int, []byte, error)
	FindAddresses(ctx context.Context, key []byte) (*address.List, ed25519.PublicKey, error)
	Close()
}

type Resolver interface {
	Resolve(ctx context.Context, domain string) (*dns.Domain, error)
}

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

type bagInfo struct {
	key        string
	torrent    *storage.Torrent
	downloader storage.TorrentDownloader
	stop       context.CancelFunc
	mx         sync.Mutex
	references int64
	lastUsed   int64
	invalid    bool
	closeOnce  sync.Once
}

func (b *bagInfo) close() {
	b.closeOnce.Do(func() {
		if b.stop != nil {
			b.stop()
		}
		if b.downloader != nil {
			b.downloader.Close()
		}
		if b.torrent != nil {
			b.torrent.Stop()
		}
	})
}

type downloaderResult struct {
	downloader storage.TorrentDownloader
	err        error
}

type bagLoad struct {
	done chan struct{}
}

func createPersistentDownloader(requestCtx, globalCtx context.Context, create func(context.Context) (storage.TorrentDownloader, error)) (storage.TorrentDownloader, context.CancelFunc, error) {
	downloaderCtx, stop := context.WithCancel(globalCtx)
	result := make(chan downloaderResult)
	abandoned := make(chan struct{})
	go func() {
		downloader, err := create(downloaderCtx)
		select {
		case result <- downloaderResult{downloader: downloader, err: err}:
		case <-abandoned:
			if downloader != nil {
				downloader.Close()
			}
		}
	}()

	select {
	case res := <-result:
		if res.err != nil {
			stop()
			return nil, nil, res.err
		}
		if res.downloader == nil {
			stop()
			return nil, nil, errors.New("storage downloader is nil")
		}
		return res.downloader, stop, nil
	case <-requestCtx.Done():
		close(abandoned)
		stop()
		return nil, nil, requestCtx.Err()
	case <-globalCtx.Done():
		close(abandoned)
		stop()
		return nil, nil, globalCtx.Err()
	}
}

var newRLDP = func(a ADNL) RLDP {
	return rldp.NewClientV2(a)
}

type siteInfo struct {
	Actor any

	LastUsed     int64
	LastSuccess  int64
	inFlight     int64
	QUICLastUsed int64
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

func swapRetainedBagLocked(site *siteInfo, next *bagInfo) *bagInfo {
	if site.Actor == next {
		return releaseActor(next)
	}
	previous := site.Actor
	site.Actor = next
	return releaseActor(previous)
}

func (t *Transport) closeBag(bag *bagInfo) {
	if bag == nil {
		return
	}
	bag.close()
	if t.store != nil && bag.torrent != nil {
		t.store.RemoveTorrent(bag.torrent)
	}
}

func (t *Transport) invalidateBag(bag *bagInfo) {
	if bag == nil {
		return
	}

	t.mx.Lock()
	bag.mx.Lock()
	if t.storageBags[bag.key] == bag {
		delete(t.storageBags, bag.key)
	}
	bag.invalid = true
	closeBag := bag.references == 0
	bag.mx.Unlock()
	t.mx.Unlock()

	if closeBag {
		t.closeBag(bag)
	}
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

func (t *Transport) cleanIdleStorageBags(now int64) {
	var expired []*bagInfo

	t.mx.Lock()
	for key, bag := range t.storageBags {
		bag.mx.Lock()
		if !bag.invalid && bag.references == 0 && bag.lastUsed+300 < now {
			bag.invalid = true
			delete(t.storageBags, key)
			expired = append(expired, bag)
		}
		bag.mx.Unlock()
	}
	t.mx.Unlock()

	for _, bag := range expired {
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

func orderedRLDPAddresses(addresses []string, lastUsed string) []string {
	ordered := append([]string(nil), addresses...)
	for i, candidate := range ordered {
		if candidate != lastUsed || len(ordered) < 2 {
			continue
		}
		next := i + 1
		if next == len(ordered) {
			next = 0
		}
		return append(append([]string(nil), ordered[next:]...), ordered[:next]...)
	}
	return ordered
}

func rldpAddresses(records []address.Address) []string {
	addresses := make([]string, 0, len(records))
	seen := make(map[string]struct{}, len(records))
	for _, record := range records {
		port := address.PortValue(record)
		if address.IsZero(record) || port <= 0 || port > 65535 {
			continue
		}
		candidate, err := address.DialString(record)
		if err != nil {
			continue
		}
		if _, ok := seen[candidate]; ok {
			continue
		}
		seen[candidate] = struct{}{}
		addresses = append(addresses, candidate)
	}
	return addresses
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

func (t *Transport) createStorageBag(ctx context.Context, id []byte, host string) (*bagInfo, error) {
	torrent := storage.NewTorrent("", t.store, t.storageConnector)
	torrent.BagID = id

	if err := t.store.SetTorrent(torrent); err != nil {
		return nil, fmt.Errorf("failed to register storage bag %s, err: %w", host, err)
	}
	if err := torrent.Start(true, false, false); err != nil {
		t.store.RemoveTorrent(torrent)
		return nil, fmt.Errorf("failed to start bag %s, err: %w", host, err)
	}

	downloader, stop, err := createPersistentDownloader(ctx, t.globalCtx, func(downloaderCtx context.Context) (storage.TorrentDownloader, error) {
		return t.storageConnector.CreateDownloader(downloaderCtx, torrent)
	})
	if err != nil {
		torrent.Stop()
		t.store.RemoveTorrent(torrent)
		return nil, fmt.Errorf("failed to create downloader for storage bag of %s, err: %w", host, err)
	}

	return &bagInfo{
		torrent:    torrent,
		downloader: downloader,
		stop:       stop,
	}, nil
}

func (t *Transport) getOrCreateStorageBag(ctx context.Context, id []byte, host string) (*bagInfo, error) {
	key := hex.EncodeToString(id)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		select {
		case <-t.globalCtx.Done():
			return nil, t.globalCtx.Err()
		default:
		}

		t.mx.Lock()
		if t.storageBags == nil {
			t.storageBags = map[string]*bagInfo{}
		}
		if t.storageLoads == nil {
			t.storageLoads = map[string]*bagLoad{}
		}
		if bag := t.storageBags[key]; bag != nil {
			bag.mx.Lock()
			if !bag.invalid {
				bag.references++
				bag.lastUsed = time.Now().Unix()
				bag.mx.Unlock()
				t.mx.Unlock()
				return bag, nil
			}
			bag.mx.Unlock()
		}
		if load := t.storageLoads[key]; load != nil {
			done := load.done
			t.mx.Unlock()
			select {
			case <-done:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-t.globalCtx.Done():
				return nil, t.globalCtx.Err()
			}
		}

		load := &bagLoad{done: make(chan struct{})}
		t.storageLoads[key] = load
		t.mx.Unlock()

		create := t.createBagFn
		if create == nil {
			create = t.createStorageBag
		}
		bag, err := create(ctx, id, host)
		if err == nil && bag == nil {
			err = errors.New("storage bag is nil")
		}
		if bag != nil {
			bag.key = key
			bag.lastUsed = time.Now().Unix()
		}

		t.mx.Lock()
		if t.storageLoads[key] == load {
			delete(t.storageLoads, key)
			if err == nil {
				t.storageBags[key] = bag
			}
			close(load.done)
		}
		t.mx.Unlock()
		if err != nil {
			return nil, err
		}
	}
}

func (t *Transport) dispatchQUICQuery(r RLDP) func(context.Context, []byte, *rldp.Query) error {
	handle := t.dispatchRLDPQuery(r)
	return func(ctx context.Context, transferID []byte, query *rldp.Query) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if req, ok := query.Data.(GetNextPayloadPart); ok {
			t.mx.RLock()
			stream := t.activeRequests[hex.EncodeToString(req.ID)]
			t.mx.RUnlock()
			if stream != nil && !stream.Tunnel {
				// A canceled body pull must release its stream slot even if the
				// upload reader is waiting for more data. Only this upload ends.
				stop := context.AfterFunc(ctx, func() { _ = stream.Data.Close() })
				defer stop()
			}
		}
		return handle(transferID, query)
	}
}

func (t *Transport) dispatchRLDPQuery(r RLDP) func([]byte, *rldp.Query) error {
	handle := t.getRLDPQueryHandler(r)
	return func(transferID []byte, query *rldp.Query) error {
		req, ok := query.Data.(GetNextPayloadPart)
		if !ok {
			return handle(transferID, query)
		}
		t.mx.RLock()
		stream := t.activeRequests[hex.EncodeToString(req.ID)]
		t.mx.RUnlock()
		if stream == nil || stream.queries == nil {
			return handle(transferID, query)
		}
		owned := *query
		owned.ID = append([]byte(nil), query.ID...)
		req.ID = append([]byte(nil), req.ID...)
		owned.Data = req
		pending := &tunnelQuery{transferID: append([]byte(nil), transferID...), query: owned}
		if adapter, ok := r.(interface{ failQuery([]byte, error) }); ok {
			pending.fail = func(err error) { adapter.failQuery(owned.ID, err) }
		}
		return stream.queries.enqueue(pending)
	}
}

func (t *Transport) getRLDPQueryHandler(r RLDP) func(transferId []byte, query *rldp.Query) error {
	return func(transferId []byte, query *rldp.Query) error {
		switch req := query.Data.(type) {
		case GetNextPayloadPart:
			reqID := hex.EncodeToString(req.ID)

			t.mx.Lock()
			stream := t.activeRequests[reqID]
			if stream == nil {
				t.mx.Unlock()
				return fmt.Errorf("unknown request id %s", reqID)
			}
			t.mx.Unlock()

			part, err := handleGetPart(req, stream)
			if err != nil {
				if stream.onFinish != nil {
					stream.onFinish(err)
				}
				return fmt.Errorf("handle part err: %w", err)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			err = r.SendAnswer(ctx, query.MaxAnswerSize, query.Timeout, query.ID, transferId, part)
			cancel()
			if err != nil {
				if stream.onFinish != nil {
					stream.onFinish(err)
				}
				return fmt.Errorf("failed to send answer: %w", err)
			}

			if part.IsLast {
				t.mx.Lock()
				delete(t.activeRequests, reqID)
				t.mx.Unlock()
				_ = stream.Data.Close()
				if stream.onFinish != nil {
					stream.onFinish(nil)
				}
			}

			return nil
		}
		return fmt.Errorf("unexpected query type %s", reflect.TypeOf(query.Data))
	}
}

const _MaxAllowedChunkSize = _ChunkSize * 100 // 16MB hard cap for incoming RLDP requests

func handleGetPart(req GetNextPayloadPart, stream *payloadStream) (*PayloadPart, error) {
	stream.mx.Lock()
	defer stream.mx.Unlock()

	if req.Seqno < 0 || req.MaxChunkSize <= 0 || req.MaxChunkSize > _MaxAllowedChunkSize {
		return nil, fmt.Errorf("invalid MaxChunkSize %d for stream %s", req.MaxChunkSize, hex.EncodeToString(req.ID))
	}

	offset := int64(req.Seqno) * int64(req.MaxChunkSize)
	if (!stream.Tunnel && offset != int64(stream.nextOffset)) || (stream.Tunnel && req.Seqno != stream.nextSeqno) {
		return nil, fmt.Errorf("failed to get part for stream %s, incorrect offset %d, should be %d", hex.EncodeToString(req.ID), offset, stream.nextOffset)
	}

	var last bool
	data := make([]byte, req.MaxChunkSize)
	n, err := stream.Data.Read(data)
	if err != nil {
		if err != io.EOF {
			return nil, fmt.Errorf("failed to read chunk %d, err: %w", req.Seqno, err)
		}
		last = true
	}
	stream.nextOffset += n
	stream.nextSeqno++

	return &PayloadPart{
		Data:    data[:n],
		Trailer: nil, // TODO: trailer
		IsLast:  last,
	}, nil
}

type preparedSite struct {
	addr   string
	rldp   *rldpInfo
	client RLDP
	bag    *bagInfo
}

type siteResponseBody struct {
	io.ReadCloser
	release func()
}

func (b *siteResponseBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if errors.Is(err, io.EOF) {
		b.release()
	}
	return n, err
}

func (b *siteResponseBody) Close() error {
	err := b.ReadCloser.Close()
	b.release()
	return err
}

func holdSiteUntilResponseClose(response *http.Response, release func()) *http.Response {
	if response.Body == nil {
		release()
		return response
	}
	response.Body = &siteResponseBody{ReadCloser: response.Body, release: release}
	return response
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

func canRetryRequest(request *http.Request) bool {
	if request.Body != nil && request.Body != http.NoBody {
		return false
	}
	return request.Method == http.MethodGet || request.Method == http.MethodHead
}

func (t *Transport) RoundTrip(request *http.Request) (_ *http.Response, err error) {
	if err := request.Context().Err(); err != nil {
		return nil, err
	}

	// For multi-chain domains, the proxy sets URL.Host to the resolved .adnl
	// address while keeping Host as the original domain (e.g. "tonnet.eth").
	// Use URL.Host for routing/resolution when it differs from Host.
	host := request.URL.Host
	if host == "" {
		host = request.Host
	}

	site := t.acquireSite(host)
	releaseSite := sync.OnceFunc(func() { t.releaseSite(site) })
	defer func() {
		if err != nil {
			releaseSite()
		}
	}()

	maxAttempts := 1
	if canRetryRequest(request) {
		maxAttempts += _RoundTripMaxRetries
	}

	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			log.Info().Int("attempt", attempt+1).Str("host", host).Err(err).Msg("retrying connection")
		}

		tm := time.Now()
		prepared, prepareErr := t.prepareSite(site, request)
		err = prepareErr
		log.Info().Str("host", host).Dur("took", time.Since(tm)).Msg("prepare took")

		if err != nil {
			if requestErr := request.Context().Err(); requestErr != nil {
				return nil, requestErr
			}
			continue
		}

		if prepared.client != nil {
			selected, flight := t.selectHTTPClient(site, prepared.rldp, prepared.client, requestHasBody(request))
			var resp *http.Response
			resp, err = t.doRldpHttp(selected, host, request)
			if flight != nil {
				if err != nil {
					flight.release()
				} else {
					resp.Body = &quicResponseBody{ReadCloser: resp.Body, flight: flight}
				}
			}
			if err != nil && flight != nil {
				return nil, err
			}
			if err != nil {
				if requestErr := request.Context().Err(); requestErr != nil {
					if requestErr == context.DeadlineExceeded {
						prepared.rldp.refreshAddress.Store(true)
					}
					return nil, requestErr
				}
				if prepared.rldp.destroyClient(prepared.client, prepared.addr) {
					t.clearActor(site, prepared.rldp)
				}
				continue
			}
			atomic.StoreInt64(&site.LastSuccess, time.Now().Unix())
			return holdSiteUntilResponseClose(resp, releaseSite), nil
		}

		if prepared.bag == nil {
			err = fmt.Errorf("site actor is unavailable for %s", host)
			continue
		}
		var resp *http.Response
		resp, err = t.doTorrent(prepared.bag, request, site)
		if err != nil {
			if requestErr := request.Context().Err(); requestErr != nil {
				return nil, requestErr
			}
			t.clearActor(site, prepared.bag)
			continue
		}
		atomic.StoreInt64(&site.LastSuccess, time.Now().Unix())
		return holdSiteUntilResponseClose(resp, releaseSite), nil
	}

	if err == nil {
		err = fmt.Errorf("no response from site")
	}
	return nil, fmt.Errorf("failed to connect to site after %d attempts: %w", maxAttempts, err)
}

func (t *Transport) doTorrent(bag *bagInfo, request *http.Request, si *siteInfo) (*http.Response, error) {
	fileName := strings.TrimPrefix(request.URL.Path, "/")

	if fileName == "" {
		fileName = "index.html"
	}

	if request.Body != nil && request.Body != http.NoBody {
		defer request.Body.Close()
		if _, err := io.Copy(io.Discard, request.Body); err != nil {
			return nil, fmt.Errorf("failed to read request body: %w", err)
		}
	}

	fileInfo, err := bag.torrent.GetFileOffsets(fileName)
	if err != nil {
		return &http.Response{
			Status:        "Not Found",
			StatusCode:    404,
			Proto:         "HTTP/1.1",
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        map[string][]string{},
			ContentLength: 0,
			Trailer:       map[string][]string{},
			Request:       request,
		}, nil
	}

	var typ string
	if strings.Contains(fileName, ".") {
		ext := strings.Split(fileName, ".")
		typ = typeByExtension(ext[len(ext)-1])
	}
	if typ == "" {
		typ = "application/octet-stream"
	}

	var hasRange bool
	var from, to uint64
	if request.Method != http.MethodHead {
		hasRange, from, to, err = t.parseRange(request, fileInfo.Size)
	}
	if err != nil {
		log.Error().Err(err).Msg("invalid range")

		return &http.Response{
			Status:        "Invalid range",
			StatusCode:    416,
			Proto:         "HTTP/1.1",
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        http.Header{"Content-Range": []string{fmt.Sprintf("bytes */%d", fileInfo.Size)}},
			ContentLength: 0,
			Trailer:       map[string][]string{},
			Request:       request,
		}, nil
	}

	httpResp := &http.Response{
		Status:        "OK",
		StatusCode:    http.StatusOK,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        map[string][]string{},
		ContentLength: int64(fileInfo.Size),
		Body:          http.NoBody,
		Trailer:       map[string][]string{},
		Request:       request,
	}

	if hasRange {
		httpResp.StatusCode = http.StatusPartialContent
		httpResp.Status = http.StatusText(http.StatusPartialContent)
		httpResp.ContentLength = int64((to + 1) - from)

		httpResp.Header.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", from, to, fileInfo.Size))
		httpResp.Header.Set("Content-Length", fmt.Sprint((to+1)-from))
	} else {
		httpResp.Header.Set("Content-Length", fmt.Sprint(fileInfo.Size))
		httpResp.Header.Set("Accept-Ranges", "bytes")
	}
	httpResp.Header.Set("Content-Type", typ)

	if request.Method == http.MethodHead {
		return httpResp, nil
	}

	pieces := make([]byte, bag.torrent.Info.PiecesNum())
	piecesMap := make(map[uint32]bool, fileInfo.ToPiece-fileInfo.FromPiece+1)

	var offFrom, offTo uint64 = 0, 0
	for piece := fileInfo.FromPiece; fileInfo.Size > 0 && piece <= fileInfo.ToPiece; piece++ {
		sz := bag.torrent.Info.PieceSize
		if piece == fileInfo.ToPiece {
			sz = fileInfo.ToPieceOffset
		}
		if piece == fileInfo.FromPiece {
			sz -= fileInfo.FromPieceOffset
		}

		offTo += uint64(sz)
		if offTo >= from && offFrom <= to {
			pieces[piece] = 1
			piecesMap[piece] = true
		}
		offFrom = offTo
	}

	if len(piecesMap) > 0 {
		fetch := storage.NewPreFetcher(request.Context(), bag.torrent, func(event storage.Event) {}, 64, pieces)
		stream := newDataStreamer()
		httpResp.Body = stream

		go func() {
			defer fetch.Stop()

			err := t.proxyOrdered(request.Context(), fileInfo, piecesMap, fetch, stream, si, bag.torrent.Info.PieceSize, from, to)
			if err != nil {
				_ = stream.Close()
				if !errors.Is(err, context.Canceled) {
					log.Error().Err(err).Msg("download ordered err")
				}
				return
			}
			stream.Finish()
		}()
	}

	return httpResp, nil
}

type requestPayload struct {
	body      io.ReadCloser
	stream    *dataStreamer
	done      chan struct{}
	closeBody sync.Once
}

func newRequestPayload(body io.ReadCloser) *requestPayload {
	payload := &requestPayload{
		body:   body,
		stream: newDataStreamer(),
		done:   make(chan struct{}),
	}
	go payload.pump()
	return payload
}

func (p *requestPayload) pump() {
	defer close(p.done)
	defer p.closeRequestBody()
	if _, err := io.Copy(p.stream, p.body); err != nil {
		_ = p.stream.Close()
		return
	}
	p.stream.Finish()
}

func (p *requestPayload) closeRequestBody() {
	p.closeBody.Do(func() {
		_ = p.body.Close()
	})
}

func (p *requestPayload) close() {
	_ = p.stream.Close()
	p.closeRequestBody()
}

func requestHasBody(request *http.Request) bool {
	return request.Body != nil && request.Body != http.NoBody
}

func buildRLDPRequest(qid []byte, host string, request *http.Request) Request {
	rldpHost := request.Host
	if rldpHost == "" {
		rldpHost = host
	}

	req := Request{
		ID:      qid,
		Method:  request.Method,
		URL:     request.URL.String(),
		Version: "HTTP/1.1",
		Headers: []Header{{Name: "Host", Value: rldpHost}},
	}

	if requestHasBody(request) {
		if request.ContentLength > 0 {
			req.Headers = append(req.Headers, Header{Name: "Content-Length", Value: strconv.FormatInt(request.ContentLength, 10)})
		} else {
			req.Headers = append(req.Headers, Header{Name: "Transfer-Encoding", Value: "chunked"})
		}
	}

	for name, values := range request.Header {
		switch http.CanonicalHeaderKey(name) {
		case "Host", "Content-Length", "Transfer-Encoding":
			continue
		}
		for _, value := range values {
			req.Headers = append(req.Headers, Header{Name: name, Value: value})
		}
	}
	return req
}

type payloadResponseBody struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *payloadResponseBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		b.cancel()
	}
	return n, err
}

func (b *payloadResponseBody) Close() error {
	b.cancel()
	return b.ReadCloser.Close()
}

func (t *Transport) doRldpHttp(client RLDP, host string, request *http.Request) (*http.Response, error) {
	qid := make([]byte, 32)
	_, err := rand.Read(qid)
	if err != nil {
		return nil, err
	}

	req := buildRLDPRequest(qid, host, request)

	var wireRequest tl.Serializable = req
	queryCtx := request.Context()
	var uploadDone <-chan error
	var stopUpload context.CancelFunc
	defer func() {
		if stopUpload != nil {
			stopUpload()
		}
	}()
	if flight, ok := client.(*quicRequest); ok && requestHasBody(request) {
		closeBody := sync.OnceFunc(func() { _ = request.Body.Close() })
		select {
		case flight.client.uploads <- struct{}{}:
		case <-queryCtx.Done():
			closeBody()
			return nil, queryCtx.Err()
		}
		// Keep the permit until both the initial request and its upload finish.
		var pending atomic.Int32
		pending.Store(2)
		releaseUpload := func() {
			if pending.Add(-1) == 0 {
				<-flight.client.uploads
			}
		}
		defer releaseUpload()
		wireRequest = PushRequest{Request: req}
		ctx, cancel := context.WithCancel(queryCtx)
		queryCtx = ctx
		stopClose := context.AfterFunc(ctx, closeBody)
		stopUpload = sync.OnceFunc(func() {
			cancel()
			stopClose()
			closeBody()
		})
		done := make(chan error, 1)
		uploadDone = done
		flight.retain()
		go func() {
			defer releaseUpload()
			defer flight.release()
			defer closeBody()
			err := flight.pushUpload(ctx, qid, request.Body, true)
			done <- err
			if err != nil {
				cancel()
			}
		}()
	} else if requestHasBody(request) {
		payload := newRequestPayload(request.Body)
		stream := &payloadStream{Data: payload.stream, ValidTill: time.Now().Add(15 * time.Second)}
		requestID := hex.EncodeToString(qid)
		t.mx.Lock()
		t.activeRequests[requestID] = stream
		t.mx.Unlock()
		defer func() {
			t.mx.Lock()
			if t.activeRequests[requestID] == stream {
				delete(t.activeRequests, requestID)
			}
			t.mx.Unlock()
			payload.close()
		}()
	}

	var res Response
	err = client.DoQuery(queryCtx, _RLDPMaxAnswerSize, wireRequest, &res)
	if err != nil {
		if requestErr := request.Context().Err(); requestErr != nil {
			return nil, requestErr
		}
		select {
		case uploadErr := <-uploadDone:
			if uploadErr != nil {
				return nil, fmt.Errorf("failed to push HTTP upload: %w", uploadErr)
			}
		default:
		}
		return nil, fmt.Errorf("failed to query HTTP peer: %w", err)
	}

	httpResp := &http.Response{
		Status:        res.Reason,
		StatusCode:    int(res.StatusCode),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        map[string][]string{},
		ContentLength: -1,
		Trailer:       map[string][]string{},
		Request:       request,
	}

	for _, header := range res.Headers {
		if isBlockedResponseHeader(header.Name) {
			continue
		}
		httpResp.Header.Add(header.Name, header.Value)
	}

	if contentLength := httpResp.Header.Get("Content-Length"); contentLength != "" {
		httpResp.ContentLength, err = strconv.ParseInt(contentLength, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("failed to parse content length: %w", err)
		}
	}

	withPayload := request.Method != http.MethodHead && !res.NoPayload && (httpResp.StatusCode < 300 || httpResp.StatusCode >= 400)

	dr := newDataStreamer()
	httpResp.Body = dr

	if withPayload {
		ctx, cancel := context.WithCancel(request.Context())
		httpResp.Body = &payloadResponseBody{ReadCloser: dr, cancel: cancel}
		dr.returnPartial = true

		var flight *quicRequest
		if q, ok := client.(*quicRequest); ok {
			flight = q
			flight.retain()
		}
		go func() {
			defer cancel()
			if flight != nil {
				defer flight.release()
			}
			if err := fetchRLDPPayload(ctx, client, qid, httpResp, dr, _RLDPContinuationDelay); err != nil {
				_ = dr.Close()
				log.Warn().Err(err).Str("host", host).Msg("RLDP payload stream failed")
			}
		}()
	} else {
		dr.Finish()
	}

	if stopUpload != nil {
		// Returning response headers must leave the request body open.
		httpResp.Body = &payloadResponseBody{ReadCloser: httpResp.Body, cancel: stopUpload}
		stopUpload = nil
	}
	return httpResp, nil
}

func fetchRLDPPayload(ctx context.Context, client RLDP, qid []byte, httpResp *http.Response, dr *dataStreamer, continuationDelay time.Duration) error {
	chunkSize := int32(_ChunkSize * 100)
	maxAnswerSize := uint64(_RLDPMaxAnswerSize * 1000)
	flight, quic := client.(*quicRequest)
	adaptive := quic && flight.resumePeer != nil
	if quic {
		chunkSize = _ChunkSize
		maxAnswerSize = _RLDPMaxAnswerSize
		continuationDelay = 0
	}
	for seqno := int32(0); ; seqno++ {
		if seqno > 0 && continuationDelay > 0 {
			timer := time.NewTimer(continuationDelay)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			}
		}

		var part PayloadPart
		query := GetNextPayloadPart{ID: qid, Seqno: seqno, MaxChunkSize: chunkSize}
		var err error
		if flight, ok := client.(*quicRequest); ok && flight.resumePeer != nil && httpResp.Request.Method != http.MethodConnect {
			part, client, err = flight.readResponsePart(ctx, query, maxAnswerSize)
		} else {
			err = client.DoQuery(ctx, maxAnswerSize, query, &part)
		}
		if err != nil {
			return fmt.Errorf("failed to fetch payload continuation %d: %w", seqno, err)
		}

		for _, tr := range part.Trailer {
			httpResp.Trailer[tr.Name] = []string{tr.Value}
		}

		if _, err := dr.Write(part.Data); err != nil {
			return err
		}
		if part.IsLast {
			dr.Finish()
			return nil
		}
		// Legacy peers may derive offsets from seqno * size. Only resumable
		// streams support varying the next size and replaying the same part.
		if adaptive {
			chunkSize = nextQUICChunk(chunkSize, len(part.Data))
			maxAnswerSize = quicPartLimit(chunkSize)
		}
	}
}

func (t *Transport) resolveDomain(ctx context.Context, host string) (*dns.Domain, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		domain *dns.Domain
		err    error
	}
	results := make(chan result, 3)
	node := t.pool.StickyContext(ctx)
	workers := 0
	for i := 0; i < cap(results); i++ {
		if i > 0 {
			next, err := t.pool.StickyContextNextNodeBalanced(node)
			if err != nil {
				break
			}
			node = next
		}
		workers++
		go func(sticky context.Context) {
			var res result
			for attempt := 0; attempt < 5; attempt++ {
				timeout := time.Duration(min(i+attempt+1, 3)) * 2 * time.Second
				attemptCtx, stop := context.WithTimeout(sticky, timeout)
				res.domain, res.err = t.resolver.Resolve(attemptCtx, host)
				stop()
				if res.err == nil || errors.Is(res.err, dns.ErrNoSuchRecord) || ctx.Err() != nil {
					break
				}
			}
			results <- res
		}(node)
	}
	var lastErr error
	for range workers {
		select {
		case res := <-results:
			if res.err == nil || errors.Is(res.err, dns.ErrNoSuchRecord) {
				return res.domain, res.err
			}
			lastErr = res.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return nil, lastErr
}

func (t *Transport) resolve(ctx context.Context, host string) (_ any, err error) {
	var id []byte
	var inStorage bool
	if strings.HasSuffix(host, ".adnl") {
		id, err = ParseADNLAddress(host[:len(host)-5])
		if err != nil {
			return nil, fmt.Errorf("failed to parse adnl address %s, err: %w", host, err)
		}
	} else if strings.HasSuffix(host, ".bag") {
		id, err = hex.DecodeString(host[:len(host)-4])
		if err != nil {
			return nil, fmt.Errorf("failed to parse bag id %s, err: %w", host, err)
		}
		inStorage = true
	} else {
		tm := time.Now()
		domain, err := t.resolveDomain(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("domain %s resolve err: %w", host, err)
		}
		log.Info().Str("domain", host).Dur("duration", time.Since(tm)).Msg("resolve domain took")

		id, inStorage = domain.GetSiteRecord()
	}

	if inStorage {
		log.Info().Str("bag_id", hex.EncodeToString(id)).Str("host", host).Msg("searching for bag id")
		bag, err := t.getOrCreateStorageBag(ctx, id, host)
		if err != nil {
			return nil, err
		}
		log.Info().Str("bag_id", hex.EncodeToString(id)).Str("host", host).Msg("bag found")
		return bag, nil
	}

	// DNS still runs for each domain. Only reuse a live peer with the same
	// ADNL identity, never a negative result or a stale route.
	var lastAddr string
	if peer := t.pooledPeer(id); peer != nil {
		peer.mx.Lock()
		lastAddr = peer.Addr
		reuse := peer.ActiveClient != nil && !peer.refreshAddress.Load() && time.Now().Before(peer.addressUntil)
		if reuse {
			atomic.StoreInt64(&peer.LastUsed, time.Now().Unix())
		}
		peer.mx.Unlock()
		if reuse {
			log.Debug().Str("host", host).Msg("DHT cache hit")
			return peer, nil
		}
	}
	log.Info().Str("host", host).Str("node", hex.EncodeToString(id)).Msg("resolving ton site address")

	dhtCtx, dhtCancel := context.WithTimeout(ctx, _DHTFindTimeout)
	defer dhtCancel()

	started := time.Now()
	addresses, pubKey, err := t.dht.FindAddresses(dhtCtx, id)
	log.Debug().Str("host", host).Dur("duration", time.Since(started)).Msg("DHT lookup")
	if err != nil {
		return nil, fmt.Errorf("failed to find address of %s (%s) in DHT, err: %w", host, hex.EncodeToString(id), err)
	}

	if addresses == nil || len(addresses.Addresses) == 0 {
		return nil, fmt.Errorf("failed to find address of %s (%s) in DHT, no addresses in record", host, hex.EncodeToString(id))
	}

	log.Info().Str("host", host).Str("node", hex.EncodeToString(id)).Msg("server address resolved")

	candidates := orderedRLDPAddresses(rldpAddresses(addresses.Addresses), lastAddr)
	if len(candidates) == 0 {
		return nil, fmt.Errorf("failed to connect to host %s, DHT record has no valid addresses", host)
	}

	var quicAddr string
	if t.quicGate != nil || t.envelopeGate != nil {
		var endpoints []address.Address
		for _, raw := range addresses.Addresses {
			switch v := raw.(type) {
			case *address.UDP:
				if v != nil {
					endpoints = append(endpoints, *v)
				}
			case *address.UDP6:
				if v != nil {
					endpoints = append(endpoints, *v)
				}
			case *address.QUIC:
				if v != nil {
					endpoints = append(endpoints, *v)
				}
			default:
				endpoints = append(endpoints, raw)
			}
		}
		if endpoint, err := quic.PeerEndpoint(endpoints); err == nil {
			quicAddr = endpoint.String()
		}
	}
	var info *rldpInfo
	var addr string
	var triedAddresses []string
	for _, candidateAddr := range candidates {
		log.Info().Str("host", host).Str("node", hex.EncodeToString(id)).Str("address", candidateAddr).Msg("registering TON site peer")
		candidate, connectErr := t.getOrConnectHTTP(pubKey, candidateAddr, quicAddr, candidates...)
		if connectErr != nil {
			log.Error().Err(connectErr).Msg("RLDP connection failed")
			log.Debug().Str("host", host).Str("node", hex.EncodeToString(id)).Str("address", candidateAddr).Msg("RLDP connection failed details")
			triedAddresses = append(triedAddresses, candidateAddr)
			err = connectErr
			continue
		}
		info = candidate
		info.mx.Lock()
		addr = info.Addr
		if slices.Contains(candidates, addr) && info.ActiveClient != nil {
			info.addressUntil = started.Add(time.Minute)
			if expires := time.Unix(int64(addresses.ExpireAt), 0); addresses.ExpireAt > 0 && expires.Before(info.addressUntil) {
				info.addressUntil = expires
			}
		}
		info.mx.Unlock()
		break
	}
	if info == nil {
		return nil, fmt.Errorf("failed to connect to rldp servers %s of host %s, err: %w", triedAddresses, host, err)
	}

	log.Info().Str("host", host).Str("node", hex.EncodeToString(id)).Str("address", addr).Msg("RLDP peer registered")
	return info, nil
}

func (t *Transport) proxyOrdered(ctx context.Context, file *storage.FileInfo,
	piecesMap map[uint32]bool, fetch *storage.PreFetcher, stream *dataStreamer, si *siteInfo,
	pieceSz uint32, from, to uint64) error {
	var err error
	var currentPieceId uint32
	var currentPiece []byte

	notEmptyFile := file.FromPiece != file.ToPiece || file.FromPieceOffset != file.ToPieceOffset
	if notEmptyFile {
		var toOff uint64
		var wasFirst bool
		for piece := file.FromPiece; piece <= file.ToPiece; piece++ {
			sz := pieceSz
			if piece == file.ToPiece {
				sz = file.ToPieceOffset
			}
			if piece == file.FromPiece {
				sz -= file.FromPieceOffset
			}
			toOff += uint64(sz)

			if !piecesMap[piece] {
				continue
			}

			if piece != currentPieceId || currentPiece == nil {
				if currentPiece != nil {
					fetch.Free(currentPieceId)
				}

				atomic.StoreInt64(&si.LastUsed, time.Now().Unix())

				currentPiece, _, err = fetch.WaitGet(ctx, piece)
				if err != nil {
					return fmt.Errorf("failed to download piece %d: %w", piece, err)
				}

				currentPieceId = piece
			}
			part := currentPiece
			if piece == file.ToPiece {
				part = part[:file.ToPieceOffset]
			}
			if piece == file.FromPiece {
				part = part[file.FromPieceOffset:]
			}

			toOffIdx := toOff - 1
			if toOffIdx > to {
				diff := toOffIdx - to
				part = part[:len(part)-int(diff)]
			}

			fromOff := toOff - uint64(sz)
			if !wasFirst && from > fromOff {
				part = part[from-fromOff:]
			}
			wasFirst = true

			_, err = stream.Write(part)
			if err != nil {
				return fmt.Errorf("failed to write piece %d: %w", piece, err)
			}
		}
	}
	if err != nil {
		return err
	}

	if currentPiece != nil {
		fetch.Free(currentPieceId)
	}
	return nil
}

func (t *Transport) parseRange(request *http.Request, size uint64) (hasRange bool, from uint64, to uint64, err error) {
	// Ignore Range on empty files: there is no byte offset or stream to return.
	if size == 0 {
		return false, 0, 0, nil
	}
	max := size - 1
	rng := request.Header.Get("Range")
	if len(rng) > 6 && strings.HasPrefix(rng, "bytes=") {
		ranges := strings.SplitN(rng[6:], ",", 2)
		if len(ranges) > 1 {
			return false, 0, 0, fmt.Errorf("multiple ranges not supported")
		}

		rngArr := strings.SplitN(ranges[0], "-", 2)
		if len(rngArr) != 2 {
			return false, 0, 0, fmt.Errorf("invalid range format")
		}

		if rngArr[0] == "" {
			length, parseErr := strconv.ParseUint(rngArr[1], 10, 64)
			if parseErr != nil || length == 0 {
				return false, 0, 0, fmt.Errorf("invalid suffix range")
			}
			if length > size {
				length = size
			}
			return true, size - length, max, nil
		}

		if rngArr[0] != "" {
			from, err = strconv.ParseUint(rngArr[0], 10, 64)
			if err != nil {
				return false, 0, 0, err
			}
			if from > max {
				return false, 0, 0, fmt.Errorf("invalid from range, over max")
			}
		}

		if rngArr[1] != "" {
			to, err = strconv.ParseUint(rngArr[1], 10, 64)
			if err != nil {
				return false, 0, 0, err
			}

			if to > max {
				to = max
			}
		} else {
			to = max
		}

		if from > to {
			return false, 0, 0, fmt.Errorf("invalid range, from > to (%d > %d)", from, to)
		}
		return true, from, to, nil
	}
	return false, 0, max, nil
}
