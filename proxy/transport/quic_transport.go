package transport

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"github.com/rs/zerolog/log"
	"github.com/xssnick/tonutils-go/adnl"
	"github.com/xssnick/tonutils-go/adnl/quic"
	"github.com/xssnick/tonutils-go/adnl/rldp"
	"github.com/xssnick/tonutils-go/tl"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

const _QUICRetryDelay = 30 * time.Second
const _TransportConnectTimeout = 3 * time.Second
const _QUICIdleTimeout = 5 * time.Minute

// Leave incoming stream slots at the reverse for upload parts and other queries.
const _QUICUploadLimit = 32

type quicConnection struct {
	*quicClient
	peer      *quic.Peer
	failed    atomic.Bool
	transport *Transport
	owner     *quicOwner
	inFlight  atomic.Int64
	lastUsed  atomic.Int64
	uploads   chan struct{}
}

func (t *Transport) newQUICConnection(adapter *quicClient, owner *quicOwner) *quicConnection {
	client := &quicConnection{quicClient: adapter, peer: adapter.peer, transport: t, owner: owner, uploads: make(chan struct{}, _QUICUploadLimit)}
	client.lastUsed.Store(time.Now().UnixNano())
	// Keep the adapter's peer callback, including a disconnect already delivered.
	adapter.SetOnDisconnect(client.markFailed)
	return client
}

func (c *quicConnection) DoQuery(ctx context.Context, maxAnswerSize uint64, query, result tl.Serializable) (err error) {
	data, err := tl.Serialize(query, true)
	if err != nil {
		return fmt.Errorf("failed to serialize QUIC HTTP query: %w", err)
	}
	answer, err := c.peer.Query(ctx, data, int64(min(maxAnswerSize, uint64(quic.DefaultMaxObjectSize))))
	if err != nil {
		if errors.Is(err, quic.ErrPeerClosed) {
			c.markFailed()
		}
		// As in C++, a request already sent over QUIC fails without replay on RLDP.
		return fmt.Errorf("failed to query QUIC HTTP peer: %w", err)
	}
	return parseQUICAnswer(answer, result)
}

func (c *quicConnection) markFailed() {
	if c.failed.CompareAndSwap(false, true) {
		c.transport.quicMx.Lock()
		for _, wake := range c.owner.users {
			notifyQUIC(wake)
		}
		c.transport.quicMx.Unlock()
	}
}

// The root reference lasts through Body.Close/EOF. Upload and payload-fetch
// goroutines retain their own references, so an early response cannot hide an
// upload still in progress from the idle cleaner.
type quicRequest struct {
	RLDP
	client     *quicConnection
	site       *siteInfo
	resumePeer *rldpInfo
	refs       atomic.Int32
}

func (c *quicConnection) beginRequest(site *siteInfo) *quicRequest {
	c.inFlight.Add(1)
	atomic.AddInt64(&site.quicInFlight, 1)
	r := &quicRequest{RLDP: c, client: c, site: site}
	r.refs.Store(1)
	r.touch()
	return r
}
func (r *quicRequest) touch() {
	now := time.Now().UnixNano()
	atomic.StoreInt64(&r.site.QUICLastUsed, now)
	r.client.lastUsed.Store(now)
}

func (r *quicRequest) retain() { r.refs.Add(1) }
func (r *quicRequest) release() {
	r.touch()
	if r.refs.Add(-1) == 0 {
		atomic.AddInt64(&r.site.quicInFlight, -1)
		r.client.inFlight.Add(-1)
		r.client.transport.closeUnusedQUIC(r.client)
	}
}
func (r *quicRequest) DoQuery(ctx context.Context, max uint64, query, result tl.Serializable) error {
	r.touch()
	defer r.touch()
	return r.client.DoQuery(ctx, max, query, result)
}

type quicResponseBody struct {
	io.ReadCloser
	flight *quicRequest
	once   sync.Once
}

func (b *quicResponseBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.flight.touch()
	if err != nil {
		b.once.Do(b.flight.release)
	}
	return n, err
}
func (b *quicResponseBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(b.flight.release)
	return err
}

func parseQUICAnswer(data []byte, result tl.Serializable) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("failed to parse QUIC HTTP object: %v", recovered)
		}
	}()

	rest, err := tl.Parse(result, data, true)
	if err != nil {
		return fmt.Errorf("failed to parse QUIC HTTP object: %w", err)
	}
	if len(rest) != 0 {
		return fmt.Errorf("unexpected trailing QUIC HTTP data")
	}
	return nil
}

func (t *Transport) offeredCapabilities() int64 {
	caps := CapabilityRLDP2
	if t.quicGate != nil {
		caps |= CapabilityQUIC | CapabilityBodyResume | CapabilityPushUpload
	}
	if t.envelopeGate != nil {
		caps |= CapabilityQUICEnvelope | CapabilityBodyResume | CapabilityPushUpload
	}
	return caps
}

func (t *Transport) quicMode(peer int64) int64 {
	common := t.offeredCapabilities() & peer
	if common&CapabilityQUIC != 0 {
		return CapabilityQUIC
	}
	return common & CapabilityQUICEnvelope
}

// Called under info.mx, after this request has selected its transport.
func (t *Transport) startQUICWorker(site *siteInfo, info *rldpInfo) {
	if (t.quicGate == nil && t.envelopeGate == nil) || t.quicDisabled.Load() || info.inProgress || info.quicAddr == "" ||
		(info.capabilitiesReceived && t.quicMode(info.capabilities) == 0) {
		return
	}
	ctx, cancel := context.WithCancel(t.globalCtx)
	// A canceled generation must not consume its successor's notifications.
	info.quicWake = make(chan struct{}, 1)
	wake := info.quicWake
	if info.quicUse != nil {
		t.quicMx.Lock()
		info.quicUse.client.owner.users[info.quicUse] = wake
		t.quicMx.Unlock()
	}
	info.quicCancel = cancel
	info.inProgress = true
	info.quicGeneration++
	generation := info.quicGeneration
	go func() { defer cancel(); t.watchQUIC(ctx, site, info, generation, wake) }()
}

func (r *rldpInfo) stopQUICWorker() {
	if !r.inProgress && r.quicCancel == nil {
		return
	}
	if r.quicCancel != nil {
		r.quicCancel()
		r.quicCancel = nil
	}
	r.quicGeneration++
	r.inProgress = false
}

func notifyQUIC(wake chan struct{}) {
	select {
	case wake <- struct{}{}:
	default:
	}
}

func waitQUIC(ctx context.Context, wake <-chan struct{}, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-wake:
		return true
	case <-timer.C:
		return true
	}
}

func (t *Transport) watchQUIC(ctx context.Context, site *siteInfo, info *rldpInfo, generation uint64, wake chan struct{}) {
	current := func() bool { return info.quicGeneration == generation && ctx.Err() == nil && !t.quicDisabled.Load() }
	defer func() {
		info.mx.Lock()
		if info.quicGeneration == generation {
			info.inProgress = false
			info.quicCancel = nil
		}
		info.mx.Unlock()
	}()
	for {
		info.mx.Lock()
		if !current() {
			info.mx.Unlock()
			return
		}
		if info.quicClient != nil {
			if !info.quicClient.failed.Load() {
				info.mx.Unlock()
				select {
				case <-ctx.Done():
					return
				case <-wake:
				}
				continue
			}
			retired := info.quicUse
			info.refreshAddress.Store(true)
			info.quicClient = nil
			info.quicUse = nil
			info.retryQUICAt = time.Now().Add(_QUICRetryDelay)
			info.mx.Unlock()
			t.releaseQUIC(retired)
			continue
		}
		if delay := time.Until(info.retryQUICAt); delay > 0 {
			info.mx.Unlock()
			if !waitQUIC(ctx, wake, delay) {
				return
			}
			continue
		}
		probe := !info.capabilitiesReceived
		if !probe && t.quicMode(info.capabilities) == 0 {
			info.mx.Unlock()
			return
		}
		if info.ActiveClient == nil {
			info.mx.Unlock()
			if !waitQUIC(ctx, wake, _QUICRetryDelay) {
				return
			}
			continue
		}
		peer := info.ActiveClient.GetADNL().(adnl.Peer)
		key := append(ed25519.PublicKey(nil), info.ID...)
		addr := info.quicAddr
		framed := t.quicMode(info.capabilities) == CapabilityQUICEnvelope
		info.retryQUICAt = time.Now().Add(_QUICRetryDelay)
		info.mx.Unlock()

		attempt, cancel := context.WithTimeout(ctx, _TransportConnectTimeout)
		if probe {
			var capabilities Capabilities
			err := peer.Query(attempt, GetCapabilities{Capabilities: t.offeredCapabilities()}, &capabilities)
			cancel()
			info.mx.Lock()
			if !current() {
				info.mx.Unlock()
				return
			}
			if err == nil {
				info.capabilities = capabilities.Value
				info.capabilitiesReceived = true
				info.retryQUICAt = time.Time{}
			}
			info.mx.Unlock()
			if err != nil {
				log.Debug().Err(err).Msg("background capability probe failed, keeping RLDP2")
			}
			continue
		}
		use, err := t.acquireQUIC(attempt, key, addr, wake, framed)
		cancel()
		info.mx.Lock()
		if !current() {
			info.mx.Unlock()
			if use != nil {
				t.releaseQUIC(use)
			}
			return
		}
		if err != nil {
			info.retryQUICAt = time.Now().Add(_QUICRetryDelay)
			info.mx.Unlock()
			log.Debug().Err(err).Str("address", addr).Msg("failed to dial QUIC, using RLDP")
			continue
		}
		info.quicClient = use.client
		info.quicUse = use
		info.retryQUICAt = time.Time{}
		info.mx.Unlock()
		log.Info().Str("address", addr).Bool("envelope", framed).Msg("using QUIC for ton site")
	}
}

// quicOwner is guarded by Transport.quicMx. A busy owner is dialing or closing.
// Keeping it registered until Close finishes prevents DialDefault reusing a peer
// that another site has just released.
type quicOwner struct {
	key    string
	addr   string
	framed bool
	client *quicConnection
	users  map[*quicReference]chan struct{}
	busy   chan struct{}
}

// Each acquisition has its own reference, including overlapping worker
// generations for one site. Releasing a canceled generation cannot detach its successor.
type quicReference struct{ client *quicConnection }

func (t *Transport) initQUICPeer(peer *quic.Peer, framed bool) error {
	key := peer.PeerKey()
	t.quicMx.Lock()
	owner := t.quicPeers[string(key)]
	if owner == nil || owner.framed != framed || owner.busy == nil || owner.client != nil {
		t.quicMx.Unlock()
		return fmt.Errorf("unexpected QUIC peer")
	}
	t.quicMx.Unlock()

	// The SDK runs this callback before publishing the peer and defers any
	// concurrent disconnect notification until our handlers are installed.
	adapter := newQUICClient(peer, 30*time.Second)
	adapter.setOnQueryContext(t.dispatchQUICQuery(adapter))
	client := t.newQUICConnection(adapter, owner)
	t.quicMx.Lock()
	if t.quicPeers[string(key)] != owner || owner.busy == nil || owner.client != nil {
		t.quicMx.Unlock()
		adapter.Close()
		return fmt.Errorf("QUIC peer owner changed during initialization")
	}
	owner.client = client
	t.quicMx.Unlock()
	return nil
}

func (t *Transport) acquireQUIC(ctx context.Context, peerKey ed25519.PublicKey, addr string, wake chan struct{}, framed bool) (*quicReference, error) {
	key := string(peerKey)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		t.quicMx.Lock()
		owner := t.quicPeers[key]
		if owner != nil && owner.busy != nil {
			done := owner.busy
			t.quicMx.Unlock()
			select {
			case <-done:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if owner != nil {
			if owner.addr != addr || owner.framed != framed {
				busy := len(owner.users) > 0 || owner.client.inFlight.Load() > 0
				t.quicMx.Unlock()
				if busy {
					if !waitQUIC(ctx, nil, 10*time.Millisecond) {
						return nil, ctx.Err()
					}
				} else {
					t.closeUnusedQUIC(owner.client)
				}
				continue
			}
			if owner.client.failed.Load() {
				t.quicMx.Unlock()
				return nil, quic.ErrPeerClosed
			}
			use := &quicReference{client: owner.client}
			owner.users[use] = wake
			t.quicMx.Unlock()
			return use, nil
		}
		owner = &quicOwner{key: key, addr: addr, framed: framed, users: make(map[*quicReference]chan struct{}), busy: make(chan struct{})}
		t.quicPeers[key] = owner
		t.quicMx.Unlock()

		dial := t.dialQUIC
		if framed {
			dial = t.envelopeGate.DialDefault
		}
		peer, err := dial(ctx, peerKey, addr)
		var use *quicReference
		t.quicMx.Lock()
		client := owner.client
		if err == nil {
			switch {
			case client == nil || client.peer != peer:
				err = fmt.Errorf("QUIC peer was not initialized by this transport")
			case client.failed.Load():
				err = quic.ErrPeerClosed
			}
		}
		if err != nil && client != nil {
			// A failed dial can still initialize a peer claimed by an inbound
			// connection. Keep the owner busy until that peer is fully closed.
			t.quicMx.Unlock()
			client.Close()
			t.quicMx.Lock()
		}
		if err != nil {
			delete(t.quicPeers, key)
		} else {
			use = &quicReference{client: client}
			owner.users[use] = wake
		}
		close(owner.busy)
		owner.busy = nil
		t.quicMx.Unlock()
		return use, err
	}
}

func (t *Transport) releaseQUIC(use *quicReference) {
	client := use.client
	t.quicMx.Lock()
	delete(client.owner.users, use)
	t.quicMx.Unlock()
	t.closeUnusedQUIC(client)
}

func (t *Transport) closeUnusedQUIC(client *quicConnection) {
	t.quicMx.Lock()
	owner := client.owner
	if t.quicPeers[owner.key] != owner || len(owner.users) != 0 || client.inFlight.Load() != 0 || owner.busy != nil {
		t.quicMx.Unlock()
		return
	}
	owner.busy = make(chan struct{})
	t.quicMx.Unlock()
	_ = client.peer.Close()
	t.quicMx.Lock()
	if t.quicPeers[owner.key] == owner {
		delete(t.quicPeers, owner.key)
	}
	close(owner.busy)
	owner.busy = nil
	t.quicMx.Unlock()
}

func (c *quicClient) GetADNL() rldp.ADNL { return nil }

// Selection never waits for capability negotiation or a QUIC handshake.
func (t *Transport) selectHTTPClient(site *siteInfo, info *rldpInfo, fallback RLDP, upload bool) (RLDP, *quicRequest) {
	info.mx.Lock()
	defer info.mx.Unlock()
	var flight *quicRequest
	var client RLDP = fallback
	if !t.quicDisabled.Load() && info.quicClient != nil && !info.quicClient.failed.Load() &&
		(!upload || info.capabilities&CapabilityPushUpload != 0) {
		flight = info.quicClient.beginRequest(site)
		if info.capabilities&CapabilityBodyResume != 0 {
			flight.resumePeer = info
		}
		client = flight
	}
	t.startQUICWorker(site, info)
	return client, flight
}

func (t *Transport) cleanIdleQUIC(now time.Time) {
	t.mx.RLock()
	idle := t.quicIdleTimeout
	peers := make([]*rldpInfo, 0, len(t.rldpClients))
	for _, info := range t.rldpClients {
		peers = append(peers, info)
	}
	t.mx.RUnlock()
	for _, info := range peers {
		if !info.mx.TryLock() {
			continue
		}
		c := info.quicClient
		if c == nil || c.inFlight.Load() != 0 || now.Sub(time.Unix(0, c.lastUsed.Load())) <= idle {
			info.mx.Unlock()
			continue
		}
		info.stopQUICWorker()
		use := info.quicUse
		info.quicUse = nil
		info.quicClient = nil
		info.retryQUICAt = time.Time{}
		info.mx.Unlock()
		if use != nil {
			t.releaseQUIC(use)
		}
	}
}

// Ask for the same fragment over the authenticated ADNL peer if QUIC stalls.
// Keep the original read alive: a slow origin can still answer on either path.
func (r *quicRequest) readResponsePart(ctx context.Context, req GetNextPayloadPart, max uint64) (PayloadPart, RLDP, error) {
	type result struct {
		part PayloadPart
		peer RLDP
		err  error
	}
	attempt, cancel := context.WithCancel(ctx)
	defer cancel()
	recovered := make(chan result, 1)
	retry := func() {
		info := r.resumePeer
		info.mx.Lock()
		v := result{peer: info.ActiveClient}
		info.mx.Unlock()
		v.err = attempt.Err()
		if v.peer != nil && v.err == nil {
			v.err = v.peer.DoQuery(attempt, max, req, &v.part)
			if v.err == nil {
				recovered <- v
				cancel() // Unblock the stalled QUIC read.
				return
			}
		}
		recovered <- v
	}
	delay := _TransportConnectTimeout
	if deadline, ok := ctx.Deadline(); ok {
		delay = min(delay, time.Until(deadline)/2)
	}
	timer := time.AfterFunc(delay, retry)
	var part PayloadPart
	err := r.DoQuery(attempt, max, req, &part)
	stopped := timer.Stop()
	if err == nil {
		return part, r, nil
	}
	if ctx.Err() != nil {
		return PayloadPart{}, r, ctx.Err()
	}
	if stopped {
		retry()
	} // QUIC failed before the recovery timer fired.
	select {
	case v := <-recovered:
		if v.peer == nil {
			return PayloadPart{}, r, err
		}
		if v.err != nil {
			return PayloadPart{}, r, fmt.Errorf("QUIC read: %v; RLDP2 recovery: %w", err, v.err)
		}
		return v.part, v.peer, nil
	case <-ctx.Done():
		return PayloadPart{}, r, ctx.Err()
	}
}

const maxQUICChunk = 1 << 20

// Start small for interactive traffic. Grow on sustained reads and drop
// back after a short read (including an idle CONNECT response).
func nextQUICChunk(size int32, n int) int32 {
	if n >= int(size)/2 {
		return min(size*4, maxQUICChunk)
	}
	if n < int(size)/4 {
		return _ChunkSize
	}
	return size
}

func quicPartLimit(size int32) uint64 {
	return uint64(size)*2 + 1024
}

// Read ahead only while the previous part is awaiting its ACK. A single
// pending batch absorbs small TCP writes without a timer or a minimum fill.
type uploadBatch struct {
	mu      sync.Mutex
	changed *sync.Cond
	data    []byte
	err     error
	stopped bool
}

func (b *uploadBatch) read(body io.Reader) {
	buf := make([]byte, _ChunkSize)
	for {
		b.mu.Lock()
		for len(b.data) == maxQUICChunk && !b.stopped {
			b.changed.Wait()
		}
		if b.stopped {
			b.mu.Unlock()
			return
		}
		room := maxQUICChunk - len(b.data)
		b.mu.Unlock()
		n, err := body.Read(buf[:min(room, len(buf))])
		b.mu.Lock()
		if n > 0 {
			if len(b.data)+n > cap(b.data) {
				next := make([]byte, len(b.data), min(maxQUICChunk, max(len(b.data)+n, 2*cap(b.data))))
				copy(next, b.data)
				b.data = next
			}
			b.data = append(b.data, buf[:n]...)
		}
		b.err = err
		b.changed.Signal()
		b.mu.Unlock()
		if err != nil {
			return
		}
	}
}

func (b *uploadBatch) stop() {
	b.mu.Lock()
	b.stopped = true
	b.changed.Broadcast()
	b.mu.Unlock()
}

func (b *uploadBatch) take(reuse []byte) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for len(b.data) == 0 && b.err == nil && !b.stopped {
		b.changed.Wait()
	}
	if b.stopped {
		return nil, context.Canceled
	}
	data := b.data
	b.data = reuse[:0]
	b.changed.Signal()
	return data, b.err
}

func (r *quicRequest) pushUpload(ctx context.Context, id []byte, body io.Reader, waitReady bool) error {
	if waitReady {
		for {
			var ack UploadAck
			if err := r.DoQuery(ctx, 1024, PushPayloadPart{ID: id, Seqno: uploadReadySequence}, &ack); err != nil {
				return err
			}
			if ack.Ready {
				break
			}
			if !waitQUIC(ctx, nil, 10*time.Millisecond) {
				return ctx.Err()
			}
		}
	}

	batch := new(uploadBatch)
	batch.changed = sync.NewCond(&batch.mu)
	stop := context.AfterFunc(ctx, batch.stop)
	defer func() { stop(); batch.stop() }()
	go batch.read(body)
	var data []byte
	for seq := int32(0); ; {
		var err error
		data, err = batch.take(data)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		last := errors.Is(err, io.EOF)
		if err != nil && !last {
			return err
		}
		var ack UploadAck
		if err := r.DoQuery(ctx, 1024, PushPayloadPart{ID: id, Seqno: seq, Data: data, Last: last}, &ack); err != nil {
			return err
		}
		if !ack.Ready {
			if waitReady {
				// The reverse may have already sent a final HTTP response.
				return nil
			}
			return io.ErrClosedPipe
		}
		if last {
			return nil
		}
		seq++
	}
}
