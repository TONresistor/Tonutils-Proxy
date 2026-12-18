package proxy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/rs/zerolog/log"
	tunnelConfig "github.com/ton-blockchain/adnl-tunnel/config"
	"github.com/ton-blockchain/adnl-tunnel/tunnel"
	"github.com/xssnick/tonutils-go/address"
	"github.com/xssnick/tonutils-go/adnl"
	adnlAddress "github.com/xssnick/tonutils-go/adnl/address"
	"github.com/xssnick/tonutils-go/adnl/dht"
	"github.com/xssnick/tonutils-go/adnl/keys"
	"github.com/xssnick/tonutils-go/adnl/overlay"
	"github.com/xssnick/tonutils-go/liteclient"
	"github.com/xssnick/tonutils-go/tl"
	"github.com/xssnick/tonutils-go/tlb"
	"github.com/xssnick/tonutils-go/ton"
	"github.com/xssnick/tonutils-go/ton/dns"
	"github.com/xssnick/tonutils-go/tvm/cell"
	"github.com/xssnick/tonutils-proxy/internal/quicwire"
	"github.com/xssnick/tonutils-proxy/proxy/transport"
	"github.com/xssnick/tonutils-proxy/resolver"
	"github.com/xssnick/tonutils-storage/config"
	"github.com/xssnick/tonutils-storage/storage"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"time"
)

const (
	responseWriteTimeout      = 120 * time.Second
	tunnelNodesCacheTTL       = 1 * time.Hour
	dhtDiscoverInitialBackoff = 500 * time.Millisecond
	dhtDiscoverAttemptTimeout = 8 * time.Second
)

// Hop-by-hop headers (RFC 2616 §13) plus privacy-sensitive headers.
// Privacy headers follow Privoxy/Tor Browser stripping conventions.
var hopHeaders = []string{
	// RFC 2616 hop-by-hop
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te", // canonicalized version of "TE"
	"Trailers",
	"Transfer-Encoding",
	"Upgrade",
	// Privacy: tracking vectors
	"Origin",
	"Referer",
	// Privacy: proxy topology leaks
	"X-Forwarded-For",
	"X-Forwarded-Host",
	"X-Forwarded-Proto",
	"X-Real-Ip",
	"Forwarded",
	"Via",
}

func copyHeader(dst, src http.Header) {
	for k, vv := range src {
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

func delHopHeaders(header http.Header) {
	for _, h := range hopHeaders {
		header.Del(h)
	}
}

type proxy struct {
	connects      connectSessions
	version       string
	blockHttp     bool
	multiResolver *resolver.MultiResolver
}

var client *http.Client

// Expose only Write so io.Copy cannot bypass deadline renewal via ReaderFrom.
type idleResponseWriter struct {
	dst        http.ResponseWriter
	controller *http.ResponseController
	timeout    time.Duration
}

func (w idleResponseWriter) renew() error {
	err := w.controller.SetWriteDeadline(time.Now().Add(w.timeout))
	if errors.Is(err, http.ErrNotSupported) {
		return nil
	}
	return err
}

func (w idleResponseWriter) Write(p []byte) (int, error) {
	n, err := w.dst.Write(p)
	if n > 0 && err == nil {
		err = w.renew()
	}
	return n, err
}

func (p *proxy) ServeHTTP(wr http.ResponseWriter, req *http.Request) {
	if req.URL.Scheme == "" {
		// if no scheme - we check forwarded proto
		req.URL.Scheme = req.Header.Get("X-Forwarded-Proto")
	}

	if req.Method == "CONNECT" {
		p.serveConnect(wr, req)
		return
	}

	if req.URL.Scheme == "" {
		req.URL.Scheme = "http"
	}

	if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
		msg := "unsupported protocol scheme " + req.URL.Scheme
		http.Error(wr, msg, http.StatusBadRequest)
		return
	}

	//http: Request.RequestURI can't be set in client requests.
	//http://golang.org/src/pkg/net/http/client.go
	req.RequestURI = ""

	delHopHeaders(req.Header)

	req.Header.Set("X-Tonutils-Proxy", p.version)

	// Resolve multi-chain domains (e.g. .eth) before routing.
	host := req.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if len(host) > 253 {
		http.Error(wr, "invalid host", http.StatusBadRequest)
		return
	}
	if p.multiResolver != nil && p.multiResolver.Supports(host) {
		newHost, err := p.multiResolver.ResolveToHostContext(req.Context(), host)
		if err != nil {
			http.Error(wr, fmt.Sprintf("Failed to resolve %s: %v", host, err), http.StatusBadGateway)
			return
		}
		log.Debug().Str("domain", host).Str("target", newHost).Msg("multi-chain resolved")
		// Keep the original Host header (e.g. "tonnet.eth") so the remote
		// server's nginx can match its server_name. Only rewrite URL.Host
		// so the TON transport routes to the correct .adnl or .bag destination.
		req.URL.Host = newHost
	}

	var c = http.DefaultClient
	urlHost := req.URL.Host
	tonSite := strings.HasSuffix(req.Host, ".ton") || strings.HasSuffix(req.Host, ".adnl") ||
		strings.HasSuffix(req.Host, ".t.me") || strings.HasSuffix(req.Host, ".bag") ||
		strings.HasSuffix(urlHost, ".adnl") || strings.HasSuffix(urlHost, ".bag")
	if tonSite {
		log.Debug().Str("method", req.Method).Str("host", host).Msg("over TON")
		// proxy requests to ton using special client
		c = client
	} else {
		if p.blockHttp {
			http.Error(wr, "HTTP Not allowed", http.StatusBadRequest)
			return
		}

		log.Debug().Str("method", req.Method).Str("url", req.URL.String()).Msg("over http")
	}

	resp, err := c.Do(req)
	if err != nil {
		text := err.Error()
		if tonSite && strings.Contains(text, "context deadline exceeded") {
			http.Error(wr, "TON Site "+req.URL.Host+" is not responding.", http.StatusBadGateway)
		} else if tonSite {
			http.Error(wr, "TON Proxy Error:\n"+text, http.StatusBadGateway)
		} else {
			http.Error(wr, "HTTP Proxy Error:\n"+text, http.StatusBadGateway)
		}
		log.Warn().Str("err", text).Str("method", req.Method).Msg("HTTP request failed")
		return
	}
	defer resp.Body.Close()

	log.Debug().Str("status", resp.Status).Str("addr", req.RemoteAddr).Msg("loading")

	delHopHeaders(resp.Header)

	bodyWriter := idleResponseWriter{dst: wr, controller: http.NewResponseController(wr), timeout: responseWriteTimeout}
	if err := bodyWriter.renew(); err != nil {
		panic(http.ErrAbortHandler)
	}
	copyHeader(wr.Header(), resp.Header)
	wr.WriteHeader(resp.StatusCode)
	if req.Method == http.MethodHead {
		return
	}
	// The body needs a separate TON query. Let the browser process the
	// response headers while the first payload is in flight.
	if tonSite && req.Method == http.MethodGet && resp.StatusCode == http.StatusOK &&
		resp.ContentLength != 0 && resp.Header.Get("Content-Type") != "" {
		if f, ok := wr.(http.Flusher); ok {
			f.Flush()
		}
	}
	if _, err := io.Copy(bodyWriter, resp.Body); err != nil {
		log.Debug().Err(err).Str("url", req.URL.String()).Msg("response copy interrupted")
		if tonSite {
			panic(http.ErrAbortHandler) // Headers are already committed.
		}
	}
}

type State struct {
	Type    string
	State   string
	Stopped bool
}

// MultiChainConfig holds configuration for multi-blockchain domain resolution.
type MultiChainConfig struct {
	// RPCOverrides maps TLD (e.g. ".eth") to a custom RPC URL.
	RPCOverrides map[string]string
	// Disabled is a set of TLDs to skip (e.g. ".eth" → true).
	Disabled map[string]bool
}

func RunProxy(closerCtx context.Context, addr string, adnlKey ed25519.PrivateKey, res chan<- State, versionAndDevice string, blockHttp bool, netConfigPath string, tunCfg *tunnelConfig.ClientConfig, customTunNetCfg *liteclient.GlobalConfig, multiChainCfg *MultiChainConfig) error {
	if res != nil {
		select {
		case res <- State{Type: "loading", State: "Fetching network config..."}:
		case <-closerCtx.Done():
			return closerCtx.Err()
		}
	}

	var err error
	var lsCfg *liteclient.GlobalConfig
	if netConfigPath != "" {
		log.Info().Msg("Fetching TON network config from disk...")
		lsCfg, err = liteclient.GetConfigFromFile(netConfigPath)
		if err != nil {
			return fmt.Errorf("failed to parse ton config: %w", err)
		}
	} else {
		log.Info().Msg("Fetching TON network config...")
		lsCfg, err = liteclient.GetConfigFromUrl(closerCtx, "https://ton-blockchain.github.io/global.config.json")
		if err != nil {
			if closerCtx.Err() != nil {
				return closerCtx.Err()
			}
			log.Error().Err(err).Msg("Failed to download ton config; taking it from static cache")
			lsCfg = &liteclient.GlobalConfig{}
			if err = json.NewDecoder(bytes.NewBufferString(config.FallbackNetworkConfig)).Decode(lsCfg); err != nil {
				return fmt.Errorf("failed to parse fallback ton config: %w", err)
			}
		}
	}

	return RunProxyWithConfig(closerCtx, addr, adnlKey, res, blockHttp, versionAndDevice, lsCfg, tunCfg, customTunNetCfg, multiChainCfg)
}

var OnTunnel = func(addr string) {}
var OnPaidUpdate = func(paid tlb.Coins) {}

var OnAskAccept = func(to, from []*tunnel.SectionInfo) int {
	return tunnel.AcceptorDecisionAccept
}
var OnAskReroute = func() bool { return false }

var OnTunnelStopped = func() {}

func RunProxyWithConfig(closerCtx context.Context, addr string, adnlKey ed25519.PrivateKey, res chan<- State, blockHttp bool, versionAndDevice string, lsCfg *liteclient.GlobalConfig, tunCfg *tunnelConfig.ClientConfig, customTunNetCfg *liteclient.GlobalConfig, multiChainCfg *MultiChainConfig) error {
	report := func(s State) {
		if res != nil {
			select {
			case res <- s:
			case <-closerCtx.Done():
			}
		}
	}

	var err error
	if len(adnlKey) == 0 {
		_, adnlKey, err = ed25519.GenerateKey(nil)
		if err != nil {
			return fmt.Errorf("failed to generate ed25519 adnl key: %w", err)
		}
	}

	ctx, closer := context.WithCancel(closerCtx)
	defer closer()

	report(State{
		Type:  "loading",
		State: "Initializing DNS...",
	})

	log.Info().Msg("Initializing DNS resolver...")
	direct := tunCfg == nil || tunCfg.TunnelSectionsNum < 2
	var connPool *liteclient.ConnectionPool
	var dnsClient *siteDNS
	var dnsErr error
	if multiChainCfg == nil {
		multiChainCfg = &MultiChainConfig{}
	}
	multiRes := resolver.InitAsync(multiChainCfg.RPCOverrides, multiChainCfg.Disabled, func(err error) {
		log.Warn().Err(err).Msg("chain resolver init failed")
	})
	defer multiRes.Close()
	dnsCtx, stopDNS := context.WithCancel(ctx)
	dnsReady := make(chan struct{})
	startDNS := func() {
		defer close(dnsReady)
		connPool, dnsClient, dnsErr = initDNSResolver(dnsCtx, lsCfg)
		if dnsErr != nil {
			return
		}
		go dnsClient.refresh(dnsCtx)
	}
	// Direct ADNL and DHT setup do not depend on the DNS root. Keep
	// tunnel startup ordered so DNS errors surface before relay discovery.
	if direct {
		go startDNS()
	} else {
		startDNS()
	}
	defer func() {
		stopDNS()
		<-dnsReady
		if connPool != nil {
			connPool.Stop()
		}
	}()
	if !direct && dnsErr != nil {
		return fmt.Errorf("failed to init TON DNS resolver: %w", dnsErr)
	}

	var gate *adnl.Gateway
	var netMgr adnl.NetManager
	var quicConn net.PacketConn
	if tunCfg != nil && tunCfg.TunnelSectionsNum >= 2 {
		report(State{
			Type:  "loading",
			State: "Preparing ADNL tunnel...",
		})

		var tunNodesCfg tunnelConfig.SharedConfig

		if tunCfg.NodesPoolConfigPath != "" {
			info, statErr := os.Stat(tunCfg.NodesPoolConfigPath)
			switch {
			case statErr != nil && !os.IsNotExist(statErr):
				log.Warn().Err(statErr).Msg("Failed to stat tunnel nodes cache, falling back to DHT discovery")
			case statErr == nil && time.Since(info.ModTime()) > tunnelNodesCacheTTL:
				log.Info().Msg("Tunnel nodes cache too old, refreshing via DHT")
			case statErr == nil:
				data, err := os.ReadFile(tunCfg.NodesPoolConfigPath)
				if err != nil {
					log.Warn().Err(err).Msg("Failed to load tunnel nodes pool file, falling back to DHT discovery")
				} else if err = json.Unmarshal(data, &tunNodesCfg); err != nil {
					log.Warn().Err(err).Msg("Failed to parse tunnel nodes pool file, falling back to DHT discovery")
				}
			}
		}

		// If pool is empty, discover tunnel relays from DHT
		if len(tunNodesCfg.NodesPool) == 0 {
			log.Info().Msg("Discovering tunnel relay nodes from DHT...")
			discovered := discoverTunnelNodes(ctx, lsCfg)
			if len(discovered) == 0 {
				return fmt.Errorf("no tunnel relay nodes found via DHT")
			}
			tunNodesCfg.NodesPool = discovered
			log.Info().Int("count", len(discovered)).Msg("Tunnel relay nodes discovered from DHT")
			if tunCfg.NodesPoolConfigPath != "" {
				if err := tunnelConfig.SaveConfig(&tunNodesCfg, tunCfg.NodesPoolConfigPath); err != nil {
					log.Warn().Err(err).Msg("Failed to persist tunnel nodes cache")
				} else {
					log.Info().Str("path", tunCfg.NodesPoolConfigPath).Msg("Persisted tunnel nodes for warm restart")
				}
			}
		}

		if customTunNetCfg == nil {
			customTunNetCfg = lsCfg
		}

		tunnel.ChannelPacketsToPrepay = 30000
		tunnel.ChannelCapacityForNumPayments = 50

		tunnel.AskReroute = OnAskReroute
		tunnel.Acceptor = OnAskAccept
		events := make(chan any, 1)
		// Cancel discovery immediately, but keep an established tunnel alive
		// until the HTTP server has finished draining outstanding responses.
		tunCtx, stopTunnel := context.WithCancel(context.WithoutCancel(ctx))
		stopped := make(chan struct{})
		defer func() {
			stopTunnel()
			select {
			case <-stopped:
			case <-time.After(10 * time.Second):
				log.Warn().Msg("Tunnel did not stop within timeout")
			}
		}()
		go tunnel.RunTunnel(tunCtx, tunCfg, &tunNodesCfg, customTunNetCfg, log.Logger, events)

		initUpd := make(chan any)
		inited := false
		go func() {
			atm := &tunnel.AtomicSwitchableRegularTunnel{}
			for event := range events {
				switch e := event.(type) {
				case tunnel.StoppedEvent:
					close(stopped)
					closer()
					OnTunnelStopped()
					return
				case tunnel.MsgEvent:
					if !inited {
						report(State{
							Type:  "loading",
							State: e.Msg,
						})
					}
				case tunnel.UpdatedEvent:
					if ctx.Err() != nil {
						continue
					}
					log.Info().Msg("tunnel updated")

					e.Tunnel.SetOutAddressChangedHandler(func(addr *net.UDPAddr) {
						gate.SetAddressList([]adnlAddress.Address{
							&adnlAddress.UDP{
								IP:   addr.IP,
								Port: int32(addr.Port),
							},
						})
						OnTunnel(addr.String())
					})
					OnTunnel(fmt.Sprintf("%s:%d", e.ExtIP.String(), e.ExtPort))

					go func() {
						for {
							select {
							case <-e.Tunnel.AliveCtx().Done():
								return
							case <-time.After(5 * time.Second):
								OnPaidUpdate(e.Tunnel.CalcPaidAmount()["TON"])
							}
						}
					}()

					atm.SwitchTo(e.Tunnel)
					if !inited {
						inited = true
						ad, framed := quicwire.Split(atm)
						manager := adnl.NewMultiNetReader(ad)
						quicConn = framed
						netMgr = manager
						gate = adnl.NewGatewayWithNetManager(adnlKey, netMgr)

						select {
						case initUpd <- e:
						case <-ctx.Done():
							_ = gate.Close()
							manager.Close()
							_ = framed.Close()
						}
					} else {
						gate.SetAddressList([]adnlAddress.Address{
							&adnlAddress.UDP{
								IP:   e.ExtIP,
								Port: int32(e.ExtPort),
							},
						})

						log.Info().Msg("connection switched to new tunnel")
					}
				case tunnel.ConfigurationErrorEvent:
					report(State{
						Type:  "loading",
						State: "Tunnel configuration error, will retry...",
					})
					log.Err(e.Err).Msg("tunnel configuration error, will retry...")
				case error:
					if !inited {
						select {
						case initUpd <- e:
						case <-ctx.Done():
						}
					}
				}
			}
		}()

		var initial any
		select {
		case initial = <-initUpd:
		case <-ctx.Done():
			return ctx.Err()
		}
		switch x := initial.(type) {
		case tunnel.UpdatedEvent:
			log.Info().
				Str("ip", x.ExtIP.String()).
				Uint16("port", x.ExtPort).
				Msg("using tunnel")
		case error:
			return fmt.Errorf("tunnel preparation failed: %w", x)
		}
	} else {
		dl, err := adnl.DefaultListener(":")
		if err != nil {
			log.Error().Err(err).Msg("Failed to create default listener")
			return err
		}
		netMgr = adnl.NewMultiNetReader(dl)
		gate = adnl.NewGatewayWithNetManager(adnlKey, netMgr)
	}
	defer gate.Close()
	defer netMgr.Close()
	if quicConn != nil {
		defer quicConn.Close()
	}

	listenThreads := runtime.NumCPU()
	if listenThreads > 32 {
		listenThreads = 32
	}

	report(State{
		Type:  "loading",
		State: "Initializing DHT...",
	})

	log.Info().Msg("Initializing DHT client...")
	_, dhtAdnlKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		return fmt.Errorf("failed to generate ed25519 dht adnl key: %w", err)
	}

	gateway := adnl.NewGatewayWithNetManager(dhtAdnlKey, netMgr)
	err = gateway.StartClient()
	if err != nil {
		return fmt.Errorf("failed to start adnl gateway: %w", err)
	}
	defer gateway.Close()

	dhtCfg := *lsCfg
	if dhtCfg.DHT.A == 3 && dhtCfg.DHT.K == 6 {
		dhtCfg.DHT.A = 6
		if direct {
			dhtCfg.DHT.A = 8
		}
	}
	dhtClient, err := dht.NewClientFromConfig(gateway, &dhtCfg)
	if err != nil {
		return fmt.Errorf("failed to init DHT client: %w", err)
	}
	defer dhtClient.Close()

	warmCtx, stopWarmup := context.WithCancel(ctx)
	defer stopWarmup()
	go warmDHT(warmCtx, dhtClient, gateway.GetID(), direct)

	<-dnsReady
	if dnsErr != nil {
		return fmt.Errorf("failed to init TON DNS resolver: %w", dnsErr)
	}

	report(State{
		Type:  "loading",
		State: "Initializing RLDP...",
	})

	log.Info().Msg("Initializing TON transport layer...")
	_, storageAdnlKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		return fmt.Errorf("failed to generate ed25519 storage adnl key: %w", err)
	}
	_, proxyAdnlKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		return fmt.Errorf("failed to generate ed25519 proxy adnl key: %w", err)
	}

	gateStorage := adnl.NewGatewayWithNetManager(storageAdnlKey, netMgr)
	if err = gateStorage.StartClient(listenThreads); err != nil {
		return fmt.Errorf("failed to init adnl gateway: %w", err)
	}
	defer gateStorage.Close()

	srv := storage.NewServer(dhtClient, gateStorage, storageAdnlKey, false, 1)
	conn := storage.NewConnector(srv)

	store := transport.NewVirtualStorage()
	srv.SetStorage(store)

	defer srv.Stop()

	gateProxy := adnl.NewGatewayWithNetManager(proxyAdnlKey, netMgr)
	if err = gateProxy.StartClient(listenThreads); err != nil {
		return fmt.Errorf("failed to init adnl gateway for proxy: %w", err)
	}
	defer gateProxy.Close()

	report(State{
		Type:  "loading",
		State: "Starting HTTP server...",
	})

	t := transport.NewTransport(gateProxy, dhtClient, dnsClient, connPool, conn, store)
	if quicConn != nil {
		err = t.EnableQUICTunnel(proxyAdnlKey, quicConn)
	} else {
		err = t.EnableQUIC(proxyAdnlKey)
	}
	if err != nil {
		log.Warn().Err(err).Msg("failed to init QUIC gateway, continuing with RLDP2")
	}
	client = &http.Client{
		Transport: t,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer t.Stop()

	server := http.Server{
		Addr:              addr,
		Handler:           &proxy{blockHttp: blockHttp, version: versionAndDevice, multiResolver: multiRes},
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      responseWriteTimeout, // initial deadline, renewed while streaming
		IdleTimeout:       60 * time.Second,
	}

	listener, err := net.Listen("tcp", addr)
	if err == nil {
		log.Info().Str("address", listener.Addr().String()).Msg("Starting proxy server")
		report(State{Type: "ready", State: "Ready"})
		return serveHTTP(ctx, &server, listener)
	}
	text := "Failed, check logs"
	if strings.Contains(err.Error(), "address already in use") {
		text = "Port is already in use"
		err = fmt.Errorf("cannot start server, port %s is already in use by another application", addr)
	}
	log.Error().Err(err).Msg("Failed to init proxy server")

	report(State{
		Type:    "error",
		State:   text,
		Stopped: true,
	})
	return err
}

// Serve returns as soon as Shutdown closes the listener. Keep the transports
// alive until Shutdown has also waited for the active handlers.
func serveHTTP(ctx context.Context, server *http.Server, listener net.Listener) error {
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err := server.Shutdown(shutdown)
		if err != nil {
			_ = server.Close()
		}
		// net/http stops tracking CONNECT after Hijack. Share the original
		// deadline so HTTP and CONNECT cannot each spend five seconds.
		if p, ok := server.Handler.(*proxy); ok {
			err = errors.Join(err, p.connects.shutdown(shutdown))
		}
		if err != nil {
			return err
		}
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}

// FindAddresses routes by the hash of the TL key, not the raw ADNL ID.
// Cover each quarter of the key space without querying actual site IDs.
func warmupKeys(seed []byte) [][]byte {
	var keys [][]byte
	var seen [4]bool
	for i := 0; i < 64 && len(keys) < len(seen); i++ {
		id := bytes.Clone(seed)
		id[0] ^= byte(i)
		hash, err := tl.Hash(&dht.Key{ID: id, Name: []byte("address")})
		if err != nil {
			break
		}
		quarter := hash[0] >> 6
		if !seen[quarter] {
			seen[quarter] = true
			keys = append(keys, id)
		}
	}
	return keys
}

func warmDHT(ctx context.Context, client *dht.Client, seed []byte, direct bool) {
	keys := [][]byte{seed}
	timeout := 250 * time.Millisecond
	if direct {
		keys = warmupKeys(seed)
		timeout = 450 * time.Millisecond
	}
	// Keep one lookup in flight at a time. Tunnels retain a single probe.
	for _, key := range keys {
		if ctx.Err() != nil {
			return
		}
		probe, cancel := context.WithTimeout(ctx, timeout)
		_, _, _ = client.FindAddresses(probe, key)
		cancel()
	}
	log.Debug().Int("nodes", client.ActiveNodesCount()).Msg("DHT warm")
}

func initDNSResolver(ctx context.Context, cfg *liteclient.GlobalConfig) (*liteclient.ConnectionPool, *siteDNS, error) {
	pool := liteclient.NewConnectionPool()

	err := pool.AddConnectionsFromConfig(ctx, cfg)
	if err != nil {
		pool.Stop()
		return nil, nil, err
	}

	api := ton.NewAPIClient(pool).WithRetryTimeout(0, 5*time.Second)

	var root *address.Address
	for i := 0; i < 5; i++ { // retry to absorb transient "block not found" from liteserver at startup
		root, err = dns.GetRootContractAddr(ctx, api)
		if err != nil {
			select {
			case <-ctx.Done():
				pool.Stop()
				return nil, nil, ctx.Err()
			case <-time.After(500 * time.Millisecond):
			}
			continue
		}
		break
	}
	if err != nil {
		pool.Stop()
		return nil, nil, err
	}

	return pool, &siteDNS{api: api, root: root, fallback: dns.NewDNSClient(api, root)}, nil
}

type siteDNS struct {
	api        ton.APIClientWrapped
	root       *address.Address
	fallback   *dns.Client
	current    atomic.Pointer[dnsSnapshot]
	lastLookup atomic.Int64
}

type dnsSnapshot struct {
	block      *ton.BlockIDExt
	fetched    time.Time
	collection *address.Address
	itemCode   *cell.Cell
	checkAfter time.Time
}

// Only use the known root and collection layouts. Other networks and
// upgraded contracts continue through the standard DNS client.
func (r *siteDNS) loadCollection(ctx context.Context, b *ton.BlockIDExt) (*address.Address, *cell.Cell, error) {
	const rootCode = "9ffe14989a82dd5e0ec22a6f2a14f784a72c347d7552c6f220d9c3e13b7e2778"
	const collectionCode = "eec5bbc25065628799468860d8fd48031585f649c32fa382c888ba48831625a3"
	root, err := r.api.GetAccount(ctx, b, r.root)
	if err != nil {
		return nil, nil, err
	}
	if root.Code == nil || root.Data == nil || hex.EncodeToString(root.Code.Hash()) != rootCode {
		return nil, nil, errors.New("unsupported DNS root")
	}
	data, err := root.Data.BeginParse()
	if err != nil {
		return nil, nil, err
	}
	addr, err := data.LoadAddr()
	if err != nil || addr.Type() != address.StdAddress || addr.Workchain() != 0 {
		return nil, nil, errors.New("invalid .ton collection")
	}
	collection, err := r.api.GetAccount(ctx, b, addr)
	if err != nil {
		return nil, nil, err
	}
	if collection.Code == nil || collection.Data == nil || hex.EncodeToString(collection.Code.Hash()) != collectionCode {
		return nil, nil, errors.New("unsupported .ton collection")
	}
	code, err := collection.Data.PeekRef(1)
	return addr, code, err
}

func (r *siteDNS) refresh(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	r.lastLookup.Store(time.Now().Unix())
	var snap dnsSnapshot
	for {
		if time.Now().Unix()-r.lastLookup.Load() < 60 {
			refreshCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			sticky := r.api.Client().StickyContext(refreshCtx)
			if b, err := r.api.GetMasterchainInfo(sticky); err == nil {
				snap.block, snap.fetched = b, time.Now()
				if time.Now().After(snap.checkAfter) {
					snap.collection, snap.itemCode, err = r.loadCollection(sticky, b)
					snap.checkAfter = time.Now().Add(5 * time.Minute)
					if err != nil {
						log.Debug().Err(err).Msg("DNS shortcut unavailable")
						snap.checkAfter = time.Now().Add(30 * time.Second)
					}
				}
				next := snap
				r.current.Store(&next)
			}
			cancel()
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *dnsSnapshot) itemAddress(host string) *address.Address {
	label, ok := strings.CutSuffix(host, ".ton")
	// Short aliases such as www.ton and subdomains require root delegation.
	if !ok || len(label) < 4 || len(label) > 122 || strings.ContainsAny(label, ".\x00") || s.itemCode == nil {
		return nil
	}
	// The collection uses HASHSU on the label slice, then hashes StateInit.
	index := cell.BeginCell().MustStoreSlice([]byte(label), uint(len(label)*8)).EndCell().Hash()
	data := cell.BeginCell().MustStoreSlice(index, 256).MustStoreAddr(s.collection).EndCell()
	return (tlb.StateInit{Code: s.itemCode, Data: data}).CalcAddress(0)
}

func (r *siteDNS) Resolve(ctx context.Context, host string) (*dns.Domain, error) {
	r.lastLookup.Store(time.Now().Unix())
	s := r.current.Load()
	if s == nil || time.Now().After(s.checkAfter) {
		return r.fallback.Resolve(ctx, host)
	}
	block := s.block
	if time.Since(s.fetched) > 2*time.Second {
		var err error
		block, err = r.api.CurrentMasterchainInfo(ctx)
		if err != nil {
			return nil, err
		}
	}
	if item := s.itemAddress(host); item != nil {
		// An empty label encodes the single zero byte expected by the item.
		domain, err := dns.NewDNSClient(r.api, item).ResolveAtBlock(ctx, "", block)
		if err == nil {
			if id, _ := domain.GetSiteRecord(); len(id) == 32 {
				log.Debug().Str("domain", host).Msg("direct DNS")
				return domain, nil
			}
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return r.fallback.Resolve(ctx, host)
	}
	return r.fallback.ResolveAtBlock(ctx, host, block)
}

// discoverTunnelNodes creates a temporary DHT client, queries for tunnel relay
// nodes, and returns them as TunnelRouteSection entries ready for adnl-tunnel.
func discoverTunnelNodes(parent context.Context, netCfg *liteclient.GlobalConfig) []tunnelConfig.TunnelRouteSection {
	// Create a temporary ADNL gateway + DHT client for discovery
	_, tmpKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		log.Error().Err(err).Msg("Failed to generate temp DHT key")
		return nil
	}
	tmpGate := adnl.NewGateway(tmpKey)
	if err := tmpGate.StartClient(); err != nil {
		log.Error().Err(err).Msg("Failed to start temp DHT gateway")
		return nil
	}
	defer tmpGate.Close()

	dhtClient, err := dht.NewClientFromConfig(tmpGate, netCfg)
	if err != nil {
		log.Error().Err(err).Msg("Failed to create temp DHT client")
		return nil
	}
	defer dhtClient.Close()
	// Compute the tunnel overlay key: tl.Hash(OverlayKey{PaymentNode: [0...0]})
	// Compute the tunnel overlay key for free relay nodes
	overlayKey, err := tl.Hash(tunnel.OverlayKey{PaymentNode: make([]byte, 32)})
	if err != nil {
		log.Error().Err(err).Msg("Failed to compute tunnel overlay key")
		return nil
	}

	ctx, cancel := context.WithTimeout(parent, 90*time.Second)
	defer cancel()

	var allNodes []overlay.Node
	var lastErr error

	// Retry with exponential backoff (500ms, 1s, 2s). Each attempt has an 8s timeout.
	backoff := dhtDiscoverInitialBackoff
	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 {
			select {
			case <-time.After(backoff):
				backoff *= 2
			case <-ctx.Done():
				return nil
			}
		}

		attemptCtx, attemptCancel := context.WithTimeout(ctx, dhtDiscoverAttemptTimeout)
		var cont *dht.Continuation
		for i := 0; i < 3; i++ {
			nodesList, c, err := dhtClient.FindOverlayNodes(attemptCtx, overlayKey, cont)
			if err != nil {
				lastErr = err
				break
			}
			if nodesList != nil {
				allNodes = append(allNodes, nodesList.List...)
			}
			if c == nil {
				break
			}
			cont = c
		}
		attemptCancel()

		if len(allNodes) > 0 {
			break
		}
	}

	if len(allNodes) == 0 {
		log.Warn().Err(lastErr).Msg("DHT tunnel relay discovery failed after retries")
		return nil
	}

	// Deduplicate by public key and convert to TunnelRouteSection
	seen := make(map[string]bool)
	var sections []tunnelConfig.TunnelRouteSection
	for _, node := range allNodes {
		id, ok := node.ID.(keys.PublicKeyED25519)
		if !ok {
			continue
		}
		keyHex := hex.EncodeToString(id.Key)
		if seen[keyHex] {
			continue
		}
		seen[keyHex] = true
		sections = append(sections, tunnelConfig.TunnelRouteSection{
			Key: id.Key,
		})
	}

	return sections
}
