package transport

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/rs/zerolog/log"
	"github.com/xssnick/tonutils-go/adnl/address"
	"github.com/xssnick/tonutils-go/adnl/quic"
	"github.com/xssnick/tonutils-go/ton/dns"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

const _DHTFindTimeout = 10 * time.Second

type DHT interface {
	StoreAddress(ctx context.Context, addresses address.List, ttl time.Duration, ownerKey ed25519.PrivateKey) (int, []byte, error)
	FindAddresses(ctx context.Context, key []byte) (*address.List, ed25519.PublicKey, error)
	Close()
}

type Resolver interface {
	Resolve(ctx context.Context, domain string) (*dns.Domain, error)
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
