package resolver

import (
	"context"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/sigurn/crc16"
)

const (
	resolveCacheTTL = 5 * time.Minute
)

const (
	ADNLAddressSize     = 32
	adnlAddressHexLen   = ADNLAddressSize * 2
	adnlSerializePrefix = 0x2d
	adnlDomainSuffix    = ".adnl"
	ADNLRecordKey       = "adnl"
)

// Resolver resolves a domain name to a 32-byte ADNL address hex string.
type Resolver interface {
	Resolve(domain string) (string, error)
	Close()
}

type SiteTarget struct {
	Codec uint64
	ID    [32]byte
}

type siteResolver interface {
	ResolveSite(domain string) (SiteTarget, error)
}

// ChainConfig describes a blockchain name service that can be resolved.
type ChainConfig struct {
	TLD         string
	Name        string
	DefaultRPCs []string
	RecordKey   string
	NewResolver func(rpcURL string) (Resolver, error)
}

var registry []ChainConfig

var crc16table = crc16.MakeTable(crc16.CRC16_XMODEM)

func RegisterChain(cfg ChainConfig) {
	registry = append(registry, cfg)
}

func AllChains() []ChainConfig {
	result := make([]ChainConfig, len(registry))
	copy(result, registry)
	return result
}

type cacheEntry struct {
	host      string
	expiresAt time.Time
}

const maxCacheEntries = 10000

// Each suffix is reserved before startup returns. Closing ready publishes
// the resolver or its error without mutating the map during request handling.
type chainSlot struct {
	ready    chan struct{}
	resolver Resolver
	err      error
}

// MultiResolver routes resolution to chain-specific resolvers based on TLD.
type MultiResolver struct {
	resolvers map[string]*chainSlot
	cacheMu   sync.RWMutex
	cacheMap  map[string]cacheEntry
	done      chan struct{}
	closeOnce sync.Once
}

func NewMultiResolver() *MultiResolver {
	m := &MultiResolver{
		resolvers: make(map[string]*chainSlot),
		cacheMap:  make(map[string]cacheEntry),
		done:      make(chan struct{}),
	}
	go m.cleanupLoop()
	return m
}

func (m *MultiResolver) cleanupLoop() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			now := time.Now()
			m.cacheMu.Lock()
			for k, v := range m.cacheMap {
				if now.After(v.expiresAt) {
					delete(m.cacheMap, k)
				}
			}
			m.cacheMu.Unlock()
		case <-m.done:
			return
		}
	}
}

func (m *MultiResolver) evictIfNeeded() {
	if len(m.cacheMap) <= maxCacheEntries {
		return
	}
	now := time.Now()
	for k, v := range m.cacheMap {
		if now.After(v.expiresAt) {
			delete(m.cacheMap, k)
		}
	}
	if len(m.cacheMap) <= maxCacheEntries {
		return
	}
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, v := range m.cacheMap {
		if first || v.expiresAt.Before(oldestTime) {
			oldestKey = k
			oldestTime = v.expiresAt
			first = false
		}
	}
	if oldestKey != "" {
		delete(m.cacheMap, oldestKey)
	}
}

func (m *MultiResolver) Register(tld string, r Resolver) {
	slot := &chainSlot{ready: make(chan struct{}), resolver: r}
	close(slot.ready)
	m.resolvers[tld] = slot
}

func (m *MultiResolver) lookup(ctx context.Context, domain string) (Resolver, error) {
	for tld, slot := range m.resolvers {
		if !strings.HasSuffix(domain, tld) {
			continue
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-m.done:
			return nil, context.Canceled
		case <-slot.ready:
			if slot.err != nil {
				return nil, fmt.Errorf("resolver unavailable for %s", tld)
			}
			return slot.resolver, nil
		}
	}
	return nil, fmt.Errorf("no resolver for domain: %s", domain)
}

func (m *MultiResolver) Resolve(domain string) (string, error) {
	r, err := m.lookup(context.Background(), domain)
	if err != nil {
		return "", err
	}
	return r.Resolve(domain)
}

func (m *MultiResolver) Supports(domain string) bool {
	for tld := range m.resolvers {
		if strings.HasSuffix(domain, tld) {
			return true
		}
	}
	return false
}

func (m *MultiResolver) EnabledTLDs() []string {
	var tlds []string
	for tld := range m.resolvers {
		tlds = append(tlds, tld)
	}
	return tlds
}

func (m *MultiResolver) Close() {
	m.closeOnce.Do(func() {
		close(m.done)
		for _, slot := range m.resolvers {
			select {
			case <-slot.ready:
				if slot.resolver != nil {
					slot.resolver.Close()
				}
			default:
				// A slow RPC must not block proxy shutdown.
				go func() {
					<-slot.ready
					if slot.resolver != nil {
						slot.resolver.Close()
					}
				}()
			}
		}
	})
}

func InitAsync(rpcOverrides map[string]string, disabled map[string]bool, warn func(error)) *MultiResolver {
	multi := NewMultiResolver()
	for _, cfg := range registry {
		if disabled[cfg.TLD] {
			continue
		}
		slot := &chainSlot{ready: make(chan struct{})}
		multi.resolvers[cfg.TLD] = slot
		rpc := rpcOverrides[cfg.TLD]
		go func() {
			defer close(slot.ready)
			r, err := cfg.NewResolver(rpc)
			if err != nil {
				slot.err = fmt.Errorf("%s (%s): %w", cfg.Name, cfg.TLD, err)
				if warn != nil {
					warn(slot.err)
				}
				return
			}
			slot.resolver = r
		}()
	}
	return multi
}

func InitAll(rpcOverrides map[string]string, disabled map[string]bool) (*MultiResolver, []string) {
	multi := InitAsync(rpcOverrides, disabled, nil)
	var warnings []string
	for tld, slot := range multi.resolvers {
		<-slot.ready
		if slot.err != nil {
			warnings = append(warnings, slot.err.Error())
			delete(multi.resolvers, tld)
		}
	}
	return multi, warnings
}

// SerializeADNLAddress converts a raw 32-byte ADNL address to the base32 format
// used by tonutils (.adnl domains).
func SerializeADNLAddress(addr []byte) (string, error) {
	if len(addr) != ADNLAddressSize {
		return "", fmt.Errorf("invalid address length: expected %d, got %d", ADNLAddressSize, len(addr))
	}
	a := append([]byte{adnlSerializePrefix}, addr...)
	crcBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(crcBytes, crc16.Checksum(a, crc16table))
	return strings.ToLower(base32.StdEncoding.EncodeToString(append(a, crcBytes...))[1:]), nil
}

func (m *MultiResolver) resolveSite(ctx context.Context, domain string) (SiteTarget, error) {
	r, err := m.lookup(ctx, domain)
	if err != nil {
		return SiteTarget{}, err
	}
	if sr, ok := r.(siteResolver); ok {
		return sr.ResolveSite(domain)
	}
	rawHex, err := r.Resolve(domain)
	if err != nil {
		return SiteTarget{}, err
	}
	rawHex = strings.TrimPrefix(strings.TrimPrefix(rawHex, "0x"), "0X")
	id, err := hex.DecodeString(rawHex)
	if err != nil {
		return SiteTarget{}, fmt.Errorf("invalid ADNL hex for %s: %w", domain, err)
	}
	var target SiteTarget
	if len(id) != len(target.ID) {
		return SiteTarget{}, fmt.Errorf("invalid ADNL address for %s: expected %d bytes, got %d", domain, len(target.ID), len(id))
	}
	target.Codec = MulticodecADNL
	copy(target.ID[:], id)
	return target, nil
}

// ResolveToHost resolves a multi-chain domain to a routable .adnl or .bag hostname.
func (m *MultiResolver) ResolveToHost(domain string) (string, error) {
	return m.ResolveToHostContext(context.Background(), domain)
}

func (m *MultiResolver) ResolveToHostContext(ctx context.Context, domain string) (string, error) {
	m.cacheMu.RLock()
	entry, ok := m.cacheMap[domain]
	m.cacheMu.RUnlock()
	if ok {
		if time.Now().Before(entry.expiresAt) {
			return entry.host, nil
		}
		m.cacheMu.Lock()
		if e, still := m.cacheMap[domain]; still && time.Now().After(e.expiresAt) {
			delete(m.cacheMap, domain)
		}
		m.cacheMu.Unlock()
	}

	target, err := m.resolveSite(ctx, domain)
	if err != nil {
		return "", err
	}

	var host string
	switch target.Codec {
	case MulticodecADNL:
		b32, err := SerializeADNLAddress(target.ID[:])
		if err != nil {
			return "", fmt.Errorf("encode ADNL address for %s: %w", domain, err)
		}
		host = b32 + adnlDomainSuffix
	case MulticodecTONStorage:
		host = hex.EncodeToString(target.ID[:]) + ".bag"
	default:
		return "", fmt.Errorf("unsupported site codec %#x for %s", target.Codec, domain)
	}

	m.cacheMu.Lock()
	m.evictIfNeeded()
	m.cacheMap[domain] = cacheEntry{
		host:      host,
		expiresAt: time.Now().Add(resolveCacheTTL),
	}
	m.cacheMu.Unlock()

	return host, nil
}

// ResolveToADNL resolves a multi-chain domain to a routable ".adnl" hostname.
func (m *MultiResolver) ResolveToADNL(domain string) (string, error) {
	return m.ResolveToADNLContext(context.Background(), domain)
}

func (m *MultiResolver) ResolveToADNLContext(ctx context.Context, domain string) (string, error) {
	host, err := m.ResolveToHostContext(ctx, domain)
	if err != nil {
		return "", err
	}
	if !strings.HasSuffix(host, adnlDomainSuffix) {
		return "", fmt.Errorf("%q resolves to TON Storage, not ADNL", domain)
	}
	return host, nil
}

// ParseADNLAddress parses a hex string into a 32-byte ADNL address.
func ParseADNLAddress(hexStr string) ([ADNLAddressSize]byte, error) {
	var addr [ADNLAddressSize]byte
	hexStr = strings.TrimPrefix(hexStr, "0x")
	hexStr = strings.TrimPrefix(hexStr, "0X")

	if len(hexStr) != adnlAddressHexLen {
		return addr, fmt.Errorf("invalid ADNL address length: expected %d hex chars, got %d", adnlAddressHexLen, len(hexStr))
	}

	b, err := hex.DecodeString(hexStr)
	if err != nil {
		return addr, fmt.Errorf("invalid ADNL hex: %w", err)
	}

	copy(addr[:], b)
	return addr, nil
}
