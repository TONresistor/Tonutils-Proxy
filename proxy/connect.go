package proxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/xssnick/tonutils-proxy/proxy/transport"
)

func (p *proxy) serveConnect(w http.ResponseWriter, r *http.Request) {
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		http.Error(w, "CONNECT requires host:port", http.StatusBadRequest)
		return
	}
	route := host
	if p.multiResolver != nil && p.multiResolver.Supports(host) {
		route, err = p.multiResolver.ResolveToADNLContext(r.Context(), host)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
	}
	if !strings.HasSuffix(route, ".ton") && !strings.HasSuffix(route, ".adnl") && !strings.HasSuffix(route, ".t.me") {
		http.Error(w, "CONNECT requires a TON site", http.StatusBadRequest)
		return
	}
	tr, ok := client.Transport.(*transport.Transport)
	if !ok {
		http.Error(w, "TON transport unavailable", http.StatusServiceUnavailable)
		return
	}
	tunnel, err := tr.Connect(r.Context(), route, r.Host)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer tunnel.Close()
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "CONNECT requires HTTP/1", http.StatusHTTPVersionNotSupported)
		return
	}
	conn, buffer, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	if !p.connects.add(conn, tunnel) {
		return
	}
	defer p.connects.remove(conn)
	relayConnect(conn, buffer, tunnel)
}

type connectStream interface {
	io.ReadWriteCloser
	CloseWrite() error
}

// Register before sending 200. A late hijack cannot enter a drained proxy.
type connectSessions struct {
	mu      sync.Mutex
	active  map[net.Conn]io.Closer
	drained chan struct{}
}

func (s *connectSessions) add(conn net.Conn, tunnel io.Closer) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.drained != nil {
		return false
	}
	if s.active == nil {
		s.active = make(map[net.Conn]io.Closer)
	}
	s.active[conn] = tunnel
	return true
}

func (s *connectSessions) remove(conn net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.active, conn)
	if s.drained != nil && len(s.active) == 0 {
		close(s.drained)
	}
}

func (s *connectSessions) shutdown(ctx context.Context) error {
	s.mu.Lock()
	if s.drained == nil {
		s.drained = make(chan struct{})
		if len(s.active) == 0 {
			close(s.drained)
		}
	}
	drained := s.drained
	s.mu.Unlock()
	select {
	case <-drained:
		return nil
	case <-ctx.Done():
		s.mu.Lock()
		remaining := maps.Clone(s.active)
		s.mu.Unlock()
		for conn, tunnel := range remaining {
			_ = conn.Close()
			_ = tunnel.Close()
		}
		return ctx.Err()
	}
}

func relayConnect(conn net.Conn, buffer *bufio.ReadWriter, tunnel connectStream) {
	if _, err := fmt.Fprint(buffer, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err := buffer.Flush(); err != nil {
		return
	}
	uploaded := make(chan struct{})
	go func() {
		// The net/http reader behind Hijack cancels the request on socket EOF.
		// Drain only its buffered bytes, then use the socket for the tunnel.
		upload := io.MultiReader(io.LimitReader(buffer.Reader, int64(buffer.Reader.Buffered())), conn)
		// MultiReader.WriteTo otherwise forces a 32 KiB copy loop. A short TCP
		// read is forwarded immediately, even when the buffer is much larger.
		if _, err := io.CopyBuffer(tunnel, struct{ io.Reader }{upload}, make([]byte, 128<<10)); err != nil {
			_ = tunnel.Close()
			_ = conn.Close()
		}
		if err := tunnel.CloseWrite(); err != nil {
			_ = tunnel.Close()
			_ = conn.Close()
		}
		close(uploaded)
	}()
	_, err := io.Copy(conn, tunnel)
	if err == nil {
		if tcp, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = tcp.CloseWrite()
		} else {
			_ = conn.Close()
		}
	} else {
		_ = conn.Close()
		_ = tunnel.Close()
	}
	<-uploaded
}
