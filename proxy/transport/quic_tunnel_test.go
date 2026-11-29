package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"github.com/xssnick/tonutils-proxy/internal/quicwire"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xssnick/tonutils-go/adnl"
	"github.com/xssnick/tonutils-go/adnl/quic"
	"github.com/xssnick/tonutils-go/tl"
)

type quicPaddingPacketConn struct {
	net.PacketConn
	sent    atomic.Int32
	short   atomic.Int32
	dropped atomic.Int32
	loss    bool
}

func (c *quicPaddingPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n := c.sent.Add(1)
	if len(p) < 64 {
		c.short.Add(1)
	}
	if c.loss && n%37 == 0 {
		c.dropped.Add(1)
		return len(p), nil
	}
	return c.PacketConn.WriteTo(p, addr)
}

func observeQUICPadding(t *testing.T, role string, conn net.PacketConn, loss bool) net.PacketConn {
	t.Helper()
	c := &quicPaddingPacketConn{PacketConn: conn, loss: loss}
	t.Cleanup(func() {
		if c.sent.Load() == 0 || c.short.Load() != 0 {
			t.Errorf("%s: datagrams=%d below64=%d", role, c.sent.Load(), c.short.Load())
		}
		if loss && c.dropped.Load() == 0 {
			t.Error("packet loss was not exercised")
		}
		t.Logf("%s: datagrams=%d below64=%d dropped=%d", role, c.sent.Load(), c.short.Load(), c.dropped.Load())
	})
	return c
}

func TestQUICHTTPBidirectional(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		clientTunnel, serverTunnel bool
	}{{"direct", false, false}, {"tunnel", true, false}, {"server tunnel", false, true}, {"both tunnels", true, true}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			testQUICHTTPBidirectional(t, tc.clientTunnel, tc.serverTunnel)
		})
	}
}

func testQUICHTTPBidirectional(t *testing.T, tunneled, serverTunneled bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, serverKey, _ := ed25519.GenerateKey(nil)
	_, clientKey, _ := ed25519.GenerateKey(nil)
	server, err := quic.NewGateway(serverKey)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	var clientSock net.PacketConn
	var source *net.UDPAddr
	var gate *adnl.Gateway
	if tunneled {
		conn, addr := testTunnel(t, ctx)
		source = addr
		plain, framed := quicwire.Split(observeQUICPadding(t, "client", conn, serverTunneled))
		manager := adnl.NewMultiNetReader(plain)
		defer manager.Close()
		gate = adnl.NewGatewayWithNetManager(clientKey, manager)
		clientSock = framed
	} else {
		socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		clientSock = socket
		source = socket.LocalAddr().(*net.UDPAddr)
		if serverTunneled {
			clientSock = observeQUICPadding(t, "client", socket, false)
		}
		gate = adnl.NewGateway(clientKey)
	}
	if err := gate.StartClient(); err != nil {
		t.Fatal(err)
	}
	defer gate.Close()
	tr := NewTransport(gate, nil, nil, nil, nil, nil)
	defer tr.Stop()
	if tunneled {
		err = tr.EnableQUICTunnel(clientKey, clientSock)
	} else {
		err = tr.EnableQUICWithConn(clientKey, clientSock)
	}
	if err != nil {
		t.Fatal(err)
	}
	adnlAddr := testADNLResponder(t, ctx, serverKey, serverTunneled)
	_, probeKey, _ := ed25519.GenerateKey(nil)
	probeAddr := testADNLResponder(t, ctx, probeKey, false)
	body := bytes.Repeat([]byte("Q"), 1<<20)
	server.SetConnectionHandler(func(peer *quic.Peer) error {
		if peer.RemoteAddr() != source.String() {
			t.Errorf("QUIC source %s, want %s", peer.RemoteAddr(), source)
		}
		chunks := make(chan PushPayloadPart)
		var ready atomic.Bool
		peer.SetQueryHandler(func(ctx context.Context, data []byte) ([]byte, error) {
			var query any
			if err := parseQUICAnswer(data, &query); err != nil {
				return nil, err
			}
			switch req := query.(type) {
			case PushRequest:
				ready.Store(true)
				var received []byte
				for {
					select {
					case part := <-chunks:
						received = append(received, part.Data...)
						if part.Last {
							if !bytes.Equal(received, body) {
								return nil, fmt.Errorf("upload mismatch, got %d bytes", len(received))
							}
							return tl.Serialize(Response{StatusCode: 200}, true)
						}
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
			case PushPayloadPart:
				if req.Seqno != uploadReadySequence && ready.Load() {
					req.Data = bytes.Clone(req.Data)
					select {
					case chunks <- req:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				return tl.Serialize(UploadAck{Ready: ready.Load()}, true)
			case GetNextPayloadPart:
				offset := int(req.Seqno) * int(req.MaxChunkSize)
				end := min(len(body), offset+int(req.MaxChunkSize))
				return tl.Serialize(PayloadPart{Data: body[offset:end], IsLast: end == len(body)}, true)
			default:
				return nil, fmt.Errorf("unexpected HTTP query %T", query)
			}
		})
		return nil
	})
	var socket net.PacketConn
	var serverAddr string
	if serverTunneled {
		conn, addr := testTunnel(t, ctx)
		plain, framed := quicwire.Split(observeQUICPadding(t, "server", conn, tunneled))
		defer plain.Close()
		socket = framed
		serverAddr = addr.String()
	} else {
		socket, err = net.ListenPacket("udp4", "127.0.0.1:0")
		if err == nil {
			serverAddr = socket.LocalAddr().String()
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	observed := socket
	if !serverTunneled {
		if tunneled {
			observed = observeQUICPadding(t, "server", socket, false)
		}
		observed = quicwire.Accept(observed)
	}
	go func() { _ = server.Serve(observed) }()
	if err := server.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	info, err := tr.getOrConnectHTTP(serverKey.Public().(ed25519.PublicKey), adnlAddr, serverAddr)
	if err != nil {
		t.Fatal(err)
	}
	site := &siteInfo{Actor: info, LastSuccess: time.Now().Unix()}
	tr.selectHTTPClient(site, info, info.ActiveClient, false)
	waitForQUIC(t, func() bool {
		info.mx.Lock()
		defer info.mx.Unlock()
		if info.quicClient == nil {
			return false
		}
		if info.quicClient.owner.framed != (tunneled || serverTunneled) {
			t.Fatal("incorrect negotiated QUIC mode")
		}
		return true
	})

	tr.mx.Lock()
	tr.activeSites["fixture.ton"] = site
	tr.mx.Unlock()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://fixture.ton/", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	response, err := tr.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	received, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != 200 || !bytes.Equal(received, body) {
		t.Fatalf("POST status=%d length=%d err=%v", response.StatusCode, len(received), err)
	}
	if tunneled {
		a, err := tr.gate.RegisterClient(probeAddr, probeKey.Public().(ed25519.PublicKey))
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			var caps Capabilities
			if err := a.Query(ctx, GetCapabilities{}, &caps); err != nil {
				t.Fatal(err)
			}
			if caps.Value != CapabilityRLDP2|CapabilityQUIC {
				t.Fatal("ADNL capability response changed")
			}
		}
	}

}

func testADNLResponder(t *testing.T, ctx context.Context, key ed25519.PrivateKey, tunnel bool) string {
	t.Helper()
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	manager := adnl.NewMultiNetReader(socket)
	remote := adnl.NewGatewayWithNetManager(key, manager)
	t.Cleanup(func() { _ = remote.Close(); manager.Close() })
	remote.SetConnectionHandler(func(peer adnl.Peer) error {
		peer.SetQueryHandler(func(q *adnl.MessageQuery) error {
			offer := q.Data.(GetCapabilities).Capabilities
			caps := int64(CapabilityRLDP2)
			if offer&CapabilityQUICEnvelope != 0 && (tunnel || offer&CapabilityQUIC == 0) {
				caps |= CapabilityQUICEnvelope
			} else if !tunnel {
				caps |= CapabilityQUIC
			}
			return peer.Answer(ctx, q.ID, Capabilities{Value: caps | offer&CapabilityPushUpload})
		})
		return nil
	})
	addr := socket.LocalAddr().String()
	if err := remote.StartServer(addr); err != nil {
		t.Fatal(err)
	}
	return addr
}
