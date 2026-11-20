package transport

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xssnick/tonutils-go/adnl"
	"github.com/xssnick/tonutils-go/adnl/rldp"
)

func TestRLDPConnectSurvivesIdle(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := adnl.NewGatewayWithNetManager(key, adnl.NewSingleNetReader(func(string) (net.PacketConn, error) {
		return socket, nil
	}))
	backend, origin := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	uploaded := make(chan []byte, 1)
	var uploadIdle, downloadIdle atomic.Int32
	var workers sync.WaitGroup
	var admission sync.Mutex
	stopped := false
	t.Cleanup(func() {
		cancel()
		admission.Lock()
		stopped = true
		admission.Unlock()
		_ = backend.Close()
		_ = origin.Close()
		_ = server.Close()
		_ = socket.Close()
		workers.Wait()
	})
	server.SetConnectionHandler(func(peer adnl.Peer) error {
		remote := rldp.NewClientV2(peer)
		download := &payloadStream{Data: tunnelReader{backend}, Tunnel: true}
		remote.SetOnQuery(func(transferID []byte, query *rldp.Query) error {
			admission.Lock()
			if stopped {
				admission.Unlock()
				return context.Canceled
			}
			workers.Add(1)
			admission.Unlock()
			owned := *query
			owned.ID = append([]byte(nil), query.ID...)
			transferID = append([]byte(nil), transferID...)
			switch req := query.Data.(type) {
			case Request:
				req.ID = append([]byte(nil), req.ID...)
				owned.Data = req
			case GetNextPayloadPart:
				req.ID = append([]byte(nil), req.ID...)
				owned.Data = req
			}
			go func() {
				defer workers.Done()
				switch req := owned.Data.(type) {
				case Request:
					if err := remote.SendAnswer(ctx, owned.MaxAnswerSize, owned.Timeout, owned.ID, transferID, Response{StatusCode: 200}); err != nil {
						return
					}
					for seq := int32(0); ; seq++ {
						var part PayloadPart
						if err := remote.DoQuery(ctx, _RLDPMaxAnswerSize, GetNextPayloadPart{ID: req.ID, Seqno: seq, MaxChunkSize: _ChunkSize}, &part); err != nil {
							return
						}
						if len(part.Data) == 0 {
							uploadIdle.Add(1)
						} else {
							select {
							case uploaded <- append([]byte(nil), part.Data...):
							case <-ctx.Done():
								return
							}
						}
						if part.IsLast {
							return
						}
					}
				case GetNextPayloadPart:
					part, err := handleGetPart(req, download)
					if err != nil {
						return
					}
					if len(part.Data) == 0 {
						downloadIdle.Add(1)
					}
					_ = remote.SendAnswer(ctx, owned.MaxAnswerSize, owned.Timeout, owned.ID, transferID, part)
				}
			}()
			return nil
		})
		return nil
	})
	if err := server.StartServer(socket.LocalAddr().String()); err != nil {
		t.Fatal(err)
	}
	_, clientKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := adnl.NewGatewayWithNetManager(clientKey, adnl.NewSingleNetReader(func(string) (net.PacketConn, error) {
		return net.ListenPacket("udp4", "127.0.0.1:0")
	}))
	t.Cleanup(func() { _ = client.Close() })
	if err := client.StartClient(); err != nil {
		t.Fatal(err)
	}
	peer, err := client.RegisterClient(socket.LocalAddr().String(), pub)
	if err != nil {
		t.Fatal(err)
	}
	ready, stopReady := context.WithTimeout(ctx, 3*time.Second)
	defer stopReady()
	if _, err := peer.Ping(ready); err != nil {
		t.Fatal(err)
	}
	transport := NewTransport(client, nil, nil, nil, nil, nil)
	t.Cleanup(transport.Stop)
	remote := rldp.NewClientV2(peer)
	remote.SetOnQuery(transport.dispatchRLDPQuery(remote))
	const host = "example.ton"
	transport.mx.Lock()
	transport.activeSites[host] = &siteInfo{Actor: &rldpInfo{ActiveClient: remote, LastUsed: time.Now().Unix()}, LastSuccess: time.Now().Unix()}
	transport.mx.Unlock()
	tunnel, err := transport.Connect(ctx, host, host+":443")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tunnel.Close() })
	downloader := make(chan error, 1)
	go func() {
		buf := make([]byte, len("download resumed"))
		_, err := io.ReadFull(tunnel, buf)
		if err == nil && string(buf) != "download resumed" {
			err = fmt.Errorf("download = %q", buf)
		}
		downloader <- err
	}()
	select {
	case <-time.After(16 * time.Second):
	case <-tunnel.ctx.Done():
		t.Fatalf("idle CONNECT closed before data resumed: %v", tunnel.ctx.Err())
	case err := <-downloader:
		t.Fatalf("idle download ended before data resumed: %v", err)
	}
	if uploadIdle.Load() < 2 || downloadIdle.Load() < 2 {
		t.Fatalf("missing idle parts: upload=%d download=%d", uploadIdle.Load(), downloadIdle.Load())
	}
	uploadDone := make(chan error, 1)
	go func() { _, err := tunnel.Write([]byte("upload resumed")); uploadDone <- err }()
	select {
	case data := <-uploaded:
		if string(data) != "upload resumed" {
			t.Fatalf("upload = %q", data)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("upload did not resume")
	}
	if err := <-uploadDone; err != nil {
		t.Fatal(err)
	}
	_ = origin.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if _, err := origin.Write([]byte("download resumed")); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-downloader:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("download did not resume")
	}
}
