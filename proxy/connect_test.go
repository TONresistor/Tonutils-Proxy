package proxy

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestConnectDirectionalEOF(t *testing.T) {
	for _, backendFirst := range []bool{false, true} {
		name := "upload EOF preserves buffered bytes and response"
		if backendFirst {
			name = "backend EOF preserves upload"
		}
		t.Run(name, func(t *testing.T) {
			origin, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer origin.Close()
			payload := bytes.Repeat([]byte("data"), 3*1024*1024/4)
			result := make(chan error, 1)
			go func() {
				conn, err := origin.Accept()
				if err != nil {
					result <- err
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				if backendFirst {
					if _, err := conn.Write([]byte("server-finished")); err != nil {
						result <- err
						return
					}
					if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
						result <- err
						return
					}
				}
				got, err := io.ReadAll(conn)
				if err == nil && !bytes.Equal(got, payload) {
					err = fmt.Errorf("origin got %d bytes, want %d", len(got), len(payload))
				}
				if err == nil && !backendFirst {
					_, err = conn.Write(append([]byte("after-eof:"), got...))
				}
				result <- err
			}()
			handled := make(chan error, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				upstream, err := net.Dial("tcp", origin.Addr().String())
				if err != nil {
					handled <- err
					return
				}
				defer upstream.Close()
				_ = upstream.SetDeadline(time.Now().Add(5 * time.Second))
				conn, buffer, err := w.(http.Hijacker).Hijack()
				if err != nil {
					handled <- err
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				stop := context.AfterFunc(r.Context(), func() { _ = upstream.Close() })
				defer stop()
				relayConnect(conn, buffer, upstream.(*net.TCPConn))
				handled <- r.Context().Err()
			}))
			defer server.Close()
			raw, err := net.Dial("tcp", server.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
			headers := []byte("CONNECT manifesto.ton:443 HTTP/1.1\r\nHost: manifesto.ton:443\r\n\r\n")
			buffered := 0
			if !backendFirst {
				buffered = 2048
			}
			if _, err := raw.Write(append(headers, payload[:buffered]...)); err != nil {
				t.Fatal(err)
			}
			reader := bufio.NewReader(raw)
			status, err := reader.ReadString('\n')
			if err != nil || status != "HTTP/1.1 200 Connection Established\r\n" {
				t.Fatalf("CONNECT: %q %v", status, err)
			}
			if line, err := reader.ReadString('\n'); err != nil || line != "\r\n" {
				t.Fatalf("headers: %q %v", line, err)
			}
			if backendFirst {
				got, err := io.ReadAll(reader)
				if err != nil || string(got) != "server-finished" {
					t.Fatalf("backend EOF: %q %v", got, err)
				}
			}
			if _, err := raw.Write(payload[buffered:]); err != nil {
				t.Fatal(err)
			}
			if err := raw.(*net.TCPConn).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if !backendFirst {
				got, err := io.ReadAll(reader)
				if err != nil || !bytes.Equal(got, append([]byte("after-eof:"), payload...)) {
					t.Fatalf("response after EOF: %d bytes, %v", len(got), err)
				}
			}
			if err := <-result; err != nil {
				t.Fatal(err)
			}
			if err := <-handled; err != nil {
				t.Fatalf("hijacked upload EOF canceled request: %v", err)
			}
		})
	}
}
