package transport

import (
	"sync"

	"github.com/rs/zerolog/log"
	"github.com/xssnick/tonutils-go/adnl/quic"
)

type quicClient struct {
	peer         *quic.Peer
	mx           sync.Mutex
	onDisconnect func()
	closed       bool
}

func newQUICClient(peer *quic.Peer) *quicClient {
	c := &quicClient{peer: peer}
	peer.SetDisconnectHandler(func(*quic.Peer) { c.disconnect() })
	return c
}

func (c *quicClient) Close() {
	c.disconnect()
	if err := c.peer.Close(); err != nil {
		log.Debug().Err(err).Msg("failed to close QUIC peer")
	}
}

func (c *quicClient) disconnect() {
	c.mx.Lock()
	if c.closed {
		c.mx.Unlock()
		return
	}
	c.closed = true
	handler := c.onDisconnect
	c.onDisconnect = nil
	c.mx.Unlock()
	if handler != nil {
		handler()
	}
}

func (c *quicClient) SetOnDisconnect(handler func()) {
	c.mx.Lock()
	if c.closed {
		c.mx.Unlock()
		if handler != nil {
			handler()
		}
		return
	}
	c.onDisconnect = handler
	c.mx.Unlock()
}
