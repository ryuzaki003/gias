package awg

// Копия ClientBind из sing-box (transport/wireguard/client_bind.go) для amneziawg-go:
// UDP до сервера открывается через dialer sing-box (detour, метка gias, выбор интерфейса).
// Поле reserved обычного WireGuard убрано: у AWG байты 1–3 — часть заголовка (H1–H4),
// их нельзя ни затирать при приёме, ни подменять при отправке.

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var _ conn.Bind = (*clientBind)(nil)

type clientBind struct {
	ctx         context.Context
	logger      logger.Logger
	bindCtx     context.Context
	bindDone    context.CancelFunc
	dialer      N.Dialer
	connAccess  sync.Mutex
	conn        atomic.Pointer[wireConn]
	done        chan struct{}
	destination M.Socksaddr
}

func newClientBind(ctx context.Context, logger logger.Logger, dialer N.Dialer, destination M.Socksaddr) *clientBind {
	return &clientBind{ctx: ctx, logger: logger, dialer: dialer, done: make(chan struct{}), destination: destination}
}

func (c *clientBind) connect() (*wireConn, error) {
	serverConn := c.conn.Load()
	if serverConn != nil {
		select {
		case <-serverConn.done:
		default:
			return serverConn, nil
		}
	}
	c.connAccess.Lock()
	defer c.connAccess.Unlock()
	select {
	case <-c.done:
		return nil, net.ErrClosed
	default:
	}
	serverConn = c.conn.Load()
	if serverConn != nil {
		select {
		case <-serverConn.done:
		default:
			return serverConn, nil
		}
	}
	udpConn, err := c.dialer.ListenPacket(c.bindCtx, c.destination)
	if err != nil {
		return nil, err
	}
	serverConn = &wireConn{PacketConn: bufio.NewPacketConn(udpConn), done: make(chan struct{})}
	c.conn.Store(serverConn)
	return serverConn, nil
}

func (c *clientBind) Open(port uint16) (fns []conn.ReceiveFunc, actualPort uint16, err error) {
	select {
	case <-c.done:
		c.done = make(chan struct{})
	default:
	}
	c.bindCtx, c.bindDone = context.WithCancel(c.ctx)
	return []conn.ReceiveFunc{c.receive}, 0, nil
}

func (c *clientBind) receive(packets [][]byte, sizes []int, eps []conn.Endpoint) (count int, err error) {
	udpConn, err := c.connect()
	if err != nil {
		select {
		case <-c.done:
			return 0, net.ErrClosed
		default:
		}
		c.logger.Error(E.Cause(err, "connect to server"))
		select {
		case <-c.done:
			return 0, net.ErrClosed
		case <-time.After(time.Second):
		}
		return 0, nil
	}
	n, addr, err := udpConn.ReadFrom(packets[0])
	if err != nil {
		udpConn.Close()
		select {
		case <-c.done:
			return 0, net.ErrClosed
		default:
			c.logger.Error(E.Cause(err, "read packet"))
		}
		return 0, nil
	}
	sizes[0] = n
	eps[0] = remoteEndpoint(M.SocksaddrFromNet(addr).Unwrap().AddrPort())
	return 1, nil
}

func (c *clientBind) Close() error {
	select {
	case <-c.done:
	default:
		close(c.done)
	}
	if c.bindDone != nil {
		c.bindDone()
	}
	c.connAccess.Lock()
	defer c.connAccess.Unlock()
	common.Close(common.PtrOrNil(c.conn.Load()))
	return nil
}

// SetMark — метку ставит dialer sing-box (route.default_mark), здесь не нужно.
func (c *clientBind) SetMark(mark uint32) error { return nil }

func (c *clientBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	udpConn, err := c.connect()
	if err != nil {
		time.Sleep(time.Second)
		return err
	}
	destination := M.SocksaddrFromNetIP(netip.AddrPort(ep.(remoteEndpoint))).UDPAddr()
	for _, b := range bufs {
		if _, err = udpConn.WriteTo(b, destination); err != nil {
			udpConn.Close()
			return err
		}
	}
	return nil
}

func (c *clientBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return remoteEndpoint(ap), nil
}

func (c *clientBind) BatchSize() int { return 1 }

type wireConn struct {
	net.PacketConn
	access sync.Mutex
	done   chan struct{}
}

func (w *wireConn) Close() error {
	w.access.Lock()
	defer w.access.Unlock()
	select {
	case <-w.done:
		return net.ErrClosed
	default:
	}
	w.PacketConn.Close()
	close(w.done)
	return nil
}

var _ conn.Endpoint = remoteEndpoint{}

type remoteEndpoint netip.AddrPort

func (e remoteEndpoint) ClearSrc()           {}
func (e remoteEndpoint) SrcToString() string { return "" }
func (e remoteEndpoint) DstToString() string { return netip.AddrPort(e).String() }
func (e remoteEndpoint) DstToBytes() []byte {
	b, _ := netip.AddrPort(e).MarshalBinary()
	return b
}
func (e remoteEndpoint) DstIP() netip.Addr { return netip.AddrPort(e).Addr() }
func (e remoteEndpoint) SrcIP() netip.Addr { return netip.Addr{} }
