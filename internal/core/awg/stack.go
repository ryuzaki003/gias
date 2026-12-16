//go:build with_gvisor

package awg

// Копия stackDevice из sing-box (transport/wireguard/device_stack.go и device_stack_gonet.go)
// для amneziawg-go: TCP/IP-стек gVisor внутри процесса вместо системного интерфейса.
// Обработчиков входящих соединений нет: endpoint — только клиент.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"

	wgTun "github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv6"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/waiter"
	tun "github.com/sagernet/sing-tun"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var _ wgTun.Device = (*stackDevice)(nil)

type stackDevice struct {
	stack        *stack.Stack
	mtu          uint32
	events       chan wgTun.Event
	outbound     chan *stack.PacketBuffer
	done         chan struct{}
	closeOnce    sync.Once
	dispatcher   stack.NetworkDispatcher
	inet4Address netip.Addr
	inet6Address netip.Addr
}

func newStackDevice(mtu uint32, address []netip.Prefix) (*stackDevice, error) {
	d := &stackDevice{
		mtu:      mtu,
		events:   make(chan wgTun.Event, 1),
		outbound: make(chan *stack.PacketBuffer, 256),
		done:     make(chan struct{}),
	}
	ipStack, err := tun.NewGVisorStackWithOptions((*wireEndpoint)(d), stack.NICOptions{}, true)
	if err != nil {
		return nil, err
	}
	for _, prefix := range address {
		protoAddr := tcpip.ProtocolAddress{AddressWithPrefix: tcpip.AddressWithPrefix{
			Address: tun.AddressFromAddr(prefix.Addr()), PrefixLen: prefix.Bits(),
		}}
		if prefix.Addr().Is4() {
			d.inet4Address = prefix.Addr()
			protoAddr.Protocol = ipv4.ProtocolNumber
		} else {
			d.inet6Address = prefix.Addr()
			protoAddr.Protocol = ipv6.ProtocolNumber
		}
		if gErr := ipStack.AddProtocolAddress(tun.DefaultNIC, protoAddr, stack.AddressProperties{}); gErr != nil {
			ipStack.Close()
			return nil, E.New("parse local address ", protoAddr.AddressWithPrefix, ": ", gErr.String())
		}
	}
	d.stack = ipStack
	return d, nil
}

func (d *stackDevice) bindAddress(destination M.Socksaddr) (tcpip.FullAddress, tcpip.NetworkProtocolNumber, error) {
	bind := tcpip.FullAddress{NIC: tun.DefaultNIC}
	if destination.IsIPv4() {
		if !d.inet4Address.IsValid() {
			return bind, 0, E.New("missing IPv4 local address")
		}
		bind.Addr = tun.AddressFromAddr(d.inet4Address)
		return bind, header.IPv4ProtocolNumber, nil
	}
	if !d.inet6Address.IsValid() {
		return bind, 0, E.New("missing IPv6 local address")
	}
	bind.Addr = tun.AddressFromAddr(d.inet6Address)
	return bind, header.IPv6ProtocolNumber, nil
}

func (d *stackDevice) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	addr := tcpip.FullAddress{NIC: tun.DefaultNIC, Port: destination.Port, Addr: tun.AddressFromAddr(destination.Addr)}
	bind, proto, err := d.bindAddress(destination)
	if err != nil {
		return nil, err
	}
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		c, err := dialTCPWithBind(ctx, d.stack, bind, addr, proto)
		if err != nil {
			return nil, err
		}
		return c, nil
	case N.NetworkUDP:
		c, err := gonet.DialUDP(d.stack, &bind, &addr, proto)
		if err != nil {
			return nil, err
		}
		return c, nil
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
}

func (d *stackDevice) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	bind, proto, err := d.bindAddress(destination)
	if err != nil {
		return nil, err
	}
	c, err := gonet.DialUDP(d.stack, &bind, nil, proto)
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (d *stackDevice) start() { d.events <- wgTun.EventUp }

func (d *stackDevice) File() *os.File { return nil }

func (d *stackDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case packet, ok := <-d.outbound:
		if !ok {
			return 0, os.ErrClosed
		}
		defer packet.DecRef()
		var n int
		for _, view := range packet.AsSlices() {
			n += copy(bufs[0][offset+n:], view)
		}
		sizes[0] = n
		return 1, nil
	case <-d.done:
		return 0, os.ErrClosed
	}
}

func (d *stackDevice) Write(bufs [][]byte, offset int) (count int, err error) {
	for _, b := range bufs {
		b = b[offset:]
		if len(b) == 0 {
			continue
		}
		var proto tcpip.NetworkProtocolNumber
		switch header.IPVersion(b) {
		case header.IPv4Version:
			proto = header.IPv4ProtocolNumber
		case header.IPv6Version:
			proto = header.IPv6ProtocolNumber
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
		d.dispatcher.DeliverNetworkPacket(proto, pkt)
		pkt.DecRef()
		count++
	}
	return
}

func (d *stackDevice) MTU() (int, error)          { return int(d.mtu), nil }
func (d *stackDevice) Name() (string, error)      { return "gias-awg", nil }
func (d *stackDevice) Events() <-chan wgTun.Event { return d.events }
func (d *stackDevice) BatchSize() int             { return 1 }
func (d *stackDevice) Inet4Address() netip.Addr   { return d.inet4Address }
func (d *stackDevice) Inet6Address() netip.Addr   { return d.inet6Address }

func (d *stackDevice) Close() error {
	d.closeOnce.Do(func() {
		close(d.done)
		close(d.events)
		d.stack.Close()
		for _, ep := range d.stack.CleanupEndpoints() {
			ep.Abort()
		}
		d.stack.Wait()
	})
	return nil
}

var _ stack.LinkEndpoint = (*wireEndpoint)(nil)

type wireEndpoint stackDevice

func (ep *wireEndpoint) MTU() uint32                           { return ep.mtu }
func (ep *wireEndpoint) SetMTU(mtu uint32)                     {}
func (ep *wireEndpoint) MaxHeaderLength() uint16               { return 0 }
func (ep *wireEndpoint) LinkAddress() tcpip.LinkAddress        { return "" }
func (ep *wireEndpoint) SetLinkAddress(addr tcpip.LinkAddress) {}
func (ep *wireEndpoint) Capabilities() stack.LinkEndpointCapabilities {
	return stack.CapabilityRXChecksumOffload
}
func (ep *wireEndpoint) Attach(dispatcher stack.NetworkDispatcher) { ep.dispatcher = dispatcher }
func (ep *wireEndpoint) IsAttached() bool                          { return ep.dispatcher != nil }
func (ep *wireEndpoint) Wait()                                     {}
func (ep *wireEndpoint) ARPHardwareType() header.ARPHardwareType   { return header.ARPHardwareNone }
func (ep *wireEndpoint) AddHeader(buffer *stack.PacketBuffer)      {}
func (ep *wireEndpoint) ParseHeader(ptr *stack.PacketBuffer) bool  { return true }
func (ep *wireEndpoint) Close()                                    {}
func (ep *wireEndpoint) SetOnCloseAction(f func())                 {}

func (ep *wireEndpoint) WritePackets(list stack.PacketBufferList) (int, tcpip.Error) {
	for _, pkt := range list.AsSlice() {
		pkt.IncRef()
		select {
		case <-ep.done:
			pkt.DecRef()
			return 0, &tcpip.ErrClosedForSend{}
		case ep.outbound <- pkt:
		}
	}
	return list.Len(), nil
}

// dialTCPWithBind — TCP-соединение внутри стека с заданным локальным адресом
// (из sing-box: gonet.DialTCP не умеет выбирать адрес, а он нужен для IPv4/IPv6).
func dialTCPWithBind(ctx context.Context, s *stack.Stack, localAddr, remoteAddr tcpip.FullAddress, network tcpip.NetworkProtocolNumber) (*gonet.TCPConn, error) {
	var wq waiter.Queue
	ep, err := s.NewEndpoint(tcp.ProtocolNumber, network, &wq)
	if err != nil {
		return nil, errors.New(err.String())
	}
	waitEntry, notifyCh := waiter.NewChannelEntry(waiter.WritableEvents)
	wq.EventRegister(&waitEntry)
	defer wq.EventUnregister(&waitEntry)
	select {
	case <-ctx.Done():
		ep.Close()
		return nil, ctx.Err()
	default:
	}
	if localAddr != (tcpip.FullAddress{}) {
		if err = ep.Bind(localAddr); err != nil {
			ep.Close()
			return nil, fmt.Errorf("ep.Bind(%+v) = %s", localAddr, err)
		}
	}
	err = ep.Connect(remoteAddr)
	if _, ok := err.(*tcpip.ErrConnectStarted); ok {
		select {
		case <-ctx.Done():
			ep.Close()
			return nil, ctx.Err()
		case <-notifyCh:
		}
		err = ep.LastError()
	}
	if err != nil {
		ep.Close()
		return nil, &net.OpError{
			Op: "connect", Net: "tcp",
			Addr: M.SocksaddrFromNetIP(netip.AddrPortFrom(tun.AddrFromAddress(remoteAddr.Addr), remoteAddr.Port)).TCPAddr(),
			Err:  errors.New(err.String()),
		}
	}
	ep.SocketOptions().SetKeepAlive(true)
	return gonet.NewTCPConn(&wq, ep), nil
}
