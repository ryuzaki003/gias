package awg

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// Register добавляет тип amneziawg в registry endpoint'ов sing-box.
func Register(registry *endpoint.Registry) {
	endpoint.Register[EndpointOptions](registry, Type, NewEndpoint)
}

var (
	_ adapter.Endpoint                = (*Endpoint)(nil)
	_ adapter.InterfaceUpdateListener = (*Endpoint)(nil)
)

// Endpoint — клиент AmneziaWG. Конструктор только проверяет опции: устройство и стек
// создаются при запуске, поэтому проверка конфига (core.Check: создать и закрыть,
// не запуская) ничего не оставляет после себя.
type Endpoint struct {
	endpoint.Adapter
	ctx        context.Context
	dnsRouter  adapter.DNSRouter
	logger     log.ContextLogger
	options    EndpointOptions
	deviceIPC  string
	peers      []peerConfig
	dialer     N.Dialer
	domainPeer bool

	access  sync.Mutex // запуск, остановка, смена сети
	stack   *stackDevice
	device  *device.Device
	started atomic.Bool
}

func NewEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options EndpointOptions) (adapter.Endpoint, error) {
	ipc, err := deviceIPC(options)
	if err != nil {
		return nil, err
	}
	peers, err := parsePeers(options.Peers)
	if err != nil {
		return nil, err
	}
	if len(options.Address) == 0 {
		return nil, E.New("нет address")
	}
	if options.MTU == 0 {
		options.MTU = 1408 // как у WireGuard в sing-box
	}
	domainPeer := common.Any(peers, func(p peerConfig) bool { return p.destination.IsDomain() })
	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:          ctx,
		Options:          options.DialerOptions,
		RemoteIsDomain:   domainPeer,
		ResolverOnDetour: true,
	})
	if err != nil {
		return nil, err
	}
	return &Endpoint{
		Adapter:    endpoint.NewAdapterWithDialerOptions(Type, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.DialerOptions),
		ctx:        ctx,
		dnsRouter:  service.FromContext[adapter.DNSRouter](ctx),
		logger:     logger,
		options:    options,
		deviceIPC:  ipc,
		peers:      peers,
		dialer:     outboundDialer,
		domainPeer: domainPeer,
	}, nil
}

func (e *Endpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		scope.Add(e.close)
	case adapter.StartStateStart:
		if !e.domainPeer {
			return e.start()
		}
	case adapter.StartStatePostStart:
		// адрес сервера — домен: разрешить его можно, когда DNS sing-box уже работает
		if e.domainPeer {
			return e.start()
		}
	}
	return nil
}

func (e *Endpoint) start() error {
	e.access.Lock()
	defer e.access.Unlock()
	endpoints := make([]netip.AddrPort, len(e.peers))
	for i, p := range e.peers {
		endpoints[i] = p.endpoint
		if p.destination.IsDomain() {
			var query adapter.DNSQueryOptions
			if rd, ok := e.dialer.(dialer.ResolveDialer); ok {
				query = rd.QueryOptions()
			}
			addrs, err := e.dnsRouter.Lookup(e.ctx, p.destination.Fqdn, query)
			if err != nil {
				return E.Cause(err, "разрешить адрес сервера ", p.destination.Fqdn)
			}
			if len(addrs) == 0 {
				return E.New("адрес сервера ", p.destination.Fqdn, " не разрешился")
			}
			endpoints[i] = netip.AddrPortFrom(addrs[0], p.destination.Port)
		}
	}
	destination := M.Socksaddr{Addr: netip.IPv4Unspecified()}
	if len(endpoints) == 1 {
		destination = M.SocksaddrFromNetIP(endpoints[0])
	}
	st, err := newStackDevice(e.options.MTU, e.options.Address)
	if err != nil {
		return err
	}
	bind := newClientBind(e.ctx, e.logger, e.dialer, destination)
	st.start()
	logger := &device.Logger{
		Verbosef: func(format string, args ...any) {
			e.logger.Debug(fmt.Sprintf(strings.ToLower(format), args...))
		},
		Errorf: func(format string, args ...any) {
			e.logger.Error(fmt.Sprintf(strings.ToLower(format), args...))
		},
	}
	dev := device.NewDevice(st, bind, logger)
	var ipc strings.Builder
	ipc.WriteString(e.deviceIPC)
	for i, p := range e.peers {
		ipc.WriteString(p.ipcLines(endpoints[i]))
	}
	// в ошибку не попадает сам конфиг: в нём приватный ключ
	if err := dev.IpcSet(ipc.String()); err != nil {
		dev.Close()
		return E.Cause(err, "настройка AmneziaWG")
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return E.Cause(err, "запуск AmneziaWG")
	}
	e.stack, e.device = st, dev
	e.started.Store(true)
	return nil
}

func (e *Endpoint) close() error {
	e.access.Lock()
	defer e.access.Unlock()
	e.started.Store(false)
	if e.device != nil {
		e.device.Close() // закрывает и стек (tun-устройство)
		e.device, e.stack = nil, nil
	}
	return nil
}

// InterfaceUpdated — сменилась сеть: открыть UDP до сервера заново (новый интерфейс).
func (e *Endpoint) InterfaceUpdated(ctx context.Context) {
	if !e.started.Load() {
		return
	}
	go func() {
		e.access.Lock()
		defer e.access.Unlock()
		if ctx.Err() != nil || e.device == nil {
			return
		}
		if err := e.device.BindUpdate(); err != nil {
			e.logger.Error(E.Cause(err, "update bind"))
		}
	}()
}

func (e *Endpoint) ready() (*stackDevice, error) {
	if !e.started.Load() {
		return nil, E.New("AmneziaWG is not ready yet")
	}
	e.access.Lock()
	st := e.stack
	e.access.Unlock()
	if st == nil {
		return nil, E.New("AmneziaWG is not ready yet")
	}
	return st, nil
}

func (e *Endpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch network {
	case N.NetworkTCP:
		e.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		e.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	st, err := e.ready()
	if err != nil {
		return nil, err
	}
	if network == N.NetworkTCP {
		// как у обычных исходящих sing-box: мёртвый сервер не держит подключение дольше 15 с
		// (на все адреса домена вместе — их пробуют по очереди)
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, C.TCPTimeout)
		defer cancel()
	}
	if destination.IsDomain() {
		addrs, err := e.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, err
		}
		return N.DialSerial(ctx, st, network, destination, addrs)
	}
	if !destination.Addr.IsValid() {
		return nil, E.New("invalid destination: ", destination)
	}
	return st.DialContext(ctx, network, destination)
}

func (e *Endpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	e.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	st, err := e.ready()
	if err != nil {
		return nil, err
	}
	if destination.IsDomain() {
		addrs, err := e.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, err
		}
		conn, addr, err := N.ListenSerial(ctx, st, destination, addrs)
		if err != nil {
			return nil, err
		}
		return bufio.NewNATPacketConn(bufio.NewPacketConn(conn), M.SocksaddrFrom(addr, destination.Port), destination), nil
	}
	return st.ListenPacket(ctx, destination)
}
