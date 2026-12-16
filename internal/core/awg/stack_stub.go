//go:build !with_gvisor

package awg

import (
	"context"
	"net"
	"net/netip"

	wgTun "github.com/amnezia-vpn/amneziawg-go/v3/tun"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

// без gVisor (сборка без тега with_gvisor) endpoint не создаётся
type stackDevice struct{ wgTun.Device }

func newStackDevice(uint32, []netip.Prefix) (*stackDevice, error) {
	return nil, E.New("AmneziaWG: gias собран без with_gvisor")
}

func (*stackDevice) start() {}
func (*stackDevice) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, E.New("AmneziaWG: gias собран без with_gvisor")
}
func (*stackDevice) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, E.New("AmneziaWG: gias собран без with_gvisor")
}
