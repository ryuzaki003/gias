package awg

import (
	"net/netip"

	wgTun "github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
)

// TestStack — стек gVisor для сервера AmneziaWG в тестах.
type TestStack struct{ d *stackDevice }

func NewTestStack(mtu uint32, addr []netip.Prefix) (*TestStack, error) {
	d, err := newStackDevice(mtu, addr)
	if err != nil {
		return nil, err
	}
	d.start()
	return &TestStack{d}, nil
}

func (t *TestStack) Device() wgTun.Device { return t.d }
func (t *TestStack) Stack() *stack.Stack  { return t.d.stack }
