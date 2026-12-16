//go:build with_gvisor

package awg_test

// Интеграционный тест на loopback: сервер amneziawg-go в этом же процессе (стек gVisor,
// UDP на 127.0.0.1) и встроенный sing-box с endpoint'ом amneziawg с теми же параметрами
// маскировки. Ключи — свежие, к настоящим серверам тест не обращается.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"gias/internal/core"
	"gias/internal/core/awg"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	tun "github.com/sagernet/sing-tun"
	"golang.org/x/crypto/curve25519"
)

func TestMain(m *testing.M) {
	dir, _ := os.MkdirTemp("", "gias-awg-test")
	os.Chdir(dir) // sing-box может завести файлы в текущей папке
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

type key [32]byte

func newKey(t *testing.T) key {
	var k key
	if _, err := rand.Read(k[:]); err != nil {
		t.Fatal(err)
	}
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	return k
}

func (k key) pub() key {
	var p key
	out, _ := curve25519.X25519(k[:], curve25519.Basepoint)
	copy(p[:], out)
	return p
}
func (k key) b64() string { return base64.StdEncoding.EncodeToString(k[:]) }
func (k key) hex() string { return hex.EncodeToString(k[:]) }

// obf — маскировка, общая для сервера и клиента (AWG 2 + защита заголовков AWG 3)
type obf struct {
	jc, jmin, jmax, s1, s2, s3, s4 int
	h1, h2, h3, h4, cpa, i1        string
	hpk                            key
}

func (o obf) uapi() string {
	return strings.Join([]string{
		"jc=" + strconv.Itoa(o.jc), "jmin=" + strconv.Itoa(o.jmin), "jmax=" + strconv.Itoa(o.jmax),
		"s1=" + strconv.Itoa(o.s1), "s2=" + strconv.Itoa(o.s2), "s3=" + strconv.Itoa(o.s3), "s4=" + strconv.Itoa(o.s4),
		"h1=" + o.h1, "h2=" + o.h2, "h3=" + o.h3, "h4=" + o.h4,
		"header_protection_key=" + o.hpk.hex(), "content_padding_addition=" + o.cpa,
	}, "\n")
}

func (o obf) options(m map[string]any) {
	m["jc"], m["jmin"], m["jmax"] = o.jc, o.jmin, o.jmax
	m["s1"], m["s2"], m["s3"], m["s4"] = o.s1, o.s2, o.s3, o.s4
	m["h1"], m["h2"], m["h3"], m["h4"] = o.h1, o.h2, o.h3, o.h4
	m["header_protection_key"], m["content_padding_addition"] = o.hpk.b64(), o.cpa
	if o.i1 != "" {
		m["i1"] = o.i1
	}
}

var serverIP = netip.MustParseAddr("10.66.0.1")

// startServer — сервер AmneziaWG: TCP-эхо на 10.66.0.1:7000 и UDP-эхо на 10.66.0.1:7001.
func startServer(t *testing.T, sk, clientPub, psk key, o obf) int {
	t.Helper()
	st, err := awg.NewTestStack(1280, []netip.Prefix{netip.PrefixFrom(serverIP, 24)})
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	pc.Close()
	logger := device.NewLogger(device.LogLevelSilent, "")
	dev := device.NewDevice(st.Device(), conn.NewStdNetBind(), logger)
	t.Cleanup(dev.Close)
	cfg := "private_key=" + sk.hex() + "\nlisten_port=" + strconv.Itoa(port) + "\n" + o.uapi() +
		"\npublic_key=" + clientPub.hex() + "\npreshared_key=" + psk.hex() + "\nallowed_ip=10.66.0.2/32"
	if err := dev.IpcSet(cfg); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	addr := tun.AddressFromAddr(serverIP)
	l, err := gonet.ListenTCP(st.Stack(), tcpip.FullAddress{NIC: tun.DefaultNIC, Addr: addr, Port: 7000}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	u, err := gonet.DialUDP(st.Stack(), &tcpip.FullAddress{NIC: tun.DefaultNIC, Addr: addr, Port: 7001}, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { u.Close() })
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := u.ReadFrom(b)
			if err != nil {
				return
			}
			u.WriteTo(b[:n], from)
		}
	}()
	return port
}

func clientConfig(ck, serverPub, psk key, port int, o obf) []byte {
	ep := map[string]any{
		"type": awg.Type, "tag": "awg", "address": []string{"10.66.0.2/32"}, "private_key": ck.b64(), "mtu": 1280,
		"peers": []any{map[string]any{"address": "127.0.0.1", "port": port, "public_key": serverPub.b64(),
			"pre_shared_key": psk.b64(), "allowed_ips": []string{"10.66.0.0/24"}, "persistent_keepalive_interval": 25}},
	}
	o.options(ep)
	b, _ := json.Marshal(map[string]any{
		"log":       map[string]any{"disabled": true},
		"endpoints": []any{ep},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
		"route":     map[string]any{"final": "direct"},
	})
	return b
}

func testObf(t *testing.T) obf {
	return obf{jc: 4, jmin: 40, jmax: 70, s1: 15, s2: 18, s3: 20, s4: 16,
		h1: "100000-100999", h2: "200000-200999", h3: "300000-300999", h4: "400000-400999",
		cpa: "0-24", i1: "<b 0xc0ffee><r 16><t>", hpk: newKey(t)}
}

func TestLoopback(t *testing.T) {
	sk, ck, psk := newKey(t), newKey(t), newKey(t)
	o := testObf(t)
	port := startServer(t, sk, ck.pub(), psk, o)
	tmp, err := core.StartTemp(clientConfig(ck, sk.pub(), psk, port, o))
	if err != nil {
		t.Fatal(err)
	}
	defer tmp.Close()
	dial, ok := tmp.Dialer("awg")
	if !ok {
		t.Fatal("нет исходящего awg: endpoint не найден по тегу")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	c, err := dial(ctx, "tcp", "10.66.0.1:7000")
	if err != nil {
		t.Fatalf("TCP через AmneziaWG: %v", err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	msg := bytes.Repeat([]byte("gias-awg "), 500) // больше MTU: несколько пакетов
	go c.Write(msg)
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("TCP-эхо: %v", err)
	}

	u, err := dial(ctx, "udp", "10.66.0.1:7001")
	if err != nil {
		t.Fatalf("UDP через AmneziaWG: %v", err)
	}
	defer u.Close()
	u.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := u.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 16)
	if n, err := u.Read(b); err != nil || string(b[:n]) != "ping" {
		t.Fatalf("UDP-эхо: %q %v", b[:n], err)
	}
}

// Маскировка действительно работает: с другими H4 и ключом защиты заголовков
// сервер пакеты клиента не принимает.
func TestLoopbackWrongObfuscation(t *testing.T) {
	sk, ck, psk := newKey(t), newKey(t), newKey(t)
	o := testObf(t)
	port := startServer(t, sk, ck.pub(), psk, o)
	bad := o
	bad.hpk = newKey(t)
	tmp, err := core.StartTemp(clientConfig(ck, sk.pub(), psk, port, bad))
	if err != nil {
		t.Fatal(err)
	}
	defer tmp.Close()
	dial, _ := tmp.Dialer("awg")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if c, err := dial(ctx, "tcp", "10.66.0.1:7000"); err == nil {
		c.Close()
		t.Fatal("подключились с чужим ключом защиты заголовков")
	}
}
