// Package awg — endpoint AmneziaWG для встроенного sing-box.
//
// В sing-box есть только обычный WireGuard, а без маскировки AmneziaWG (мусорные пакеты,
// паддинги, свои заголовки, защита заголовков) он к серверу AWG не подключится. Здесь —
// урезанная копия wireguard-endpoint из sing-box 1.14.9 (protocol/wireguard и
// transport/wireguard) на библиотеке github.com/amnezia-vpn/amneziawg-go/v3:
//   - только клиент: входящие соединения от пиров не принимаются;
//   - только стек gVisor (без системного интерфейса): трафик туннеля не виден системе,
//     поэтому kill switch и TUN gias его не касаются;
//   - UDP до сервера идёт через dialer sing-box: detour, default_mark, auto_detect_interface.
//
// Тип регистрируется в registry endpoint'ов (core.baseContext), sing-box не форкается.
//
// Код bind.go, stack.go и endpoint.go переработан из sing-box (Copyright (C) 2022 nekohasekai,
// GPL-3.0-or-later); amneziawg-go — MIT (Copyright (C) 2017-2025 WireGuard LLC),
// текст лицензии — licenses/amneziawg-go.txt.
package awg

import (
	"net/netip"
	"strconv"
	"strings"

	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badoption"
)

// Type — тип endpoint'а в конфиге sing-box.
const Type = "amneziawg"

// EndpointOptions — опции endpoint'а amneziawg (секция endpoints конфига sing-box).
type EndpointOptions struct {
	MTU        uint32                           `json:"mtu,omitempty"`
	Address    badoption.Listable[netip.Prefix] `json:"address"`
	PrivateKey string                           `json:"private_key"`
	Peers      []PeerOptions                    `json:"peers,omitempty"`

	// маскировка AmneziaWG; ноль/пусто — как в обычном WireGuard
	Jc   uint32 `json:"jc,omitempty"`
	Jmin uint32 `json:"jmin,omitempty"`
	Jmax uint32 `json:"jmax,omitempty"`
	S1   uint32 `json:"s1,omitempty"`
	S2   uint32 `json:"s2,omitempty"`
	S3   uint32 `json:"s3,omitempty"`
	S4   uint32 `json:"s4,omitempty"`
	H1   Range  `json:"h1,omitempty"`
	H2   Range  `json:"h2,omitempty"`
	H3   Range  `json:"h3,omitempty"`
	H4   Range  `json:"h4,omitempty"`
	I1   string `json:"i1,omitempty"`
	I2   string `json:"i2,omitempty"`
	I3   string `json:"i3,omitempty"`
	I4   string `json:"i4,omitempty"`
	I5   string `json:"i5,omitempty"`
	// AWG 3
	HeaderProtectionKey    string `json:"header_protection_key,omitempty"`
	ContentPaddingAddition Range  `json:"content_padding_addition,omitempty"`
	RekeyAfterTime         Range  `json:"rekey_after_time,omitempty"`
	RekeyTimeout           Range  `json:"rekey_timeout,omitempty"`
	RejectAfterTime        Range  `json:"reject_after_time,omitempty"`
	KeepaliveTimeout       Range  `json:"keepalive_timeout,omitempty"`
	MaxHandshakeAttempts   Range  `json:"max_handshake_attempts,omitempty"`
	// AWG 3.1
	RandomTrailers bool `json:"random_trailers,omitempty"`
	DisableCookies bool `json:"disable_cookies,omitempty"`

	option.DialerOptions
}

// PeerOptions — пир (сервер).
type PeerOptions struct {
	Address                     string                           `json:"address,omitempty"`
	Port                        uint16                           `json:"port,omitempty"`
	PublicKey                   string                           `json:"public_key,omitempty"`
	PreSharedKey                string                           `json:"pre_shared_key,omitempty"`
	AllowedIPs                  badoption.Listable[netip.Prefix] `json:"allowed_ips,omitempty"`
	PersistentKeepaliveInterval Range                            `json:"persistent_keepalive_interval,omitempty"`
}

// Range — число или диапазон «a-b» (так AWG 2+ задаёт H1–H4 и интервалы).
// В JSON — строка или число.
type Range string

func (r *Range) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*r = Range(strings.TrimSpace(s))
		return nil
	}
	var n uint32
	if err := json.Unmarshal(b, &n); err != nil {
		return E.New("ожидается число или диапазон a-b")
	}
	*r = Range(strconv.FormatUint(uint64(n), 10))
	return nil
}

// Valid — пусто, число или диапазон lo-hi (lo ≤ hi), всё в uint32.
func (r Range) Valid() bool {
	if r == "" {
		return true
	}
	lo, hi, isRange := strings.Cut(string(r), "-")
	a, err := strconv.ParseUint(lo, 10, 32)
	if err != nil {
		return false
	}
	if !isRange {
		return true
	}
	b, err := strconv.ParseUint(hi, 10, 32)
	return err == nil && a <= b
}
