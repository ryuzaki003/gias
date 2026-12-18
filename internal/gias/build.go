package gias

import (
	"bytes"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"

	"gias/internal/platform"
)

// Group — группа пары «сервисы → цель» в state.json.
type Group struct {
	Tag      string   `json:"tag"`
	Auto     *string  `json:"auto"` // nil — серверов нет, группа заблокирована
	Services []string `json:"services"`
	Servers  int      `json:"servers"`
	Members  []string `json:"members"`
}

func targetLabel(t Target, subs []*SubState) string {
	switch t.Type {
	case "country":
		return ccToFlag(t.Value) + " " + t.Value
	case "sub":
		if t.Value == OwnSource {
			return ownLabel
		}
		for _, ss := range subs {
			if ss.ID == t.Value {
				return ss.Group
			}
		}
		return subGroupLabel(t.Value)
	}
	return "★ " + t.Value
}

func targetMembers(t Target, servers []*Server) []*Server {
	if t.Type == "sub" {
		return sourceMembers(t.Value, servers)
	}
	var out []*Server
	for _, s := range servers {
		if t.Type == "country" && s.Country == t.Value ||
			t.Type != "country" && strings.Contains(strings.ToLower(s.Name), strings.ToLower(t.Value)) {
			out = append(out, s)
		}
	}
	return out
}

// sourceMembers — серверы подписки (или своих серверов) для её группы: те, что годятся в общий
// пул (без российских выходов, WARP и исключённых); если таких нет — все её серверы.
func sourceMembers(source string, servers []*Server) []*Server {
	var pool, all []*Server
	for _, s := range servers {
		if s.Source == source {
			all = append(all, s)
			if s.InPool {
				pool = append(pool, s)
			}
		}
	}
	if len(pool) > 0 {
		return pool
	}
	return all
}

func dohServer(raw, tag, detour string) Obj {
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, _ := url.Parse(raw)
	srv := Obj{"type": "https", "tag": tag, "server": u.Hostname()}
	if p := u.Port(); p != "" {
		var n int
		fmt.Sscan(p, &n)
		srv["server_port"] = n
	}
	if u.Path != "" && u.Path != "/dns-query" {
		srv["path"] = u.Path
	}
	if detour != "" {
		srv["detour"] = detour
	}
	return srv
}

// groupOutbounds — группа = селектор (авто или сервер вручную) + urltest внутри.
func groupOutbounds(label string, members []*Server) []any {
	auto := label + AutoSuffix
	names := []any{}
	for _, s := range members {
		names = append(names, s.Name)
	}
	return []any{
		Obj{"type": "selector", "tag": label, "outbounds": append([]any{auto}, names...), "default": auto,
			"interrupt_exist_connections": true},
		Obj{"type": "urltest", "tag": auto, "outbounds": names, "url": TestURL, "interval": "30s",
			"tolerance": 150, "idle_timeout": "30m", "interrupt_exist_connections": true},
	}
}

func strs(a []string) []any {
	out := make([]any, len(a))
	for i, x := range a {
		out[i] = x
	}
	return out
}

func cloneObj(o Obj) Obj {
	c := Obj{}
	for k, v := range o {
		c[k] = v
	}
	return c
}

// buildConfig — конфиг встроенного sing-box.
func (r *run) buildConfig(st Settings, servers []*Server, subs []*SubState, clashSecret string) (Obj, []Group, []string, error) {
	defs := map[string]Obj{}
	var order []string
	var problems []string
	rs := func(set RuleSet, path string) string {
		if _, ok := defs[set.File]; ok {
			return set.File
		}
		if path == "" {
			path = r.ensureRuleSet(set)
		}
		if path == "" {
			problems = append(problems, "список "+set.File+" недоступен")
			return ""
		}
		defs[set.File] = Obj{"type": "local", "tag": set.File, "format": "binary", "path": path}
		order = append(order, set.File)
		return set.File
	}

	var pool []*Server
	for _, s := range servers {
		if s.InPool {
			pool = append(pool, s)
		}
	}
	if len(pool) == 0 {
		return nil, nil, nil, Fail{"в общем пуле нет ни одного сервера — проверьте исключения пула"}
	}
	groups := groupOutbounds(PoolTag, pool)

	// DNS-серверы
	// профиль провайдера выбранной подписки: списки «напрямую» и DNS
	ruSub := ruProvider(st, subs)
	dnsDirect, dnsRemote := st.DNS.Direct, st.DNS.Remote
	if ruSub != nil {
		dnsDirect = or(ds(ruSub.prov["DomesticDNSDomain"]), dnsDirect)
		dnsRemote = or(ds(ruSub.prov["RemoteDNSDomain"]), dnsRemote)
	}
	dnsServers := []any{dohServer(dnsDirect, "dns-direct", ""), dohServer(dnsRemote, "dns-remote", PoolTag),
		Obj{"type": "local", "tag": "dns-local"}}
	dnsRules := []any{}
	routeRules := []any{
		Obj{"action": "sniff"},
		Obj{"inbound": []any{dnsInTag}, "action": "hijack-dns"},
		Obj{"protocol": "dns", "action": "hijack-dns"},
		Obj{"inbound": []any{"gias-in"}, "outbound": PoolTag},
		Obj{"ip_is_private": true, "outbound": "direct"},
	}

	if priv := rs(privateSiteSet, ""); priv != "" {
		dnsRules = append(dnsRules, Obj{"rule_set": []any{priv}, "server": "dns-local"})
	}
	if st.BlockAds {
		if ads := rs(adsSet, ""); ads != "" {
			dnsRules = append(dnsRules, Obj{"rule_set": []any{ads}, "action": "reject"})
			routeRules = append(routeRules, Obj{"rule_set": []any{ads}, "action": "reject"})
		}
	}

	// группы целей пар
	var stateGroups []Group
	made := map[string]int{} // label → индекс в stateGroups
	ensureGroup := func(label string, members []*Server) int {
		if idx, ok := made[label]; ok {
			return idx
		}
		groups = append(groups, groupOutbounds(label, members)...)
		dnsServers = append(dnsServers, dohServer(dnsRemote, "dns-"+label, label))
		auto := label + AutoSuffix
		var mn []string
		for _, s := range members {
			mn = append(mn, s.Name)
		}
		stateGroups = append(stateGroups, Group{Tag: label, Auto: &auto, Services: []string{}, Servers: len(members), Members: mn})
		made[label] = len(stateGroups) - 1
		return made[label]
	}

	// пары «сервисы → цель»
	for _, pair := range st.Pairs {
		label := targetLabel(pair.Target, subs)
		members := targetMembers(pair.Target, servers)
		var siteSets, ipSets []any
		for _, sid := range pair.Services {
			svc := service(sid)
			if svc == nil {
				problems = append(problems, "неизвестный сервис "+sid)
				continue
			}
			for _, set := range svc.Sets {
				if tag := rs(set, ""); tag != "" {
					if strings.Contains(set.File, "geoip") {
						ipSets = append(ipSets, tag)
					} else {
						siteSets = append(siteSets, tag)
					}
				}
			}
		}
		matchSite := Obj{}
		if len(siteSets) > 0 {
			matchSite["rule_set"] = siteSets
		}
		if len(pair.Domains) > 0 {
			matchSite["domain_suffix"] = strs(pair.Domains)
		}
		if len(pair.Processes) > 0 {
			matchSite["process_name"] = strs(pair.Processes)
		}
		matchRoute := cloneObj(matchSite)
		if len(ipSets) > 0 {
			matchRoute["rule_set"] = append(append([]any{}, siteSets...), ipSets...)
		}
		if len(matchRoute) == 0 {
			continue
		}
		var names []string
		for _, sid := range pair.Services {
			if svc := service(sid); svc != nil {
				names = append(names, svc.Name)
			}
		}
		names = append(names, pair.Domains...)
		names = append(names, pair.Processes...)
		if pair.Target.Type == "direct" {
			// мимо VPN: sing-box отправляет напрямую (kill switch пропускает его соединения),
			// DNS — прямой, чтобы игры и CDN выбирали ближние к вам серверы
			m := cloneObj(matchRoute)
			m["outbound"] = "direct"
			routeRules = append(routeRules, m)
			if len(matchSite) > 0 {
				m := cloneObj(matchSite)
				m["server"] = "dns-direct"
				dnsRules = append(dnsRules, m)
			}
			continue
		}
		if len(members) == 0 {
			problems = append(problems, fmt.Sprintf("цель %s: нет серверов — %s заблокированы", label, strings.Join(names, ", ")))
			m := cloneObj(matchRoute)
			m["action"] = "reject"
			routeRules = append(routeRules, m)
			if len(matchSite) > 0 {
				m := cloneObj(matchSite)
				m["action"] = "reject"
				dnsRules = append(dnsRules, m)
			}
			stateGroups = append(stateGroups, Group{Tag: label, Services: names, Members: []string{}})
			continue
		}
		idx := ensureGroup(label, members)
		stateGroups[idx].Services = append(stateGroups[idx].Services, names...)
		m := cloneObj(matchRoute)
		m["outbound"] = label
		routeRules = append(routeRules, m)
		if len(matchSite) > 0 {
			m := cloneObj(matchSite)
			m["server"] = "dns-" + label
			dnsRules = append(dnsRules, m)
		}
	}

	// российские сайты: списки «напрямую» провайдера выбранной подписки
	var directSite, directIP []any
	if ruSub != nil {
		for _, p := range r.providerRuleSets(ruSub.prov, ruSub.ID, ruSub.Label) {
			tag := rs(RuleSet{File: p.tag}, p.path)
			if p.kind == "site" {
				directSite = append(directSite, tag)
			} else {
				directIP = append(directIP, tag)
			}
		}
	}
	if ruSub == nil {
		if strings.HasPrefix(st.RuSource, "provider") {
			problems = append(problems, "выбранная подписка не отдаёт профиль провайдера — использую публичные списки")
		}
		var blocked, blockedSites []any
		for _, set := range publicRUBlocked {
			if t := rs(set, ""); t != "" {
				blocked = append(blocked, t)
				if strings.Contains(t, "geosite") {
					blockedSites = append(blockedSites, t)
				}
			}
		}
		if len(blocked) > 0 {
			routeRules = append(routeRules, Obj{"rule_set": blocked, "outbound": PoolTag})
			if len(blockedSites) > 0 {
				dnsRules = append(dnsRules, Obj{"rule_set": blockedSites, "server": "dns-remote"})
			}
		}
		for _, set := range publicRUDirect {
			if t := rs(set, ""); t != "" {
				if strings.Contains(t, "geoip") {
					directIP = append(directIP, t)
				} else {
					directSite = append(directSite, t)
				}
			}
		}
	}
	if st.AppleMicrosoftDirect {
		if gh := rs(githubSet, ""); gh != "" {
			routeRules = append(routeRules, Obj{"rule_set": []any{gh}, "outbound": PoolTag})
			dnsRules = append(dnsRules, Obj{"rule_set": []any{gh}, "server": "dns-remote"})
		}
		for _, set := range appleMSSets {
			if t := rs(set, ""); t != "" {
				directSite = append(directSite, t)
			}
		}
	}
	if len(directSite) > 0 {
		dnsRules = append(dnsRules, Obj{"rule_set": directSite, "server": "dns-direct"})
	}
	if len(directSite)+len(directIP) > 0 {
		routeRules = append(routeRules, Obj{"rule_set": append(append([]any{}, directSite...), directIP...), "outbound": "direct"})
	}

	ruleSets := []any{}
	for _, k := range order {
		ruleSets = append(ruleSets, defs[k])
	}
	strategy := "ipv4_only"
	if st.IPv6 {
		strategy = "prefer_ipv4"
	}
	route := Obj{"rules": routeRules, "rule_set": ruleSets, "final": PoolTag, "auto_detect_interface": true,
		"default_domain_resolver": Obj{"server": "dns-direct"}}
	if platformUseMark() {
		route["default_mark"] = platformMark()
	}
	inbounds := []any{
		Obj{"type": "tun", "tag": "tun-in", "interface_name": TunName,
			"address": []any{"198.18.0.1/30", "fdfe:dcba:9876::1/126"}, "mtu": 1500,
			// auto_route сам пускает локалку/docker мимо TUN, а DNS (порт 53) — всегда в TUN
			"auto_route": true, "strict_route": true, "stack": "mixed"},
		Obj{"type": "mixed", "tag": "gias-in", "listen": LocalProxyHost, "listen_port": LocalProxyPort},
	}
	if r.dnsInbound(st) { // «DNS через VPN» на macOS
		inbounds = append(inbounds, Obj{"type": "direct", "tag": dnsInTag, "listen": SystemDNSAddr, "listen_port": 53})
	}
	if Sandbox { // туннель без прав не создать
		inbounds = inbounds[1:]
		delete(route, "auto_detect_interface")
		delete(route, "default_mark")
	}
	config := Obj{
		"log":      Obj{"level": "warn", "timestamp": true},
		"dns":      Obj{"servers": dnsServers, "rules": dnsRules, "final": "dns-remote", "strategy": strategy},
		"inbounds": inbounds,
		"route":    route,
		"experimental": Obj{
			"cache_file": Obj{"enabled": true, "path": StateDir + "/cache.db"},
			"clash_api":  Obj{"external_controller": ClashAddr, "secret": clashSecret},
		},
	}
	// серверы AmneziaWG — в endpoints, остальные — в outbounds; direct — последним
	placeServers(config, groups, serverObjs(servers))
	config["outbounds"] = append(config["outbounds"].([]any), Obj{"type": "direct", "tag": "direct"})
	if stateGroups == nil {
		stateGroups = []Group{}
	}
	return config, stateGroups, problems, nil
}

// dnsInbound — принимать ли DNS на SystemDNSAddr:53 («DNS через VPN», macOS). Если порт
// занят чужой программой, sing-box не запустился бы вовсе — тогда без приёма DNS (и без
// подмены: её ставят, только когда приём в конфиге есть).
func (r *run) dnsInbound(st Settings) bool {
	if !st.SystemDNS || !platform.SystemDNSSupported || Sandbox {
		return false
	}
	if configHasDNSIn() {
		return true // порт держит наш же sing-box
	}
	c, err := net.ListenPacket("udp", net.JoinHostPort(SystemDNSAddr, "53"))
	if err != nil {
		r.Log("⚠️  DNS через VPN не включён: порт 53 на %s занят другой программой", SystemDNSAddr)
		return false
	}
	c.Close()
	return true
}

// configHasDNSIn — есть ли в текущем конфиге приём DNS для «DNS через VPN».
func configHasDNSIn() bool {
	b, err := os.ReadFile(ConfigPath)
	return err == nil && bytes.Contains(b, []byte(`"`+dnsInTag+`"`))
}
