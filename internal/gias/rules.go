package gias

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gias/internal/core"
)

// ensureRuleSet скачивает .srs в RulesDir. При ошибке оставляет прошлую версию. "" — списка нет.
func (r *run) ensureRuleSet(rs RuleSet) string {
	path := filepath.Join(RulesDir, rs.File+".srs")
	_, data, err := r.get(rs.URL, nil, 60*time.Second)
	if err == nil && len(data) < 8 {
		err = Fail{"пустой файл"}
	}
	if err == nil {
		err = writeFile(path, data, 0o644)
	}
	if err != nil {
		if exists(path) {
			if !r.offline {
				r.Warn("%s: %v; использую прошлую версию", rs.File, err)
			}
			return path
		}
		r.Warn("%s: %v", rs.File, err)
		return ""
	}
	return path
}

// ---------------------------------------------------------------- профиль провайдера

var happRe = regexp.MustCompile(`happ://routing/(?:onadd|add)/(\S+)`)

// findProviderRouting — профиль маршрутизации провайдера (формат Happ) из заголовка или тела.
func findProviderRouting(hdr string, body string, o Out) Obj {
	cands := []string{strings.TrimSpace(hdr)}
	cands = append(cands, regexp.MustCompile(`happ://routing/\S+`).FindAllString(body, -1)...)
	for _, c := range cands {
		m := happRe.FindStringSubmatch(c)
		if m == nil || !strings.HasPrefix(c, "happ://") {
			continue
		}
		dec, err := b64decodeAny(m[1])
		var prov Obj
		if err == nil && json.Unmarshal(dec, &prov) == nil {
			return prov
		}
		o.Warn("профиль маршрутизации провайдера не разобран")
	}
	return nil
}

func decodeHeaderB64(v string) string {
	if strings.HasPrefix(v, "base64:") {
		if b, err := b64decodeAny(v[7:]); err == nil {
			return string(b)
		}
	}
	return v
}

func parseUserinfo(v string) map[string]int64 {
	out := map[string]int64{}
	for _, part := range strings.Split(v, ";") {
		k, val, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		if n, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64); err == nil {
			out[strings.TrimSpace(k)] = n
		}
	}
	return out
}

// ---------------------------------------------------------------- geosite.dat / geoip.dat

func varint(b []byte, i int) (uint64, int, error) {
	var r uint64
	var s uint
	for {
		if i >= len(b) || s > 63 {
			return 0, i, errors.New("обрезанный varint")
		}
		x := b[i]
		i++
		r |= uint64(x&0x7F) << s
		s += 7
		if x < 0x80 {
			return r, i, nil
		}
	}
}

type pbField struct {
	num   int
	bytes []byte
	val   uint64
}

func pbFields(b []byte) ([]pbField, error) {
	var out []pbField
	for i := 0; i < len(b); {
		key, j, err := varint(b, i)
		if err != nil {
			return nil, err
		}
		i = j
		f := pbField{num: int(key >> 3)}
		switch key & 7 {
		case 2:
			ln, j, err := varint(b, i)
			if err != nil || j+int(ln) > len(b) {
				return nil, errors.New("обрезанное поле")
			}
			f.bytes = b[j : j+int(ln)]
			i = j + int(ln)
		case 0:
			v, j, err := varint(b, i)
			if err != nil {
				return nil, err
			}
			f.val, i = v, j
		case 5:
			i += 4
		case 1:
			i += 8
		default:
			return nil, errors.New("неизвестный тип поля protobuf")
		}
		out = append(out, f)
	}
	return out, nil
}

type datRule struct{ domain, suffix, keyword, regex, cidr []string }

// datCategories — geosite.dat / geoip.dat (формат v2ray) → {КАТЕГОРИЯ: правило}.
func datCategories(data []byte, kind string) (map[string]*datRule, error) {
	out := map[string]*datRule{}
	entries, err := pbFields(data)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		fields, err := pbFields(e.bytes)
		if err != nil {
			return nil, err
		}
		name := ""
		rule := &datRule{}
		for _, f := range fields {
			switch f.num {
			case 1:
				name = strings.ToUpper(string(f.bytes))
			case 2:
				item, err := pbFields(f.bytes)
				if err != nil {
					continue
				}
				if kind == "site" {
					var t uint64
					val := ""
					for _, x := range item {
						if x.num == 1 {
							t = x.val
						} else if x.num == 2 {
							val = string(x.bytes)
						}
					}
					switch t {
					case 0:
						rule.keyword = append(rule.keyword, val)
					case 1:
						rule.regex = append(rule.regex, val)
					case 2:
						rule.suffix = append(rule.suffix, val)
					case 3:
						rule.domain = append(rule.domain, val)
					}
				} else {
					var ip []byte
					pfx := -1
					for _, x := range item {
						if x.num == 1 {
							ip = x.bytes
						} else if x.num == 2 {
							pfx = int(x.val)
						}
					}
					bits := len(ip) * 8
					if bits != 32 && bits != 128 {
						continue
					}
					if pfx < 0 || pfx > bits {
						pfx = bits
					}
					n := net.IPNet{IP: net.IP(ip).Mask(net.CIDRMask(pfx, bits)), Mask: net.CIDRMask(pfx, bits)}
					rule.cidr = append(rule.cidr, n.String())
				}
			}
		}
		out[name] = rule
	}
	return out, nil
}

type provSet struct{ tag, path, kind string }

// providerRuleSets — профиль провайдера подписки id: списки «напрямую» (DirectSites, DirectIp)
// → свои .srs. Файлы у каждой подписки свои. Списки «через VPN» (ProxySites) не нужны:
// всё, для чего нет правила, и так идёт через VPN.
func (r *run) providerRuleSets(prov Obj, id, label string) []provSet {
	var result []provSet
	for _, k := range [][2]string{{"site", "Geositeurl"}, {"ip", "Geoipurl"}} {
		kind := k[0]
		u := or(ds(prov[k[1]]), ds(prov[strings.ToLower(k[1])]))
		field := map[string]string{"site": "DirectSites", "ip": "DirectIp"}[kind]
		var wanted []string
		for _, x := range da(prov[field]) {
			if _, w, ok := strings.Cut(ds(x), ":"); ok {
				lw := strings.ToLower(w)
				// локалка обрабатывается отдельно, Apple/Microsoft — своей настройкой
				if lw != "private" && lw != "apple" && lw != "microsoft" {
					wanted = append(wanted, w)
				}
			}
		}
		if u == "" || len(wanted) == 0 {
			continue
		}
		datPath := filepath.Join(RulesDir, subFile(id, "provider-geo"+kind, ".dat"))
		if id != LegacySubID {
			datPath = filepath.Join(RulesDir, "provider-"+id+"-geo"+kind+".dat")
		}
		_, data, err := r.get(u, nil, 90*time.Second)
		if err == nil {
			writeFile(datPath, data, 0o644)
		} else {
			if !exists(datPath) {
				r.Warn("списки провайдера %s недоступны: %v", label, err)
				continue
			}
			if !r.offline {
				r.Warn("списки провайдера %s: %v; использую прошлую версию", label, err)
			}
			data, _ = os.ReadFile(datPath)
		}
		cats, err := datCategories(data, kind)
		if err != nil {
			r.Warn("списки провайдера %s повреждены: %v", label, err)
			continue
		}
		prefix := "geosite"
		if kind == "ip" {
			prefix = "geoip"
		}
		for _, w := range wanted {
			rule := cats[strings.ToUpper(w)]
			if rule == nil {
				r.Warn("в списках провайдера %s нет категории %s:%s", label, prefix, w)
				continue
			}
			fname := "prov-" + prefix + "-" + strings.ToLower(w)
			if id != LegacySubID {
				fname = "prov-" + id + "-" + prefix + "-" + strings.ToLower(w)
			}
			dst := filepath.Join(RulesDir, fname+".srs")
			if err := core.CompileRuleSet(dst, rule.domain, rule.suffix, rule.keyword, rule.regex, rule.cidr); err != nil {
				r.Warn("не удалось собрать %s: %v", fname, err)
				continue
			}
			result = append(result, provSet{fname, dst, kind})
		}
	}
	return result
}
