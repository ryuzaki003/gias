package platform

import (
	"regexp"
	"strings"
)

// Разбор вывода scutil (macOS) — здесь, а не в platform_darwin.go: проверяется тестами на любой системе.

var primaryServiceRe = regexp.MustCompile(`(?m)^\s*PrimaryService\s*:\s*(\S+)\s*$`)

// scutilPrimaryService — PrimaryService из «show State:/Network/Global/IPv4».
func scutilPrimaryService(out string) string {
	if m := primaryServiceRe.FindStringSubmatch(out); m != nil {
		return m[1]
	}
	return ""
}

// scutilNoKey — «show» ответил, что ключа нет.
func scutilNoKey(out string) bool { return strings.Contains(out, "No such key") }

// scutilArray — элементы массива name из словаря, который напечатал «show»:
//
//	<dictionary> {
//	  ServerAddresses : <array> {
//	    0 : 192.168.1.1
//	  }
//	}
func scutilArray(out, name string) []string {
	var r []string
	in := false
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		if !in {
			if strings.HasPrefix(t, name+" :") && strings.HasSuffix(t, "{") {
				in = true
			}
			continue
		}
		if t == "}" {
			break
		}
		if _, v, ok := strings.Cut(t, " : "); ok {
			r = append(r, strings.TrimSpace(v))
		}
	}
	return r
}

// scutilField — значение простого поля name из словаря, который напечатал «show».
func scutilField(out, name string) string {
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), " : "); ok && k == name {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
