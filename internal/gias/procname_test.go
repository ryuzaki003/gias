package gias

import "testing"

func TestProcRe(t *testing.T) {
	for _, ok := range []string{"qbittorrent", "Telegram.exe", "Dolphin Anty", "Dolphin Anty Helper",
		"Google Chrome Helper (Renderer)", "chrome.exe", "Тест 2"} {
		if !procRe.MatchString(ok) {
			t.Errorf("отклонено %q", ok)
		}
	}
	for _, bad := range []string{"", "a/b", `C:\x.exe`, "a,b", "a\tb"} {
		if procRe.MatchString(bad) {
			t.Errorf("принято %q", bad)
		}
	}
}
