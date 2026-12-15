//go:build !windows

package platform

import (
	"os"
	"os/signal"
	"syscall"
)

func IsAdmin() bool { return os.Geteuid() == 0 }

// Serve запускает службу и останавливает её по SIGINT/SIGTERM.
func Serve(run func(stop <-chan struct{}) error) error {
	stop := make(chan struct{})
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() { <-sig; close(stop) }()
	return run(stop)
}

// SecureDir — права на папку с настройками задаются режимами файлов (0600), отдельно не нужно.
func SecureDir(string) error { return nil }
