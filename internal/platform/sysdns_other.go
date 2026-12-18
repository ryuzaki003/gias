//go:build !darwin

package platform

// Системный DNS через туннель нужен только на macOS: на Linux и Windows DNS-запросы
// программ и так идут в туннель, к sing-box.
const SystemDNSSupported = false

func SetSystemDNS(addr string) error { return nil }
func ClearSystemDNS() error          { return nil }
func SystemDNSActive() bool          { return false }
