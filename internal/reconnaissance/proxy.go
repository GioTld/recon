package reconnaissance

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

const (
	ProxyModeDirect    = "direct"
	ProxyModeTor       = "tor"
	ProxyModeTailscale = "tailscale"

	DefaultTorProxy       = "socks5://127.0.0.1:9050"
	DefaultTailscaleProxy = "socks5://127.0.0.1:1055"
)

// ResolveProxyURL resolves an explicit proxy URL or a named mode preset ("direct", "tor", "tailscale").
func ResolveProxyURL(mode, explicit string) (string, error) {
	if explicit = strings.TrimSpace(explicit); explicit != "" {
		return explicit, nil
	}

	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", ProxyModeDirect:
		return "", nil
	case ProxyModeTor:
		return DefaultTorProxy, nil
	case ProxyModeTailscale:
		return DefaultTailscaleProxy, nil
	default:
		return "", fmt.Errorf("unknown proxy mode %q (valid: direct, tor, tailscale)", mode)
	}
}

func CheckProxyReachable(proxyURL string, timeout time.Duration) error {
	if proxyURL == "" {
		return nil
	}
	u, err := url.Parse(proxyURL)
	if err != nil {
		return fmt.Errorf("parse proxy url: %w", err)
	}
	host := u.Host
	if host == "" {
		return fmt.Errorf("proxy url %q has no host", proxyURL)
	}
	conn, err := net.DialTimeout("tcp", host, timeout)
	if err != nil {
		return fmt.Errorf("proxy %s unreachable: %w", host, err)
	}
	_ = conn.Close()
	return nil
}
