package reconnaissance

import (
	"bufio"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
)

type Scope struct {
	domains   map[string]struct{}
	wildcards []string
	cidrs     []*net.IPNet
}

func LoadScope(path string) (*Scope, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open scope file: %w", err)
	}
	defer f.Close()

	var entries []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		entries = append(entries, scanner.Text())
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read scope file: %w", err)
	}
	return ParseScope(entries)
}

func ParseScope(entries []string) (*Scope, error) {
	s := &Scope{
		domains: make(map[string]struct{}),
	}

	for _, raw := range entries {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if strings.Contains(line, "/") {
			_, network, err := net.ParseCIDR(line)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR in scope %q: %w", line, err)
			}
			s.cidrs = append(s.cidrs, network)
			continue
		}

		if ip := net.ParseIP(line); ip != nil {
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			s.cidrs = append(s.cidrs, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			continue
		}

		entry := normalizeHost(line)
		if strings.HasPrefix(entry, "*.") {
			suffix := strings.TrimPrefix(entry, "*")
			if suffix == "." || suffix == "" {
				return nil, fmt.Errorf("invalid wildcard in scope %q", line)
			}
			s.wildcards = append(s.wildcards, suffix)
			continue
		}

		s.domains[entry] = struct{}{}
	}

	return s, nil
}

func (s *Scope) Allows(target string) bool {
	if s == nil {
		return true
	}

	host := normalizeHost(target)
	if host == "" {
		return false
	}

	if ip := net.ParseIP(host); ip != nil {
		for _, n := range s.cidrs {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}

	if _, ok := s.domains[host]; ok {
		return true
	}
	for _, suffix := range s.wildcards {
		if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
			return true
		}
	}
	return false
}

func normalizeHost(target string) string {
	t := strings.TrimSpace(strings.ToLower(target))
	if strings.Contains(t, "://") {
		if u, err := url.Parse(t); err == nil && u.Hostname() != "" {
			t = u.Hostname()
		}
	} else if host, _, err := net.SplitHostPort(t); err == nil {
		t = host
	}
	return strings.TrimSuffix(t, ".")
}
