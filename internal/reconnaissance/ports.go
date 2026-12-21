package reconnaissance

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/naabu/v2/pkg/result"
	"github.com/projectdiscovery/naabu/v2/pkg/runner"
)

const (
	minPort = 1
	maxPort = 65535
)

// ParsePorts parses specs such as "80,443", "1-1024", "22,8000-8080", or "all" / "-".
func ParsePorts(spec string) ([]int, error) {
	spec = strings.TrimSpace(strings.ToLower(spec))
	if spec == "" {
		return nil, nil
	}
	if spec == "all" || spec == "-" {
		all := make([]int, maxPort)
		for i := 0; i < maxPort; i++ {
			all[i] = i + 1
		}
		return all, nil
	}

	seen := make(map[int]struct{})
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			start, err := parsePortNumber(bounds[0])
			if err != nil {
				return nil, fmt.Errorf("invalid port range %q: %w", part, err)
			}
			end, err := parsePortNumber(bounds[1])
			if err != nil {
				return nil, fmt.Errorf("invalid port range %q: %w", part, err)
			}
			if start > end {
				return nil, fmt.Errorf("invalid port range %q: start > end", part)
			}
			for p := start; p <= end; p++ {
				seen[p] = struct{}{}
			}
			continue
		}
		p, err := parsePortNumber(part)
		if err != nil {
			return nil, fmt.Errorf("invalid port %q: %w", part, err)
		}
		seen[p] = struct{}{}
	}

	ports := make([]int, 0, len(seen))
	for p := range seen {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	return ports, nil
}

func parsePortNumber(s string) (int, error) {
	p, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return 0, err
	}
	if p < minPort || p > maxPort {
		return 0, fmt.Errorf("port %d out of range (%d-%d)", p, minPort, maxPort)
	}
	return p, nil
}

func ScanPorts(ctx context.Context, ips []net.IP, ports []int) ([]Port, error) {
	return ScanPortsWithProxy(ctx, ips, ports, "")
}

func ScanPortsWithProxy(ctx context.Context, ips []net.IP, ports []int, proxyURL string) ([]Port, error) {
	if len(ips) == 0 {
		return nil, nil
	}

	hosts := make(goflags.StringSlice, 0, len(ips))
	for _, ip := range ips {
		hosts = append(hosts, ip.String())
	}

	var (
		mu         sync.Mutex
		foundPorts []Port
		seenPorts  = make(map[string]struct{})
	)

	options := runner.Options{
		Host:          hosts,
		ScanType:      "c",
		Rate:          300,
		RateSet:       true,
		Threads:       25,
		Retries:       1,
		Timeout:       2 * time.Second,
		Silent:        true,
		DisableStdout: true,
		OnResult: func(hr *result.HostResult) {
			mu.Lock()
			defer mu.Unlock()
			for _, p := range hr.Ports {
				proto := p.Protocol.String()
				if proto == "" {
					proto = "tcp"
				}
				key := fmt.Sprintf("%d/%s", p.Port, proto)
				if _, exists := seenPorts[key]; exists {
					continue
				}
				seenPorts[key] = struct{}{}
				service := ""
				if p.Service != nil {
					service = p.Service.Name
				}
				if service == "" {
					service = commonPortService(p.Port)
				}
				foundPorts = append(foundPorts, Port{
					Port:     p.Port,
					Protocol: proto,
					State:    "open",
					Service:  service,
				})
			}
		},
	}

	if proxyURL != "" {
		u, err := url.Parse(proxyURL)
		if err != nil {
			return nil, fmt.Errorf("parse proxy url: %w", err)
		}
		if u.Scheme == "socks5" || u.Scheme == "socks5h" {
			options.Proxy = u.Host
			if u.User != nil {
				pass, _ := u.User.Password()
				options.ProxyAuth = u.User.Username() + ":" + pass
			}
		} else {
			return nil, fmt.Errorf("naabu only supports socks5 proxy, got scheme %q", u.Scheme)
		}
	}

	if len(ports) == maxPort {
		options.Ports = "-"
	} else if len(ports) > 0 {
		portStrs := make([]string, 0, len(ports))
		for _, p := range ports {
			portStrs = append(portStrs, strconv.Itoa(p))
		}
		options.Ports = strings.Join(portStrs, ",")
	} else {
		options.TopPorts = "100"
	}

	naabuRunner, err := runner.NewRunner(&options)
	if err != nil {
		return nil, fmt.Errorf("create naabu runner: %w", err)
	}
	defer naabuRunner.Close()

	if err := naabuRunner.RunEnumeration(ctx); err != nil {
		return nil, fmt.Errorf("run naabu enumeration: %w", err)
	}

	sort.Slice(foundPorts, func(i, j int) bool {
		return foundPorts[i].Port < foundPorts[j].Port
	})

	return foundPorts, nil
}

func commonPortService(port int) string {
	switch port {
	case 21:
		return "ftp"
	case 22:
		return "ssh"
	case 25:
		return "smtp"
	case 53:
		return "dns"
	case 80:
		return "http"
	case 110:
		return "pop3"
	case 143:
		return "imap"
	case 443:
		return "https"
	case 465:
		return "smtps"
	case 587:
		return "submission"
	case 993:
		return "imaps"
	case 995:
		return "pop3s"
	case 3306:
		return "mysql"
	case 5432:
		return "postgres"
	case 6379:
		return "redis"
	case 8080:
		return "http-alt"
	case 8443:
		return "https-alt"
	default:
		return ""
	}
}
