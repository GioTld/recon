package reconnaissance

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	"golang.org/x/net/proxy"
)

const (
	dnsTimeout   = 5 * time.Second
	tlsTimeout   = 5 * time.Second
	techTimeout  = 5 * time.Second
	osintTimeout = 30 * time.Second
	portsTimeout = 15 * time.Second
	defaultUserAgent = "Mozilla/5.0 (compatible; ReconAudit/1.0)"
)

type userAgentTransport struct {
	base      http.RoundTripper
	userAgent string
}

func (t userAgentTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	if clone.Header.Get("User-Agent") == "" {
		ua := t.userAgent
		if ua == "" {
			ua = defaultUserAgent
		}
		clone.Header.Set("User-Agent", ua)
	}
	return t.base.RoundTrip(clone)
}

var defaultHTTPClient = &http.Client{
	Timeout: 8 * time.Second,
	Transport: userAgentTransport{
		base: &http.Transport{
			MaxIdleConns:        100,
			MaxIdleConnsPerHost: 20,
			IdleConnTimeout:     90 * time.Second,
		},
	},
}

func HarvestInfo(ctx context.Context, domain string) (*ReconResult, error) {
	return Harvest(ctx, domain, HarvestOptions{})
}

func HarvestInfoWithProxy(ctx context.Context, domain, proxyURL string) (*ReconResult, error) {
	return Harvest(ctx, domain, HarvestOptions{ProxyURL: proxyURL})
}

func Harvest(ctx context.Context, domain string, opts HarvestOptions) (*ReconResult, error) {
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}

	result := &ReconResult{
		Target:    Target{Domain: domain},
		StartedAt: time.Now().UTC(),
	}

	if opts.ProxyURL != "" {
		if err := CheckProxyReachable(opts.ProxyURL, 2*time.Second); err != nil {
			return nil, err
		}
	}

	httpClient, err := newHTTPClient(opts.ProxyURL, opts.UserAgent, 8*time.Second)
	if err != nil {
		return nil, fmt.Errorf("configure proxy: %w", err)
	}

	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)

	recordErr := func(phase string, err error) {
		msg := fmt.Sprintf("%s: %v", phase, err)
		logger.Warn("recon phase failed", "phase", phase, "domain", domain, "error", err)
		mu.Lock()
		result.Errors = append(result.Errors, msg)
		mu.Unlock()
	}

	wg.Add(1)

	go func() {
		defer wg.Done()
		dnsCtx, cancel := context.WithTimeout(ctx, dnsTimeout)
		defer cancel()

		var (
			records []DNSRecord
			ips     []net.IP
			dnsErr  error
			dohCli  *http.Client
		)
		if opts.ProxyURL != "" {
			dohCli = httpClient
			records, ips, dnsErr = resolveDNSWithDoH(dnsCtx, httpClient, domain)
		} else {
			records, ips, dnsErr = ResolveDNS(dnsCtx, domain)
		}
		if dnsErr != nil {
			recordErr("dns", dnsErr)
			return
		}
		mailSec := AnalyzeMailSecurity(dnsCtx, domain, records, dohCli)
		mu.Lock()
		result.DNSRecords = records
		result.Target.IPs = ips
		result.MailSecurity = mailSec
		mu.Unlock()
	}()

	if !opts.SkipOSINT {
		wg.Add(1)
		go func() {
			defer wg.Done()
			osintCtx, cancel := context.WithTimeout(ctx, osintTimeout)
			defer cancel()
			osintClient, err := newHTTPClient(opts.ProxyURL, opts.UserAgent, osintTimeout)
			if err != nil {
				recordErr("osint", err)
				return
			}
			crtURL := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", domain)
			rdapURL := fmt.Sprintf("https://rdap.org/domain/%s", domain)
			people, findings, osintErr := collectOSINTWithClient(osintCtx, osintClient, crtURL, rdapURL)
			if osintErr != nil {
				recordErr("osint", osintErr)
			}
			mu.Lock()
			result.People = people
			result.OSINT = findings
			mu.Unlock()
		}()
	}

	if !opts.Passive {
		wg.Add(3)

		go func() {
			defer wg.Done()
			tlsCtx, cancel := context.WithTimeout(ctx, tlsTimeout)
			defer cancel()
			certs, tlsErr := inspectTLSWithProxy(tlsCtx, domain, opts.ProxyURL)
			if tlsErr != nil {
				recordErr("tls", tlsErr)
				return
			}
			mu.Lock()
			result.Certificates = certs
			mu.Unlock()
		}()

		go func() {
			defer wg.Done()
			techCtx, cancel := context.WithTimeout(ctx, techTimeout)
			defer cancel()
			techs, secHeaders, cookies, techErr := inspectHTTPWithClient(techCtx, httpClient, "https://"+domain)
			if techErr != nil {
				recordErr("tech", techErr)
				return
			}
			mu.Lock()
			result.Technologies = techs
			result.SecurityHeaders = secHeaders
			result.Cookies = cookies
			mu.Unlock()
		}()

		go func() {
			defer wg.Done()
			wkCtx, cancel := context.WithTimeout(ctx, techTimeout)
			defer cancel()
			wk, wkErr := inspectWellKnownWithClient(wkCtx, httpClient, "https://"+domain)
			if wkErr != nil {
				recordErr("well_known", wkErr)
				return
			}
			mu.Lock()
			result.WellKnown = wk
			mu.Unlock()
		}()
	}

	wg.Wait()

	if len(result.Target.IPs) > 0 {
		netInfo := EnrichNetwork(result.Target.IPs, opts.ProxyURL)
		if netInfo.OrgName != "" {
			result.Target.OrgName = netInfo.OrgName
		}
		if netInfo.ASN != "" {
			result.Target.ASN = netInfo.ASN
		}
		if netInfo.CDN != "" {
			result.Target.CDN = netInfo.CDN
		}
		if netInfo.WAF != "" {
			result.Target.WAF = netInfo.WAF
		}
	}

	if !opts.Passive {
		if len(result.Target.IPs) > 0 && (result.Target.CDN == "" || len(opts.Ports) > 0) {
			portsCtx := ctx
			var cancel context.CancelFunc
			if len(opts.Ports) <= 1000 {
				portsCtx, cancel = context.WithTimeout(ctx, portsTimeout)
				defer cancel()
			}
			ports, portErr := ScanPortsWithProxy(portsCtx, result.Target.IPs, opts.Ports, opts.ProxyURL)
			if portErr != nil {
				recordErr("ports", portErr)
			} else {
				result.Ports = ports
			}
		} else if result.Target.CDN != "" {
			logger.Info("skipping default port scan for CDN target", "cdn", result.Target.CDN, "domain", domain)
		}

		if !opts.SkipVulns {
			vulns, vulnErr := CheckVulnerabilitiesWithProxy(ctx, "https://"+domain, result.Technologies, result.Ports, opts.ProxyURL)
			if vulnErr != nil {
				recordErr("vulns", vulnErr)
			} else {
				result.Vulnerabilities = vulns
			}
		}
	}

	result.FinishedAt = time.Now().UTC()
	return result, nil
}

func newHTTPClient(proxyURL, userAgent string, timeout time.Duration) (*http.Client, error) {
	if proxyURL == "" {
		transport := defaultHTTPClient.Transport
		if userAgent != "" {
			transport = userAgentTransport{
				base:      defaultHTTPClient.Transport.(userAgentTransport).base,
				userAgent: userAgent,
			}
		} else if timeout == defaultHTTPClient.Timeout {
			return defaultHTTPClient, nil
		}
		return &http.Client{
			Timeout:   timeout,
			Transport: transport,
		}, nil
	}

	u, err := url.Parse(proxyURL)
	if err != nil {
		return nil, fmt.Errorf("parse proxy url: %w", err)
	}

	if u.Scheme == "socks5" || u.Scheme == "socks5h" {
		dialer, err := proxy.SOCKS5("tcp", u.Host, nil, proxy.Direct)
		if err != nil {
			return nil, fmt.Errorf("create socks5 dialer: %w", err)
		}
		contextDialer, ok := dialer.(proxy.ContextDialer)
		if !ok {
			return nil, fmt.Errorf("socks5 dialer does not support DialContext")
		}
		return &http.Client{
			Timeout: timeout,
			Transport: userAgentTransport{
				base: &http.Transport{
					DialContext:         contextDialer.DialContext,
					MaxIdleConns:        100,
					MaxIdleConnsPerHost: 20,
					IdleConnTimeout:     90 * time.Second,
				},
				userAgent: userAgent,
			},
		}, nil
	}

	return &http.Client{
		Timeout: timeout,
		Transport: userAgentTransport{
			base: &http.Transport{
				Proxy:               http.ProxyURL(u),
				MaxIdleConns:        100,
				MaxIdleConnsPerHost: 20,
				IdleConnTimeout:     90 * time.Second,
			},
			userAgent: userAgent,
		},
	}, nil
}
