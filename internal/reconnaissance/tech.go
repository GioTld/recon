package reconnaissance

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"

	wappalyzer "github.com/projectdiscovery/wappalyzergo"
)

const maxTechBodyBytes = 1 << 20

var (
	wappalyzerOnce   sync.Once
	wappalyzerClient *wappalyzer.Wappalyze
	wappalyzerErr    error
)

var securityHeadersToCheck = []string{
	"Strict-Transport-Security",
	"Content-Security-Policy",
	"X-Frame-Options",
	"X-Content-Type-Options",
}

func getWappalyzer() (*wappalyzer.Wappalyze, error) {
	wappalyzerOnce.Do(func() {
		wappalyzerClient, wappalyzerErr = wappalyzer.New()
	})
	return wappalyzerClient, wappalyzerErr
}

func DetectTechnologies(ctx context.Context, targetURL string) ([]Technology, error) {
	techs, _, _, err := inspectHTTPWithClient(ctx, defaultHTTPClient, targetURL)
	return techs, err
}

func inspectHTTPWithClient(ctx context.Context, client *http.Client, targetURL string) ([]Technology, []SecurityHeaderFinding, []CookieFinding, error) {
	resp, err := doHeaderRequest(ctx, client, targetURL, http.MethodGet)
	if err != nil {
		return nil, nil, nil, err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxTechBodyBytes))

	var techs []Technology
	seen := make(map[string]struct{})
	addTech := func(t Technology) {
		key := strings.ToLower(t.Name)
		if key == "" {
			return
		}
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		techs = append(techs, t)
	}

	if server := resp.Header.Get("Server"); server != "" {
		name, version := parseProductHeader(server)
		addTech(Technology{
			Name:    name,
			Version: version,
			Source:  "header:Server",
		})
	}
	if poweredBy := resp.Header.Get("X-Powered-By"); poweredBy != "" {
		name, version := parseProductHeader(poweredBy)
		addTech(Technology{
			Name:    name,
			Version: version,
			Source:  "header:X-Powered-By",
		})
	}
	if resp.Header.Get("CF-Ray") != "" {
		addTech(Technology{
			Name:   "Cloudflare",
			Source: "header:CF-Ray",
		})
	}

	if wapp, err := getWappalyzer(); err == nil && wapp != nil {
		detected := wapp.Fingerprint(resp.Header, body)
		names := make([]string, 0, len(detected))
		for name := range detected {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, raw := range names {
			name, version := parseWappalyzerApp(raw)
			addTech(Technology{
				Name:    name,
				Version: version,
				Source:  "wappalyzer",
			})
		}
	}

	secHeaders := auditSecurityHeaders(resp.Header)
	cookies := auditCookies(resp.Cookies())

	return techs, secHeaders, cookies, nil
}

func auditSecurityHeaders(headers http.Header) []SecurityHeaderFinding {
	findings := make([]SecurityHeaderFinding, 0, len(securityHeadersToCheck))
	for _, h := range securityHeadersToCheck {
		val := strings.TrimSpace(headers.Get(h))
		if val == "" {
			findings = append(findings, SecurityHeaderFinding{
				Header: h,
				Status: "missing",
			})
			continue
		}
		findings = append(findings, SecurityHeaderFinding{
			Header: h,
			Status: "present",
			Value:  val,
		})
	}
	return findings
}

func auditCookies(cookies []*http.Cookie) []CookieFinding {
	if len(cookies) == 0 {
		return nil
	}
	findings := make([]CookieFinding, 0, len(cookies))
	for _, c := range cookies {
		findings = append(findings, CookieFinding{
			Name:     c.Name,
			Secure:   c.Secure,
			HTTPOnly: c.HttpOnly,
			SameSite: sameSiteString(c.SameSite),
		})
	}
	return findings
}

func sameSiteString(mode http.SameSite) string {
	switch mode {
	case http.SameSiteLaxMode:
		return "Lax"
	case http.SameSiteStrictMode:
		return "Strict"
	case http.SameSiteNoneMode:
		return "None"
	default:
		return ""
	}
}

func doHeaderRequest(ctx context.Context, client *http.Client, targetURL, method string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, targetURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("http %s %s: %w", strings.ToLower(method), targetURL, err)
	}
	return resp, nil
}

func parseProductHeader(value string) (string, string) {
	parts := strings.SplitN(strings.TrimSpace(value), "/", 2)
	if len(parts) == 2 {
		return parts[0], parts[1]
	}
	return parts[0], ""
}

func parseWappalyzerApp(value string) (string, string) {
	parts := strings.SplitN(strings.TrimSpace(value), ":", 2)
	if len(parts) == 2 {
		return parts[0], parts[1]
	}
	return parts[0], ""
}
