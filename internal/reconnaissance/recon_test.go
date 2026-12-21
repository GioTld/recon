package reconnaissance

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDetectTechnologies(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.25.3")
		w.Header().Set("X-Powered-By", "PHP/8.2")
		w.Header().Set("CF-Ray", "12345-SCL")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><head><meta name="generator" content="WordPress 6.4" /></head></html>`))
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	techs, err := DetectTechnologies(ctx, srv.URL)
	if err != nil {
		t.Fatalf("DetectTechnologies failed: %v", err)
	}
	if len(techs) < 3 {
		t.Fatalf("expected at least 3 technologies, got %d: %+v", len(techs), techs)
	}

	if techs[0].Name != "nginx" || techs[0].Version != "1.25.3" || techs[0].Source != "header:Server" {
		t.Errorf("unexpected first technology: %+v", techs[0])
	}
	if techs[1].Name != "PHP" || techs[1].Version != "8.2" || techs[1].Source != "header:X-Powered-By" {
		t.Errorf("unexpected second technology: %+v", techs[1])
	}
	if techs[2].Name != "Cloudflare" || techs[2].Source != "header:CF-Ray" {
		t.Errorf("unexpected third technology: %+v", techs[2])
	}

	foundWP := false
	for _, tech := range techs {
		if strings.EqualFold(tech.Name, "WordPress") {
			foundWP = true
			break
		}
	}
	if !foundWP {
		t.Errorf("expected wappalyzergo to detect WordPress in HTML body, got: %+v", techs)
	}
}

func TestInspectTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "https://")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	certs, err := InspectTLS(ctx, host)
	if err != nil {
		t.Fatalf("InspectTLS failed: %v", err)
	}
	if len(certs) == 0 {
		t.Fatal("expected at least 1 certificate")
	}
	if certs[0].Serial == "" {
		t.Error("expected non-empty certificate serial")
	}
}

func TestResolveDNSLocalhost(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	records, ips, err := ResolveDNS(ctx, "localhost")
	if err != nil {
		t.Fatalf("ResolveDNS failed: %v", err)
	}
	if len(records) == 0 || len(ips) == 0 {
		t.Fatalf("expected records and ips for localhost, got %d records, %d ips", len(records), len(ips))
	}
}

func TestScanPorts(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()

	port := ln.Addr().(*net.TCPAddr).Port

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	ips := []net.IP{net.ParseIP("127.0.0.1")}
	ports, err := ScanPorts(ctx, ips, []int{port})
	if err != nil {
		t.Fatalf("ScanPorts failed: %v", err)
	}
	if len(ports) != 1 {
		t.Fatalf("expected 1 open port, got %d: %+v", len(ports), ports)
	}
	if ports[0].Port != port || ports[0].State != "open" {
		t.Errorf("unexpected port result: %+v", ports[0])
	}
}

func TestCollectOSINT(t *testing.T) {
	crtSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{"name_value": "*.api.example.com\nwww.example.com"},
			{"name_value": "api.example.com"}
		]`))
	}))
	defer crtSrv.Close()

	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"status": ["client transfer prohibited"],
			"entities": [
				{
					"roles": ["registrant"],
					"vcardArray": [
						"vcard",
						[
							["fn", {}, "text", "Example Corp"],
							["email", {}, "text", "security@example.com"]
						]
					]
				}
			]
		}`))
	}))
	defer rdapSrv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	people, findings, err := collectOSINTWithEndpoints(ctx, crtSrv.URL, rdapSrv.URL)
	if err != nil {
		t.Fatalf("collectOSINTWithEndpoints failed: %v", err)
	}

	if len(people) != 1 || people[0].Name != "Example Corp" || people[0].Email != "security@example.com" {
		t.Fatalf("unexpected people: %+v", people)
	}

	if len(findings) != 3 {
		t.Fatalf("expected 3 findings (2 subdomains + 1 status), got %d: %+v", len(findings), findings)
	}
}

func TestNewHTTPClientWithSOCKS5(t *testing.T) {
	client, err := newHTTPClient("socks5://127.0.0.1:9050", "", 5*time.Second)
	if err != nil {
		t.Fatalf("newHTTPClient failed: %v", err)
	}
	if client.Transport == nil {
		t.Fatal("expected non-nil Transport for SOCKS5 proxy")
	}
}

func TestNewHTTPClientReusesDefault(t *testing.T) {
	client, err := newHTTPClient("", "", defaultHTTPClient.Timeout)
	if err != nil {
		t.Fatalf("newHTTPClient failed: %v", err)
	}
	if client != defaultHTTPClient {
		t.Fatal("expected defaultHTTPClient to be reused when proxyURL is empty")
	}
}

func TestNewHTTPClientCustomUserAgent(t *testing.T) {
	var gotUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	const customUA = "ReconClient/1.0"
	client, err := newHTTPClient("", customUA, 5*time.Second)
	if err != nil {
		t.Fatalf("newHTTPClient failed: %v", err)
	}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("GET failed: %v", err)
	}
	_ = resp.Body.Close()

	if gotUA != customUA {
		t.Fatalf("expected User-Agent %q, got %q", customUA, gotUA)
	}
}

func TestParsePorts(t *testing.T) {
	ports, err := ParsePorts("443, 80, 8000-8002, 80")
	if err != nil {
		t.Fatalf("ParsePorts failed: %v", err)
	}
	expected := []int{80, 443, 8000, 8001, 8002}
	if len(ports) != len(expected) {
		t.Fatalf("expected %v, got %v", expected, ports)
	}
	for i := range expected {
		if ports[i] != expected[i] {
			t.Fatalf("expected %v, got %v", expected, ports)
		}
	}

	allPorts, err := ParsePorts("all")
	if err != nil {
		t.Fatalf("ParsePorts(all) failed: %v", err)
	}
	if len(allPorts) != 65535 || allPorts[0] != 1 || allPorts[len(allPorts)-1] != 65535 {
		t.Fatalf("unexpected all ports range: len=%d", len(allPorts))
	}

	if _, err := ParsePorts("9000-8000"); err == nil {
		t.Fatal("expected error for reversed range")
	}
	if _, err := ParsePorts("70000"); err == nil {
		t.Fatal("expected error for out-of-range port")
	}
}

func TestResolveDNSWithDoH(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/dns-json")
		switch r.URL.Query().Get("type") {
		case "A":
			_, _ = w.Write([]byte(`{"Answer":[{"name":"example.com.","type":1,"TTL":300,"data":"93.184.216.34"}]}`))
		default:
			_, _ = w.Write([]byte(`{"Answer":[]}`))
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	records, ips, err := resolveDNSWithDoHEndpoint(ctx, srv.Client(), srv.URL, "example.com")
	if err != nil {
		t.Fatalf("resolveDNSWithDoHEndpoint failed: %v", err)
	}
	if len(records) != 1 || records[0].Type != "A" || records[0].Value != "93.184.216.34" || records[0].TTL != 300 {
		t.Fatalf("unexpected DoH records: %+v", records)
	}
	if len(ips) != 1 || ips[0].String() != "93.184.216.34" {
		t.Fatalf("unexpected DoH ips: %+v", ips)
	}
}

func TestSummarize(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	res := &ReconResult{
		Target:     Target{Domain: "example.com"},
		StartedAt:  now,
		FinishedAt: now.Add(5 * time.Second),
		Ports: []Port{
			{Port: 443, Protocol: "tcp", State: "open", Service: "https"},
			{Port: 80, Protocol: "tcp", State: "open", Service: "http"},
			{Port: 22, Protocol: "tcp", State: "closed"},
		},
		Certificates: []Certificate{
			{Subject: "expired.example.com", NotAfter: now.Add(-48 * time.Hour)},
			{Subject: "soon.example.com", NotAfter: now.Add(10 * 24 * time.Hour)},
			{Subject: "ok.example.com", NotAfter: now.Add(90 * 24 * time.Hour)},
		},
		Vulnerabilities: []Vulnerability{
			{ID: "info-1", Severity: "info"},
			{ID: "crit-1", Severity: "critical"},
			{ID: "high-1", Severity: "high"},
		},
		Errors: []string{"osint: timeout"},
	}

	s := res.Summarize()
	if len(s.OpenPorts) != 2 || s.OpenPorts[0].Port != 80 || s.OpenPorts[1].Port != 443 {
		t.Fatalf("unexpected open ports: %+v", s.OpenPorts)
	}
	if len(s.CertWarnings) != 2 || !s.CertWarnings[0].Expired || s.CertWarnings[1].Subject != "soon.example.com" {
		t.Fatalf("unexpected cert warnings: %+v", s.CertWarnings)
	}
	if len(s.Vulnerabilities) != 3 || s.Vulnerabilities[0].ID != "crit-1" || s.Vulnerabilities[1].ID != "high-1" || s.Vulnerabilities[2].ID != "info-1" {
		t.Fatalf("unexpected sorted vulnerabilities: %+v", s.Vulnerabilities)
	}
	out := s.String()
	if !strings.Contains(out, "Recon Summary: example.com") || !strings.Contains(out, "[CRITICAL] crit-1") || !strings.Contains(out, "[EXPIRED]") {
		t.Fatalf("unexpected summary string:\n%s", out)
	}
}

func TestResolveProxyURL(t *testing.T) {
	tests := []struct {
		mode     string
		explicit string
		want     string
		wantErr  bool
	}{
		{"", "", "", false},
		{"direct", "", "", false},
		{"tor", "", DefaultTorProxy, false},
		{"tailscale", "", DefaultTailscaleProxy, false},
		{"TAILSCALE", "", DefaultTailscaleProxy, false},
		{"tor", "socks5://10.0.0.1:1080", "socks5://10.0.0.1:1080", false},
		{"invalid", "", "", true},
	}

	for _, tc := range tests {
		got, err := ResolveProxyURL(tc.mode, tc.explicit)
		if (err != nil) != tc.wantErr {
			t.Errorf("ResolveProxyURL(%q, %q) err=%v, wantErr=%v", tc.mode, tc.explicit, err, tc.wantErr)
			continue
		}
		if got != tc.want {
			t.Errorf("ResolveProxyURL(%q, %q) = %q, want %q", tc.mode, tc.explicit, got, tc.want)
		}
	}
}

func TestScope(t *testing.T) {
	scope, err := ParseScope([]string{
		"# authorized targets",
		"",
		"example.com",
		"*.staging.example.org",
		"192.0.2.0/24",
		"198.51.100.10",
	})
	if err != nil {
		t.Fatalf("ParseScope failed: %v", err)
	}

	allowed := []string{
		"example.com",
		"EXAMPLE.COM.",
		"https://example.com:443/path",
		"api.staging.example.org",
		"192.0.2.42",
		"198.51.100.10",
	}
	for _, target := range allowed {
		if !scope.Allows(target) {
			t.Errorf("expected scope to allow %q", target)
		}
	}

	denied := []string{
		"sub.example.com",
		"staging.example.org",
		"evil.com",
		"198.51.100.11",
		"203.0.113.5",
	}
	for _, target := range denied {
		if scope.Allows(target) {
			t.Errorf("expected scope to deny %q", target)
		}
	}
}

func TestSecurityHeadersAndCookies(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		http.SetCookie(w, &http.Cookie{
			Name:     "session",
			Value:    "abc",
			HttpOnly: true,
		})
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, headers, cookies, err := inspectHTTPWithClient(ctx, srv.Client(), srv.URL)
	if err != nil {
		t.Fatalf("inspectHTTPWithClient failed: %v", err)
	}

	missing := 0
	for _, h := range headers {
		if h.Status == "missing" {
			missing++
		}
	}
	if missing != 2 {
		t.Errorf("expected 2 missing security headers (CSP, X-Frame-Options), got %d: %+v", missing, headers)
	}
	if len(cookies) != 1 || cookies[0].Name != "session" || cookies[0].Secure || !cookies[0].HTTPOnly {
		t.Errorf("unexpected cookie findings: %+v", cookies)
	}
}

func TestAnalyzeMailSecurity(t *testing.T) {
	records := []DNSRecord{
		{Name: "example.com", Type: "TXT", Value: "v=spf1 include:_spf.example.com ~all"},
	}
	ms := AnalyzeMailSecurity(context.Background(), "example.com", records, nil)
	if !ms.HasSPF || !strings.Contains(ms.SPFRecord, "v=spf1") {
		t.Errorf("expected SPF record to be detected: %+v", ms)
	}
	ms.parseDMARC("v=DMARC1; p=reject; rua=mailto:dmarc@example.com")
	if !ms.HasDMARC || ms.DMARCPolicy != "reject" {
		t.Errorf("expected DMARC reject policy: %+v", ms)
	}
}

func TestInspectWellKnown(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt":
			_, _ = w.Write([]byte("User-agent: *\nDisallow: /admin/\nDisallow: /internal/ # comment\nDisallow: /\n"))
		case "/.well-known/security.txt":
			_, _ = w.Write([]byte("Contact: mailto:security@example.com\nExpires: 2027-01-01T00:00:00Z\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	info, err := inspectWellKnownWithClient(ctx, srv.Client(), srv.URL)
	if err != nil {
		t.Fatalf("inspectWellKnownWithClient failed: %v", err)
	}
	if len(info.RobotsPaths) != 2 || info.RobotsPaths[0] != "/admin/" || info.RobotsPaths[1] != "/internal/" {
		t.Errorf("unexpected robots paths: %+v", info.RobotsPaths)
	}
	if len(info.SecurityContact) != 1 || info.SecurityContact[0] != "mailto:security@example.com" {
		t.Errorf("unexpected security contacts: %+v", info.SecurityContact)
	}
	if info.SecurityExpires != "2027-01-01T00:00:00Z" {
		t.Errorf("unexpected security expires: %q", info.SecurityExpires)
	}
}
