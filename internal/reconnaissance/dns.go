package reconnaissance

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

const (
	defaultDoHEndpoint   = "https://cloudflare-dns.com/dns-query"
	maxDoHResponseBytes  = 1 << 20
)

func ResolveDNS(ctx context.Context, domain string) ([]DNSRecord, []net.IP, error) {
	resolver := net.DefaultResolver
	var records []DNSRecord
	ipSet := make(map[string]net.IP)

	ips, err := resolver.LookupIP(ctx, "ip", domain)
	if err != nil {
		return nil, nil, fmt.Errorf("lookup ip: %w", err)
	}
	for _, ip := range ips {
		recType := "A"
		if ip.To4() == nil {
			recType = "AAAA"
		}
		records = append(records, DNSRecord{
			Name:  domain,
			Type:  recType,
			Value: ip.String(),
		})
		ipSet[ip.String()] = ip
	}

	if cname, err := resolver.LookupCNAME(ctx, domain); err == nil && cname != "" {
		cleanCNAME := strings.TrimSuffix(cname, ".")
		cleanDomain := strings.TrimSuffix(domain, ".")
		if !strings.EqualFold(cleanCNAME, cleanDomain) {
			records = append(records, DNSRecord{
				Name:  domain,
				Type:  "CNAME",
				Value: cleanCNAME,
			})
		}
	}

	if mxs, err := resolver.LookupMX(ctx, domain); err == nil {
		for _, mx := range mxs {
			records = append(records, DNSRecord{
				Name:  domain,
				Type:  "MX",
				Value: strings.TrimSuffix(mx.Host, "."),
			})
		}
	}

	if txts, err := resolver.LookupTXT(ctx, domain); err == nil {
		for _, txt := range txts {
			records = append(records, DNSRecord{
				Name:  domain,
				Type:  "TXT",
				Value: txt,
			})
		}
	}

	return records, uniqueIPSlice(ipSet), nil
}

// resolveDNSWithDoH avoids local UDP DNS leaks when routing traffic through a proxy.
func resolveDNSWithDoH(ctx context.Context, client *http.Client, domain string) ([]DNSRecord, []net.IP, error) {
	return resolveDNSWithDoHEndpoint(ctx, client, defaultDoHEndpoint, domain)
}

func resolveDNSWithDoHEndpoint(ctx context.Context, client *http.Client, endpoint, domain string) ([]DNSRecord, []net.IP, error) {
	var records []DNSRecord
	ipSet := make(map[string]net.IP)

	for _, recType := range []string{"A", "AAAA", "CNAME", "MX", "TXT"} {
		answers, err := queryDoH(ctx, client, endpoint, domain, recType)
		if err != nil {
			if recType == "A" {
				return nil, nil, fmt.Errorf("doh query %s: %w", recType, err)
			}
			continue
		}
		for _, ans := range answers {
			val := strings.TrimSuffix(strings.Trim(ans.Data, `"`), ".")
			records = append(records, DNSRecord{
				Name:  strings.TrimSuffix(ans.Name, "."),
				Type:  recType,
				Value: val,
				TTL:   ans.TTL,
			})
			if recType == "A" || recType == "AAAA" {
				if ip := net.ParseIP(val); ip != nil {
					ipSet[ip.String()] = ip
				}
			}
		}
	}

	return records, uniqueIPSlice(ipSet), nil
}

type dohAnswer struct {
	Name string `json:"name"`
	Type int    `json:"type"`
	TTL  int    `json:"TTL"`
	Data string `json:"data"`
}

func queryDoH(ctx context.Context, client *http.Client, endpoint, domain, recType string) ([]dohAnswer, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("name", domain)
	q.Set("type", recType)
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh status %d", resp.StatusCode)
	}

	var payload struct {
		Answer []dohAnswer `json:"Answer"`
	}
	limited := io.LimitReader(resp.Body, maxDoHResponseBytes)
	if err := json.NewDecoder(limited).Decode(&payload); err != nil {
		return nil, err
	}
	return payload.Answer, nil
}

func uniqueIPSlice(ipSet map[string]net.IP) []net.IP {
	keys := make([]string, 0, len(ipSet))
	for k := range ipSet {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	uniqueIPs := make([]net.IP, 0, len(keys))
	for _, k := range keys {
		uniqueIPs = append(uniqueIPs, ipSet[k])
	}
	return uniqueIPs
}

func AnalyzeMailSecurity(ctx context.Context, domain string, records []DNSRecord, httpClient *http.Client) *MailSecurity {
	ms := &MailSecurity{}
	for _, r := range records {
		if r.Type != "TXT" {
			continue
		}
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Value)), "v=spf1") {
			ms.HasSPF = true
			ms.SPFRecord = r.Value
			break
		}
	}

	dmarcDomain := "_dmarc." + strings.TrimSuffix(domain, ".")
	var txts []string
	if httpClient != nil {
		if answers, err := queryDoH(ctx, httpClient, defaultDoHEndpoint, dmarcDomain, "TXT"); err == nil {
			for _, a := range answers {
				txts = append(txts, strings.Trim(a.Data, `"`))
			}
		}
	} else {
		if res, err := net.DefaultResolver.LookupTXT(ctx, dmarcDomain); err == nil {
			txts = res
		}
	}

	for _, txt := range txts {
		ms.parseDMARC(txt)
		if ms.HasDMARC {
			break
		}
	}

	return ms
}

func (ms *MailSecurity) parseDMARC(txt string) {
	trimmed := strings.TrimSpace(txt)
	if !strings.HasPrefix(strings.ToLower(trimmed), "v=dmarc1") {
		return
	}
	ms.HasDMARC = true
	ms.DMARCRecord = trimmed
	for _, part := range strings.Split(trimmed, ";") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(strings.ToLower(part), "p=") {
			ms.DMARCPolicy = strings.TrimSpace(part[2:])
			break
		}
	}
}
