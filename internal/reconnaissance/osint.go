package reconnaissance

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	maxCrtShResponseBytes = 10 << 20
	maxRDAPResponseBytes  = 2 << 20
)

func CollectOSINT(ctx context.Context, domain string) ([]Person, []OSINTFinding, error) {
	if domain == "" {
		return nil, nil, nil
	}
	crtURL := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", domain)
	rdapURL := fmt.Sprintf("https://rdap.org/domain/%s", domain)
	return collectOSINTWithEndpoints(ctx, crtURL, rdapURL)
}

func collectOSINTWithEndpoints(ctx context.Context, crtURL, rdapURL string) ([]Person, []OSINTFinding, error) {
	return collectOSINTWithClient(ctx, defaultHTTPClient, crtURL, rdapURL)
}

func collectOSINTWithClient(ctx context.Context, client *http.Client, crtURL, rdapURL string) ([]Person, []OSINTFinding, error) {
	var (
		mu       sync.Mutex
		wg       sync.WaitGroup
		people   []Person
		findings []OSINTFinding
		seenSub  = make(map[string]struct{})
		errs     []string
	)

	addSubdomains := func(items []OSINTFinding) {
		for _, item := range items {
			if item.Type == "subdomain" {
				key := strings.ToLower(strings.TrimSpace(item.Value))
				if _, exists := seenSub[key]; exists {
					continue
				}
				seenSub[key] = struct{}{}
			}
			findings = append(findings, item)
		}
	}

	wg.Add(2)

	go func() {
		defer wg.Done()
		crtFindings, err := fetchCrtSh(ctx, client, crtURL)
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			errs = append(errs, fmt.Sprintf("crt.sh: %v", err))
			return
		}
		addSubdomains(crtFindings)
	}()

	go func() {
		defer wg.Done()
		rdapPeople, rdapFindings, err := fetchRDAP(ctx, client, rdapURL)
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			errs = append(errs, fmt.Sprintf("rdap: %v", err))
			return
		}
		people = append(people, rdapPeople...)
		addSubdomains(rdapFindings)
	}()

	if idx := strings.Index(rdapURL, "/domain/"); idx != -1 {
		domain := strings.TrimSpace(rdapURL[idx+len("/domain/"):])
		if domain != "" {
			wg.Add(2)

			go func() {
				defer wg.Done()
				csFindings, err := fetchCertSpotter(ctx, client, domain)
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					errs = append(errs, fmt.Sprintf("certspotter: %v", err))
					return
				}
				addSubdomains(csFindings)
			}()

			go func() {
				defer wg.Done()
				htFindings, err := fetchHackerTarget(ctx, client, domain)
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					errs = append(errs, fmt.Sprintf("hackertarget: %v", err))
					return
				}
				addSubdomains(htFindings)
			}()
		}
	}

	wg.Wait()
	if len(errs) > 0 {
		return people, findings, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return people, findings, nil
}

func fetchCrtSh(ctx context.Context, client *http.Client, endpoint string) ([]OSINTFinding, error) {
	var resp *http.Response
	for attempt := 0; attempt < 3; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, err
		}
		resp, err = client.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusTooManyRequests {
			break
		}
		resp.Body.Close()
		if attempt < 2 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt+1) * time.Second):
			}
		} else {
			return nil, fmt.Errorf("crt.sh status %d (rate limited)", http.StatusTooManyRequests)
		}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("crt.sh status %d", resp.StatusCode)
	}

	var entries []struct {
		NameValue string `json:"name_value"`
	}
	limited := io.LimitReader(resp.Body, maxCrtShResponseBytes)
	if err := json.NewDecoder(limited).Decode(&entries); err != nil {
		return nil, err
	}

	seen := make(map[string]struct{})
	var findings []OSINTFinding
	now := time.Now().UTC()

	for _, e := range entries {
		for _, sub := range strings.Split(e.NameValue, "\n") {
			sub = strings.TrimSpace(strings.TrimPrefix(sub, "*."))
			if sub == "" {
				continue
			}
			if _, ok := seen[sub]; ok {
				continue
			}
			seen[sub] = struct{}{}
			findings = append(findings, OSINTFinding{
				Type:    "subdomain",
				Value:   sub,
				Source:  "crt.sh",
				URL:     endpoint,
				FoundAt: now,
			})
		}
	}
	return findings, nil
}

func fetchRDAP(ctx context.Context, client *http.Client, endpoint string) ([]Person, []OSINTFinding, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("rdap status %d", resp.StatusCode)
	}

	var data struct {
		Status   []string `json:"status"`
		Entities []struct {
			Roles      []string `json:"roles"`
			VCardArray []any    `json:"vcardArray"`
		} `json:"entities"`
	}
	limited := io.LimitReader(resp.Body, maxRDAPResponseBytes)
	if err := json.NewDecoder(limited).Decode(&data); err != nil {
		return nil, nil, err
	}

	now := time.Now().UTC()
	var findings []OSINTFinding
	for _, s := range data.Status {
		findings = append(findings, OSINTFinding{
			Type:    "domain_status",
			Value:   s,
			Source:  "rdap",
			URL:     endpoint,
			FoundAt: now,
		})
	}

	var people []Person
	for _, ent := range data.Entities {
		name, email := parseVCard(ent.VCardArray)
		if name == "" && email == "" {
			continue
		}
		role := strings.Join(ent.Roles, ",")
		people = append(people, Person{
			Name:   name,
			Email:  email,
			Role:   role,
			Source: "rdap",
		})
	}

	return people, findings, nil
}

func parseVCard(vcard []any) (string, string) {
	if len(vcard) < 2 {
		return "", ""
	}
	props, ok := vcard[1].([]any)
	if !ok {
		return "", ""
	}
	var name, email string
	for _, item := range props {
		prop, ok := item.([]any)
		if !ok || len(prop) < 4 {
			continue
		}
		key, _ := prop[0].(string)
		val, _ := prop[3].(string)
		switch strings.ToLower(key) {
		case "fn":
			name = val
		case "email":
			email = val
		}
	}
	return name, email
}

func fetchCertSpotter(ctx context.Context, client *http.Client, domain string) ([]OSINTFinding, error) {
	endpoint := fmt.Sprintf("https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true&expand=dns_names", domain)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}

	var entries []struct {
		DNSNames []string `json:"dns_names"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxCrtShResponseBytes)).Decode(&entries); err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	var findings []OSINTFinding
	seen := make(map[string]struct{})
	for _, e := range entries {
		for _, sub := range e.DNSNames {
			sub = strings.TrimSpace(strings.TrimPrefix(strings.ToLower(sub), "*."))
			if sub == "" || strings.EqualFold(sub, domain) {
				continue
			}
			if _, ok := seen[sub]; ok {
				continue
			}
			seen[sub] = struct{}{}
			findings = append(findings, OSINTFinding{
				Type:    "subdomain",
				Value:   sub,
				Source:  "certspotter",
				URL:     endpoint,
				FoundAt: now,
			})
		}
	}
	return findings, nil
}

func fetchHackerTarget(ctx context.Context, client *http.Client, domain string) ([]OSINTFinding, error) {
	endpoint := fmt.Sprintf("https://api.hackertarget.com/hostsearch/?q=%s", domain)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxRDAPResponseBytes))
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	var findings []OSINTFinding
	seen := make(map[string]struct{})
	for _, line := range strings.Split(string(data), "\n") {
		parts := strings.SplitN(strings.TrimSpace(line), ",", 2)
		if len(parts) < 1 {
			continue
		}
		sub := strings.TrimSpace(strings.ToLower(parts[0]))
		if sub == "" || strings.EqualFold(sub, domain) || !strings.Contains(sub, ".") {
			continue
		}
		if strings.HasPrefix(sub, "error ") {
			return nil, fmt.Errorf("%s", sub)
		}
		if _, ok := seen[sub]; ok {
			continue
		}
		seen[sub] = struct{}{}
		findings = append(findings, OSINTFinding{
			Type:    "subdomain",
			Value:   sub,
			Source:  "hackertarget",
			URL:     endpoint,
			FoundAt: now,
		})
	}
	return findings, nil
}
