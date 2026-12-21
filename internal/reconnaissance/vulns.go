package reconnaissance

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	nuclei "github.com/projectdiscovery/nuclei/v3/lib"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
)

// VulnScanner holds a reusable NucleiEngine so batch scans avoid reloading templates.
type VulnScanner struct {
	engine *nuclei.NucleiEngine
	mu     sync.Mutex
}

func NewVulnScanner(ctx context.Context, tags []string, proxyURL string) (*VulnScanner, error) {
	opts := []nuclei.NucleiSDKOptions{
		nuclei.DisableUpdateCheck(),
		nuclei.WithGlobalRateLimit(50, time.Second),
	}
	if len(tags) > 0 {
		opts = append(opts, nuclei.WithTemplateFilters(nuclei.TemplateFilters{
			Tags: tags,
		}))
	}
	if proxyURL != "" {
		opts = append(opts, nuclei.WithProxy([]string{proxyURL}, false))
	}

	ne, err := nuclei.NewNucleiEngineCtx(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("create nuclei engine: %w", err)
	}
	return &VulnScanner{engine: ne}, nil
}

func (s *VulnScanner) Close() {
	if s.engine != nil {
		s.engine.Close()
	}
}

func (s *VulnScanner) Scan(target string) ([]Vulnerability, error) {
	if target == "" {
		return nil, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.engine.LoadTargets([]string{target}, false)

	var (
		resMu sync.Mutex
		vulns []Vulnerability
	)

	err := s.engine.ExecuteWithCallback(func(event *output.ResultEvent) {
		if event == nil {
			return
		}
		var refs []string
		if event.Info.Reference != nil {
			refs = event.Info.Reference.ToSlice()
		}
		resMu.Lock()
		vulns = append(vulns, Vulnerability{
			ID:          event.TemplateID,
			Service:     event.Matched,
			Severity:    event.Info.SeverityHolder.Severity.String(),
			Description: event.Info.Description,
			References:  refs,
		})
		resMu.Unlock()
	})
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "no templates available") {
			return nil, fmt.Errorf("no local nuclei templates matched; run 'nuclei -update-templates' to download templates")
		}
		return nil, fmt.Errorf("execute nuclei: %w", err)
	}

	return vulns, nil
}

func CheckVulnerabilities(ctx context.Context, target string, techs []Technology, ports []Port) ([]Vulnerability, error) {
	return CheckVulnerabilitiesWithProxy(ctx, target, techs, ports, "")
}

func CheckVulnerabilitiesWithProxy(ctx context.Context, target string, techs []Technology, ports []Port, proxyURL string) ([]Vulnerability, error) {
	if target == "" {
		return nil, nil
	}

	tags := collectNucleiTags(techs, ports)
	scanner, err := NewVulnScanner(ctx, tags, proxyURL)
	if err != nil {
		return nil, err
	}
	defer scanner.Close()

	return scanner.Scan(target)
}

func collectNucleiTags(techs []Technology, ports []Port) []string {
	tagSet := make(map[string]struct{})
	addTag := func(raw string) {
		tag := strings.ToLower(strings.TrimSpace(raw))
		if tag == "" || strings.ContainsAny(tag, " /\\") {
			return
		}
		tagSet[tag] = struct{}{}
	}
	for _, t := range techs {
		addTag(t.Name)
	}
	for _, p := range ports {
		addTag(p.Service)
	}

	tags := make([]string, 0, len(tagSet))
	for tag := range tagSet {
		tags = append(tags, tag)
	}
	return tags
}
