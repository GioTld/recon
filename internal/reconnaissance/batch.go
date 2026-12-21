package reconnaissance

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
)

func LoadTargets(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open targets file: %w", err)
	}
	defer f.Close()

	seen := make(map[string]struct{})
	var targets []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		d := normalizeHost(line)
		if d == "" {
			continue
		}
		if _, exists := seen[d]; exists {
			continue
		}
		seen[d] = struct{}{}
		targets = append(targets, d)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read targets file: %w", err)
	}
	return targets, nil
}

func HarvestBatch(ctx context.Context, domains []string, opts HarvestOptions, concurrency int, expandSubdomains bool, scope *Scope) ([]*ReconResult, error) {
	if concurrency <= 0 {
		concurrency = 3
	}

	var targets []string
	seen := make(map[string]struct{})
	for _, d := range domains {
		norm := normalizeHost(d)
		if norm == "" {
			continue
		}
		if scope != nil && !scope.Allows(norm) {
			continue
		}
		if _, exists := seen[norm]; exists {
			continue
		}
		seen[norm] = struct{}{}
		targets = append(targets, norm)
	}

	results := runBatchWorkers(ctx, targets, opts, concurrency)

	if expandSubdomains {
		var expanded []string
		for _, res := range results {
			for _, f := range res.OSINT {
				if f.Type != "subdomain" {
					continue
				}
				sub := normalizeHost(f.Value)
				if sub == "" {
					continue
				}
				if _, exists := seen[sub]; exists {
					continue
				}
				if scope != nil && !scope.Allows(sub) {
					continue
				}
				seen[sub] = struct{}{}
				expanded = append(expanded, sub)
			}
		}
		if len(expanded) > 0 {
			results = append(results, runBatchWorkers(ctx, expanded, opts, concurrency)...)
		}
	}

	return results, nil
}

func runBatchWorkers(ctx context.Context, targets []string, opts HarvestOptions, concurrency int) []*ReconResult {
	if len(targets) == 0 {
		return nil
	}

	sem := make(chan struct{}, concurrency)
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		results []*ReconResult
	)

	for _, domain := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(d string) {
			defer wg.Done()
			defer func() { <-sem }()

			res, err := Harvest(ctx, d, opts)
			if err != nil {
				if opts.Logger != nil {
					opts.Logger.Warn("batch target failed", "domain", d, "error", err)
				}
				return
			}
			mu.Lock()
			results = append(results, res)
			mu.Unlock()
		}(domain)
	}

	wg.Wait()
	return results
}
