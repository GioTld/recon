package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/GioTld/recon/internal/reconnaissance"
	"github.com/spf13/pflag"
)

func main() {
	var (
		domain           string
		listFile         string
		timeout          time.Duration
		proxyMode        string
		proxyURL         string
		userAgent        string
		portsSpec        string
		scopeFile        string
		outputFile       string
		concurrency      int
		passive          bool
		skipVulns        bool
		skipOSINT        bool
		expandSubdomains bool
		summary          bool
	)

	pflag.StringVarP(&domain, "domain", "d", "", "target domain to inspect")
	pflag.StringVarP(&listFile, "list", "L", "", "file with list of target domains (one per line)")
	pflag.DurationVarP(&timeout, "timeout", "t", 60*time.Second, "overall reconnaissance timeout")
	pflag.StringVar(&proxyMode, "proxy-mode", "direct", "proxy preset: direct, tor (127.0.0.1:9050), or tailscale (127.0.0.1:1055)")
	pflag.StringVarP(&proxyURL, "proxy", "x", "", "optional SOCKS5/HTTP proxy URL (overrides --proxy-mode)")
	pflag.StringVarP(&userAgent, "user-agent", "A", "", "custom User-Agent header for HTTP requests")
	pflag.StringVarP(&portsSpec, "ports", "p", "", "ports to scan: e.g. 80,443, 1-1024, 22,8000-8080, or all")
	pflag.StringVarP(&scopeFile, "scope", "s", "", "optional scope file listing allowed domains, *.wildcards, IPs, or CIDRs")
	pflag.StringVarP(&outputFile, "output", "o", "", "optional output file path (writes to stdout if empty)")
	pflag.IntVarP(&concurrency, "concurrency", "c", 3, "number of concurrent targets in batch mode")
	pflag.BoolVarP(&passive, "passive", "P", false, "run only passive phases (DNS and OSINT)")
	pflag.BoolVar(&skipVulns, "skip-vulns", false, "skip nuclei vulnerability scanning")
	pflag.BoolVar(&skipOSINT, "skip-osint", false, "skip passive OSINT lookups (crt.sh, certspotter, hackertarget, rdap.org)")
	pflag.BoolVar(&expandSubdomains, "expand-subdomains", false, "automatically scan discovered subdomains within scope")
	pflag.BoolVarP(&summary, "summary", "S", false, "print prioritized summary instead of raw JSON")
	pflag.Parse()

	if domain == "" && listFile == "" {
		fmt.Fprintln(os.Stderr, "usage: recon -d <example.com> | -L <targets.txt> [flags]")
		pflag.PrintDefaults()
		os.Exit(1)
	}

	var scope *reconnaissance.Scope
	if scopeFile != "" {
		var err error
		scope, err = reconnaissance.LoadScope(scopeFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid scope file: %v\n", err)
			os.Exit(1)
		}
		if domain != "" && !scope.Allows(domain) {
			fmt.Fprintf(os.Stderr, "target %q is out of scope\n", domain)
			os.Exit(1)
		}
	}

	resolvedProxy, err := reconnaissance.ResolveProxyURL(proxyMode, proxyURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid proxy configuration: %v\n", err)
		os.Exit(1)
	}

	ports, err := reconnaissance.ParsePorts(portsSpec)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --ports value: %v\n", err)
		os.Exit(1)
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	opts := reconnaissance.HarvestOptions{
		ProxyURL:  resolvedProxy,
		UserAgent: userAgent,
		Ports:     ports,
		Passive:   passive,
		SkipVulns: skipVulns,
		SkipOSINT: skipOSINT,
		Logger:    logger,
	}

	var buf bytes.Buffer
	if listFile != "" || expandSubdomains {
		var targets []string
		if listFile != "" {
			targets, err = reconnaissance.LoadTargets(listFile)
			if err != nil {
				fmt.Fprintf(os.Stderr, "load targets: %v\n", err)
				os.Exit(1)
			}
		}
		if domain != "" {
			targets = append(targets, domain)
		}
		results, err := reconnaissance.HarvestBatch(ctx, targets, opts, concurrency, expandSubdomains, scope)
		if err != nil {
			fmt.Fprintf(os.Stderr, "batch reconnaissance failed: %v\n", err)
			os.Exit(1)
		}
		if summary {
			for i, r := range results {
				if i > 0 {
					buf.WriteString("\n---\n\n")
				}
				buf.WriteString(r.Summarize().String())
			}
		} else {
			enc := json.NewEncoder(&buf)
			enc.SetIndent("", "  ")
			if err := enc.Encode(results); err != nil {
				fmt.Fprintf(os.Stderr, "encode results: %v\n", err)
				os.Exit(1)
			}
		}
	} else {
		result, err := reconnaissance.Harvest(ctx, domain, opts)
		if err != nil {
			fmt.Fprintf(os.Stderr, "reconnaissance failed: %v\n", err)
			os.Exit(1)
		}
		if summary {
			buf.WriteString(result.Summarize().String())
		} else {
			enc := json.NewEncoder(&buf)
			enc.SetIndent("", "  ")
			if err := enc.Encode(result); err != nil {
				fmt.Fprintf(os.Stderr, "encode result: %v\n", err)
				os.Exit(1)
			}
		}
	}

	if outputFile != "" {
		if dir := filepath.Dir(outputFile); dir != "." && dir != "" {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				fmt.Fprintf(os.Stderr, "create output directory: %v\n", err)
				os.Exit(1)
			}
		}
		if err := os.WriteFile(outputFile, buf.Bytes(), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "write output file: %v\n", err)
			os.Exit(1)
		}
		logger.Info("output written", "path", outputFile)
		return
	}

	_, _ = os.Stdout.Write(buf.Bytes())
}
