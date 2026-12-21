package reconnaissance

import (
	"context"
	"io"
	"net/http"
	"strings"
)

const maxWellKnownBytes = 256 << 10

func InspectWellKnown(ctx context.Context, baseURL string) (*WellKnownInfo, error) {
	return inspectWellKnownWithClient(ctx, defaultHTTPClient, baseURL)
}

func inspectWellKnownWithClient(ctx context.Context, client *http.Client, baseURL string) (*WellKnownInfo, error) {
	base := strings.TrimRight(baseURL, "/")
	info := &WellKnownInfo{}

	if body, err := fetchText(ctx, client, base+"/robots.txt"); err == nil {
		info.RobotsPaths = parseRobotsTxt(body)
	}

	if body, err := fetchText(ctx, client, base+"/.well-known/security.txt"); err == nil {
		contacts, expires := parseSecurityTxt(body)
		info.SecurityContact = contacts
		info.SecurityExpires = expires
	}

	if len(info.RobotsPaths) == 0 && len(info.SecurityContact) == 0 && info.SecurityExpires == "" {
		return nil, nil
	}
	return info, nil
}

func fetchText(ctx context.Context, client *http.Client, targetURL string) (string, error) {
	resp, err := doHeaderRequest(ctx, client, targetURL, http.MethodGet)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", http.ErrNoLocation
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxWellKnownBytes))
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func parseRobotsTxt(body string) []string {
	seen := make(map[string]struct{})
	var paths []string
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.Index(line, "#"); idx != -1 {
			line = strings.TrimSpace(line[:idx])
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(parts[0]))
		val := strings.TrimSpace(parts[1])
		if (key == "disallow" || key == "allow") && val != "" && val != "/" {
			if _, ok := seen[val]; !ok {
				seen[val] = struct{}{}
				paths = append(paths, val)
			}
		}
	}
	return paths
}

func parseSecurityTxt(body string) ([]string, string) {
	var contacts []string
	var expires string
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(parts[0]))
		val := strings.TrimSpace(parts[1])
		switch key {
		case "contact":
			if val != "" {
				contacts = append(contacts, val)
			}
		case "expires":
			if val != "" {
				expires = val
			}
		}
	}
	return contacts, expires
}
