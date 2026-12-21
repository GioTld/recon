package reconnaissance

import (
	"fmt"
	"net"

	asnmap "github.com/projectdiscovery/asnmap/libs"
	"github.com/projectdiscovery/cdncheck"
)

type NetworkInfo struct {
	OrgName string
	ASN     string
	CDN     string
	WAF     string
}

func EnrichNetwork(ips []net.IP, proxyURL string) NetworkInfo {
	var info NetworkInfo
	if len(ips) == 0 {
		return info
	}

	cdnClient := cdncheck.New()
	for _, ip := range ips {
		matched, value, itemType, err := cdnClient.Check(ip)
		if err != nil || !matched {
			continue
		}
		if itemType == "waf" && info.WAF == "" {
			info.WAF = value
		} else if info.CDN == "" {
			info.CDN = value
		}
		if info.CDN != "" && info.WAF != "" {
			break
		}
	}

	if asnmap.PDCPApiKey == "" {
		return info
	}

	asnClient, err := asnmap.NewClient()
	if err != nil {
		return info
	}
	if proxyURL != "" {
		_, _ = asnClient.SetProxy([]string{proxyURL})
	}
	for _, ip := range ips {
		responses, err := asnClient.GetData(ip.String())
		if err != nil || len(responses) == 0 {
			continue
		}
		r := responses[0]
		if r.Org != "" {
			info.OrgName = r.Org
		}
		if r.ASN != 0 {
			info.ASN = fmt.Sprintf("AS%d", r.ASN)
		}
		if info.OrgName != "" || info.ASN != "" {
			break
		}
	}

	return info
}
