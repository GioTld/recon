package reconnaissance

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

const certExpiryWarningDays = 30

func (r *ReconResult) Summarize() Summary {
	now := r.FinishedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}

	openPorts := make([]Port, 0, len(r.Ports))
	for _, p := range r.Ports {
		if p.State == "open" {
			openPorts = append(openPorts, p)
		}
	}
	sort.Slice(openPorts, func(i, j int) bool {
		return openPorts[i].Port < openPorts[j].Port
	})

	var certWarnings []CertWarning
	for _, c := range r.Certificates {
		if c.NotAfter.IsZero() {
			continue
		}
		daysLeft := int(c.NotAfter.Sub(now).Hours() / 24)
		expired := c.NotAfter.Before(now)
		if expired || daysLeft <= certExpiryWarningDays {
			certWarnings = append(certWarnings, CertWarning{
				Subject:  c.Subject,
				NotAfter: c.NotAfter,
				DaysLeft: daysLeft,
				Expired:  expired,
			})
		}
	}
	sort.Slice(certWarnings, func(i, j int) bool {
		return certWarnings[i].DaysLeft < certWarnings[j].DaysLeft
	})

	vulns := make([]Vulnerability, len(r.Vulnerabilities))
	copy(vulns, r.Vulnerabilities)
	sort.Slice(vulns, func(i, j int) bool {
		ri, rj := severityRank(vulns[i].Severity), severityRank(vulns[j].Severity)
		if ri != rj {
			return ri < rj
		}
		return vulns[i].ID < vulns[j].ID
	})

	var duration time.Duration
	if !r.StartedAt.IsZero() && !r.FinishedAt.IsZero() {
		duration = r.FinishedAt.Sub(r.StartedAt)
	}

	var missingHeaders []SecurityHeaderFinding
	for _, h := range r.SecurityHeaders {
		if h.Status == "missing" {
			missingHeaders = append(missingHeaders, h)
		}
	}

	var insecureCookies []CookieFinding
	for _, c := range r.Cookies {
		if !c.Secure || !c.HTTPOnly || c.SameSite == "" {
			insecureCookies = append(insecureCookies, c)
		}
	}

	return Summary{
		Domain:          r.Target.Domain,
		Duration:        duration,
		OrgName:         r.Target.OrgName,
		ASN:             r.Target.ASN,
		CDN:             r.Target.CDN,
		WAF:             r.Target.WAF,
		DNSCount:        len(r.DNSRecords),
		TechCount:       len(r.Technologies),
		PeopleCount:     len(r.People),
		OSINTCount:      len(r.OSINT),
		MissingHeaders:  missingHeaders,
		InsecureCookies: insecureCookies,
		MailSecurity:    r.MailSecurity,
		WellKnown:       r.WellKnown,
		OpenPorts:       openPorts,
		CertWarnings:    certWarnings,
		Vulnerabilities: vulns,
		Errors:          append([]string(nil), r.Errors...),
	}
}

func (s Summary) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Recon Summary: %s (%s)\n", s.Domain, s.Duration.Round(time.Millisecond))
	fmt.Fprintf(&b, "DNS: %d | Tech: %d | People: %d | OSINT: %d | Open Ports: %d | Vulns: %d\n",
		s.DNSCount, s.TechCount, s.PeopleCount, s.OSINTCount, len(s.OpenPorts), len(s.Vulnerabilities))

	if s.OrgName != "" || s.ASN != "" || s.CDN != "" || s.WAF != "" {
		fmt.Fprintf(&b, "Network: Org=%s | ASN=%s | CDN=%s | WAF=%s\n",
			s.OrgName, s.ASN, s.CDN, s.WAF)
	}

	if s.MailSecurity != nil {
		fmt.Fprintf(&b, "Mail Security: SPF=%t | DMARC=%t (policy=%s)\n",
			s.MailSecurity.HasSPF, s.MailSecurity.HasDMARC, s.MailSecurity.DMARCPolicy)
	}

	if len(s.MissingHeaders) > 0 {
		b.WriteString("\nMissing Security Headers:\n")
		for _, h := range s.MissingHeaders {
			fmt.Fprintf(&b, "  - %s\n", h.Header)
		}
	}

	if len(s.InsecureCookies) > 0 {
		b.WriteString("\nCookies Missing Flags:\n")
		for _, c := range s.InsecureCookies {
			fmt.Fprintf(&b, "  - %s (Secure=%t, HttpOnly=%t, SameSite=%q)\n", c.Name, c.Secure, c.HTTPOnly, c.SameSite)
		}
	}

	if s.WellKnown != nil && (len(s.WellKnown.RobotsPaths) > 0 || len(s.WellKnown.SecurityContact) > 0) {
		fmt.Fprintf(&b, "\nWell-Known: robots_paths=%d | security_contacts=%d\n",
			len(s.WellKnown.RobotsPaths), len(s.WellKnown.SecurityContact))
	}

	if len(s.OpenPorts) > 0 {
		b.WriteString("\nOpen Ports:\n")
		for _, p := range s.OpenPorts {
			if p.Service != "" {
				fmt.Fprintf(&b, "  - %d/%s (%s)\n", p.Port, p.Protocol, p.Service)
			} else {
				fmt.Fprintf(&b, "  - %d/%s\n", p.Port, p.Protocol)
			}
		}
	}

	if len(s.CertWarnings) > 0 {
		b.WriteString("\nCertificate Warnings:\n")
		for _, c := range s.CertWarnings {
			if c.Expired {
				fmt.Fprintf(&b, "  - [EXPIRED] %s (expired %s)\n", c.Subject, c.NotAfter.Format("2006-01-02"))
			} else {
				fmt.Fprintf(&b, "  - [EXPIRING] %s (%d days left, %s)\n", c.Subject, c.DaysLeft, c.NotAfter.Format("2006-01-02"))
			}
		}
	}

	if len(s.Vulnerabilities) > 0 {
		b.WriteString("\nVulnerabilities (by severity):\n")
		for _, v := range s.Vulnerabilities {
			fmt.Fprintf(&b, "  - [%s] %s (%s)\n", strings.ToUpper(v.Severity), v.ID, v.Service)
		}
	}

	if len(s.Errors) > 0 {
		b.WriteString("\nErrors:\n")
		for _, e := range s.Errors {
			fmt.Fprintf(&b, "  - %s\n", e)
		}
	}

	return b.String()
}

func severityRank(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	case "info":
		return 4
	default:
		return 5
	}
}
