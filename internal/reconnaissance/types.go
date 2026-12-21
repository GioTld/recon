package reconnaissance

import (
	"log/slog"
	"net"
	"time"
)

type Target struct {
	Domain    string   `json:"domain"`
	Subdomain string   `json:"subdomain,omitempty"`
	IPs       []net.IP `json:"ips,omitempty"`
	OrgName   string   `json:"org_name,omitempty"`
	ASN       string   `json:"asn,omitempty"`
	CDN       string   `json:"cdn,omitempty"`
	WAF       string   `json:"waf,omitempty"`
}

type DNSRecord struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
	TTL   int    `json:"ttl,omitempty"`
}

type Port struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	State    string `json:"state"`
	Service  string `json:"service,omitempty"`
	Version  string `json:"version,omitempty"`
	Banner   string `json:"banner,omitempty"`
}

type Technology struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Source  string `json:"source"`
}

type Certificate struct {
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	SANs      []string  `json:"sans,omitempty"`
	Serial    string    `json:"serial"`
}

type Vulnerability struct {
	ID          string   `json:"id"`
	Service     string   `json:"service,omitempty"`
	Version     string   `json:"version,omitempty"`
	Severity    string   `json:"severity"`
	Description string   `json:"description,omitempty"`
	References  []string `json:"references,omitempty"`
}

type Person struct {
	Name     string   `json:"name"`
	Email    string   `json:"email,omitempty"`
	Role     string   `json:"role,omitempty"`
	Source   string   `json:"source,omitempty"`
	Profiles []string `json:"profiles,omitempty"`
}

type OSINTFinding struct {
	Type    string    `json:"type"`
	Value   string    `json:"value"`
	Source  string    `json:"source,omitempty"`
	URL     string    `json:"url,omitempty"`
	FoundAt time.Time `json:"found_at"`
}

type SecurityHeaderFinding struct {
	Header string `json:"header"`
	Status string `json:"status"`
	Value  string `json:"value,omitempty"`
}

type CookieFinding struct {
	Name     string `json:"name"`
	Secure   bool   `json:"secure"`
	HTTPOnly bool   `json:"http_only"`
	SameSite string `json:"same_site,omitempty"`
}

type MailSecurity struct {
	SPFRecord   string `json:"spf_record,omitempty"`
	DMARCRecord string `json:"dmarc_record,omitempty"`
	DMARCPolicy string `json:"dmarc_policy,omitempty"`
	HasSPF      bool   `json:"has_spf"`
	HasDMARC    bool   `json:"has_dmarc"`
}

type WellKnownInfo struct {
	RobotsPaths     []string `json:"robots_paths,omitempty"`
	SecurityContact []string `json:"security_contact,omitempty"`
	SecurityExpires string   `json:"security_expires,omitempty"`
}

type ReconResult struct {
	Target          Target                  `json:"target"`
	DNSRecords      []DNSRecord             `json:"dns_records,omitempty"`
	MailSecurity    *MailSecurity           `json:"mail_security,omitempty"`
	Ports           []Port                  `json:"ports,omitempty"`
	Technologies    []Technology            `json:"technologies,omitempty"`
	SecurityHeaders []SecurityHeaderFinding `json:"security_headers,omitempty"`
	Cookies         []CookieFinding         `json:"cookies,omitempty"`
	WellKnown       *WellKnownInfo          `json:"well_known,omitempty"`
	Certificates    []Certificate           `json:"certificates,omitempty"`
	Vulnerabilities []Vulnerability         `json:"vulnerabilities,omitempty"`
	People          []Person                `json:"people,omitempty"`
	OSINT           []OSINTFinding          `json:"osint,omitempty"`
	Errors          []string                `json:"errors,omitempty"`
	StartedAt       time.Time               `json:"started_at"`
	FinishedAt      time.Time               `json:"finished_at"`
}

type HarvestOptions struct {
	ProxyURL  string
	UserAgent string
	Ports     []int
	Passive   bool
	SkipVulns bool
	SkipOSINT bool
	Logger    *slog.Logger
}

type CertWarning struct {
	Subject  string    `json:"subject"`
	NotAfter time.Time `json:"not_after"`
	DaysLeft int       `json:"days_left"`
	Expired  bool      `json:"expired"`
}

type Summary struct {
	Domain             string                  `json:"domain"`
	Duration           time.Duration           `json:"duration"`
	OrgName            string                  `json:"org_name,omitempty"`
	ASN                string                  `json:"asn,omitempty"`
	CDN                string                  `json:"cdn,omitempty"`
	WAF                string                  `json:"waf,omitempty"`
	DNSCount           int                     `json:"dns_count"`
	TechCount          int                     `json:"tech_count"`
	PeopleCount        int                     `json:"people_count"`
	OSINTCount         int                     `json:"osint_count"`
	MissingHeaders     []SecurityHeaderFinding `json:"missing_headers,omitempty"`
	InsecureCookies    []CookieFinding         `json:"insecure_cookies,omitempty"`
	MailSecurity       *MailSecurity           `json:"mail_security,omitempty"`
	WellKnown          *WellKnownInfo          `json:"well_known,omitempty"`
	OpenPorts          []Port                  `json:"open_ports,omitempty"`
	CertWarnings       []CertWarning           `json:"cert_warnings,omitempty"`
	Vulnerabilities    []Vulnerability         `json:"vulnerabilities,omitempty"`
	Errors             []string                `json:"errors,omitempty"`
}
