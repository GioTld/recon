package reconnaissance

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"time"

	"golang.org/x/net/proxy"
)

func InspectTLS(ctx context.Context, host string) ([]Certificate, error) {
	return inspectTLSWithProxy(ctx, host, "")
}

func inspectTLSWithProxy(ctx context.Context, host, proxyURL string) ([]Certificate, error) {
	addr := host
	if _, _, err := net.SplitHostPort(host); err != nil {
		addr = net.JoinHostPort(host, "443")
	}

	var conn net.Conn
	var err error
	serverName, _, splitErr := net.SplitHostPort(addr)
	if splitErr != nil {
		serverName = host
	}
	tlsCfg := &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         serverName,
	}

	if proxyURL != "" {
		u, parseErr := url.Parse(proxyURL)
		if parseErr != nil {
			return nil, fmt.Errorf("parse proxy url: %w", parseErr)
		}
		if u.Scheme == "socks5" || u.Scheme == "socks5h" {
			dialer, dialErr := proxy.SOCKS5("tcp", u.Host, nil, proxy.Direct)
			if dialErr != nil {
				return nil, fmt.Errorf("create socks5 dialer: %w", dialErr)
			}
			contextDialer, ok := dialer.(proxy.ContextDialer)
			if !ok {
				return nil, fmt.Errorf("socks5 dialer does not support DialContext")
			}
			rawConn, dialErr := contextDialer.DialContext(ctx, "tcp", addr)
			if dialErr != nil {
				return nil, fmt.Errorf("socks5 dial %s: %w", addr, dialErr)
			}
			tlsConn := tls.Client(rawConn, tlsCfg)
			if hsErr := tlsConn.HandshakeContext(ctx); hsErr != nil {
				rawConn.Close()
				return nil, fmt.Errorf("tls handshake %s: %w", addr, hsErr)
			}
			conn = tlsConn
		}
	}

	if conn == nil {
		dialer := &tls.Dialer{
			NetDialer: &net.Dialer{Timeout: 5 * time.Second},
			Config:    tlsCfg,
		}
		conn, err = dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("tls dial %s: %w", addr, err)
		}
	}
	defer conn.Close()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return nil, fmt.Errorf("unexpected connection type")
	}

	peerCerts := tlsConn.ConnectionState().PeerCertificates
	certs := make([]Certificate, 0, len(peerCerts))
	for _, c := range peerCerts {
		certs = append(certs, Certificate{
			Subject:   c.Subject.CommonName,
			Issuer:    c.Issuer.CommonName,
			NotBefore: c.NotBefore,
			NotAfter:  c.NotAfter,
			SANs:      c.DNSNames,
			Serial:    c.SerialNumber.String(),
		})
	}

	return certs, nil
}
