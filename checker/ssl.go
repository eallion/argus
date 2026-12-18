package checker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/crypto/ocsp"
)

// ChainCert stores metadata for one certificate in the negotiated chain.
type ChainCert struct {
	Subject     string    `json:"subject,omitempty"`
	Issuer      string    `json:"issuer,omitempty"`
	Fingerprint string    `json:"fingerprint,omitempty"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	IsCA        bool      `json:"is_ca,omitempty"`
}

// SSLCertInfo stores X.509 metadata used for certificate inspection and shared-cert grouping.
type SSLCertInfo struct {
	Fingerprint  string      `json:"fingerprint,omitempty"`
	SerialNumber string      `json:"serial_number,omitempty"`
	Subject      string      `json:"subject,omitempty"`
	Issuer       string      `json:"issuer,omitempty"`
	NotBefore    *time.Time  `json:"not_before,omitempty"`
	NotAfter     *time.Time  `json:"not_after,omitempty"`
	DNSNames     []string    `json:"dns_names,omitempty"`
	Chain        []ChainCert `json:"chain,omitempty"`
	TLSVersion   string      `json:"tls_version,omitempty"`
	CipherSuite  string      `json:"cipher_suite,omitempty"`
	ALPN         string      `json:"alpn,omitempty"`
	OCSPStatus   string      `json:"ocsp_status,omitempty"`
	Revoked      bool        `json:"revoked,omitempty"`
	HSTS         string      `json:"hsts,omitempty"`
	CAA          []string    `json:"caa,omitempty"`
}

type SSLResult struct {
	Target       string
	Host         string
	Port         string
	Issuer       string
	Subject      string
	Fingerprint  string
	SerialNumber string
	NotBefore    time.Time
	DNSNames     []string
	Chain        []ChainCert
	TLSVersion   string
	CipherSuite  string
	ALPN         string
	OCSPStatus   string
	Revoked      bool
	HSTS         string
	CAA          []string
	ExpiresAt    time.Time
	DaysLeft     int
	IsExpired    bool
	Error        error
}

// ToCertInfo converts an SSLResult into an inspectable SSLCertInfo payload.
func (r SSLResult) ToCertInfo() *SSLCertInfo {
	if r.Fingerprint == "" && r.Subject == "" && len(r.DNSNames) == 0 {
		return nil
	}
	info := &SSLCertInfo{
		Fingerprint:  r.Fingerprint,
		SerialNumber: r.SerialNumber,
		Subject:      r.Subject,
		Issuer:       r.Issuer,
		DNSNames:     append([]string(nil), r.DNSNames...),
		Chain:        append([]ChainCert(nil), r.Chain...),
		TLSVersion:   r.TLSVersion,
		CipherSuite:  r.CipherSuite,
		ALPN:         r.ALPN,
		OCSPStatus:   r.OCSPStatus,
		Revoked:      r.Revoked,
		HSTS:         r.HSTS,
		CAA:          append([]string(nil), r.CAA...),
	}
	if !r.NotBefore.IsZero() {
		nb := r.NotBefore
		info.NotBefore = &nb
	}
	if !r.ExpiresAt.IsZero() {
		na := r.ExpiresAt
		info.NotAfter = &na
	}
	return info
}

// NodeResult stores inspection detail for each specific node in multi-host mode.
type NodeResult struct {
	Type        string       `json:"type,omitempty"` // A, AAAA, CNAME
	Node        string       `json:"node"`
	Alias       string       `json:"alias"`
	DaysLeft    int          `json:"days_left"`
	ExpiresAt   *time.Time   `json:"expires_at"`
	Issuer      string       `json:"issuer"`
	Fingerprint string       `json:"fingerprint,omitempty"`
	CertInfo    *SSLCertInfo `json:"cert_info,omitempty"`
	Status      string       `json:"status"` // "healthy", "info", "notice", "warning", "critical", "expired", "error"
	Error       string       `json:"error"`
}

type HostNodeConfig struct {
	Type    string `json:"type,omitempty"`
	Address string `json:"value,omitempty"`
	Node    string `json:"address,omitempty"` // fallback if address key is used
	Alias   string `json:"alias,omitempty"`
}

// ParseHostsList parses multi-line text input or JSON array into node configs, extracting comments and record types.
func ParseHostsList(raw string) []HostNodeConfig {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}

	// 1. Try JSON unmarshal
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		var jsonNodes []HostNodeConfig
		if err := json.Unmarshal([]byte(raw), &jsonNodes); err == nil && len(jsonNodes) > 0 {
			var validNodes []HostNodeConfig
			for _, n := range jsonNodes {
				addr := strings.TrimSpace(n.Address)
				if addr == "" {
					addr = strings.TrimSpace(n.Node)
				}
				if addr != "" {
					nodeType := strings.ToUpper(strings.TrimSpace(n.Type))
					if nodeType == "" {
						nodeType = "A"
					}
					validNodes = append(validNodes, HostNodeConfig{
						Type:    nodeType,
						Address: addr,
						Alias:   strings.TrimSpace(n.Alias),
					})
				}
			}
			if len(validNodes) > 0 {
				return validNodes
			}
		}
	}

	// 2. Line-by-line fallback parsing
	var nodes []HostNodeConfig
	lines := strings.Split(raw, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		alias := ""
		if idx := strings.Index(line, "#"); idx != -1 {
			alias = strings.TrimSpace(line[idx+1:])
			line = strings.TrimSpace(line[:idx])
		} else if idx := strings.Index(line, "//"); idx != -1 {
			alias = strings.TrimSpace(line[idx+2:])
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}

		nodeType := "A"
		parts := strings.Fields(line)
		if len(parts) >= 2 {
			firstUpper := strings.ToUpper(parts[0])
			if firstUpper == "A" || firstUpper == "AAAA" || firstUpper == "CNAME" {
				nodeType = firstUpper
				line = parts[1]
			}
		}

		nodes = append(nodes, HostNodeConfig{
			Type:    nodeType,
			Address: line,
			Alias:   alias,
		})
	}
	return nodes
}

// CheckSSL dials the default host DNS resolution.
func CheckSSL(target string, timeout time.Duration) SSLResult {
	return CheckSSLContext(context.Background(), target, timeout)
}

// CheckSSLContext is CheckSSL with cancellation support.
func CheckSSLContext(ctx context.Context, target string, timeout time.Duration) SSLResult {
	host := target
	port := "443"
	if strings.Contains(target, ":") {
		h, p, err := net.SplitHostPort(target)
		if err == nil {
			host = h
			port = p
		}
	}
	return CheckSSLWithSNIContext(ctx, host, host, port, timeout)
}

// CheckSSLWithSNI dials connectAddr directly while presenting sniHost during TLS handshake.
func CheckSSLWithSNI(sniHost, connectAddr, defaultPort string, timeout time.Duration) SSLResult {
	return CheckSSLWithSNIContext(context.Background(), sniHost, connectAddr, defaultPort, timeout)
}

// CheckSSLWithSNIContext dials connectAddr directly while presenting sniHost during TLS handshake.
func CheckSSLWithSNIContext(ctx context.Context, sniHost, connectAddr, defaultPort string, timeout time.Duration) SSLResult {
	res := SSLResult{
		Target: connectAddr,
		Host:   sniHost,
		Port:   defaultPort,
	}

	hostToConnect := connectAddr
	portToConnect := defaultPort
	if strings.Contains(connectAddr, ":") {
		h, p, err := net.SplitHostPort(connectAddr)
		if err == nil {
			hostToConnect = h
			portToConnect = p
		}
	}
	res.Port = portToConnect

	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dialer := &net.Dialer{Timeout: timeout}
	// InsecureSkipVerify allows completing handshake to retrieve peer certificates even if expired.
	tlsConfig := &tls.Config{
		ServerName:         sniHost,
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2", "http/1.1"},
	}

	rawConn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(hostToConnect, portToConnect))
	if err != nil {
		res.Error = err
		return res
	}
	defer rawConn.Close()

	_ = rawConn.SetDeadline(time.Now().Add(timeout))
	conn := tls.Client(rawConn, tlsConfig)
	if err := conn.HandshakeContext(ctx); err != nil {
		res.Error = err
		return res
	}
	defer conn.Close()

	state := conn.ConnectionState()
	certs := state.PeerCertificates
	if len(certs) == 0 {
		res.Error = fmt.Errorf("no peer certificates presented")
		return res
	}

	res.TLSVersion = tlsVersionName(state.Version)
	res.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
	if state.NegotiatedProtocol != "" {
		res.ALPN = state.NegotiatedProtocol
	}

	leaf := certs[0]
	sum := sha256.Sum256(leaf.Raw)
	res.Fingerprint = hex.EncodeToString(sum[:])
	if leaf.SerialNumber != nil {
		res.SerialNumber = strings.ToUpper(leaf.SerialNumber.Text(16))
	}
	res.Issuer = certIssuerName(leaf)
	res.Subject = leaf.Subject.CommonName
	seenSAN := make(map[string]struct{}, len(leaf.DNSNames))
	for _, san := range leaf.DNSNames {
		cleanSAN := strings.ToLower(strings.TrimSpace(san))
		if cleanSAN == "" {
			continue
		}
		if _, exists := seenSAN[cleanSAN]; !exists {
			seenSAN[cleanSAN] = struct{}{}
			res.DNSNames = append(res.DNSNames, cleanSAN)
		}
	}
	if len(res.DNSNames) == 0 && res.Subject != "" {
		res.DNSNames = append(res.DNSNames, strings.ToLower(strings.TrimSpace(res.Subject)))
	}
	res.NotBefore = leaf.NotBefore

	// Build chain metadata and determine the earliest expiry in the presented chain.
	effectiveExpiry := leaf.NotAfter
	for i, cert := range certs {
		sum := sha256.Sum256(cert.Raw)
		res.Chain = append(res.Chain, ChainCert{
			Subject:     cert.Subject.CommonName,
			Issuer:      certIssuerName(cert),
			Fingerprint: hex.EncodeToString(sum[:]),
			NotBefore:   cert.NotBefore,
			NotAfter:    cert.NotAfter,
			IsCA:        cert.IsCA,
		})
		if i > 0 && cert.NotAfter.Before(effectiveExpiry) {
			effectiveExpiry = cert.NotAfter
		}
	}
	res.ExpiresAt = effectiveExpiry
	res.DaysLeft = int(time.Until(effectiveExpiry).Hours() / 24)
	if res.DaysLeft < 0 || time.Now().After(effectiveExpiry) {
		res.IsExpired = true
	}

	// Revocation status (best effort; never fails the certificate check).
	issuer := leaf
	if len(certs) > 1 {
		issuer = certs[1]
	}
	res.OCSPStatus, res.Revoked = checkOCSPStatus(ctx, leaf, issuer, state.OCSPResponse)
	if res.Revoked {
		res.Error = fmt.Errorf("证书已被吊销 (OCSP revoked)")
		return res
	}

	// 1. 优先严格校验主机名与 SNI 匹配性 (RFC 6125)
	// 无论证书是否过期，若证书不包含该域名，必须优先作为域名不匹配错误拦截
	if hostErr := leaf.VerifyHostname(sniHost); hostErr != nil {
		res.Error = fmt.Errorf("证书域名不匹配 (SNI 不符): %w", hostErr)
		return res
	}

	// 2. 校验 CA 证书链有效性与信任度
	opts := x509.VerifyOptions{
		DNSName:       sniHost,
		Intermediates: x509.NewCertPool(),
	}
	for _, cert := range certs[1:] {
		opts.Intermediates.AddCert(cert)
	}

	if _, err := leaf.Verify(opts); err != nil {
		// If expired, let isExpired flag handle it; otherwise record verification error (e.g. untrusted CA)
		if !res.IsExpired {
			res.Error = err
		}
	}

	return res
}

// CheckHSTS performs a best-effort HTTPS request and extracts the HSTS header.
func CheckHSTS(ctx context.Context, host, port string, timeout time.Duration) string {
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 || timeout > 3*time.Second {
		timeout = 3 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	transport := &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, ServerName: host},
		DisableKeepAlives: true,
	}
	client := &http.Client{Transport: transport, Timeout: timeout}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, fmt.Sprintf("https://%s/", net.JoinHostPort(host, port)), nil)
	if err != nil {
		return ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	transport.CloseIdleConnections()
	return strings.TrimSpace(resp.Header.Get("Strict-Transport-Security"))
}

func certIssuerName(cert *x509.Certificate) string {
	if cert.Issuer.CommonName != "" {
		return cert.Issuer.CommonName
	}
	if len(cert.Issuer.Organization) > 0 {
		return cert.Issuer.Organization[0]
	}
	return ""
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func checkOCSPStatus(ctx context.Context, leaf, issuer *x509.Certificate, stapled []byte) (string, bool) {
	parse := func(raw []byte, source string) (string, bool) {
		resp, err := ocsp.ParseResponseForCert(raw, leaf, issuer)
		if err != nil {
			return source + "-parse-error", false
		}
		switch resp.Status {
		case ocsp.Good:
			return source + "-good", false
		case ocsp.Revoked:
			return source + "-revoked", true
		default:
			return source + "-unknown", false
		}
	}
	if len(stapled) > 0 {
		return parse(stapled, "stapled")
	}
	if len(leaf.OCSPServer) == 0 || issuer == nil {
		return "unavailable", false
	}
	reqBody, err := ocsp.CreateRequest(leaf, issuer, nil)
	if err != nil {
		return "request-error", false
	}
	ocspCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(ocspCtx, http.MethodPost, strings.TrimSpace(leaf.OCSPServer[0]), bytes.NewReader(reqBody))
	if err != nil {
		return "request-error", false
	}
	httpReq.Header.Set("Content-Type", "application/ocsp-request")
	httpReq.Header.Set("Accept", "application/ocsp-response")
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Do(httpReq)
	if err != nil {
		return "fetch-error", false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "fetch-error", false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "fetch-error", false
	}
	return parse(body, "active")
}

type caaCacheEntry struct {
	records []string
	expires time.Time
}

var caaCache sync.Map

// LookupCAA queries CAA records for host, walking up parent labels per RFC 8659.
func LookupCAA(ctx context.Context, host string) []string {
	if ctx == nil {
		ctx = context.Background()
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" || net.ParseIP(host) != nil {
		return nil
	}
	if v, ok := caaCache.Load(host); ok {
		if e, ok := v.(caaCacheEntry); ok && time.Now().Before(e.expires) {
			return append([]string(nil), e.records...)
		}
	}
	result := lookupCAAUncached(ctx, host)
	caaCache.Store(host, caaCacheEntry{records: append([]string(nil), result...), expires: time.Now().Add(time.Hour)})
	return result
}

func lookupCAAUncached(ctx context.Context, host string) []string {
	cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil || len(cfg.Servers) == 0 {
		return nil
	}
	server := net.JoinHostPort(cfg.Servers[0], cfg.Port)
	client := &dns.Client{Timeout: 1500 * time.Millisecond}
	name := host
	for strings.Contains(name, ".") {
		qctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(name), dns.TypeCAA)
		resp, _, err := client.ExchangeContext(qctx, m, server)
		cancel()
		if err == nil && resp != nil && resp.Rcode == dns.RcodeSuccess {
			var out []string
			for _, rr := range resp.Answer {
				if caa, ok := rr.(*dns.CAA); ok {
					out = append(out, fmt.Sprintf("%d %s \"%s\"", caa.Flag, caa.Tag, caa.Value))
				}
			}
			if len(out) > 0 {
				return out
			}
		}
		idx := strings.Index(name, ".")
		if idx < 0 {
			break
		}
		parent := name[idx+1:]
		if !strings.Contains(parent, ".") {
			break
		}
		name = parent
	}
	return nil
}
