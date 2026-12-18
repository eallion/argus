package checker

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

func TestParseHostsList(t *testing.T) {
	// 1. JSON Array format (New typed structured rows)
	jsonRaw := `[
		{"type":"A","value":"1.1.1.1","alias":"Cloudflare Edge"},
		{"type":"AAAA","value":"2606:4700::1111","alias":"IPv6 Node"},
		{"type":"CNAME","value":"cdn.example.com","alias":"CDN Endpoint"}
	]`

	nodes := ParseHostsList(jsonRaw)
	if len(nodes) != 3 {
		t.Fatalf("Expected 3 nodes from JSON, got %d", len(nodes))
	}
	if nodes[0].Type != "A" || nodes[0].Address != "1.1.1.1" || nodes[0].Alias != "Cloudflare Edge" {
		t.Errorf("Node 0 mismatch: %+v", nodes[0])
	}
	if nodes[1].Type != "AAAA" || nodes[1].Address != "2606:4700::1111" || nodes[1].Alias != "IPv6 Node" {
		t.Errorf("Node 1 mismatch: %+v", nodes[1])
	}
	if nodes[2].Type != "CNAME" || nodes[2].Address != "cdn.example.com" || nodes[2].Alias != "CDN Endpoint" {
		t.Errorf("Node 2 mismatch: %+v", nodes[2])
	}

	// 2. Legacy multi-line text format
	textRaw := `
1.2.3.4 # 境内腾讯云
CNAME edge.example.com # 境外别名
2.3.4.5:8443 // 自定义端口
`
	textNodes := ParseHostsList(textRaw)
	if len(textNodes) != 3 {
		t.Fatalf("Expected 3 nodes from text, got %d", len(textNodes))
	}
	if textNodes[0].Type != "A" || textNodes[0].Address != "1.2.3.4" || textNodes[0].Alias != "境内腾讯云" {
		t.Errorf("Text node 0 mismatch: %+v", textNodes[0])
	}
	if textNodes[1].Type != "CNAME" || textNodes[1].Address != "edge.example.com" || textNodes[1].Alias != "境外别名" {
		t.Errorf("Text node 1 mismatch: %+v", textNodes[1])
	}
	if textNodes[2].Type != "A" || textNodes[2].Address != "2.3.4.5:8443" || textNodes[2].Alias != "自定义端口" {
		t.Errorf("Text node 2 mismatch: %+v", textNodes[2])
	}
}

func startTestTLSServer(t *testing.T, dnsNames []string, cn string) (addr string, cleanup func()) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	now := time.Now().UTC()
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(0x1234abcd),
		Subject:      pkix.Name{CommonName: cn},
		Issuer:       pkix.Name{CommonName: "Test Internal CA"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(60 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c netConnWithHandshake) {
				defer c.Close()
				_ = c.Handshake()
			}(conn.(*tls.Conn))
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		<-done
	}
}

type netConnWithHandshake interface {
	Handshake() error
	Close() error
}

func TestCheckSSLWithSNI_ExtractsFingerprintAndSharedSANs(t *testing.T) {
	// 1. Wildcard certificate shared by two subdomains
	wildAddr, stopWild := startTestTLSServer(t, []string{"*.example.com", "example.com"}, "*.example.com")
	defer stopWild()
	wildHost, wildPort, _ := net.SplitHostPort(wildAddr)

	resA := CheckSSLWithSNI("api.example.com", wildHost, wildPort, 5*time.Second)
	resB := CheckSSLWithSNI("cdn.example.com", wildHost, wildPort, 5*time.Second)

	if len(resA.Fingerprint) != 64 {
		t.Fatalf("expected 64-char sha256 fingerprint, got %q", resA.Fingerprint)
	}
	if resA.Fingerprint != resB.Fingerprint {
		t.Errorf("wildcard subdomains produced different fingerprints: %q vs %q", resA.Fingerprint, resB.Fingerprint)
	}
	if resA.SerialNumber != "1234ABCD" {
		t.Errorf("expected serial '1234ABCD', got %q", resA.SerialNumber)
	}
	if len(resA.DNSNames) != 2 || resA.DNSNames[0] != "*.example.com" {
		t.Errorf("unexpected wildcard SAN list: %v", resA.DNSNames)
	}

	// 2. Merged SAN certificate shared across unrelated domains
	sanAddr, stopSAN := startTestTLSServer(t, []string{"app.alpha.test", "portal.beta.test"}, "app.alpha.test")
	defer stopSAN()
	sanHost, sanPort, _ := net.SplitHostPort(sanAddr)

	resAlpha := CheckSSLWithSNI("app.alpha.test", sanHost, sanPort, 5*time.Second)
	resBeta := CheckSSLWithSNI("portal.beta.test", sanHost, sanPort, 5*time.Second)

	if resAlpha.Fingerprint == "" || resAlpha.Fingerprint != resBeta.Fingerprint {
		t.Errorf("merged SAN domains should share identical fingerprint: %q vs %q", resAlpha.Fingerprint, resBeta.Fingerprint)
	}
	info := resAlpha.ToCertInfo()
	if info == nil || info.Fingerprint != resAlpha.Fingerprint || len(info.DNSNames) != 2 {
		t.Errorf("unexpected ToCertInfo result: %+v", info)
	}
}

func TestCheckSSLWithSNI_ChainAndTLSMetadata(t *testing.T) {
	addr, stop := startTestTLSServer(t, []string{"meta.example.com"}, "meta.example.com")
	defer stop()
	host, port, _ := net.SplitHostPort(addr)
	res := CheckSSLWithSNI("meta.example.com", host, port, 5*time.Second)
	if len(res.Chain) == 0 {
		t.Fatalf("expected chain metadata, got empty")
	}
	if res.TLSVersion == "" || res.CipherSuite == "" {
		t.Errorf("expected TLS metadata, got version=%q cipher=%q", res.TLSVersion, res.CipherSuite)
	}
	info := res.ToCertInfo()
	if info == nil || len(info.Chain) != len(res.Chain) || info.TLSVersion != res.TLSVersion {
		t.Errorf("ToCertInfo missing new metadata: %+v", info)
	}
}
