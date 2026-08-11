package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// selfSigned builds a throwaway certificate so the test can do a real handshake.
func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// startEdge runs the real listener and proxy in front of a recording backend.
func startEdge(t *testing.T) (addr string, got chan string) {
	t.Helper()
	got = make(chan string, 8)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Report the fingerprint and the forwarded chain together, so tests can
		// assert on either.
		got <- r.Header.Get(ja4Header) + "|" + r.Header.Get("X-Forwarded-For") +
			"|" + r.Header.Get("X-Real-IP")
		w.WriteHeader(200)
	}))
	t.Cleanup(backend.Close)

	target, _ := url.Parse(backend.URL)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(
		&fingerprintListener{Listener: ln, pending: make(chan struct{}, maxPendingHandshakes)},
		&tls.Config{Certificates: []tls.Certificate{selfSigned(t)}, MinVersion: tls.VersionTLS12},
	)
	srv := &http.Server{Handler: newProxy(target), ConnContext: connContext}
	go srv.Serve(tlsLn)
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().String(), got
}

func client() *http.Client {
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "localhost"},
	}}
}

func TestEdgeComputesJA4FromRealHandshake(t *testing.T) {
	addr, got := startEdge(t)
	res, err := client().Get("https://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()

	select {
	case raw := <-got:
		fp := strings.Split(raw, "|")[0]
		if fp == "" {
			t.Fatal("backend received no fingerprint")
		}
		// A real Go client over TLS 1.3 to a domain name, so the a section
		// should start with t13d and the value should have three parts.
		if !strings.HasPrefix(fp, "t13d") {
			t.Errorf("unexpected fingerprint prefix: %s", fp)
		}
		if len(strings.Split(fp, "_")) != 3 {
			t.Errorf("malformed fingerprint: %s", fp)
		}
		t.Logf("captured live JA4: %s", fp)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the backend")
	}
}

func TestEdgeStripsClientSuppliedFingerprint(t *testing.T) {
	addr, got := startEdge(t)
	req, _ := http.NewRequest("GET", "https://"+addr+"/", nil)
	req.Header.Set(ja4Header, "t13d0000zz_forged0000_forged0000")
	res, err := client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()

	fp := <-got
	if strings.Contains(fp, "forged") {
		t.Fatalf("forged fingerprint survived: %s", fp)
	}
}

// A client can claim any address it likes. The reverse proxy appends to
// X-Forwarded-For rather than replacing it, so without clearing them first a
// forged entry travels through to the application ahead of the real one, and any
// trusted range wide enough to include the real address lets the forgery win.
func TestEdgeDropsClientSuppliedAddressClaims(t *testing.T) {
	addr, got := startEdge(t)
	req, _ := http.NewRequest("GET", "https://"+addr+"/", nil)
	req.Header.Set("X-Forwarded-For", "8.8.8.8")
	req.Header.Set("X-Real-IP", "1.2.3.4")
	req.Header.Set("Forwarded", "for=9.9.9.9")
	res, err := client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()

	parts := strings.Split(<-got, "|")
	xff, realIP := parts[1], parts[2]
	if strings.Contains(xff, "8.8.8.8") || strings.Contains(xff, "9.9.9.9") {
		t.Fatalf("forged address survived in X-Forwarded-For: %q", xff)
	}
	if realIP != "" {
		t.Fatalf("client supplied X-Real-IP survived: %q", realIP)
	}
	if !strings.Contains(xff, "127.0.0.1") {
		t.Fatalf("real client address missing from chain: %q", xff)
	}
}

func TestSameClientGivesStableFingerprint(t *testing.T) {
	addr, got := startEdge(t)
	c := client()
	var first string
	for i := 0; i < 3; i++ {
		// A fresh connection each time, which is what a rotating campaign does.
		c.CloseIdleConnections()
		res, err := c.Get("https://" + addr + "/")
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		fp := <-got
		if i == 0 {
			first = fp
		} else if fp != first {
			t.Fatalf("fingerprint drifted: %s then %s", first, fp)
		}
	}
}
