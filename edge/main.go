// Command edge terminates TLS, computes the JA4 fingerprint from the real
// ClientHello, and forwards the request to the application with the fingerprint
// in a header.
//
// The ClientHello is only visible before the handshake, which is why this cannot
// be done in the application. We read the first TLS record off the connection,
// fingerprint it, then hand the untouched bytes to the TLS server so the
// handshake proceeds normally.
//
// Defence in depth: any inbound fingerprint header from the client is deleted
// before ours is set, so a forged value cannot survive even if the application
// is misconfigured to trust an untrusted hop.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"

	"github.com/mshaheerjunaid/panopticon/edge/ja4"
)

const (
	ja4Header      = "X-Panopticon-JA4"
	maxHello       = 16640 // one TLS record plus headroom
	handshakeGrace = 10 * time.Second
	// Reading the ClientHello holds a connection open. Without a ceiling, a
	// client that opens many connections and sends nothing ties up one slot each
	// for the full grace period, which is slowloris against the edge itself.
	maxPendingHandshakes = 512
)

// peekConn buffers the bytes it reads so the TLS server can replay them, and
// carries the fingerprint computed from those bytes.
type peekConn struct {
	net.Conn
	buf  []byte
	off  int
	ja4  string
}

func (c *peekConn) Read(p []byte) (int, error) {
	if c.off < len(c.buf) {
		n := copy(p, c.buf[c.off:])
		c.off += n
		return n, nil
	}
	return c.Conn.Read(p)
}

// readClientHello pulls the first TLS record without consuming it.
func readClientHello(c net.Conn) ([]byte, error) {
	head := make([]byte, 5)
	if _, err := io.ReadFull(c, head); err != nil {
		return nil, err
	}
	length := int(head[3])<<8 | int(head[4])
	if head[0] != 0x16 || length <= 0 || length > maxHello {
		return head, nil // not a handshake record, let TLS reject it
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(c, body); err != nil {
		return append(head, body...), err
	}
	return append(head, body...), nil
}

// ctxKey is unexported so nothing outside this package can set the value.
type ctxKey struct{}

// fingerprintListener computes JA4 for each connection as it is accepted.
type fingerprintListener struct {
	net.Listener
	pending chan struct{}
}

// connContext attaches the fingerprint to the connection, so every request on
// that connection carries it. Keeping it on the connection rather than in a map
// keyed by address removes a whole class of mistake: addresses are reused, and a
// stale entry would attribute one client's fingerprint to another.
func connContext(ctx context.Context, c net.Conn) context.Context {
	if tc, ok := c.(*tls.Conn); ok {
		if pc, ok := tc.NetConn().(*peekConn); ok && pc.ja4 != "" {
			return context.WithValue(ctx, ctxKey{}, pc.ja4)
		}
	}
	return ctx
}

// limit blocks once too many handshakes are in flight, so slow clients queue
// instead of consuming memory without bound.
func (l *fingerprintListener) limit() func() {
	if l.pending == nil {
		return func() {}
	}
	l.pending <- struct{}{}
	return func() { <-l.pending }
}

// Accept loops rather than recursing. A flood of connections that open and die
// before sending anything would otherwise grow the stack on every retry.
func (l *fingerprintListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		// Read the ClientHello under the concurrency limit, in a helper whose
		// deferred release runs even if the parser panics on hostile bytes. The
		// parser is written not to panic, but a leaked slot would slowly throttle
		// the edge to a halt, so the guarantee is worth having anyway.
		conn, ok := l.fingerprint(c)
		if !ok {
			continue
		}
		return conn, nil
	}
}

func (l *fingerprintListener) fingerprint(c net.Conn) (net.Conn, bool) {
	defer l.limit()()
	_ = c.SetReadDeadline(time.Now().Add(handshakeGrace))
	raw, err := readClientHello(c)
	if err != nil && len(raw) == 0 {
		c.Close()
		return nil, false
	}
	_ = c.SetReadDeadline(time.Time{})
	fp, _ := ja4.JA4FromBytes(raw, "t")
	return &peekConn{Conn: c, buf: raw, ja4: fp}, true
}

func main() {
	listen := flag.String("listen", ":8443", "address to listen on")
	backend := flag.String("backend", "http://127.0.0.1:8000", "application to forward to")
	cert := flag.String("cert", "", "TLS certificate file")
	key := flag.String("key", "", "TLS key file")
	flag.Parse()

	target, err := url.Parse(*backend)
	if err != nil {
		log.Fatalf("bad backend: %v", err)
	}
	pair, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		log.Fatalf("cannot load certificate: %v", err)
	}

	proxy := newProxy(target)

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatalf("cannot listen: %v", err)
	}
	tlsLn := tls.NewListener(
		&fingerprintListener{
			Listener: ln,
			pending:  make(chan struct{}, maxPendingHandshakes),
		},
		&tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12},
	)

	srv := &http.Server{
		Handler:           proxy,
		ConnContext:       connContext,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Printf("edge listening on %s, forwarding to %s", *listen, target)
	log.Fatal(srv.Serve(tlsLn))
}

func newProxy(target *url.URL) http.Handler {
	rp := httputil.NewSingleHostReverseProxy(target)
	director := rp.Director
	rp.Director = func(r *http.Request) {
		director(r)
		// The edge is the outermost hop, so nothing a client sends about its own
		// identity survives. The reverse proxy appends to X-Forwarded-For rather
		// than replacing it, which would otherwise carry a forged entry through
		// to the application: a client sending "X-Forwarded-For: 8.8.8.8" would
		// arrive as "8.8.8.8, <real address>", and any trusted range wide enough
		// to include the real address would let the forgery win. Clearing these
		// first means the application receives exactly one entry, added here,
		// which is the address the connection actually came from.
		r.Header.Del("X-Forwarded-For")
		r.Header.Del("Forwarded")
		r.Header.Del("X-Real-IP")
		r.Header.Del(ja4Header)
		if fp, ok := r.Context().Value(ctxKey{}).(string); ok && fp != "" {
			r.Header.Set(ja4Header, fp)
		}
	}
	return rp
}
