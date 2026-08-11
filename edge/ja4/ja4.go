// Package ja4 computes the JA4 TLS client fingerprint from a raw ClientHello.
//
// Implemented from the FoxIO JA4 spec (BSD-3-Clause). It mirrors the Python
// reference in src/panopticon/ja4.py, and both are validated against the same
// vectors. The parser returns an error rather than panicking on malformed input.
package ja4

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
)

var errShort = errors.New("clienthello truncated")

var grease = map[uint16]bool{
	0x0a0a: true, 0x1a1a: true, 0x2a2a: true, 0x3a3a: true,
	0x4a4a: true, 0x5a5a: true, 0x6a6a: true, 0x7a7a: true,
	0x8a8a: true, 0x9a9a: true, 0xaaaa: true, 0xbaba: true,
	0xcaca: true, 0xdada: true, 0xeaea: true, 0xfafa: true,
}

var versions = map[uint16]string{
	0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10",
	0x0300: "s3", 0x0002: "s2", 0xfeff: "d1", 0xfefd: "d2", 0xfefc: "d3",
}

// ClientHello holds the fields JA4 needs, with GREASE already removed.
type ClientHello struct {
	Version    uint16
	SNI        bool
	Ciphers    []string
	Extensions []string
	SigAlgs    []string
	ALPNFirst  []byte
}

func sha12(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}

func alnum(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

func alpnCode(v []byte) string {
	if len(v) == 0 {
		return "00"
	}
	if alnum(v[0]) && alnum(v[len(v)-1]) {
		return string([]byte{v[0], v[len(v)-1]})
	}
	h := hex.EncodeToString(v)
	return string([]byte{h[0], h[len(h)-1]})
}

// JA4 builds the fingerprint. protocol is "t", "q", or "d".
func JA4(h ClientHello, protocol string) string {
	ver, ok := versions[h.Version]
	if !ok {
		ver = "00"
	}
	nc := len(h.Ciphers)
	if nc > 99 {
		nc = 99
	}
	ne := len(h.Extensions)
	if ne > 99 {
		ne = 99
	}
	sni := "i"
	if h.SNI {
		sni = "d"
	}
	a := fmt.Sprintf("%s%s%s%02d%02d%s", protocol, ver, sni, nc, ne, alpnCode(h.ALPNFirst))

	b := "000000000000"
	if len(h.Ciphers) > 0 {
		c := append([]string(nil), h.Ciphers...)
		sort.Strings(c)
		b = sha12(strings.Join(c, ","))
	}

	// SNI (0000) and ALPN (0010) live in the a section already, so drop them here.
	ext := make([]string, 0, len(h.Extensions))
	for _, e := range h.Extensions {
		if e != "0000" && e != "0010" {
			ext = append(ext, e)
		}
	}
	c := "000000000000"
	if len(ext) > 0 {
		sort.Strings(ext)
		s := strings.Join(ext, ",")
		if len(h.SigAlgs) > 0 {
			s += "_" + strings.Join(h.SigAlgs, ",")
		}
		c = sha12(s)
	}
	return a + "_" + b + "_" + c
}

func firstALPN(d []byte) []byte {
	if len(d) < 3 {
		return nil
	}
	n := int(d[2])
	if 3+n > len(d) {
		return nil
	}
	return d[3 : 3+n]
}

func sigAlgs(d []byte) []string {
	out := []string{}
	for j := 2; j+2 <= len(d); j += 2 {
		v := binary.BigEndian.Uint16(d[j:])
		if !grease[v] {
			out = append(out, fmt.Sprintf("%04x", v))
		}
	}
	return out
}

func highestVersion(d []byte) (uint16, bool) {
	var best uint16
	found := false
	for j := 1; j+2 <= len(d); j += 2 {
		v := binary.BigEndian.Uint16(d[j:])
		if grease[v] {
			continue
		}
		if !found || v > best {
			best, found = v, true
		}
	}
	return best, found
}

// ParseClientHello parses raw ClientHello bytes, accepting an optional leading
// TLS record header. It returns an error instead of panicking on short input.
func ParseClientHello(data []byte) (ClientHello, error) {
	var h ClientHello
	i := 0
	if len(data) > 0 && data[0] == 0x16 {
		i = 5
	}
	if len(data) < i+4 || data[i] != 0x01 {
		return h, errors.New("not a ClientHello")
	}
	i += 4
	need := func(n int) bool { return i+n <= len(data) }

	if !need(2) {
		return h, errShort
	}
	clientVersion := binary.BigEndian.Uint16(data[i:])
	i += 2
	if !need(32) {
		return h, errShort
	}
	i += 32
	if !need(1) {
		return h, errShort
	}
	sidLen := int(data[i])
	i++
	if !need(sidLen) {
		return h, errShort
	}
	i += sidLen
	if !need(2) {
		return h, errShort
	}
	csLen := int(binary.BigEndian.Uint16(data[i:]))
	i += 2
	if !need(csLen) {
		return h, errShort
	}
	for j := i; j+2 <= i+csLen; j += 2 {
		v := binary.BigEndian.Uint16(data[j:])
		if !grease[v] {
			h.Ciphers = append(h.Ciphers, fmt.Sprintf("%04x", v))
		}
	}
	i += csLen
	if !need(1) {
		return h, errShort
	}
	compLen := int(data[i])
	i++
	if !need(compLen) {
		return h, errShort
	}
	i += compLen

	h.Version = clientVersion
	if need(2) {
		total := int(binary.BigEndian.Uint16(data[i:]))
		i += 2
		end := i + total
		if end > len(data) {
			end = len(data)
		}
		for i+4 <= end {
			etype := binary.BigEndian.Uint16(data[i:])
			elen := int(binary.BigEndian.Uint16(data[i+2:]))
			i += 4
			if i+elen > end {
				break
			}
			edata := data[i : i+elen]
			i += elen
			if grease[etype] {
				continue
			}
			h.Extensions = append(h.Extensions, fmt.Sprintf("%04x", etype))
			switch etype {
			case 0x0000:
				h.SNI = true
			case 0x0010:
				h.ALPNFirst = firstALPN(edata)
			case 0x000d:
				h.SigAlgs = sigAlgs(edata)
			case 0x002b:
				if v, ok := highestVersion(edata); ok {
					h.Version = v
				}
			}
		}
	}
	return h, nil
}

// JA4FromBytes parses and fingerprints in one step.
func JA4FromBytes(data []byte, protocol string) (string, error) {
	h, err := ParseClientHello(data)
	if err != nil {
		return "", err
	}
	return JA4(h, protocol), nil
}
