package ja4

import (
	"encoding/hex"
	"testing"
)

// The ClientHello parser reads attacker-controlled bytes before TLS has
// validated anything, so it is the most exposed code in the project. A panic
// here takes the edge down, which is why this is fuzzed rather than only
// checked against known vectors.
func FuzzParseClientHello(f *testing.F) {
	valid, _ := hex.DecodeString(specHelloHex)
	f.Add(valid)
	f.Add([]byte{0x01, 0x00, 0x00, 0x00})
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		hello, err := ParseClientHello(data)
		if err != nil {
			return
		}
		// Parsing succeeded, so fingerprinting must also survive the input.
		if got := JA4(hello, "t"); got == "" {
			t.Fatalf("empty fingerprint from parsed hello")
		}
	})
}
