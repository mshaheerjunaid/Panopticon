package ja4

import (
	"encoding/hex"
	"testing"
)

// The identical ClientHello the Python test builds and validates. Keeping the
// same vector in both languages proves the edge and the reference agree.
const specHelloHex = "010000b9030300000000000000000000000000000000000000000000000000000000000000000000200a0a130113021303c02bc02fc02cc030cca9cca8c013c014009c009d002f003501000070001b000000000010000e00000b6578616d706c652e636f6d003300000010000500030268324469000000170000002d0000000d0012001004030804040105030805050108060601000500000023000000120000002b0005040a0a0304ff010000000b0000000a0000001500000a0a0000"

func TestSpecHashes(t *testing.T) {
	if got := sha12("002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9"); got != "8daaf6152771" {
		t.Fatalf("cipher hash = %s", got)
	}
	if got := sha12("0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01_0403,0804,0401,0503,0805,0501,0806,0601"); got != "e5627efa2ab1" {
		t.Fatalf("ext hash = %s", got)
	}
}

func TestALPNCode(t *testing.T) {
	cases := []struct {
		in   []byte
		want string
	}{
		{[]byte("h2"), "h2"},
		{[]byte("http/1.1"), "h1"},
		{[]byte("x"), "xx"},
		{[]byte{}, "00"},
		{[]byte{0xAB}, "ab"},
		{[]byte{0x20}, "20"},
		{[]byte{0xAB, 0xCD}, "ad"},
		{[]byte{0x20, 0x61}, "21"},
		{[]byte{0x30, 0xAB}, "3b"},
		{[]byte{0x61, 0x20}, "60"},
		{[]byte{0x30, 0x31, 0xAB, 0xCD}, "3d"},
		{[]byte{0x30, 0xAB, 0xCD, 0x31}, "01"},
	}
	for _, c := range cases {
		if got := alpnCode(c.in); got != c.want {
			t.Errorf("alpnCode(%x) = %s, want %s", c.in, got, c.want)
		}
	}
}

func TestFullJA4MatchesSpecAndPython(t *testing.T) {
	data, err := hex.DecodeString(specHelloHex)
	if err != nil {
		t.Fatal(err)
	}
	got, err := JA4FromBytes(data, "t")
	if err != nil {
		t.Fatal(err)
	}
	if got != "t13d1516h2_8daaf6152771_e5627efa2ab1" {
		t.Fatalf("JA4 = %s", got)
	}
}

func TestParserRejectsTruncated(t *testing.T) {
	if _, err := ParseClientHello([]byte{0x01, 0x00}); err == nil {
		t.Fatal("expected error on truncated input")
	}
}
