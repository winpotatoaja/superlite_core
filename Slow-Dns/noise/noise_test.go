package noise

import (
	"strings"
	"testing"
)

func TestReadKeyAcceptsWindowsCRLF(t *testing.T) {
	input := strings.Repeat("01", KeyLen) + "\r\n"
	key, err := ReadKey(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ReadKey rejected a CRLF-terminated key: %v", err)
	}
	if len(key) != KeyLen {
		t.Fatalf("key length = %d, want %d", len(key), KeyLen)
	}
	for i, value := range key {
		if value != 1 {
			t.Fatalf("key byte %d = %02x, want 01", i, value)
		}
	}
}
