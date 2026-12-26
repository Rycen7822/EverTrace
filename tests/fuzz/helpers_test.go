package fuzz_test

import (
	"encoding/hex"
	"strings"
	"testing"

	"evertrace/core/security"
)

func mustTestDeviceKey(t testing.TB) (*security.DeviceKey, string) {
	t.Helper()
	var raw [security.DeviceKeyLength]byte
	for i := range raw {
		raw[i] = byte(i)
	}
	key, err := security.DeviceKeyFromBytes(1, raw)
	if err != nil {
		t.Fatalf("DeviceKeyFromBytes: %v", err)
	}
	return key, hex.EncodeToString(raw[:])
}

func endsMidRedactionToken(full string, cut int) bool {
	if cut <= 0 || cut >= len(full) {
		return false
	}
	tokLen := len(security.RedactionToken)
	for s := max(0, cut-tokLen+1); s < cut; s++ {
		if strings.HasPrefix(full[s:], security.RedactionToken) && s+tokLen > cut {
			return true
		}
	}
	return false
}
