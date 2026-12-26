// Package pi implements the EverTrace host adapter for Pi: standard and flat
// JSONL session discovery, v1-v3 header parsing, bounded head+tail title
// scanning, cross-directory subagent vs same-directory /fork detection,
// zero-DOM record classification, non-destructive mcp.json + embedded
// extension installation, trust.json nearest-ancestor evaluation, trust-gated
// <cwd>/.pi/ inventory planning, and sibling JS runtime host probing.
package pi

import (
	"evertrace/internal/adapter"
	"evertrace/internal/hostwire"
	hwpi "evertrace/internal/hostwire/pi"
	"evertrace/internal/security"
)

const (
	LocalManifestID       = hwpi.LocalManifestID
	EligibleEventManifest = hwpi.EligibleEventManifest
	SessionLayoutRevision = hwpi.SessionLayoutRevision
	SourceFormat          = hwpi.SourceFormat
	IdentityDomain        = hwpi.IdentityDomain
	HookIdentityDomain    = hwpi.HookIdentityDomain
	DefaultMCPExposure    = hwpi.DefaultMCPExposure
	MCPServerDescription  = hwpi.MCPServerDescription
	SnapshotRelPath       = hostwire.SnapshotRelPath

	// OversizedRecordCapBytes is Pi's 16 MiB oversized single-line scan cap.
	OversizedRecordCapBytes int64 = 16 * 1024 * 1024
	// TailScanCapBytes is Pi's 16 MiB + 1 tail newline-probe cap.
	TailScanCapBytes int64 = 16*1024*1024 + 1
)

// Adapter implements adapter.HostAdapter for Pi with zero SQLite dependency.
type Adapter struct{}

// New returns a stateless Pi host adapter instance.
func New() *Adapter {
	return &Adapter{}
}

var (
	_ adapter.HostAdapter           = (*Adapter)(nil)
	_ adapter.SessionAdapter        = (*Adapter)(nil)
	_ adapter.InstallAdapter        = (*Adapter)(nil)
	_ adapter.TrustInventoryAdapter = (*Adapter)(nil)
)

func (*Adapter) Kind() adapter.HostKind     { return adapter.HostPi }
func (*Adapter) SourceFormat() string       { return SourceFormat }
func (*Adapter) LayoutRevision() string     { return SessionLayoutRevision }
func (*Adapter) AllowCorruptLineGaps() bool { return true }
func (*Adapter) OversizedRecordCap() int64  { return OversizedRecordCapBytes }
func (*Adapter) TailScanCap() int64         { return TailScanCapBytes }

// SanitizeForSurface removes thinking blocks, signature fields, and image.data
// fields (regardless of key order) from a protected Pi record, returning
// (nil, changed) without compacting if the result exceeds maxBytes.
func (*Adapter) SanitizeForSurface(protected []byte, maxBytes int) ([]byte, bool) {
	return security.SanitizePiSurface(protected, maxBytes)
}

// ParseSkillFrontmatter implements adapter.TrustInventoryAdapter.
func (*Adapter) ParseSkillFrontmatter(protected []byte, fallbackName string) (string, string, error) {
	return adapter.ParseScalarSkillFrontmatter(protected, fallbackName)
}
