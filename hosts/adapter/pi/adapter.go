package pi

import (
	"evertrace/core/security"
	"evertrace/edge/wire"
	hwpi "evertrace/edge/wire/pi"
	"evertrace/hosts/adapter"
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
	SnapshotRelPath       = wire.SnapshotRelPath

	OversizedRecordCapBytes int64 = 16 * 1024 * 1024
	TailScanCapBytes        int64 = 16*1024*1024 + 1
)

type Adapter struct{}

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

// SanitizeForSurface strips thinking/signature/image.data and drops (returns nil, changed) if > maxBytes.
func (*Adapter) SanitizeForSurface(protected []byte, maxBytes int) ([]byte, bool) {
	return security.SanitizePiSurface(protected, maxBytes)
}

func (*Adapter) ParseSkillFrontmatter(protected []byte, fallbackName string) (string, string, error) {
	return adapter.ParseScalarSkillFrontmatter(protected, fallbackName)
}
