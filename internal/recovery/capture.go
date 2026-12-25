package recovery

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"evertrace/internal/canonical"
	"evertrace/internal/repo"
	"evertrace/internal/security"
)

// IsRegenerableBuildPath reports whether any path component is `.git`, `target`,
// `node_modules`, `build`, or `dist`. Works safely on arbitrary non-UTF-8 byte slices.
func IsRegenerableBuildPath(relBytes []byte) bool {
	for _, seg := range bytes.Split(relBytes, []byte{'/'}) {
		switch string(seg) {
		case ".git", "target", "node_modules", "build", "dist":
			return true
		}
	}
	return false
}

// SafePathRef computes a secret-free, UTF-8-safe HMAC path token for arbitrary
// raw Unix relative path bytes using DomainRecoveryPathToken.
func SafePathRef(kind string, relBytes []byte, key *security.DeviceKey) string {
	tok := security.RecoveryPathToken(relBytes, key)
	return kind + ":" + hex.EncodeToString(tok[:])
}

type capturedUntrackedFence struct {
	rawRel       []byte
	itemRef      string
	identity     security.FileIdentity
	contentToken [32]byte
}

type capturedTargetFence struct {
	rawRel   []byte
	itemRef  string
	present  bool
	identity security.FileIdentity
}

type rawCaptureItem struct {
	itemRef    string
	kind       BundleItemKind
	bytes      []byte
	rawRelPath []byte
	critical   bool
}

func validateProtectedTargets(
	ctx context.Context,
	pinnedRoot *security.ConfinedRoot,
	worktreeRoot string,
	targets []string,
	allowAbsent bool,
	key *security.DeviceKey,
) ([]capturedTargetFence, error) {
	out := make([]capturedTargetFence, 0, len(targets))
	cleanRoot := filepath.Clean(worktreeRoot)
	for _, target := range targets {
		rel, err := filepath.Rel(cleanRoot, filepath.Clean(target))
		if err != nil || rel == "" || rel == "." || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
			return nil, ErrNotAdmitted
		}
		if _, err := security.ValidateStrictRelativePath(rel); err != nil {
			return nil, ErrNotAdmitted
		}
		relBytes := []byte(rel)
		itemRef := SafePathRef("target", relBytes, key)
		id, err := pinnedRoot.ProbeRegularFile(ctx, rel)
		if err != nil {
			return nil, ErrNotAdmitted
		}
		if id == nil {
			if !allowAbsent {
				return nil, ErrNotAdmitted
			}
			out = append(out, capturedTargetFence{rawRel: relBytes, itemRef: itemRef, present: false})
			continue
		}
		out = append(out, capturedTargetFence{rawRel: relBytes, itemRef: itemRef, present: true, identity: *id})
	}
	return out, nil
}

func verifyProtectedTargets(
	ctx context.Context,
	pinnedRoot *security.ConfinedRoot,
	before []capturedTargetFence,
) ([]capturedTargetFence, error) {
	after := make([]capturedTargetFence, 0, len(before))
	for _, t := range before {
		id, err := pinnedRoot.ProbeRegularFile(ctx, string(t.rawRel))
		if err != nil {
			return nil, ErrProbeFailed
		}
		if id == nil {
			if t.present {
				return nil, ErrProbeFailed
			}
			after = append(after, capturedTargetFence{rawRel: t.rawRel, itemRef: t.itemRef, present: false})
			continue
		}
		after = append(after, capturedTargetFence{rawRel: t.rawRel, itemRef: t.itemRef, present: true, identity: *id})
	}
	return after, nil
}

func captureUntrackedItems(
	ctx context.Context,
	confined *security.ConfinedRoot,
	rawPaths [][]byte,
	key *security.DeviceKey,
	budget CaptureBudget,
	trackedBytes int64,
) ([]rawCaptureItem, []BundleOmission, []capturedUntrackedFence) {
	var (
		items          []rawCaptureItem
		omissions      []BundleOmission
		captured       []capturedUntrackedFence
		untrackedBytes int64
		bundleBytes    = trackedBytes
	)
	limit := budget.MaxUntrackedFiles
	if len(rawPaths) > limit {
		omissions = append(omissions, BundleOmission{
			ItemRef: "git:untracked_manifest",
			Reason:  OmitBundleBudgetExceeded,
		})
	} else {
		limit = len(rawPaths)
	}
	for _, relBytes := range rawPaths[:limit] {
		itemRef := SafePathRef("untracked", relBytes, key)
		relStr := string(relBytes)
		metaID, _ := confined.ProbeRegularFile(ctx, relStr)

		if IsRegenerableBuildPath(relBytes) {
			omissions = append(omissions, BundleOmission{
				ItemRef:     itemRef,
				Reason:      OmitRegenerableBuildOutput,
				MetadataRef: untrackedMetadataRef(itemRef, metaID),
			})
			continue
		}
		if ctx.Err() != nil {
			omissions = append(omissions, BundleOmission{
				ItemRef:     itemRef,
				Reason:      OmitTimeBudgetExceeded,
				MetadataRef: untrackedMetadataRef(itemRef, metaID),
			})
			continue
		}
		totalRem := max(budget.MaxUntrackedTotalBytes-untrackedBytes, 0)
		bundleRem := max(budget.MaxBundleBytes-bundleBytes, 0)
		data, id, err := confined.ReadFile(ctx, relStr, security.ReadLimits{
			SingleFileRemaining:     budget.MaxUntrackedFileBytes,
			UntrackedTotalRemaining: totalRem,
			BundleRemaining:         bundleRem,
		})
		if err != nil {
			reason, safeID := mapConfinedReadError(err, metaID)
			omissions = append(omissions, BundleOmission{
				ItemRef:     itemRef,
				Reason:      reason,
				MetadataRef: untrackedMetadataRef(itemRef, safeID),
			})
			continue
		}
		length := int64(len(data))
		untrackedBytes += length
		bundleBytes += length
		captured = append(captured, capturedUntrackedFence{
			rawRel:       append([]byte(nil), relBytes...),
			itemRef:      itemRef,
			identity:     id,
			contentToken: security.RecoveryContentToken(data, key),
		})
		items = append(items, rawCaptureItem{
			itemRef:    itemRef,
			kind:       ItemUntrackedFile,
			bytes:      data,
			rawRelPath: append([]byte(nil), relBytes...),
		})
	}
	return items, omissions, captured
}

func verifyUntrackedItems(
	ctx context.Context,
	confined *security.ConfinedRoot,
	before []capturedUntrackedFence,
	key *security.DeviceKey,
	budget CaptureBudget,
) ([]capturedUntrackedFence, error) {
	after := make([]capturedUntrackedFence, 0, len(before))
	var total int64
	for _, capItem := range before {
		data, id, err := confined.ReadFile(ctx, string(capItem.rawRel), security.ReadLimits{
			SingleFileRemaining:     budget.MaxUntrackedFileBytes,
			UntrackedTotalRemaining: max(budget.MaxUntrackedTotalBytes-total, 0),
			BundleRemaining:         budget.MaxBundleBytes,
		})
		if err != nil {
			return nil, ErrProbeFailed
		}
		total += int64(len(data))
		after = append(after, capturedUntrackedFence{
			rawRel:       capItem.rawRel,
			itemRef:      capItem.itemRef,
			identity:     id,
			contentToken: security.RecoveryContentToken(data, key),
		})
	}
	return after, nil
}

// ComputeFenceFingerprint computes the deterministic `recovery-fence-v2:<sha256>`
// digest over git state, captured untracked files, and protected mutation targets.
func computeFenceFingerprint(
	gitFingerprint string,
	untracked []capturedUntrackedFence,
	targets []capturedTargetFence,
) (string, error) {
	if gitFingerprint == "" {
		return "", nil
	}
	uSeq := make([]canonical.Value, len(untracked))
	for i, u := range untracked {
		uSeq[i] = canonical.Map(
			canonical.Entry("path_token", canonical.String(u.itemRef)),
			canonical.Entry("device", canonical.Uint64(u.identity.Dev)),
			canonical.Entry("inode", canonical.Uint64(u.identity.Ino)),
			canonical.Entry("size", canonical.Int64(u.identity.Size)),
			canonical.Entry("mtime_seconds", canonical.Int64(u.identity.MtimeSec)),
			canonical.Entry("mtime_nanoseconds", canonical.Int64(u.identity.MtimeNsec)),
			canonical.Entry("ctime_seconds", canonical.Int64(u.identity.CtimeSec)),
			canonical.Entry("ctime_nanoseconds", canonical.Int64(u.identity.CtimeNsec)),
			canonical.Entry("content_token", canonical.Bytes(u.contentToken[:])),
		)
	}
	tSeq := make([]canonical.Value, len(targets))
	for i, t := range targets {
		if !t.present {
			tSeq[i] = canonical.Map(
				canonical.Entry("path_token", canonical.String(t.itemRef)),
				canonical.Entry("absent", canonical.Bool(true)),
			)
		} else {
			tSeq[i] = canonical.Map(
				canonical.Entry("path_token", canonical.String(t.itemRef)),
				canonical.Entry("device", canonical.Uint64(t.identity.Dev)),
				canonical.Entry("inode", canonical.Uint64(t.identity.Ino)),
				canonical.Entry("size", canonical.Int64(t.identity.Size)),
				canonical.Entry("mtime_seconds", canonical.Int64(t.identity.MtimeSec)),
				canonical.Entry("mtime_nanoseconds", canonical.Int64(t.identity.MtimeNsec)),
				canonical.Entry("ctime_seconds", canonical.Int64(t.identity.CtimeSec)),
				canonical.Entry("ctime_nanoseconds", canonical.Int64(t.identity.CtimeNsec)),
			)
		}
	}
	digest, err := canonical.SHA256("recovery_mutation_fence_v2", 2, canonical.Map(
		canonical.Entry("git_fingerprint", canonical.String(gitFingerprint)),
		canonical.Entry("untracked", canonical.Seq(uSeq...)),
		canonical.Entry("protected_targets", canonical.Seq(tSeq...)),
	))
	if err != nil {
		return "", ErrProtectionFailed
	}
	return "recovery-fence-v2:" + hex.EncodeToString(digest[:]), nil
}

func mapConfinedReadError(err error, fallback *security.FileIdentity) (OmissionReason, *security.FileIdentity) {
	var limErr *security.LimitExceededError
	if errors.As(err, &limErr) {
		id := limErr.Identity
		switch limErr.Kind {
		case security.LimitSingleFile:
			return OmitFileTooLarge, &id
		case security.LimitUntrackedTotal:
			return OmitUntrackedTotalExceeded, &id
		default:
			return OmitBundleBudgetExceeded, &id
		}
	}
	switch {
	case errors.Is(err, security.ErrDeadline):
		return OmitTimeBudgetExceeded, fallback
	case errors.Is(err, security.ErrUnsupportedType), errors.Is(err, security.ErrInvalidPath):
		return OmitUnsupportedKind, fallback
	case errors.Is(err, security.ErrChanged):
		return OmitConcurrentChange, fallback
	default:
		return OmitUnreadable, fallback
	}
}

func untrackedMetadataRef(itemRef string, id *security.FileIdentity) string {
	if id == nil {
		return fmt.Sprintf("meta:v1;token=%s;kind=unavailable", itemRef)
	}
	if id.MtimeSec >= 0 {
		mtimeUs := id.MtimeSec*1_000_000 + id.MtimeNsec/1_000
		return fmt.Sprintf("meta:v1;token=%s;kind=file;size=%d;mtime_us=%d", itemRef, id.Size, mtimeUs)
	}
	return fmt.Sprintf("meta:v1;token=%s;kind=file;size=%d", itemRef, id.Size)
}

func mapGitCaptureOmissions(gitOmissions []repo.RecoveryGitCaptureOmission) []BundleOmission {
	out := make([]BundleOmission, 0, len(gitOmissions))
	for _, om := range gitOmissions {
		var itemRef string
		switch om.Item {
		case repo.CaptureItemWorktreeStatus:
			itemRef = "git:status"
		case repo.CaptureItemTrackedDiff:
			itemRef = "git:tracked_diff"
		case repo.CaptureItemIndexDiff:
			itemRef = "git:index_diff"
		case repo.CaptureItemIndexEntries:
			itemRef = "git:index_entries"
		default:
			itemRef = "git:untracked_manifest"
		}
		var reason OmissionReason
		switch om.Reason {
		case repo.ReasonOutputLimitExceeded:
			reason = OmitBundleBudgetExceeded
		case repo.ReasonTimeout:
			reason = OmitTimeBudgetExceeded
		default:
			switch om.Item {
			case repo.CaptureItemTrackedDiff:
				reason = OmitCriticalTrackedMissing
			case repo.CaptureItemIndexDiff, repo.CaptureItemIndexEntries:
				reason = OmitCriticalIndexMissing
			default:
				reason = OmitUnreadable
			}
		}
		out = append(out, BundleOmission{ItemRef: itemRef, Reason: reason})
	}
	return out
}
