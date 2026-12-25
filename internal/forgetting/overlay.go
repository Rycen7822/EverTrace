package forgetting

import (
	"encoding/json"
	"sync"

	"evertrace/internal/store"
)

// VitalityOverlay is a concurrency-safe in-memory read cache guarded by sync.RWMutex
// and synced cleanly with unified evertrace.sqlite tables (memory_vitality,
// proposal_audits, object_deletions, suppression_hashes).
//
// Hot-path readers (internal/search, internal/dream) query FadeBps, IsDormant,
// IsSuppressed, and Snapshot with zero SQLite queries.
type VitalityOverlay struct {
	mu               sync.RWMutex
	entries          map[Key]store.MemoryVitality
	fadeByID         map[string]uint16 // logical object_id -> current fade_multiplier_bps (fading & dormant)
	dormantIDs       map[string]struct{}
	fadingOverlayBps map[string]uint16 // fading entries strictly < FullFadeBps for OverlaySnapshot
	proposalAudits   map[string]store.ProposalAudit
	forgottenByKey   map[Key]struct{}
	suppressedIDs    map[string]struct{} // forgotten target_ids, exact_revision_ids, and suppression_hashes
	lastSweepAtUS    int64
}

// NewVitalityOverlay creates an empty initialized VitalityOverlay read cache.
func NewVitalityOverlay() *VitalityOverlay {
	return &VitalityOverlay{
		entries:          make(map[Key]store.MemoryVitality),
		fadeByID:         make(map[string]uint16),
		dormantIDs:       make(map[string]struct{}),
		fadingOverlayBps: make(map[string]uint16),
		proposalAudits:   make(map[string]store.ProposalAudit),
		forgottenByKey:   make(map[Key]struct{}),
		suppressedIDs:    make(map[string]struct{}),
	}
}

// FadeBps returns the cached fade multiplier in basis points (0..=10000) for logical object id.
// Active, exempt, or untracked objects return FullFadeBps (10000).
func (o *VitalityOverlay) FadeBps(id string) uint16 {
	o.mu.RLock()
	defer o.mu.RUnlock()
	if bps, ok := o.fadeByID[id]; ok {
		return bps
	}
	return FullFadeBps
}

// IsDormant reports whether logical object id is currently dormant (and not suppressed).
func (o *VitalityOverlay) IsDormant(id string) bool {
	o.mu.RLock()
	defer o.mu.RUnlock()
	if _, suppressed := o.suppressedIDs[id]; suppressed {
		return false
	}
	_, ok := o.dormantIDs[id]
	return ok
}

// IsSuppressed reports whether id is permanently suppressed via object_deletions
// (logical target_id or deleted exact revision_id) or suppression_hashes.
func (o *VitalityOverlay) IsSuppressed(id string) bool {
	o.mu.RLock()
	defer o.mu.RUnlock()
	_, ok := o.suppressedIDs[id]
	return ok
}

// IsForgotten reports whether (kind, id) has a tombstone in object_deletions.
func (o *VitalityOverlay) IsForgotten(kind, id string) bool {
	o.mu.RLock()
	defer o.mu.RUnlock()
	_, ok := o.forgottenByKey[Key{ObjectKind: kind, ObjectID: id}]
	return ok
}

// Entry returns a copy of the cached memory_vitality record for (kind, id), if present.
func (o *VitalityOverlay) Entry(kind, id string) (store.MemoryVitality, bool) {
	o.mu.RLock()
	defer o.mu.RUnlock()
	v, ok := o.entries[Key{ObjectKind: kind, ObjectID: id}]
	if !ok {
		return store.MemoryVitality{}, false
	}
	return cloneVitality(v), true
}

// ProposalAudit returns cached ignore and recurrence counters for proposalID at proposalRevisionID.
// IgnoreCount resets to 0 when proposalRevisionID differs from the cached revision,
// whereas RecurrenceCount and LastRecurredAtUS survive revision bumps.
func (o *VitalityOverlay) ProposalAudit(proposalID, proposalRevisionID string) ProposalAuditInfo {
	o.mu.RLock()
	defer o.mu.RUnlock()
	rec, ok := o.proposalAudits[proposalID]
	if !ok {
		return ProposalAuditInfo{}
	}
	info := ProposalAuditInfo{
		RecurrenceCount:  rec.RecurrenceCount,
		LastRecurredAtUS: rec.LastRecurredAtUS,
	}
	if rec.ProposalRevisionID == proposalRevisionID {
		info.IgnoreCount = rec.DeepDreamIgnoreCount
	}
	return info
}

// LastSweepAtUS returns the cached last_vitality_sweep_at_us from store_meta.
func (o *VitalityOverlay) LastSweepAtUS() int64 {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.lastSweepAtUS
}

// Snapshot returns an immutable deep-copied Overlay safe for lock-free iteration.
func (o *VitalityOverlay) Snapshot() Overlay {
	o.mu.RLock()
	defer o.mu.RUnlock()

	dormant := make(map[string]struct{}, len(o.dormantIDs))
	for id := range o.dormantIDs {
		if _, sup := o.suppressedIDs[id]; !sup {
			dormant[id] = struct{}{}
		}
	}
	fade := make(map[string]uint16, len(o.fadingOverlayBps))
	for id, bps := range o.fadingOverlayBps {
		if _, sup := o.suppressedIDs[id]; !sup {
			fade[id] = bps
		}
	}
	suppressed := make(map[string]struct{}, len(o.suppressedIDs))
	for id := range o.suppressedIDs {
		suppressed[id] = struct{}{}
	}
	return Overlay{
		DormantIDs:    dormant,
		FadeBps:       fade,
		SuppressedIDs: suppressed,
	}
}

// MarkForgotten immediately records a manual Forget tombstone in the in-memory overlay
// and evicts any vitality entry for (kind, id) so hot-path lookups observe Forget > Wake immediately.
func (o *VitalityOverlay) MarkForgotten(kind, id string, revisionIDs []string, suppressionHashes []string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.markForgottenLocked(kind, id, revisionIDs, suppressionHashes)
}

func (o *VitalityOverlay) markForgottenLocked(kind, id string, revisionIDs []string, suppressionHashes []string) {
	key := Key{ObjectKind: kind, ObjectID: id}
	o.forgottenByKey[key] = struct{}{}
	if id != "" {
		o.suppressedIDs[id] = struct{}{}
	}
	for _, rev := range revisionIDs {
		if rev != "" {
			o.suppressedIDs[rev] = struct{}{}
		}
	}
	for _, h := range suppressionHashes {
		if h != "" {
			o.suppressedIDs[h] = struct{}{}
		}
	}
	delete(o.entries, key)
	o.rebuildVitalityIndexesLocked()
}

// SyncFromReader reloads the full in-memory overlay from unified evertrace.sqlite tables.
func (o *VitalityOverlay) SyncFromReader(r store.Reader) error {
	entries, err := loadAllMemoryVitality(r.Conn())
	if err != nil {
		return err
	}
	audits, err := loadAllProposalAudits(r.Conn())
	if err != nil {
		return err
	}
	deletions, err := loadObjectDeletions(r)
	if err != nil {
		return err
	}
	suppHashes, err := loadSuppressionHashes(r)
	if err != nil {
		return err
	}
	lastSweep, err := loadLastVitalitySweepAt(r.Conn())
	if err != nil {
		return err
	}

	o.mu.Lock()
	defer o.mu.Unlock()
	o.replaceLocked(entries, audits, deletions, suppHashes, lastSweep)
	return nil
}

func (o *VitalityOverlay) replaceLocked(
	entries map[Key]store.MemoryVitality,
	audits map[string]store.ProposalAudit,
	deletions []store.ObjectDeletion,
	suppHashes []string,
	lastSweepAtUS int64,
) {
	o.entries = make(map[Key]store.MemoryVitality, len(entries))
	for k, v := range entries {
		o.entries[k] = cloneVitality(v)
	}
	o.proposalAudits = make(map[string]store.ProposalAudit, len(audits))
	for id, a := range audits {
		o.proposalAudits[id] = a
	}
	o.forgottenByKey = make(map[Key]struct{}, len(deletions))
	o.suppressedIDs = make(map[string]struct{}, len(deletions)+len(suppHashes))
	for _, d := range deletions {
		o.forgottenByKey[Key{ObjectKind: d.TargetKind, ObjectID: d.TargetID}] = struct{}{}
		if d.TargetID != "" {
			o.suppressedIDs[d.TargetID] = struct{}{}
		}
		if d.ExactRevisionIDsJSON != "" {
			var revs []string
			if json.Unmarshal([]byte(d.ExactRevisionIDsJSON), &revs) == nil {
				for _, rev := range revs {
					if rev != "" {
						o.suppressedIDs[rev] = struct{}{}
					}
				}
			}
		}
	}
	for _, h := range suppHashes {
		if h != "" {
			o.suppressedIDs[h] = struct{}{}
		}
	}
	// Ensure forgotten objects never linger in cached entries.
	for k := range o.forgottenByKey {
		delete(o.entries, k)
	}
	o.lastSweepAtUS = lastSweepAtUS
	o.rebuildVitalityIndexesLocked()
}

func (o *VitalityOverlay) upsertEntry(v store.MemoryVitality) {
	o.upsertEntries([]store.MemoryVitality{v})
}

func (o *VitalityOverlay) upsertEntries(vs []store.MemoryVitality) {
	if len(vs) == 0 {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, v := range vs {
		key := Key{ObjectKind: v.ObjectKind, ObjectID: v.ObjectID}
		if _, forgotten := o.forgottenByKey[key]; forgotten {
			continue
		}
		o.entries[key] = cloneVitality(v)
	}
	o.rebuildVitalityIndexesLocked()
}

func (o *VitalityOverlay) deleteEntry(kind, id string) {
	if id == "" {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.deleteEntriesLocked(kind, []string{id})
}

func (o *VitalityOverlay) deleteEntriesLocked(kind string, ids []string) {
	removed := false
	for _, id := range ids {
		if id == "" {
			continue
		}
		key := Key{ObjectKind: kind, ObjectID: id}
		if _, exists := o.entries[key]; exists {
			delete(o.entries, key)
			removed = true
		}
	}
	if removed {
		o.rebuildVitalityIndexesLocked()
	}
}

func (o *VitalityOverlay) upsertProposalAudit(a store.ProposalAudit) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.proposalAudits[a.ProposalID] = a
}

func (o *VitalityOverlay) rebuildVitalityIndexesLocked() {
	o.fadeByID = make(map[string]uint16, len(o.entries))
	o.dormantIDs = make(map[string]struct{})
	o.fadingOverlayBps = make(map[string]uint16)

	for _, entry := range o.entries {
		bps := clampFadeBps(entry.FadeMultiplierBPS)
		switch entry.State {
		case StateDormant:
			o.dormantIDs[entry.ObjectID] = struct{}{}
			o.fadeByID[entry.ObjectID] = bps
		case StateFading:
			o.fadeByID[entry.ObjectID] = bps
			if bps < FullFadeBps {
				o.fadingOverlayBps[entry.ObjectID] = bps
			}
		case StateActive:
			if bps < FullFadeBps {
				o.fadeByID[entry.ObjectID] = bps
			}
		}
	}
}

func cloneVitality(v store.MemoryVitality) store.MemoryVitality {
	out := v
	if v.DormantAtUS != nil {
		d := *v.DormantAtUS
		out.DormantAtUS = &d
	}
	if v.DormantReason != nil {
		r := *v.DormantReason
		out.DormantReason = &r
	}
	return out
}
