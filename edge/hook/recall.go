//go:build linux

package hook

import (
	"time"

	"evertrace/edge/ipc"
	"evertrace/edge/wire"
)

func eligibleRecallCues(snap *wire.RuntimeSnapshot, sessionID string, requiredManifest string) []wire.RecallCueSnapshot {
	if snap.RecallCueGate != wire.RecallCueGateActive || snap.RecallCueAdapterManifestID == "" {
		return nil
	}
	if requiredManifest != "" && requiredManifest != snap.RecallCueAdapterManifestID {
		return nil
	}
	nowUS := time.Now().UnixMicro()
	var out []wire.RecallCueSnapshot
	for _, cue := range snap.RecallCues {
		if cue.SessionID == sessionID &&
			cue.AdapterManifestID == snap.RecallCueAdapterManifestID &&
			cue.RuntimeGeneration == snap.Generation &&
			cue.ExpiresAtUs > nowUS {
			out = append(out, cue)
		}
	}
	return out
}

func selectCodexRecallCue(
	snap *wire.RuntimeSnapshot,
	hostKind wire.NativeHostKind,
	sessionID string,
	hostLaneKey string,
	adapterManifestID string,
	cueBoundary bool,
) (wire.RecallCueSnapshot, bool) {
	if hostKind != wire.HostCodex || !cueBoundary || hostLaneKey == "" {
		return wire.RecallCueSnapshot{}, false
	}
	eligible := eligibleRecallCues(snap, sessionID, adapterManifestID)
	var matched wire.RecallCueSnapshot
	count := 0
	for _, cue := range eligible {
		if cue.HostLaneKey == hostLaneKey {
			matched = cue
			count++
			if count > 1 {
				return wire.RecallCueSnapshot{}, false
			}
		}
	}
	if count != 1 {
		return wire.RecallCueSnapshot{}, false
	}
	return matched, true
}

func emitRecallBytes(out flushWriter, data []byte) ipc.PresentationAttemptState {
	written := 0
	for written < len(data) {
		n, err := out.Write(data[written:])
		if n == 0 || err != nil {
			if written == 0 {
				return ipc.PresentationFailedPreEmit
			}
			return ipc.PresentationPresentationUnknown
		}
		written += n
	}
	if err := out.Flush(); err != nil {
		return ipc.PresentationPresentationUnknown
	}
	return ipc.PresentationEmitted
}
