package web

import (
	"encoding/json"

	"evertrace/internal/ipc"
)

type cursorFrontierMode uint8

const (
	// cursorFrontierAny validates cursor DataIdentity without comparing cursor frontier
	// against state.Frontier or expectedFrontier (used by handleReadContent).
	cursorFrontierAny cursorFrontierMode = iota
	// cursorFrontierAtMost checks cursor.Frontier <= state.Frontier and (when
	// expectedFrontier is non-nil) cursor.Frontier == *expectedFrontier.
	cursorFrontierAtMost
	// cursorFrontierExact checks cursor.Frontier == state.Frontier and (when
	// expectedFrontier is non-nil) cursor.Frontier == *expectedFrontier.
	cursorFrontierExact
)

func parseOptionalLimit(payload map[string]any, defVal, maxVal int) (int, error) {
	rawLim, exists := payload["limit"]
	if !exists || rawLim == nil {
		return defVal, nil
	}
	n, err := parseExactInt(rawLim)
	if err != nil || n < 1 || n > int64(maxVal) {
		return 0, errInvalidInput()
	}
	return int(n), nil
}

func parseReadPagingEnvelope(
	payload map[string]any,
	frontierKey string,
	frontierOptional bool,
) (frontier *uint64, after string, hasAfter bool, err error) {
	frontier, err = parseFrontier(payload[frontierKey], frontierOptional, false)
	if err != nil {
		return nil, "", false, err
	}
	afterRaw := payload["after"]
	if !validRef(afterRaw, true) {
		return nil, "", false, errInvalidInput()
	}
	after, hasAfter = afterRaw.(string)
	return frontier, after, hasAfter, nil
}

func checkCursorState(
	state *ipc.ObjectReadState,
	curIdentity ipc.ReadDataIdentity,
	curFrontier uint64,
	mode cursorFrontierMode,
	expectedFrontier *uint64,
) (conflict bool, err error) {
	if mode != cursorFrontierAny && expectedFrontier != nil && curFrontier != *expectedFrontier {
		return false, errInvalidInput()
	}
	if curIdentity != state.DataIdentity {
		return true, nil
	}
	switch mode {
	case cursorFrontierExact:
		if curFrontier != state.Frontier {
			return true, nil
		}
	case cursorFrontierAtMost:
		if curFrontier > state.Frontier {
			return true, nil
		}
	}
	return false, nil
}

func marshalCursorJSON(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return string(b)
}
