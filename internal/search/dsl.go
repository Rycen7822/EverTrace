package search

import (
	"strconv"
	"strings"
	"unicode"

	"evertrace/internal/config"
	"evertrace/internal/hostwire/codex"
	"evertrace/internal/model"
)

const (
	filterSeparator    = "; filter "
	filterSuffix       = "; filter"
	exactSlotSeparator = "; exact "

	TaskWorkstreamRelation       = "task_contains_workstream"
	WorkstreamEpisodeRelation    = "episode_to_workstream"
	EpisodeAttemptRelation       = "episode_to_attempt"
	OperationEffectRelation      = "operation_to_scope_effect"
	BindingEffectRelation        = "binding_to_scope_effect"
	TransitionFromSnapshotRel    = "transition_from_snapshot"
	TransitionToSnapshotRel      = "transition_to_snapshot"
	ProcedureUsageRelation       = "procedure_usage_to_revision"
	UsageNegativeEvidenceRel     = "usage_to_negative_evidence"
	UsageOutcomeRelation         = "usage_to_outcome"
	AtomContradictsRelation      = "atom_contradicts"
	AtomSupportsRelation         = "atom_supports"
	AtomFromSourceObservationRel = "atom_from_source_observation"
)

// ExplicitSearchFilters represents the closed set of explicit DSL filter clauses.
type ExplicitSearchFilters struct {
	Source              *SourceBoundary            `json:"source,omitempty"`
	Statement           *StatementRole             `json:"statement,omitempty"`
	Scope               *ScopeBoundary             `json:"scope,omitempty"`
	Lifecycle           *LifecycleBoundary         `json:"lifecycle,omitempty"`
	CaptureCompleteness *model.CaptureCompleteness `json:"capture_completeness,omitempty"`
	Mode                *config.SearchMode         `json:"mode,omitempty"`
}

// HasNarrowingFilters intentionally EXCLUDES Mode so `; filter mode=deep` (or
// `; mode=deep`) does NOT suppress active normative rule resolution.
func (f ExplicitSearchFilters) HasNarrowingFilters() bool {
	return f.Source != nil ||
		f.Statement != nil ||
		f.Scope != nil ||
		f.Lifecycle != nil ||
		f.CaptureCompleteness != nil
}

// Equal performs deep value equality for VerifyProtectedFilters integrity checks.
func (f ExplicitSearchFilters) Equal(other ExplicitSearchFilters) bool {
	if !ptrEqual(f.Source, other.Source) ||
		!ptrEqual(f.Statement, other.Statement) ||
		!ptrEqual(f.Scope, other.Scope) ||
		!ptrEqual(f.Lifecycle, other.Lifecycle) ||
		!ptrEqual(f.CaptureCompleteness, other.CaptureCompleteness) ||
		!ptrEqual(f.Mode, other.Mode) {
		return false
	}
	return true
}

func ptrEqual[T comparable](a, b *T) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

// EvidenceSourceRole maps a SourceBoundary onto raw evidence_surface SourceRole.
func EvidenceSourceRole(boundary SourceBoundary) (model.SourceRole, string, bool) {
	switch boundary {
	case SourceBoundaryUser:
		return model.SourceRoleUser, "user", true
	case SourceBoundaryAssistant, SourceBoundaryAgentInferred:
		return model.SourceRoleAssistant, "assistant", true
	case SourceBoundaryTool:
		return model.SourceRoleTool, "tool", true
	case SourceBoundaryHost:
		return model.SourceRoleHost, "host", true
	case SourceBoundaryImported:
		return model.SourceRoleImported, "imported", true
	case SourceBoundaryProjectPolicy, SourceBoundaryObjectiveEvidence:
		return "", "", false
	default:
		return "", "", false
	}
}

// UnresolvedNegation reports fail-closed negative polarity without explicit exclusions.
func UnresolvedNegation(facets QueryFacetSet) (string, bool) {
	if facets.Polarity == PolarityNegative && len(facets.ExplicitExclusions) == 0 {
		return "negative_without_exact_exclusion", true
	}
	return "", false
}

// HasSearchFilter reports whether input declares an explicit filter clause.
func HasSearchFilter(input string) bool {
	if strings.Contains(input, filterSeparator) || strings.HasSuffix(strings.TrimRight(input, " \t\r\n"), filterSuffix) {
		return true
	}
	_, _, ok := splitShorthandFilter(input)
	return ok
}

// isKnownFilterKey reports whether key is one of the 6 closed DSL filter keys.
func isKnownFilterKey(key string) bool {
	switch key {
	case "source", "statement", "scope", "lifecycle", "capture", "mode":
		return true
	default:
		return false
	}
}

// splitShorthandFilter detects shorthand `; mode=deep source=user ...` clauses
// (advertised in MCPToolDescription) without hijacking `; exact ` or arbitrary
// code snippets like `foo; x=1`.
func splitShorthandFilter(input string) (query string, clauses string, ok bool) {
	searchFrom := 0
	for {
		idx := strings.Index(input[searchFrom:], "; ")
		if idx < 0 {
			return "", "", false
		}
		sepPos := searchFrom + idx
		rest := strings.TrimLeft(input[sepPos+2:], " \t")
		if rest != "" {
			firstTok := rest
			if ws := strings.IndexAny(rest, " \t\r\n"); ws >= 0 {
				firstTok = rest[:ws]
			}
			if key, _, hasEq := strings.Cut(firstTok, "="); hasEq && isKnownFilterKey(key) {
				return input[:sepPos], rest, true
			}
		}
		searchFrom = sepPos + 2
	}
}

// ParseExplicitSearchFilters parses either canonical `"; filter k=v ..."` or
// shorthand `"; mode=fast|deep source=... scope=... lifecycle=... statement=... capture=..."`.
// Duplicate keys, unknown keys, invalid values, empty query, or empty clauses
// strictly fail closed with ErrInvalidQuery.
func ParseExplicitSearchFilters(input string) (string, *ExplicitSearchFilters, error) {
	var query, clauses string
	if q, c, found := strings.Cut(input, filterSeparator); found {
		query, clauses = q, c
	} else if strings.HasSuffix(strings.TrimRight(input, " \t\r\n"), filterSuffix) {
		return "", nil, ErrInvalidQuery
	} else if q, c, found := splitShorthandFilter(input); found {
		query, clauses = q, c
	} else {
		return input, nil, nil
	}

	query = strings.TrimRight(query, " \t\r\n")
	if strings.TrimSpace(query) == "" || strings.TrimSpace(clauses) == "" {
		return "", nil, ErrInvalidQuery
	}

	var filters ExplicitSearchFilters
	for _, clause := range strings.Fields(clauses) {
		key, value, hasEq := strings.Cut(clause, "=")
		if !hasEq || value == "" {
			return "", nil, ErrInvalidQuery
		}
		switch key {
		case "source":
			if filters.Source != nil {
				return "", nil, ErrInvalidQuery
			}
			sb := SourceBoundary(value)
			if !sb.Valid() {
				return "", nil, ErrInvalidQuery
			}
			filters.Source = &sb
		case "statement":
			if filters.Statement != nil {
				return "", nil, ErrInvalidQuery
			}
			sr := StatementRole(value)
			if !sr.Valid() {
				return "", nil, ErrInvalidQuery
			}
			filters.Statement = &sr
		case "scope":
			if filters.Scope != nil {
				return "", nil, ErrInvalidQuery
			}
			sb, err := parseScopeBoundary(value)
			if err != nil {
				return "", nil, err
			}
			filters.Scope = &sb
		case "lifecycle":
			if filters.Lifecycle != nil {
				return "", nil, ErrInvalidQuery
			}
			lb := LifecycleBoundary(value)
			if !lb.Valid() {
				return "", nil, ErrInvalidQuery
			}
			filters.Lifecycle = &lb
		case "capture":
			if filters.CaptureCompleteness != nil {
				return "", nil, ErrInvalidQuery
			}
			cc := model.CaptureCompleteness(value)
			switch cc {
			case model.CaptureCompletenessComplete, model.CaptureCompletenessPartial, model.CaptureCompletenessOpaque:
			default:
				return "", nil, ErrInvalidQuery
			}
			filters.CaptureCompleteness = &cc
		case "mode":
			if filters.Mode != nil {
				return "", nil, ErrInvalidQuery
			}
			var m config.SearchMode
			switch value {
			case "fast":
				m = config.SearchModeFast
			case "deep":
				m = config.SearchModeDeep
			default:
				return "", nil, ErrInvalidQuery
			}
			filters.Mode = &m
		default:
			return "", nil, ErrInvalidQuery
		}
	}
	return query, &filters, nil
}

func parseScopeBoundary(value string) (ScopeBoundary, error) {
	if id, err := model.ParseTaskID(value); err == nil {
		return ScopeBoundary{Kind: ScopeBoundaryTask, TaskID: id}, nil
	}
	if id, err := model.ParseRepositoryID(value); err == nil {
		return ScopeBoundary{Kind: ScopeBoundaryRepository, RepositoryID: id}, nil
	}
	if id, err := model.ParseWorktreeID(value); err == nil {
		return ScopeBoundary{Kind: ScopeBoundaryWorktree, WorktreeID: id}, nil
	}
	return ScopeBoundary{}, ErrInvalidQuery
}

// ExplicitAtomRelation parses `what contradicts <ref>`, `trace atom support <ref>`,
// and `trace atom predecessors <rev>`.
func ExplicitAtomRelation(input string, targets []string) (operand string, relationKind string, ok bool) {
	req := strings.TrimSpace(input)
	req = strings.TrimSuffix(req, "?")
	req = strings.TrimRightFunc(req, unicode.IsSpace)

	matchRel := func(phrase string) (string, bool) {
		switch {
		case strings.EqualFold(phrase, "what contradicts"):
			return AtomContradictsRelation, true
		case strings.EqualFold(phrase, "trace atom support"):
			return AtomSupportsRelation, true
		case strings.EqualFold(phrase, "trace atom predecessors"):
			return AtomSupersedesRel, true
		default:
			return "", false
		}
	}

	if kind, matched := matchRel(req); matched {
		if len(targets) != 1 {
			return "", "", false
		}
		operand, relationKind = targets[0], kind
	} else {
		lastWS := strings.LastIndexFunc(req, unicode.IsSpace)
		if lastWS < 0 {
			return "", "", false
		}
		verb := strings.TrimRightFunc(req[:lastWS], unicode.IsSpace)
		op := req[lastWS+1:]
		kind, matched := matchRel(verb)
		if !matched {
			return "", "", false
		}
		for _, t := range targets {
			if t != op {
				return "", "", false
			}
		}
		operand, relationKind = op, kind
	}

	if _, err := model.ParseRevisionID(operand); err == nil {
		return operand, relationKind, true
	}
	if relationKind != AtomSupersedesRel {
		if _, err := model.ParseAtomID(operand); err == nil {
			return operand, relationKind, true
		}
	}
	return "", "", false
}

// ExplicitGlobalSupport parses `trace global support` with a single RevisionID target.
func ExplicitGlobalSupport(input string, targets []string) (model.RevisionID, bool) {
	if len(targets) != 1 {
		return "", false
	}
	req := strings.TrimRightFunc(strings.TrimSuffix(strings.TrimSpace(input), "?"), unicode.IsSpace)
	if !strings.EqualFold(req, "trace global support") {
		return "", false
	}
	rev, err := model.ParseRevisionID(targets[0])
	if err != nil {
		return "", false
	}
	return rev, true
}

// --- Work Relation Sub-Grammar ---

type WorkRelationKind uint8

const (
	WorkRelTaskWorkstream WorkRelationKind = iota + 1
	WorkRelWorkstreamEpisode
	WorkRelEpisodeAttempt
	WorkRelWorkstreamAttempt
	WorkRelTransition
	WorkRelOperationEffects
	WorkRelOperationBinding
	WorkRelProcedureUsage
)

type ProcedureUsageEvidenceKind uint8

const (
	ProcUsageEvidenceNone ProcedureUsageEvidenceKind = iota
	ProcUsageEvidenceNegative
	ProcUsageEvidenceOutcome
)

type WorkRelation struct {
	Kind         WorkRelationKind
	EvidenceKind ProcedureUsageEvidenceKind
}

func (w WorkRelation) Kinds() []string {
	switch w.Kind {
	case WorkRelTaskWorkstream:
		return []string{TaskWorkstreamRelation}
	case WorkRelWorkstreamEpisode:
		return []string{WorkstreamEpisodeRelation}
	case WorkRelEpisodeAttempt:
		return []string{EpisodeAttemptRelation}
	case WorkRelWorkstreamAttempt:
		return []string{WorkstreamEpisodeRelation, EpisodeAttemptRelation}
	case WorkRelTransition:
		return []string{TransitionFromSnapshotRel, TransitionToSnapshotRel}
	case WorkRelOperationEffects:
		return []string{OperationEffectRelation}
	case WorkRelOperationBinding:
		return []string{OperationEffectRelation, BindingEffectRelation}
	case WorkRelProcedureUsage:
		switch w.EvidenceKind {
		case ProcUsageEvidenceNegative:
			return []string{ProcedureUsageRelation, UsageNegativeEvidenceRel}
		case ProcUsageEvidenceOutcome:
			return []string{ProcedureUsageRelation, UsageOutcomeRelation}
		default:
			return []string{ProcedureUsageRelation}
		}
	default:
		return nil
	}
}

// ParseWorkRelation parses all 8 work-relation trace queries.
// Returns (nil, nil) if input is not a work-relation query, or (nil, ErrInvalidQuery)
// when the verb matches but targets are invalid.
func ParseWorkRelation(input string, targets []string) (*WorkRelation, error) {
	phrase := strings.TrimRightFunc(strings.TrimSuffix(strings.TrimSpace(input), "?"), unicode.IsSpace)

	switch {
	case strings.EqualFold(phrase, "trace worktree transition snapshots"):
		if len(targets) != 1 {
			return nil, ErrInvalidQuery
		}
		_, _, errRev := model.ParseTransitionRevision(targets[0])
		_, errID := model.ParseWorktreeTransitionID(targets[0])
		if errRev != nil && errID != nil {
			return nil, ErrInvalidQuery
		}
		return &WorkRelation{Kind: WorkRelTransition}, nil

	case strings.EqualFold(phrase, "trace operation effects"):
		if len(targets) != 1 {
			return nil, ErrInvalidQuery
		}
		_, _, errRev := model.ParseOperationRevision(targets[0])
		_, errID := model.ParseOperationID(targets[0])
		if errRev != nil && errID != nil {
			return nil, ErrInvalidQuery
		}
		return &WorkRelation{Kind: WorkRelOperationEffects}, nil

	case strings.EqualFold(phrase, "trace procedure usage"):
		return parseProcedureUsageRelation(targets)

	case strings.EqualFold(phrase, "trace task workstreams"):
		if len(targets) != 1 {
			return nil, ErrInvalidQuery
		}
		if _, err := model.ParseTaskID(targets[0]); err != nil {
			return nil, ErrInvalidQuery
		}
		return &WorkRelation{Kind: WorkRelTaskWorkstream}, nil

	case strings.EqualFold(phrase, "trace workstream episode"):
		if len(targets) != 1 {
			return nil, ErrInvalidQuery
		}
		if _, err := model.ParseWorkstreamID(targets[0]); err != nil {
			return nil, ErrInvalidQuery
		}
		return &WorkRelation{Kind: WorkRelWorkstreamEpisode}, nil

	case strings.EqualFold(phrase, "trace episode attempt"):
		if len(targets) != 1 {
			return nil, ErrInvalidQuery
		}
		if _, err := model.ParseWorkEpisodeID(targets[0]); err != nil {
			return nil, ErrInvalidQuery
		}
		return &WorkRelation{Kind: WorkRelEpisodeAttempt}, nil

	case strings.EqualFold(phrase, "trace workstream attempt"):
		if len(targets) != 1 {
			return nil, ErrInvalidQuery
		}
		if _, err := model.ParseWorkstreamID(targets[0]); err != nil {
			return nil, ErrInvalidQuery
		}
		return &WorkRelation{Kind: WorkRelWorkstreamAttempt}, nil

	case strings.EqualFold(phrase, "trace operation binding"):
		if len(targets) != 1 {
			return nil, ErrInvalidQuery
		}
		if _, err := model.ParseOperationID(targets[0]); err != nil {
			return nil, ErrInvalidQuery
		}
		return &WorkRelation{Kind: WorkRelOperationBinding}, nil

	default:
		return nil, nil
	}
}

func parseProcedureUsageRelation(targets []string) (*WorkRelation, error) {
	var proc, usage string
	var evKind ProcedureUsageEvidenceKind
	var evIsRev bool
	var hasEvidence bool

	switch len(targets) {
	case 2:
		proc, usage = targets[0], targets[1]
	case 3:
		proc, usage = targets[0], targets[1]
		hasEvidence = true
		ev := targets[2]
		if _, err := model.ParseProcedureNegativeEvidenceID(ev); err == nil {
			evKind = ProcUsageEvidenceNegative
			evIsRev = false
		} else if _, err := model.ParseResultEvidenceID(ev); err == nil {
			evKind = ProcUsageEvidenceOutcome
			evIsRev = false
		} else if _, err := model.ParseRevisionID(ev); err == nil {
			evKind = ProcUsageEvidenceOutcome
			evIsRev = true
		} else {
			return nil, ErrInvalidQuery
		}
	default:
		return nil, ErrInvalidQuery
	}

	if _, err := model.ParseProcedureUsageID(usage); err != nil {
		if hasEvidence && !evIsRev {
			return nil, ErrInvalidQuery
		}
		if _, err := model.ParseRevisionID(usage); err != nil {
			return nil, ErrInvalidQuery
		}
	}
	if _, err := model.ParseRevisionID(proc); err != nil {
		return nil, ErrInvalidQuery
	}
	return &WorkRelation{Kind: WorkRelProcedureUsage, EvidenceKind: evKind}, nil
}

// SourceTargetObservation extracts the canonical obs:<64hex> from either a bare
// SourceObservationID or a composite EvidenceCandidateRef (`obs:...:<ver>:<64hex>`).
func SourceTargetObservation(ref string) (model.SourceObservationID, bool) {
	if id, err := model.ParseSourceObservationID(ref); err == nil {
		return id, true
	}
	if cand, err := model.ParseEvidenceCandidateRef(ref); err == nil {
		return cand.ObservationID, true
	}
	return "", false
}

func isSourceTarget(ref string) bool {
	_, ok := SourceTargetObservation(ref)
	return ok
}

// --- Temporal Sub-Grammar ---

type ExplicitTemporalQuery struct {
	Shape     AnswerShape
	Mode      TemporalMode
	Qualifier TemporalQualifier
}

// ParseExplicitTemporalQuery parses source sequence, event time, validity, and
// compare/timeline/latest ordering queries.
func ParseExplicitTemporalQuery(input string, targets []string) (*ExplicitTemporalQuery, error) {
	text := strings.TrimRightFunc(strings.TrimSuffix(strings.TrimSpace(input), "?"), unicode.IsSpace)
	words := strings.Fields(text)
	if len(words) == 0 {
		return nil, nil
	}
	form := strings.ToLower(words[0])
	switch form {
	case "compare", "timeline", "latest", "valid", "validity", "event", "source":
	default:
		return nil, nil
	}

	wordAt := func(i int) string {
		if i < len(words) {
			return words[i]
		}
		return ""
	}
	operation := strings.ToLower(wordAt(1))
	domain := wordAt(2)
	domainLower := strings.ToLower(domain)
	operand := wordAt(3)

	parseTS := func(val string) (int64, error) {
		us, ok := codex.SourceTimeUs(val)
		if !ok || us < 0 {
			return 0, ErrInvalidQuery
		}
		return us, nil
	}
	allSourceTargets := func() bool {
		if len(targets) == 0 {
			return false
		}
		for _, id := range targets {
			if !isSourceTarget(id) {
				return false
			}
		}
		return true
	}
	allRevisionTargets := func() bool {
		if len(targets) == 0 {
			return false
		}
		for _, id := range targets {
			if _, err := model.ParseRevisionID(id); err != nil {
				return false
			}
		}
		return true
	}

	if form == "source" && operation == "sequence" {
		if len(targets) == 0 {
			return nil, ErrInvalidQuery
		}
		sourceRef, err := model.ParseSourceObservationID(targets[0])
		if err != nil {
			return nil, ErrInvalidQuery
		}
		for _, rest := range targets[1:] {
			if !isSourceTarget(rest) {
				return nil, ErrInvalidQuery
			}
		}
		var mode TemporalMode
		var qual TemporalQualifier
		var expectedWords int
		switch {
		case domainLower == "at" && strings.EqualFold(operand, "most"):
			seq, err := parseSequenceNumber(wordAt(4))
			if err != nil {
				return nil, err
			}
			mode = TemporalSequence
			qual = TemporalQualifier{Kind: QualifierSourceSeqAtMost, SourceRef: sourceRef, Sequence: seq}
			expectedWords = 5
		case domainLower == "before":
			seq, err := parseSequenceNumber(operand)
			if err != nil {
				return nil, err
			}
			mode = TemporalBefore
			qual = TemporalQualifier{Kind: QualifierSourceSeqBefore, SourceRef: sourceRef, Sequence: seq}
			expectedWords = 4
		case domainLower == "after":
			seq, err := parseSequenceNumber(operand)
			if err != nil {
				return nil, err
			}
			mode = TemporalAfter
			qual = TemporalQualifier{Kind: QualifierSourceSeqAfter, SourceRef: sourceRef, Sequence: seq}
			expectedWords = 4
		default:
			return nil, ErrInvalidQuery
		}
		if len(words) != expectedWords {
			return nil, ErrInvalidQuery
		}
		return &ExplicitTemporalQuery{Shape: AnswerSourceSnippet, Mode: mode, Qualifier: qual}, nil
	}

	if form == "event" && operation == "time" {
		var mode TemporalMode
		var qual TemporalQualifier
		var expectedWords int
		switch {
		case domainLower == "as" && strings.EqualFold(operand, "of"):
			atUS, err := parseTS(wordAt(4))
			if err != nil {
				return nil, err
			}
			mode = TemporalAsOf
			qual = TemporalQualifier{Kind: QualifierEventTimeAsOf, AtUS: atUS}
			expectedWords = 5
		case domainLower == "before":
			atUS, err := parseTS(operand)
			if err != nil {
				return nil, err
			}
			mode = TemporalBefore
			qual = TemporalQualifier{Kind: QualifierEventTimeBefore, AtUS: atUS}
			expectedWords = 4
		case domainLower == "after":
			atUS, err := parseTS(operand)
			if err != nil {
				return nil, err
			}
			mode = TemporalAfter
			qual = TemporalQualifier{Kind: QualifierEventTimeAfter, AtUS: atUS}
			expectedWords = 4
		case domainLower == "between":
			startUS, err := parseTS(operand)
			if err != nil {
				return nil, err
			}
			endUS, err := parseTS(wordAt(4))
			if err != nil || startUS >= endUS {
				return nil, ErrInvalidQuery
			}
			mode = TemporalInterval
			qual = TemporalQualifier{Kind: QualifierEventTimeInterval, StartUS: startUS, EndUS: endUS}
			expectedWords = 5
		case domainLower == "as":
			return nil, ErrInvalidQuery
		default:
			return nil, nil
		}
		if len(words) != expectedWords || !allSourceTargets() {
			return nil, ErrInvalidQuery
		}
		return &ExplicitTemporalQuery{Shape: AnswerSourceSnippet, Mode: mode, Qualifier: qual}, nil
	}

	trailing := len(words) > 4
	switch {
	case form == "valid" && operation == "as" && domainLower == "of":
		atUS, err := parseTS(operand)
		if err != nil || trailing || !allRevisionTargets() {
			return nil, ErrInvalidQuery
		}
		return &ExplicitTemporalQuery{
			Shape:     AnswerSourceSnippet,
			Mode:      TemporalAsOf,
			Qualifier: TemporalQualifier{Kind: QualifierValidityAsOf, AtUS: atUS},
		}, nil
	case form == "validity" && operation == "starts" && domainLower == "before":
		atUS, err := parseTS(operand)
		if err != nil || trailing || !allRevisionTargets() {
			return nil, ErrInvalidQuery
		}
		return &ExplicitTemporalQuery{
			Shape:     AnswerSourceSnippet,
			Mode:      TemporalBefore,
			Qualifier: TemporalQualifier{Kind: QualifierValidityStartsBefore, AtUS: atUS},
		}, nil
	case form == "validity" && operation == "starts" && domainLower == "after":
		atUS, err := parseTS(operand)
		if err != nil || trailing || !allRevisionTargets() {
			return nil, ErrInvalidQuery
		}
		return &ExplicitTemporalQuery{
			Shape:     AnswerSourceSnippet,
			Mode:      TemporalAfter,
			Qualifier: TemporalQualifier{Kind: QualifierValidityStartsAfter, AtUS: atUS},
		}, nil
	case form == "validity" && operation == "overlaps":
		startUS, err := parseTS(domain)
		if err != nil {
			return nil, ErrInvalidQuery
		}
		endUS, err := parseTS(operand)
		if err != nil || startUS >= endUS || trailing || !allRevisionTargets() {
			return nil, ErrInvalidQuery
		}
		return &ExplicitTemporalQuery{
			Shape:     AnswerSourceSnippet,
			Mode:      TemporalInterval,
			Qualifier: TemporalQualifier{Kind: QualifierValidityInterval, StartUS: startUS, EndUS: endUS},
		}, nil
	}

	if operation != "by" || (form != "compare" && form != "timeline" && form != "latest") {
		return nil, nil
	}

	operandLower := strings.ToLower(operand)
	var mode TemporalMode
	var ord TemporalOrdering
	switch {
	case domainLower == "validity" && operandLower == "start":
		if trailing || !allRevisionTargets() {
			return nil, ErrInvalidQuery
		}
		mode, ord = TemporalAny, OrderByValidityStart
	case domainLower == "supersession" && operandLower == "":
		if len(words) != 3 || (!allRevisionTargets() && !allSourceTargets()) {
			return nil, ErrInvalidQuery
		}
		mode, ord = TemporalAny, OrderBySupersession
	case domainLower == "source" && operandLower == "sequence":
		if trailing || !allSourceTargets() {
			return nil, ErrInvalidQuery
		}
		mode, ord = TemporalCurrent, OrderBySourceSequence
	case domainLower == "event" && operandLower == "time":
		if trailing || !allSourceTargets() {
			return nil, ErrInvalidQuery
		}
		mode, ord = TemporalCurrent, OrderByEventTime
	default:
		return nil, nil
	}

	var shape AnswerShape
	switch form {
	case "compare":
		if len(targets) != 2 || targets[0] == targets[1] {
			return nil, ErrInvalidQuery
		}
		shape = AnswerTemporalComparison
	case "timeline":
		shape = AnswerTimeline
	case "latest":
		shape = AnswerLatest
	}
	return &ExplicitTemporalQuery{
		Shape:     shape,
		Mode:      mode,
		Qualifier: TemporalQualifier{Kind: QualifierOrderBy, Domain: ord},
	}, nil
}

func parseSequenceNumber(value string) (uint64, error) {
	if value == "" {
		return 0, ErrInvalidQuery
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return 0, ErrInvalidQuery
		}
	}
	n, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return 0, ErrInvalidQuery
	}
	return n, nil
}

// ParseExplicitCountUnit parses `count referenced source observations` and
// `count referenced atom revisions`.
func ParseExplicitCountUnit(input string, targets []string) (*CountUnit, error) {
	text := strings.TrimRightFunc(strings.TrimSuffix(strings.TrimSpace(input), "?"), unicode.IsSpace)
	var unit CountUnit
	var valid bool

	switch {
	case strings.EqualFold(text, "count referenced source observations"):
		unit = CountSourceObservation
		valid = len(targets) > 0
		for _, id := range targets {
			if !isSourceTarget(id) {
				valid = false
				break
			}
		}
	case strings.EqualFold(text, "count referenced atom revisions"):
		unit = CountObjectRevision
		valid = len(targets) > 0
		for _, id := range targets {
			_, errA := model.ParseAtomID(id)
			_, errR := model.ParseRevisionID(id)
			if errA != nil && errR != nil {
				valid = false
				break
			}
		}
	default:
		return nil, nil
	}
	if !valid {
		return nil, ErrInvalidQuery
	}
	return &unit, nil
}

// EntityListTopic extracts `<topic>` from `list entities: <topic>`.
func EntityListTopic(input string) (string, bool) {
	trimmed := strings.TrimLeftFunc(input, unicode.IsSpace)
	rest, ok := strings.CutPrefix(trimmed, "list entities:")
	if !ok {
		return "", false
	}
	topic := strings.TrimSpace(rest)
	if topic == "" {
		return "", false
	}
	return topic, true
}

// ExplicitExactSlots parses up to 3 deduplicated `; exact `<id>“ clauses.
func ExplicitExactSlots(input string, targets []string) []string {
	if len(targets) == 0 {
		return nil
	}
	parts := strings.Split(input, exactSlotSeparator)
	if len(parts) < 2 || strings.TrimSpace(parts[0]) == "" {
		return nil
	}
	identifiers := make([]string, 0, 3)
	seen := make(map[string]struct{}, 3)
	for _, field := range parts[1:] {
		trimmed := strings.TrimSpace(field)
		if len(trimmed) < 2 || trimmed[0] != '`' || trimmed[len(trimmed)-1] != '`' {
			return nil
		}
		ident := trimmed[1 : len(trimmed)-1]
		if !isBoundedExactLiteral(ident) && !model.ValidTargetReference(ident) {
			return nil
		}
		if _, dup := seen[ident]; !dup {
			seen[ident] = struct{}{}
			identifiers = append(identifiers, ident)
			if len(identifiers) > 3 {
				return nil
			}
		}
	}
	if len(identifiers) == 0 {
		return nil
	}
	return identifiers
}

func isBoundedExactLiteral(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	hasAlnum := false
	for i := 0; i < len(s); i++ {
		b := s[i]
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') {
			hasAlnum = true
			continue
		}
		switch b {
		case '-', '_', '.', ':', '/':
			continue
		default:
			return false
		}
	}
	return hasAlnum
}

// --- Special Tokens & Workspace Specs ---

// IsDueQuery reports whether input is the special `@due` recall lookup token.
func IsDueQuery(input string) bool {
	return strings.TrimSpace(input) == "@due"
}

// ParseHistoryQuery extracts `<file>` from `history:<file>`.
func ParseHistoryQuery(input string) (string, bool) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(input), "history:")
	if !ok {
		return "", false
	}
	return strings.TrimSpace(rest), true
}

// ParseWorkspaceSpec resolves `@active`, `repo:<id>`, `wt:<id>`, or `/abs/path`.
func ParseWorkspaceSpec(workspace string) (WorkspaceSpec, error) {
	ws := strings.TrimSpace(workspace)
	if ws == "" || ws == "@active" {
		return WorkspaceSpec{Kind: WorkspaceActive}, nil
	}
	if id, err := model.ParseRepositoryID(ws); err == nil {
		return WorkspaceSpec{Kind: WorkspaceRepository, RepositoryID: &id}, nil
	}
	if id, err := model.ParseWorktreeID(ws); err == nil {
		return WorkspaceSpec{Kind: WorkspaceWorktree, WorktreeID: &id}, nil
	}
	if strings.HasPrefix(ws, "/") && len(ws) <= model.MaxMCPWorkspace {
		return WorkspaceSpec{Kind: WorkspacePathHint, PathHint: ws}, nil
	}
	return WorkspaceSpec{}, ErrInvalidQuery
}

// ParsedDSL bundles all resolved DSL components from a raw search input and targets.
type ParsedDSL struct {
	RawInput        string
	QueryText       string
	Filters         *ExplicitSearchFilters
	ExactSlots      []string
	AtomRelOperand  string
	AtomRelKind     string
	GlobalSupportID *model.RevisionID
	WorkRelation    *WorkRelation
	Temporal        *ExplicitTemporalQuery
	CountUnit       *CountUnit
	EntityTopic     string
	IsDue           bool
	HistoryFile     string
	IsHistory       bool
}

// ParseQueryDSL parses the full EverTrace search DSL in one pass.
func ParseQueryDSL(input string, targets []string) (*ParsedDSL, error) {
	if len(input) == 0 || len(input) > MaxQueryBytes {
		return nil, ErrInvalidQuery
	}
	out := &ParsedDSL{RawInput: input}
	if IsDueQuery(input) {
		out.IsDue = true
		out.QueryText = "@due"
		return out, nil
	}
	if file, ok := ParseHistoryQuery(input); ok {
		out.IsHistory = true
		out.HistoryFile = file
		out.QueryText = input
		return out, nil
	}

	queryText, filters, err := ParseExplicitSearchFilters(input)
	if err != nil {
		return nil, err
	}
	out.QueryText = queryText
	out.Filters = filters

	temporal, err := ParseExplicitTemporalQuery(queryText, targets)
	if err != nil {
		return nil, err
	}
	out.Temporal = temporal

	countUnit, err := ParseExplicitCountUnit(queryText, targets)
	if err != nil {
		return nil, err
	}
	out.CountUnit = countUnit

	workRel, err := ParseWorkRelation(queryText, targets)
	if err != nil {
		return nil, err
	}
	out.WorkRelation = workRel

	if op, kind, ok := ExplicitAtomRelation(queryText, targets); ok {
		out.AtomRelOperand = op
		out.AtomRelKind = kind
	}
	if rev, ok := ExplicitGlobalSupport(queryText, targets); ok {
		out.GlobalSupportID = &rev
	}
	if topic, ok := EntityListTopic(queryText); ok {
		out.EntityTopic = topic
	}
	if slots := ExplicitExactSlots(queryText, targets); len(slots) > 0 {
		out.ExactSlots = slots
	}
	return out, nil
}
