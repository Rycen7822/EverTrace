package model

import (
	"strings"
	"unicode"

	"evertrace/core/codec"
)

type ScopeKind string

const (
	ScopeGlobal     ScopeKind = "global"
	ScopeRepository ScopeKind = "repository"
	ScopeWorktree   ScopeKind = "worktree"
	ScopeTask       ScopeKind = "task"
)

func (k ScopeKind) Valid() bool {
	return k == ScopeGlobal || k == ScopeRepository || k == ScopeWorktree || k == ScopeTask
}

func (k *ScopeKind) UnmarshalText(b []byte) error {
	v := ScopeKind(b)
	if !v.Valid() {
		return NewError(ErrorInvalidInput, "unknown scope kind")
	}
	*k = v
	return nil
}

type Scope struct {
	Kind         ScopeKind    `json:"kind"`
	TaskID       TaskID       `json:"task_id,omitempty"`
	RepositoryID RepositoryID `json:"repository_instance_id,omitempty"`
	WorktreeID   WorktreeID   `json:"worktree_instance_id,omitempty"`
}

func GlobalScope() Scope { return Scope{Kind: ScopeGlobal} }
func RepositoryScope(repo RepositoryID) Scope {
	return Scope{Kind: ScopeRepository, RepositoryID: repo}
}
func WorktreeScope(repo RepositoryID, wt WorktreeID) Scope {
	return Scope{Kind: ScopeWorktree, RepositoryID: repo, WorktreeID: wt}
}
func TaskScope(task TaskID) Scope {
	return Scope{Kind: ScopeTask, TaskID: task}
}

func (s Scope) Specificity() uint8 {
	switch s.Kind {
	case ScopeTask:
		return 4
	case ScopeWorktree:
		return 3
	case ScopeRepository:
		return 2
	case ScopeGlobal:
		return 1
	default:
		return 0
	}
}

func (s Scope) IsLocal() bool { return s.Kind != ScopeGlobal }

func (s Scope) Validate() error {
	switch s.Kind {
	case ScopeGlobal:
		if s.TaskID != "" || s.RepositoryID != "" || s.WorktreeID != "" {
			return NewError(ErrorInvalidInput, "global scope must not carry scope IDs")
		}
		return nil
	case ScopeRepository:
		if s.TaskID != "" || s.WorktreeID != "" || s.RepositoryID.Validate() != nil {
			return NewError(ErrorInvalidInput, "repository scope requires valid repository_id only")
		}
		return nil
	case ScopeWorktree:
		if s.TaskID != "" || s.RepositoryID.Validate() != nil || s.WorktreeID.Validate() != nil {
			return NewError(ErrorInvalidInput, "worktree scope requires valid repository_id and worktree_id")
		}
		return nil
	case ScopeTask:
		if s.RepositoryID != "" || s.WorktreeID != "" || s.TaskID.Validate() != nil {
			return NewError(ErrorInvalidInput, "task scope requires valid task_id only")
		}
		return nil
	default:
		return NewError(ErrorInvalidInput, "unknown scope kind")
	}
}

func (s Scope) ValidateForProcedure() error {
	if s.Kind == ScopeTask {
		return NewError(ErrorInvalidInput, "procedure scope cannot be task")
	}
	return s.Validate()
}

func (s Scope) Contains(candidate Scope) bool {
	if s.Kind == ScopeGlobal {
		return true
	}
	switch s.Kind {
	case ScopeTask:
		return candidate.Kind == ScopeTask && s.TaskID == candidate.TaskID
	case ScopeWorktree:
		return candidate.Kind == ScopeWorktree &&
			s.RepositoryID == candidate.RepositoryID &&
			s.WorktreeID == candidate.WorktreeID
	case ScopeRepository:
		return (candidate.Kind == ScopeRepository || candidate.Kind == ScopeWorktree) &&
			s.RepositoryID == candidate.RepositoryID
	default:
		return false
	}
}

type CoreScopeIdentity struct {
	Kind         ScopeKind    `json:"kind"`
	RepositoryID RepositoryID `json:"id,omitempty"`
}

func GlobalCoreScope() CoreScopeIdentity { return CoreScopeIdentity{Kind: ScopeGlobal} }
func RepositoryCoreScope(repo RepositoryID) CoreScopeIdentity {
	return CoreScopeIdentity{Kind: ScopeRepository, RepositoryID: repo}
}

func (c CoreScopeIdentity) Validate() error {
	switch c.Kind {
	case ScopeGlobal:
		if c.RepositoryID != "" {
			return NewError(ErrorInvalidInput, "global core scope must not have repository id")
		}
		return nil
	case ScopeRepository:
		return c.RepositoryID.Validate()
	default:
		return NewError(ErrorInvalidInput, "invalid core scope kind")
	}
}

func (c CoreScopeIdentity) AsScope() Scope {
	if c.Kind == ScopeRepository {
		return RepositoryScope(c.RepositoryID)
	}
	return GlobalScope()
}

func hasControlCharsExceptNewline(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) && r != '\n' {
			return true
		}
	}
	return false
}

func validIdentifier(s string, maxBytes int) bool {
	if len(s) == 0 || len(s) > maxBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		ok := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') ||
			b == ':' || b == '_' || b == '-' || b == '.'
		if !ok {
			return false
		}
	}
	return true
}

func validBoundedText(s string, maxBytes int) bool {
	return len(s) > 0 && len(s) <= maxBytes && !codec.HasControlRune(s)
}

func validTrimmedText(s string, maxBytes int) bool {
	return strings.TrimSpace(s) != "" && len(s) <= maxBytes && !codec.HasControlRune(s)
}

func validMultilineText(s string, maxBytes int) bool {
	return strings.TrimSpace(s) != "" && len(s) <= maxBytes && !hasControlCharsExceptNewline(s)
}

func strictlySortedStrings[T ~string](vals []T) bool {
	for i := 1; i < len(vals); i++ {
		if vals[i-1] >= vals[i] {
			return false
		}
	}
	return true
}

func containsAllStrings[T ~string](haystack, needles []T) bool {
	if len(needles) == 0 {
		return true
	}
	set := make(map[T]struct{}, len(haystack))
	for _, v := range haystack {
		set[v] = struct{}{}
	}
	for _, n := range needles {
		if _, ok := set[n]; !ok {
			return false
		}
	}
	return true
}

func isStrictSupersetStrings[T ~string](sup, sub []T) bool {
	return len(sup) > len(sub) && containsAllStrings(sup, sub)
}
