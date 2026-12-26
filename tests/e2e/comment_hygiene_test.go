//go:build linux

package e2e_test

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"evertrace/tests/testkit"
)

const maxCommentGroupLines = 4

var (
	commentBannerRe      = regexp.MustCompile(`[=─━\-]{5,}`)
	commentSuppressionRe = regexp.MustCompile(`(?i)//\s*(nolint|lint:)`)
	commentExcuseRe      = regexp.MustCompile(`(?i)\b(TODO|FIXME|HACK|XXX|WORKAROUND|KLUDGE)\b`)
	commentStaleRefRe    = regexp.MustCompile(`(?i)(\.rs\b|\bRust\b|crates/|evertrace-r|\bWave\s*\d|\bR\d-BUG\b|\bBUG-\d|\bZvec\b|\bColdFactMap\b)`)
)

func isGoToolingDirective(cg *ast.CommentGroup) bool {
	for _, c := range cg.List {
		t := strings.TrimSpace(c.Text)
		if strings.HasPrefix(t, "//go:") || strings.HasPrefix(t, "// +build") ||
			strings.HasPrefix(t, "//line ") || strings.HasPrefix(t, "//export ") ||
			strings.HasPrefix(t, "// Code generated ") {
			return true
		}
	}
	return false
}

func checkGoSourceComments(relPath string, src []byte, maxLines int) (int, []string) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, relPath, src, parser.ParseComments)
	if err != nil {
		return 0, []string{fmt.Sprintf("%s: parse error: %v", relPath, err)}
	}
	var (
		totalLines int
		violations []string
	)
	for _, cg := range f.Comments {
		if isGoToolingDirective(cg) {
			continue
		}
		startLine := fset.Position(cg.Pos()).Line
		endLine := fset.Position(cg.End()).Line
		lines := endLine - startLine + 1
		totalLines += lines

		var raw strings.Builder
		for i, c := range cg.List {
			if i > 0 {
				raw.WriteByte('\n')
			}
			raw.WriteString(c.Text)
		}
		txt := raw.String()
		loc := fmt.Sprintf("%s:%d-%d", relPath, startLine, endLine)
		if lines > maxCommentGroupLines {
			violations = append(violations, fmt.Sprintf("%s: comment group has %d lines (max %d)", loc, lines, maxCommentGroupLines))
		}
		if commentSuppressionRe.MatchString(txt) {
			violations = append(violations, fmt.Sprintf("%s: banned lint suppression comment", loc))
		}
		if commentBannerRe.MatchString(txt) {
			violations = append(violations, fmt.Sprintf("%s: banned banner comment", loc))
		}
		if commentExcuseRe.MatchString(txt) {
			violations = append(violations, fmt.Sprintf("%s: banned excuse marker comment", loc))
		}
		if commentStaleRefRe.MatchString(txt) {
			violations = append(violations, fmt.Sprintf("%s: banned stale migration/process reference", loc))
		}
	}
	if totalLines > maxLines {
		violations = append(violations, fmt.Sprintf("%s: non-directive comment lines %d exceed baseline %d", relPath, totalLines, maxLines))
	}
	return totalLines, violations
}

func TestCommentHygieneRatchet(t *testing.T) {
	root, err := testkit.RepoRoot()
	if err != nil {
		t.Fatalf("RepoRoot: %v", err)
	}
	baselinePath := filepath.Join(root, "tests", "e2e", "comment_ratchet_baseline.json")
	rawBaseline, err := os.ReadFile(baselinePath)
	if err != nil {
		t.Fatalf("read baseline %s: %v", baselinePath, err)
	}
	var baseline map[string]int
	if err := json.Unmarshal(rawBaseline, &baseline); err != nil {
		t.Fatalf("parse baseline %s: %v", baselinePath, err)
	}

	seen := make(map[string]bool, len(baseline))
	var violations []string
	var tighten []string

	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".work", "references", "fixtures", ".gitnexus", ".agents", "vendor", "bin":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		seen[rel] = true
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		allowed := baseline[rel]
		got, fileViolations := checkGoSourceComments(rel, src, allowed)
		violations = append(violations, fileViolations...)
		if got < allowed {
			tighten = append(tighten, fmt.Sprintf("%s (%d -> %d)", rel, allowed, got))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo: %v", err)
	}

	sqlRel := "storage/store/schema.sql"
	seen[sqlRel] = true
	sqlRaw, err := os.ReadFile(filepath.Join(root, sqlRel))
	if err != nil {
		t.Fatalf("read %s: %v", sqlRel, err)
	}
	sqlLines := 0
	for idx, line := range strings.Split(string(sqlRaw), "\n") {
		if _, comment, ok := strings.Cut(line, "--"); ok {
			sqlLines++
			loc := fmt.Sprintf("%s:%d", sqlRel, idx+1)
			if commentBannerRe.MatchString(comment) {
				violations = append(violations, fmt.Sprintf("%s: banned SQL banner comment", loc))
			}
			if commentExcuseRe.MatchString(comment) {
				violations = append(violations, fmt.Sprintf("%s: banned SQL excuse marker", loc))
			}
			if commentStaleRefRe.MatchString(comment) {
				violations = append(violations, fmt.Sprintf("%s: banned stale SQL reference", loc))
			}
		}
	}
	if sqlAllowed := baseline[sqlRel]; sqlLines > sqlAllowed {
		violations = append(violations, fmt.Sprintf("%s: SQL comment lines %d exceed baseline %d", sqlRel, sqlLines, sqlAllowed))
	} else if sqlLines < sqlAllowed {
		tighten = append(tighten, fmt.Sprintf("%s (%d -> %d)", sqlRel, sqlAllowed, sqlLines))
	}

	var staleKeys []string
	for k := range baseline {
		if !seen[k] {
			staleKeys = append(staleKeys, k)
		}
	}
	sort.Strings(staleKeys)
	for _, k := range staleKeys {
		violations = append(violations, fmt.Sprintf("%s: stale entry in comment_ratchet_baseline.json (file removed)", k))
	}

	if len(tighten) > 0 {
		sort.Strings(tighten)
		t.Logf("comment_ratchet_baseline.json can be tightened for %d file(s): %s", len(tighten), strings.Join(tighten, ", "))
	}
	if len(violations) > 0 {
		sort.Strings(violations)
		t.Fatalf("comment hygiene ratchet failed (%d violation(s)):\n  - %s", len(violations), strings.Join(violations, "\n  - "))
	}
}

func TestCommentHygieneRatchetRejectsViolations(t *testing.T) {
	cases := []struct {
		name     string
		src      string
		baseline int
		wantBad  bool
	}{
		{
			name:     "build_directive_allowed_at_zero_baseline",
			src:      "//go:build linux\n\npackage sample\n",
			baseline: 0,
			wantBad:  false,
		},
		{
			name:     "concise_external_quirk_within_baseline",
			src:      "package sample\n\n// SQLite FTS5 bm25() returns negative scores.\nfunc score() {}\n",
			baseline: 1,
			wantBad:  false,
		},
		{
			name:     "new_comment_exceeds_zero_baseline",
			src:      "package sample\n\n// narration\nfunc f() {}\n",
			baseline: 0,
			wantBad:  true,
		},
		{
			name:     "todo_excuse_rejected_even_within_baseline",
			src:      "package sample\n\n// TODO: remove workaround\nfunc f() {}\n",
			baseline: 5,
			wantBad:  true,
		},
		{
			name:     "banner_rejected_even_within_baseline",
			src:      "package sample\n\n// ======== Section ========\nfunc f() {}\n",
			baseline: 5,
			wantBad:  true,
		},
		{
			name:     "stale_rust_ref_rejected",
			src:      "package sample\n\n// Mirrors crates/evertrace/foo.rs\nfunc f() {}\n",
			baseline: 5,
			wantBad:  true,
		},
		{
			name:     "nolint_suppression_rejected",
			src:      "package sample\n\n//nolint:errcheck\nfunc f() {}\n",
			baseline: 5,
			wantBad:  true,
		},
		{
			name:     "five_line_comment_wall_rejected",
			src:      "package sample\n\n// line 1\n// line 2\n// line 3\n// line 4\n// line 5\nfunc f() {}\n",
			baseline: 10,
			wantBad:  true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, viols := checkGoSourceComments("sample.go", []byte(tc.src), tc.baseline)
			if tc.wantBad && len(viols) == 0 {
				t.Fatalf("expected violation for %s, got none", tc.name)
			}
			if !tc.wantBad && len(viols) > 0 {
				t.Fatalf("unexpected violations for %s: %v", tc.name, viols)
			}
		})
	}
}
