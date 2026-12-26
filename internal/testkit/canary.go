//go:build linux

package testkit

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// CanaryLeak describes one detected secret canary occurrence.
type CanaryLeak struct {
	Source string
	Kind   string // "buffer", "file_name", or "file_content"
	Canary string
	Offset int64
}

func (l CanaryLeak) String() string {
	return fmt.Sprintf("canary leak (%s) in %s at offset %d (len=%d)", l.Kind, l.Source, l.Offset, len(l.Canary))
}

// CanaryScanner recursively scans directories (both filenames and streaming
// raw file contents) as well as in-memory outputs/logs/HTTP bodies to assert
// zero secret canary leaks.
type CanaryScanner struct {
	canaries [][]byte
	maxLen   int
}

// NewCanaryScanner creates a scanner tracking one or more non-empty secret canaries.
func NewCanaryScanner(canaries ...string) *CanaryScanner {
	s := &CanaryScanner{}
	for _, c := range canaries {
		if c == "" {
			continue
		}
		b := []byte(c)
		s.canaries = append(s.canaries, b)
		if len(b) > s.maxLen {
			s.maxLen = len(b)
		}
	}
	return s
}

// ScanBytes checks raw data for any registered canary and returns all first matches per canary.
func (s *CanaryScanner) ScanBytes(label string, data []byte) []CanaryLeak {
	if s == nil || len(s.canaries) == 0 || len(data) == 0 {
		return nil
	}
	var leaks []CanaryLeak
	for _, canary := range s.canaries {
		if idx := bytes.Index(data, canary); idx >= 0 {
			leaks = append(leaks, CanaryLeak{
				Source: label,
				Kind:   "buffer",
				Canary: string(canary),
				Offset: int64(idx),
			})
		}
	}
	return leaks
}

// ScanString checks a string output, log, error, or panic trace for any canary.
func (s *CanaryScanner) ScanString(label, text string) []CanaryLeak {
	return s.ScanBytes(label, []byte(text))
}

// ScanDir recursively walks root checking both entry paths/filenames and raw
// file bytes (using chunked reads with overlap so canaries spanning chunk
// boundaries or inside binary/SQLite files are always detected).
//
// Any path in excludePaths (exact file or directory prefix) is skipped, allowing
// callers to exclude input fixture files that legitimately seeded the canary.
func (s *CanaryScanner) ScanDir(root string, excludePaths ...string) ([]CanaryLeak, error) {
	if s == nil || len(s.canaries) == 0 {
		return nil, nil
	}
	cleanRoot := filepath.Clean(root)
	cleanExcludes := make([]string, 0, len(excludePaths))
	for _, ex := range excludePaths {
		if ex == "" {
			continue
		}
		cleanExcludes = append(cleanExcludes, filepath.Clean(ex))
	}

	var leaks []CanaryLeak
	err := filepath.WalkDir(cleanRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if errors.Is(walkErr, os.ErrNotExist) {
				return nil
			}
			return walkErr
		}
		if pathExcluded(path, cleanExcludes) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		// 1. Scan relative path / filename itself (catches T-23 untracked filename leaks).
		if rel, err := filepath.Rel(cleanRoot, path); err == nil && rel != "." {
			relBytes := []byte(rel)
			for _, canary := range s.canaries {
				if idx := bytes.Index(relBytes, canary); idx >= 0 {
					leaks = append(leaks, CanaryLeak{
						Source: path,
						Kind:   "file_name",
						Canary: string(canary),
						Offset: int64(idx),
					})
				}
			}
		}

		// 2. Skip directories, sockets, FIFOs, and symlinks when scanning contents.
		if !d.Type().IsRegular() {
			return nil
		}
		fileLeaks, err := s.scanRegularFile(path)
		if err != nil {
			return err
		}
		leaks = append(leaks, fileLeaks...)
		return nil
	})
	return leaks, err
}

func pathExcluded(path string, excludes []string) bool {
	for _, ex := range excludes {
		if path == ex || strings.HasPrefix(path, ex+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func (s *CanaryScanner) scanRegularFile(path string) ([]CanaryLeak, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	const chunkSize = 64 * 1024
	overlap := s.maxLen - 1
	if overlap < 0 {
		overlap = 0
	}
	buf := make([]byte, overlap+chunkSize)
	found := make([]bool, len(s.canaries))
	var (
		leaks      []CanaryLeak
		carryLen   int
		baseOffset int64
	)

	for {
		n, rErr := f.Read(buf[carryLen:])
		if n > 0 {
			window := buf[:carryLen+n]
			for i, canary := range s.canaries {
				if found[i] {
					continue
				}
				if idx := bytes.Index(window, canary); idx >= 0 {
					found[i] = true
					leaks = append(leaks, CanaryLeak{
						Source: path,
						Kind:   "file_content",
						Canary: string(canary),
						Offset: baseOffset + int64(idx),
					})
				}
			}
			// Advance sliding overlap window.
			if overlap > 0 {
				keep := overlap
				if len(window) < keep {
					keep = len(window)
				}
				dropped := len(window) - keep
				copy(buf[:keep], window[dropped:])
				carryLen = keep
				baseOffset += int64(dropped)
			} else {
				carryLen = 0
				baseOffset += int64(len(window))
			}
		}
		if errors.Is(rErr, io.EOF) {
			break
		}
		if rErr != nil {
			return leaks, rErr
		}
	}
	return leaks, nil
}

// AssertNoLeaksInBytes fails t if any canary appears in data.
func (s *CanaryScanner) AssertNoLeaksInBytes(t testing.TB, label string, data []byte) {
	t.Helper()
	if leaks := s.ScanBytes(label, data); len(leaks) > 0 {
		t.Fatalf("testkit.CanaryScanner: detected %d leak(s): %v", len(leaks), formatLeaks(leaks))
	}
}

// AssertNoLeaksInStrings fails t if any canary appears in any labeled output/log.
func (s *CanaryScanner) AssertNoLeaksInStrings(t testing.TB, named map[string]string) {
	t.Helper()
	var all []CanaryLeak
	for label, text := range named {
		all = append(all, s.ScanString(label, text)...)
	}
	if len(all) > 0 {
		t.Fatalf("testkit.CanaryScanner: detected %d leak(s): %v", len(all), formatLeaks(all))
	}
}

// AssertNoLeaksInDir recursively scans root and fails t if any canary leaks on disk.
func (s *CanaryScanner) AssertNoLeaksInDir(t testing.TB, root string, excludePaths ...string) {
	t.Helper()
	leaks, err := s.ScanDir(root, excludePaths...)
	if err != nil {
		t.Fatalf("testkit.CanaryScanner.ScanDir(%s): %v", root, err)
	}
	if len(leaks) > 0 {
		t.Fatalf("testkit.CanaryScanner: detected %d leak(s) under %s: %v", len(leaks), root, formatLeaks(leaks))
	}
}

func formatLeaks(leaks []CanaryLeak) string {
	parts := make([]string, len(leaks))
	for i, l := range leaks {
		parts[i] = l.String()
	}
	return strings.Join(parts, "; ")
}
