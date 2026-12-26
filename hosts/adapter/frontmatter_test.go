package adapter

import (
	"errors"
	"strings"
	"testing"
)

func TestParseSkillFrontmatterModesAndLimits(t *testing.T) {
	name, desc, err := ParseScalarSkillFrontmatter(
		[]byte(" --- \r\nname: scalar-skill\r\ndescription: \"quoted text\"\r\n---\r\nbody"),
		"fb",
	)
	if err != nil || name != "scalar-skill" || desc != "quoted text" {
		t.Fatalf("scalar valid: got (%q, %q, %v)", name, desc, err)
	}
	for _, badScalar := range [][]byte{
		[]byte("---\ndescription: 'single'\n---\n"),
		[]byte("---\ndescription: |\n  block\n---\n"),
		[]byte("---\nmetadata: x\ndescription: ok\n---\n"),
		[]byte("---\ndescription: ok\x00nul\n---\n"),
	} {
		if _, _, err := ParseScalarSkillFrontmatter(badScalar, "fb"); !errors.Is(err, ErrInventoryUnsupported) {
			t.Fatalf("scalar unsupported for %q: got %v", badScalar, err)
		}
	}

	extOpts := SkillFrontmatterOptions{
		AllowYAML12:          true,
		LenientAuxiliaryKeys: true,
		StrictDelimiters:     true,
		MaxBytes:             256,
		MaxLines:             8,
	}

	name, desc, err = ParseSkillFrontmatter(
		[]byte("---\naux:\n  nested: [1, 2\n  name: ignored\nname: 'my''skill'\ndescription: >-\n  first\n  second\n...\n"),
		"fb",
		extOpts,
	)
	if err != nil || name != "my'skill" || desc != "first second" {
		t.Fatalf("extended valid: got (%q, %q, %v)", name, desc, err)
	}

	oversizedBytes := []byte("---\ndescription: " + strings.Repeat("a", 300) + "\n---\n")
	if _, _, err := ParseSkillFrontmatter(oversizedBytes, "fb", extOpts); !errors.Is(err, ErrInventoryUnsupported) {
		t.Fatalf("oversized bytes: expected ErrInventoryUnsupported, got %v", err)
	}

	oversizedLines := []byte("---\n" + strings.Repeat("k: v\n", 10) + "description: ok\n---\n")
	if _, _, err := ParseSkillFrontmatter(oversizedLines, "fb", extOpts); !errors.Is(err, ErrInventoryUnsupported) {
		t.Fatalf("oversized lines: expected ErrInventoryUnsupported, got %v", err)
	}
}
