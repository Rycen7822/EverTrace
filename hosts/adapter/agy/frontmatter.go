package agy

import (
	"errors"
	"fmt"

	"evertrace/hosts/adapter"
)

var (
	ErrInventoryInvalid     = fmt.Errorf("%w: agy invalid skill frontmatter", adapter.ErrInventoryInvalid)
	ErrInventoryUnsupported = fmt.Errorf("%w: agy unsupported or malformed YAML frontmatter", adapter.ErrInventoryUnsupported)
)

var agyFrontmatterOptions = adapter.SkillFrontmatterOptions{
	AllowYAML12:          true,
	LenientAuxiliaryKeys: true,
	StrictDelimiters:     true,
	MaxBytes:             adapter.DefaultMaxFrontmatterBytes,
	MaxLines:             adapter.DefaultMaxFrontmatterLines,
}

func ParseSkillFrontmatter(raw []byte, fallbackName string) (name, description string, err error) {
	name, description, err = adapter.ParseSkillFrontmatter(raw, fallbackName, agyFrontmatterOptions)
	if err != nil {
		if errors.Is(err, adapter.ErrInventoryUnsupported) {
			return "", "", ErrInventoryUnsupported
		}
		return "", "", ErrInventoryInvalid
	}
	return name, description, nil
}
