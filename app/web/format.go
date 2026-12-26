package web

import (
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"evertrace/core/model"
)

var (
	reMDLink     = regexp.MustCompile(`\[([^\]]+)\]\(([^)\s]+)\)`)
	reInlineCode = regexp.MustCompile("`([^`\n]+?)`")
	reBold       = regexp.MustCompile(`\*\*([^\n*]+?)\*\*`)
	reLeadingRef = regexp.MustCompile(`^(?:proposal|sdig|proc|atom|obs|src):[0-9a-f-]{12,}\s*`)
	rePrevFence  = regexp.MustCompile("```[A-Za-z0-9_-]*")
)

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func SlicePrefix(s string, n int) string {
	if n <= 0 || s == "" {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	return string(runes[:n])
}

func ShortRef(s string) string {
	if prefix, rest, ok := strings.Cut(s, ":"); ok {
		restRunes := []rune(rest)
		if len(restRunes) > 14 {
			return prefix + ":" + string(restRunes[:8])
		}
	}
	runes := []rune(s)
	if len(runes) > 20 {
		return string(runes[:12]) + "…"
	}
	return s
}

func FormatLocalTimeUS(us int64, seconds bool) string {
	layout := "2006-01-02 15:04"
	if seconds {
		layout = "2006-01-02 15:04:05"
	}
	return time.UnixMicro(us).In(time.Local).Format(layout)
}

func FormatUUID7Time(ref string, seconds bool) string {
	if ref == "" {
		return ""
	}
	tail := ref
	if idx := strings.LastIndexByte(ref, ':'); idx >= 0 {
		tail = ref[idx+1:]
	}
	if _, err := model.ParseUUIDv7(tail); err != nil {
		return ""
	}
	msHex := tail[:8] + tail[9:13]
	ms, err := strconv.ParseInt(msHex, 16, 64)
	if err != nil {
		return ""
	}
	return FormatLocalTimeUS(ms*1000, seconds)
}

func HumanBytes(size int64) string {
	if size < 1024 {
		return fmt.Sprintf("%d B", size)
	}
	f := float64(size)
	for _, unit := range []string{"KB", "MB", "GB"} {
		f /= 1024.0
		if f < 1024.0 || unit == "GB" {
			return fmt.Sprintf("%.1f %s", f, unit)
		}
	}
	return fmt.Sprintf("%.1f GB", f)
}

func CleanSearchHit(text string) (badge string, cleaned string) {
	body := reLeadingRef.ReplaceAllString(strings.TrimSpace(text), "")
	const disclaimer = "Unaccepted method hypothesis; effectiveness unverified."
	if strings.HasPrefix(body, disclaimer) {
		badge = "待审核假设"
		body = strings.TrimSpace(body[len(disclaimer):])
	}
	return badge, body
}

func CleanPreviewText(s string) string {
	s = rePrevFence.ReplaceAllString(s, "")
	s = reMDLink.ReplaceAllString(s, "$1")
	s = reBold.ReplaceAllString(s, "$1")
	s = reInlineCode.ReplaceAllString(s, "$1")
	return strings.TrimSpace(s)
}

func TruncateUTF8(s string, maxBytes int) (string, bool) {
	if s == "" || len(s) <= maxBytes {
		return s, false
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	cut := strings.TrimRight(s[:end], " \t\r\n")
	if cut == "" {
		return "", true
	}
	return cut + "…", true
}

// UTF8Slice clamps [start:end] inward to valid UTF-8 rune boundaries
// and returns the slice with its adjusted (start, end) byte offsets.
func UTF8Slice(raw []byte, start, end int) ([]byte, int, int) {
	if start < 0 {
		start = 0
	}
	if end > len(raw) {
		end = len(raw)
	}
	if start > end {
		start = end
	}
	for start < end && raw[start]&0xC0 == 0x80 {
		start++
	}
	for end > start && end < len(raw) && raw[end]&0xC0 == 0x80 {
		end--
	}
	return raw[start:end], start, end
}

func pathBasename(p string) (string, bool) {
	base := path.Base(strings.TrimRight(p, "/"))
	if base == "" || base == "." || base == "/" || base == ".." {
		return "", false
	}
	return base, true
}
