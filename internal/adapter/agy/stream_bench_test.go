package agy

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"evertrace/internal/model"
	"evertrace/internal/security"
)

// readProcStatusKiB reads VmRSS or VmHWM from /proc/self/status in KiB.
func readProcStatusKiB(field string) (int64, bool) {
	f, err := os.Open("/proc/self/status")
	if err != nil {
		return 0, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	prefix := field + ":"
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, prefix) {
			fields := strings.Fields(line[len(prefix):])
			if len(fields) >= 1 {
				if v, err := strconv.ParseInt(fields[0], 10, 64); err == nil {
					return v, true
				}
			}
		}
	}
	return 0, false
}

// generateSynthetic70MBTranscript writes a realistic >=70 MB AGY transcript
// containing multi-MB media blobs (5 MB), multi-MB thinking blocks (2 MB),
// USER_INPUT wrapper tags, oversized PLANNER_RESPONSE records with [REDACTED],
// and step_index rewinds, streaming directly to disk without holding 70 MB in RAM.
func generateSynthetic70MBTranscript(tb testing.TB, path string) (int64, int) {
	tb.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		tb.Fatalf("create 70MB transcript: %v", err)
	}
	bw := bufio.NewWriterSize(f, 256*1024)

	const targetBytes = 70 * 1024 * 1024
	mediaChunk := strings.Repeat("QUFBQUFBQUFBQUFB", 4096)   // 64 KiB base64 chunk
	thinkingChunk := strings.Repeat("secret_thought_", 4096) // 60 KiB chunk
	contentChunk := strings.Repeat("visible_answer_text ", 64)

	var (
		written int64
		records int
		stepIdx int
	)
	writeStr := func(s string) {
		n, err := bw.WriteString(s)
		if err != nil {
			tb.Fatalf("write transcript: %v", err)
		}
		written += int64(n)
	}

	for written < targetBytes {
		// 1. USER_INPUT with 5 MB media blob (~80 chunks of 64 KiB) + literal tag inside <USER_REQUEST>.
		writeStr(fmt.Sprintf(
			`{"step_index":%d,"type":"USER_INPUT","created_at":"2026-12-08T09:00:00Z","content":"<ADDITIONAL_METADATA>meta</ADDITIONAL_METADATA><USER_REQUEST>Keep literal <ADDITIONAL_METADATA> step %d</USER_REQUEST>","media":[{"mime":"image/png","data":"`,
			stepIdx, stepIdx,
		))
		for range 80 {
			writeStr(mediaChunk)
		}
		writeStr(`"}]}` + "\n")
		records++
		stepIdx++

		// 2. PLANNER_RESPONSE with 2 MB thinking blob + 24 KiB content containing [REDACTED].
		writeStr(fmt.Sprintf(
			`{"step_index":%d,"type":"PLANNER_RESPONSE","created_at":"2026-12-08T09:00:01Z","thinking":"`,
			stepIdx,
		))
		for range 34 {
			writeStr(thinkingChunk)
		}
		writeStr(`","content":"BEGIN_PLANNER `)
		for range 19 {
			writeStr(contentChunk)
		}
		writeStr(`token=[REDACTED] END_PLANNER","tool_calls":[{"name":"edit_file","args":{"Path":"/work/repo/main.go"}}]}`)
		writeStr("\n")
		records++
		stepIdx++

		// 3. Thinking-only PLANNER_RESPONSE (Reasoning unsupported, non-surface).
		writeStr(fmt.Sprintf(
			`{"step_index":%d,"type":"PLANNER_RESPONSE","created_at":"2026-12-08T09:00:02Z","thinking":"`,
			stepIdx,
		))
		for range 16 {
			writeStr(thinkingChunk)
		}
		writeStr(`"}` + "\n")
		records++

		// 4. Append-only step_index rewind + normal GENERIC & CHECKPOINT records.
		if stepIdx > 2 {
			stepIdx--
		}
		writeStr(fmt.Sprintf(
			`{"step_index":%d,"type":"GENERIC","created_at":"2026-12-08T09:00:03Z","content":"tool output ok"}`+"\n",
			stepIdx,
		))
		writeStr(fmt.Sprintf(
			`{"step_index":%d,"type":"CHECKPOINT","created_at":"2026-12-08T09:00:04Z"}`+"\n",
			stepIdx,
		))
		records += 2
		stepIdx += 2
	}

	if err := bw.Flush(); err != nil {
		tb.Fatalf("flush 70MB transcript: %v", err)
	}
	if err := f.Close(); err != nil {
		tb.Fatalf("close 70MB transcript: %v", err)
	}
	return written, records
}

func TestOversized16MiBNewlineLessAppendSafe(t *testing.T) {
	base := t.TempDir()
	mkdir700(t, base)
	brain := filepath.Join(base, "brain")
	logs := filepath.Join(brain, testConvA, ".system_generated", "logs")
	mkdir700(t, logs)

	txPath := filepath.Join(logs, "transcript.jsonl")
	f, err := os.OpenFile(txPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("create tx: %v", err)
	}
	bw := bufio.NewWriterSize(f, 256*1024)
	line0 := `{"step_index":0,"type":"USER_INPUT","created_at":"2026-12-08T09:00:00Z","content":"first"}` + "\n"
	_, _ = bw.WriteString(line0)
	// Write >16 MiB (17 MiB) partial JSON line WITHOUT trailing '\n'!
	_, _ = bw.WriteString(`{"step_index":1,"type":"PLANNER_RESPONSE","media":"`)
	chunk := strings.Repeat("M", 64*1024)
	for range 272 { // 17 MiB
		_, _ = bw.WriteString(chunk)
	}
	if err := bw.Flush(); err != nil {
		t.Fatalf("flush: %v", err)
	}
	_ = f.Close()

	// 1. StreamTranscript handles >16 MiB newline-less tail in O(1) memory without OOM or error.
	var (
		normalCount     int
		incompleteCount int
		incompleteEnd   int64
	)
	err = StreamTranscriptFile(txPath, StreamOptions{BuildSurface: true}, func(rec StreamedRecord) error {
		if rec.IncompleteEOF {
			incompleteCount++
			incompleteEnd = rec.EndOffset
			return nil
		}
		normalCount++
		return nil
	})
	if err != nil {
		t.Fatalf("StreamTranscriptFile on >16 MiB newline-less append: %v", err)
	}
	if normalCount != 1 || incompleteCount != 1 || incompleteEnd <= 16*1024*1024 {
		t.Fatalf("unexpected counts normal=%d incomplete=%d end=%d", normalCount, incompleteCount, incompleteEnd)
	}

	// 2. ScanNewlineAfter scans past 16 MiB cleanly (AGY TailScanCap() == 0 = unlimited).
	root, err := security.OpenExternalSource(brain)
	if err != nil {
		t.Fatalf("OpenExternalSource: %v", err)
	}
	defer root.Close()
	rel := testConvA + "/.system_generated/logs/transcript.jsonl"
	id, err := root.ProbeRegularFile(context.Background(), rel)
	if err != nil || id == nil {
		t.Fatalf("ProbeRegularFile: %v", err)
	}
	_, found, scannedTo, err := ScanNewlineAfter(context.Background(), root, rel, *id, int64(len(line0)), 64*1024)
	if err != nil || found || scannedTo != id.Size {
		t.Fatalf("ScanNewlineAfter pending failed: found=%v scannedTo=%d size=%d err=%v", found, scannedTo, id.Size, err)
	}

	// Close the >16 MiB line with a newline and verify ScanNewlineAfter finds it past 16 MiB!
	af, err := os.OpenFile(txPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("reopen append: %v", err)
	}
	_, _ = af.WriteString(`","content":"done"}` + "\n")
	_ = af.Close()

	id2, err := root.ProbeRegularFile(context.Background(), rel)
	if err != nil || id2 == nil {
		t.Fatalf("ProbeRegularFile 2: %v", err)
	}
	nlEnd, found, _, err := ScanNewlineAfter(context.Background(), root, rel, *id2, scannedTo, 64*1024)
	if err != nil || !found || nlEnd != id2.Size {
		t.Fatalf("ScanNewlineAfter after newline failed: found=%v nlEnd=%d size=%d err=%v", found, nlEnd, id2.Size, err)
	}
}

func TestStream70MBTranscriptBoundedMemory(t *testing.T) {
	dir := t.TempDir()
	txPath := filepath.Join(dir, "transcript.jsonl")
	sizeBytes, wantRecords := generateSynthetic70MBTranscript(t, txPath)
	if sizeBytes < 70*1024*1024 {
		t.Fatalf("expected >=70 MB transcript, got %d bytes", sizeBytes)
	}

	runtime.GC()
	var beforeMem runtime.MemStats
	runtime.ReadMemStats(&beforeMem)
	rssBeforeKiB, hasRSS := readProcStatusKiB("VmRSS")

	var (
		gotRecords      int
		surfaceCount    int
		maxSurfaceBytes int
		peakHeapAlloc   uint64
		peakRSSDeltaKiB int64
	)

	err := StreamTranscriptFile(txPath, StreamOptions{
		MaxSurfaceBytes: model.MaxEvidenceSurfaceBytes,
		BuildSurface:    true,
	}, func(rec StreamedRecord) error {
		gotRecords++
		if rec.IncompleteEOF {
			t.Fatalf("unexpected incomplete EOF at record %d", gotRecords)
		}
		if rec.Classified.CorruptGap {
			t.Fatalf("unexpected corrupt gap at record %d", gotRecords)
		}
		if len(rec.Surface) > 0 {
			surfaceCount++
			if len(rec.Surface) > model.MaxEvidenceSurfaceBytes {
				t.Fatalf("surface exceeded 16 KiB: %d", len(rec.Surface))
			}
			if len(rec.Surface) > maxSurfaceBytes {
				maxSurfaceBytes = len(rec.Surface)
			}
			s := string(rec.Surface)
			if strings.Contains(s, "secret_thought_") || strings.Contains(s, "QUFBQUFB") {
				t.Fatalf("thinking/media leaked into surface at record %d", gotRecords)
			}
			if rec.Classified.SourceRole == model.SourceRoleUser && !strings.Contains(s, "Keep literal <ADDITIONAL_METADATA>") {
				t.Fatalf("USER_REQUEST literal tag lost in streamed surface at record %d: %s", gotRecords, s)
			}
		}
		if gotRecords%10 == 0 {
			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)
			if ms.HeapAlloc > peakHeapAlloc {
				peakHeapAlloc = ms.HeapAlloc
			}
			if hasRSS {
				if cur, ok := readProcStatusKiB("VmRSS"); ok && cur-rssBeforeKiB > peakRSSDeltaKiB {
					peakRSSDeltaKiB = cur - rssBeforeKiB
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("StreamTranscriptFile 70MB: %v", err)
	}
	if gotRecords != wantRecords {
		t.Fatalf("got %d records, want %d", gotRecords, wantRecords)
	}
	if surfaceCount == 0 {
		t.Fatal("expected non-zero surfaces")
	}

	// Verify heap stays far below 64 MiB (even under -race!).
	const maxAllowedHeapBytes = 32 * 1024 * 1024
	if peakHeapAlloc > maxAllowedHeapBytes {
		t.Fatalf("peak HeapAlloc = %.2f MiB exceeds 32 MiB budget", float64(peakHeapAlloc)/(1024*1024))
	}
	t.Logf("70MB stream: size=%.1f MiB records=%d surfaces=%d maxSurface=%dB peakHeap=%.2f MiB rssDelta=%.2f MiB",
		float64(sizeBytes)/(1024*1024), gotRecords, surfaceCount, maxSurfaceBytes,
		float64(peakHeapAlloc)/(1024*1024), float64(peakRSSDeltaKiB)/1024.0)
}

func BenchmarkStream70MBTranscript(b *testing.B) {
	dir := b.TempDir()
	txPath := filepath.Join(dir, "transcript.jsonl")
	sizeBytes, wantRecords := generateSynthetic70MBTranscript(b, txPath)
	b.SetBytes(sizeBytes)

	runtime.GC()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		count := 0
		err := StreamTranscriptFile(txPath, StreamOptions{
			MaxSurfaceBytes: model.MaxEvidenceSurfaceBytes,
			BuildSurface:    true,
		}, func(rec StreamedRecord) error {
			count++
			if len(rec.Surface) > model.MaxEvidenceSurfaceBytes {
				b.Fatalf("surface exceeded 16 KiB: %d", len(rec.Surface))
			}
			return nil
		})
		if err != nil {
			b.Fatalf("StreamTranscriptFile: %v", err)
		}
		if count != wantRecords {
			b.Fatalf("got %d records, want %d", count, wantRecords)
		}
	}
	b.StopTimer()

	if hwmKiB, ok := readProcStatusKiB("VmHWM"); ok {
		hwmMiB := float64(hwmKiB) / 1024.0
		b.ReportMetric(hwmMiB, "peak_rss_MiB")
		if hwmKiB >= 64*1024 {
			b.Fatalf("peak RSS (VmHWM) = %.2f MiB >= 64 MiB limit!", hwmMiB)
		}
	}
}
