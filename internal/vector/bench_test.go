package vector

import (
	"context"
	"fmt"
	"math/rand/v2"
	"testing"
)

func buildBenchArena(b *testing.B, numDocs, dim int, scopedFraction float64) (*arena, []int8, float32) {
	b.Helper()
	rng := rand.New(rand.NewPCG(20260401, uint64(dim)))
	a := newArena(fmt.Sprintf("bench-%d", dim), dim, numDocs, 0, 0)

	rawRow := make([]byte, dim)
	for i := range numDocs {
		for d := range dim {
			rawRow[d] = byte(int8(rng.IntN(255) - 127))
		}
		repo := "repo:other"
		// Interleave 15% scoped documents realistically across UUIDv7/insertion order.
		if i%100 < int(scopedFraction*100) {
			repo = "repo:target"
		}
		a.appendRaw(fmt.Sprintf("doc:%06d", i), "atom_revision", repo, "", "", 0.004, rawRow)
	}

	q := make([]int8, dim)
	for d := range dim {
		q[d] = int8(rng.IntN(255) - 127)
	}
	return a, q, 0.004
}

// BenchmarkVectorSQ8 measures 100k x 1024d and 100k x 1536d contiguous noscan
// SQ8 arena search latency for both unfiltered and 15%-scoped pre-filtered scans.
func BenchmarkVectorSQ8(b *testing.B) {
	cases := []struct {
		name       string
		numDocs    int
		dim        int
		filter     ScopeFilter
		maxWorkers int
	}{
		{"100k_1024d_unfiltered", 100_000, 1024, ScopeFilter{}, defaultMaxWorkers},
		{"100k_1024d_scoped15pct", 100_000, 1024, ScopeFilter{RepoID: "repo:target"}, defaultMaxWorkers},
		{"100k_1536d_unfiltered", 100_000, 1536, ScopeFilter{}, defaultMaxWorkers},
		{"100k_1536d_scoped15pct", 100_000, 1536, ScopeFilter{RepoID: "repo:target"}, defaultMaxWorkers},
		{"100k_1536d_unfiltered_1w", 100_000, 1536, ScopeFilter{}, 1},
	}

	ctx := context.Background()
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			a, q, qScale := buildBenchArena(b, tc.numDocs, tc.dim, 0.15)
			arenaMiB := float64(a.arenaBytes()) / (1024 * 1024)
			b.ResetTimer()
			var sink []Hit
			for range b.N {
				hits, err := a.search(ctx, q, qScale, tc.filter, 10, tc.maxWorkers)
				if err != nil {
					b.Fatal(err)
				}
				sink = hits
			}
			b.StopTimer()
			b.ReportMetric(arenaMiB, "arena_MiB")
			if len(sink) != 10 {
				b.Fatalf("expected 10 hits, got %d", len(sink))
			}
		})
	}
}
