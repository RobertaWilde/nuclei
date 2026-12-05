package fingerprint

import (
	"errors"
	"strconv"
	"sync"
	"testing"
)

func testVariants() []Variant {
	return []Variant{
		{
			ID:         "v-http-1",
			Header:     HeaderProfile{Name: "h1"},
			Connection: ConnectionReuse,
			TLS:        TLSProfile{Name: TLSProfileNeutral},
			HTTPOnly:   true,
		},
		{
			ID:         "v-http-2",
			Header:     HeaderProfile{Name: "h2"},
			Connection: ConnectionClose,
			TLS:        TLSProfile{Name: TLSProfileNeutral},
			HTTPOnly:   true,
		},
		{
			ID:         "v-http-3",
			Header:     HeaderProfile{Name: "h3"},
			Connection: ConnectionReuse,
			TLS:        TLSProfile{Name: TLSProfileNeutral},
			HTTPOnly:   true,
		},
		{
			ID:         "v-https-1",
			Header:     HeaderProfile{Name: "h1"},
			Connection: ConnectionReuse,
			TLS:        TLSProfile{Name: TLSProfileChrome},
			HTTPSOnly:  true,
		},
	}
}

func TestSelectRotatesWithoutRepeating(t *testing.T) {
	selector, err := NewSelector(Config{Variants: testVariants(), Policy: PolicyRotate})
	if err != nil {
		t.Fatalf("NewSelector: %v", err)
	}

	seen := make(map[string]int)
	for i := 0; i < 3; i++ {
		selection, err := selector.Select("tpl", "example.com:80", SchemeHTTP)
		if err != nil {
			t.Fatalf("Select %d: %v", i, err)
		}
		seen[selection.Variant.ID]++
		if selection.Reused {
			t.Fatalf("selection %d marked reused before exhaustion", i)
		}
	}

	if len(seen) != 3 {
		t.Fatalf("expected 3 distinct variants before reuse, got %d: %v", len(seen), seen)
	}

	// The fourth selection exhausts the HTTP-compatible set and must reuse
	// the least-used variant rather than erroring under ExhaustedReuse.
	selection, err := selector.Select("tpl", "example.com:80", SchemeHTTP)
	if err != nil {
		t.Fatalf("exhausted Select: %v", err)
	}
	if !selection.Reused {
		t.Fatal("expected Reused flag after exhausting variants")
	}

	report := selector.Snapshot()
	if report.ExhaustionEvents != 1 {
		t.Fatalf("expected 1 exhaustion event, got %d", report.ExhaustionEvents)
	}
}

func TestSameVariantNotRepeatedWhileUnusedRemain(t *testing.T) {
	selector, _ := NewSelector(Config{Variants: testVariants(), Policy: PolicyRandom})

	// Across many distinct targets, the first three selections per target
	// must always be distinct (an unused compatible variant exists) and the
	// fourth must be a flagged reuse.
	for round := 0; round < 50; round++ {
		target := "target-" + strconv.Itoa(round)
		used := make(map[string]struct{})
		for i := 0; i < 3; i++ {
			selection, err := selector.Select("tpl", target, SchemeHTTP)
			if err != nil {
				t.Fatalf("Select: %v", err)
			}
			if _, exists := used[selection.Variant.ID]; exists {
				t.Fatalf("variant %s reused against %s before exhaustion", selection.Variant.ID, target)
			}
			if selection.Reused {
				t.Fatalf("selection against fresh target %s marked reused", target)
			}
			used[selection.Variant.ID] = struct{}{}
		}

		selection, err := selector.Select("tpl", target, SchemeHTTP)
		if err != nil || !selection.Reused {
			t.Fatalf("expected flagged reuse after exhaustion, got %+v err=%v", selection, err)
		}
	}
}

func TestBoundaryEmptyVariantSet(t *testing.T) {
	selector, err := NewSelector(Config{Variants: nil})
	if err != nil {
		t.Fatalf("empty set must be constructible: %v", err)
	}
	if _, err := selector.Select("tpl", "host", SchemeHTTP); !errors.Is(err, ErrEmptyVariant) {
		t.Fatalf("expected ErrEmptyVariant, got %v", err)
	}

	report := selector.Snapshot()
	if report.TotalSelections != 0 || report.DistinctVariantsAvailable != 0 {
		t.Fatalf("empty selector should report zero activity, got %+v", report)
	}
}

func TestBoundaryIncompatibleTarget(t *testing.T) {
	// HTTPS-only set against an HTTP target leaves no compatible variant.
	httpsOnly := []Variant{testVariants()[3]}
	selector, _ := NewSelector(Config{Variants: httpsOnly})

	if _, err := selector.Select("tpl", "host:80", SchemeHTTP); !errors.Is(err, ErrNoCompatibleVariant) {
		t.Fatalf("expected ErrNoCompatibleVariant, got %v", err)
	}

	// The same variant is fine over HTTPS.
	if _, err := selector.Select("tpl", "host:443", SchemeHTTPS); err != nil {
		t.Fatalf("HTTPS selection: %v", err)
	}

	report := selector.Snapshot()
	if report.IncompatibleSkips != 1 {
		t.Fatalf("expected 1 incompatible skip, got %d", report.IncompatibleSkips)
	}

	// Direct compatibility checks.
	v := testVariants()[0]
	if v.Compatible(SchemeHTTPS) {
		t.Fatal("HTTP-only variant must be incompatible with HTTPS")
	}
	if !v.Compatible(SchemeHTTP) {
		t.Fatal("HTTP-only variant must be compatible with HTTP")
	}
}

func TestBoundaryExhaustedReturnsErrorWhenConfigured(t *testing.T) {
	selector, _ := NewSelector(Config{
		Variants:    testVariants()[:1],
		OnExhausted: ExhaustedError,
	})

	first, err := selector.Select("tpl", "host", SchemeHTTP)
	if err != nil {
		t.Fatalf("first Select: %v", err)
	}
	if first.Variant.ID != "v-http-1" {
		t.Fatalf("unexpected variant %s", first.Variant.ID)
	}

	if _, err := selector.Select("tpl", "host", SchemeHTTP); !errors.Is(err, ErrVariantExhausted) {
		t.Fatalf("expected ErrVariantExhausted, got %v", err)
	}

	// The failed selection must not have mutated counters.
	rows := selector.TableRows()
	var total int64
	for _, row := range rows {
		total += row.Count
	}
	if total != 1 {
		t.Fatalf("exhausted error must not record a usage, total=%d", total)
	}
}

func TestReleaseRestoresUnusedSlot(t *testing.T) {
	selector, _ := NewSelector(Config{Variants: testVariants()[:2], OnExhausted: ExhaustedError})

	first, _ := selector.Select("tpl", "host", SchemeHTTP)
	second, _ := selector.Select("tpl", "host", SchemeHTTP)

	// Both variants are now used; a third call must fail as exhausted.
	if _, err := selector.Select("tpl", "host", SchemeHTTP); !errors.Is(err, ErrVariantExhausted) {
		t.Fatalf("expected exhaustion before release, got %v", err)
	}

	selector.Release("tpl", "host", second.Variant.ID)

	// After release the slot is free again, so selection succeeds and is not
	// a reuse.
	again, err := selector.Select("tpl", "host", SchemeHTTP)
	if err != nil {
		t.Fatalf("selection after release: %v", err)
	}
	if again.Reused || again.Variant.ID != second.Variant.ID {
		t.Fatalf("expected fresh reselection of released variant, got %+v", again)
	}

	_ = first
}

func TestTableRowsTrackTemplateVariantUsage(t *testing.T) {
	selector, _ := NewSelector(Config{Variants: testVariants()})

	_, _ = selector.Select("tpl-a", "host1", SchemeHTTP)
	_, _ = selector.Select("tpl-a", "host1", SchemeHTTP)
	_, _ = selector.Select("tpl-a", "host2", SchemeHTTP)
	_, _ = selector.Select("tpl-b", "host1", SchemeHTTP)

	rows := selector.TableRows()
	if len(rows) < 3 {
		t.Fatalf("expected multiple table rows, got %d", len(rows))
	}
	for _, row := range rows {
		if row.TemplateID == "" || row.VariantID == "" || row.Count <= 0 {
			t.Fatalf("malformed table row: %+v", row)
		}
	}

	usage := selector.TemplateUsage("tpl-a")
	var sum int64
	for _, count := range usage {
		sum += count
	}
	if sum != 3 {
		t.Fatalf("tpl-a should account for 3 requests, got %d", sum)
	}
}

func TestDiversityReportMetrics(t *testing.T) {
	selector, _ := NewSelector(Config{Variants: testVariants()})

	// Use the three HTTP variants evenly.
	for i := 0; i < 9; i++ {
		if _, err := selector.Select("tpl", "host", SchemeHTTP); err != nil {
			t.Fatalf("Select: %v", err)
		}
	}

	report := selector.Snapshot()
	if report.TotalSelections != 9 {
		t.Fatalf("expected 9 selections, got %d", report.TotalSelections)
	}
	if report.DistinctVariantsUsed != 3 {
		t.Fatalf("expected 3 used variants, got %d", report.DistinctVariantsUsed)
	}
	if report.Coverage <= 0 || report.Coverage > 1 {
		t.Fatalf("coverage out of range: %f", report.Coverage)
	}
	if report.Evenness < 0 || report.Evenness > 1 {
		t.Fatalf("evenness out of range: %f", report.Evenness)
	}
	// Even distribution over three variants should be near-perfect entropy.
	if report.Evenness < 0.99 {
		t.Fatalf("expected near-perfect evenness, got %f", report.Evenness)
	}
}

func TestResetClearsCounters(t *testing.T) {
	selector, _ := NewSelector(Config{Variants: testVariants()})
	_, _ = selector.Select("tpl", "host", SchemeHTTP)

	selector.Reset()
	report := selector.Snapshot()
	if report.TotalSelections != 0 || report.DistinctVariantsUsed != 0 {
		t.Fatalf("reset did not clear counters: %+v", report)
	}
	if selector.Len() != 4 {
		t.Fatalf("reset must preserve the variant set, got %d", selector.Len())
	}
}

func TestInvalidVariantRejected(t *testing.T) {
	bad := []Variant{{ID: "", Header: HeaderProfile{Name: "x"}}}
	if _, err := NewSelector(Config{Variants: bad}); !errors.Is(err, ErrInvalidVariant) {
		t.Fatalf("expected ErrInvalidVariant for empty id, got %v", err)
	}

	duplicate := []Variant{
		{ID: "dup", TLS: TLSProfile{Name: TLSProfileNeutral}},
		{ID: "dup", TLS: TLSProfile{Name: TLSProfileNeutral}},
	}
	if _, err := NewSelector(Config{Variants: duplicate}); !errors.Is(err, ErrInvalidVariant) {
		t.Fatalf("expected ErrInvalidVariant for duplicate id, got %v", err)
	}
}

func TestConcurrentSelectIsSafe(t *testing.T) {
	selector, _ := NewSelector(Config{Variants: testVariants()})

	var wg sync.WaitGroup
	for worker := 0; worker < 16; worker++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				_, _ = selector.Select("tpl", "host", SchemeHTTP)
			}
		}(worker)
	}
	wg.Wait()

	report := selector.Snapshot()
	if report.TotalSelections != 16*500 {
		t.Fatalf("expected %d selections, got %d", 16*500, report.TotalSelections)
	}
}

// BenchmarkSelect measures the hot path. The requirement is 100,000 variant
// selections in at most 300ms, i.e. 3 microseconds per selection.
func BenchmarkSelect(b *testing.B) {
	selector, _ := NewSelector(Config{Variants: DefaultVariants()})
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = selector.Select("bench-template", "bench.example.com:443", SchemeHTTPS)
	}
}

// BenchmarkSelectParallel measures contended selection, which is the
// realistic scan shape where many worker goroutines share one selector.
func BenchmarkSelectParallel(b *testing.B) {
	selector, _ := NewSelector(Config{Variants: DefaultVariants()})
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, _ = selector.Select("bench-template", "bench.example.com:443", SchemeHTTPS)
		}
	})
}
