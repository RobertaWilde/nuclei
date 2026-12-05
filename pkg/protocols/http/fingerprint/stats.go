package fingerprint

import (
	"math"
	"sort"
)

// VariantUsage is one entry of the per-variant usage report.
type VariantUsage struct {
	VariantID string
	Count     int64
	// Share is the fraction of all selections this variant accounts for,
	// in the range [0,1].
	Share float64
}

// Report is a point-in-time snapshot of fingerprint diversification.
type Report struct {
	// TotalSelections is the number of Select calls that recorded a usage.
	TotalSelections int64
	// ReusedSelections is the number of selections made after every
	// compatible variant had already been used against the target.
	ReusedSelections int64
	// ExhaustionEvents counts how often a template+target pair ran out of
	// unused variants.
	ExhaustionEvents int64
	// IncompatibleSkips counts requests for which no variant matched the
	// target scheme.
	IncompatibleSkips int64
	// DistinctVariantsUsed is the number of variants selected at least once.
	DistinctVariantsUsed int
	// DistinctVariantsAvailable is the size of the registered set.
	DistinctVariantsAvailable int
	// Coverage is DistinctVariantsUsed / DistinctVariantsAvailable, in
	// [0,1]. It answers "how much of the variant space was exercised".
	Coverage float64
	// Evenness is the normalized Shannon entropy of the global variant
	// distribution, in [0,1]. 1 means every used variant was selected an
	// equal number of times; a single dominant fingerprint drives it toward
	// 0.
	Evenness float64
	// ReuseRate is ReusedSelections / TotalSelections, in [0,1].
	ReuseRate float64
	// Usage holds the per-variant counts ordered by descending count.
	Usage []VariantUsage
	// Rows is the full "template -> variant -> use count" snapshot.
	Rows []TableRow
}

// Snapshot builds the diversity report without mutating selector state.
func (s *Selector) Snapshot() Report {
	s.mu.Lock()
	defer s.mu.Unlock()

	report := Report{
		TotalSelections:           s.totalSelections,
		ReusedSelections:          s.reusedSelections,
		ExhaustionEvents:          s.exhaustionEvents,
		IncompatibleSkips:         s.incompatibleSkips,
		DistinctVariantsAvailable: len(s.variants),
		DistinctVariantsUsed:      len(s.globalCounts),
	}

	if report.DistinctVariantsAvailable > 0 {
		report.Coverage = float64(report.DistinctVariantsUsed) / float64(report.DistinctVariantsAvailable)
	}
	if report.TotalSelections > 0 {
		report.ReuseRate = float64(report.ReusedSelections) / float64(report.TotalSelections)
	}

	report.Usage = make([]VariantUsage, 0, len(s.globalCounts))
	for variantID, count := range s.globalCounts {
		usage := VariantUsage{VariantID: variantID, Count: count}
		if report.TotalSelections > 0 {
			usage.Share = float64(count) / float64(report.TotalSelections)
		}
		report.Usage = append(report.Usage, usage)
	}
	sort.Slice(report.Usage, func(i, j int) bool {
		if report.Usage[i].Count != report.Usage[j].Count {
			return report.Usage[i].Count > report.Usage[j].Count
		}
		return report.Usage[i].VariantID < report.Usage[j].VariantID
	})

	report.Evenness = shannonEvenness(s.globalCounts, report.TotalSelections)

	report.Rows = make([]TableRow, 0)
	for templateID, targets := range s.table {
		for target, variants := range targets {
			for variantID, count := range variants {
				report.Rows = append(report.Rows, TableRow{
					TemplateID: templateID,
					Target:     target,
					VariantID:  variantID,
					Count:      count,
				})
			}
		}
	}
	sort.Slice(report.Rows, func(i, j int) bool {
		if report.Rows[i].TemplateID != report.Rows[j].TemplateID {
			return report.Rows[i].TemplateID < report.Rows[j].TemplateID
		}
		if report.Rows[i].Target != report.Rows[j].Target {
			return report.Rows[i].Target < report.Rows[j].Target
		}
		return report.Rows[i].VariantID < report.Rows[j].VariantID
	})

	return report
}

// shannonEvenness returns the normalized Shannon entropy (Pielou's J) of the
// variant count distribution. An empty or single-sample distribution has
// evenness 0 by convention here.
func shannonEvenness(counts map[string]int64, total int64) float64 {
	if total <= 0 || len(counts) <= 1 {
		return 0
	}
	var entropy float64
	for _, count := range counts {
		if count <= 0 {
			continue
		}
		p := float64(count) / float64(total)
		entropy -= p * math.Log2(p)
	}
	maxEntropy := math.Log2(float64(len(counts)))
	if maxEntropy == 0 {
		return 0
	}
	return entropy / maxEntropy
}
