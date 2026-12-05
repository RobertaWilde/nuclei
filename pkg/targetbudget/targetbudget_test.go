package targetbudget

import (
	"sync"
	"testing"
	"time"
)

func TestZeroBudgetAdmitsNothing(t *testing.T) {
	manager := New(Config{Budget: 0})
	if manager.Allow("https://example.com", 1) {
		t.Fatal("a target with a zero budget accepted a request")
	}

	state, admitted := manager.Reserve("https://example.com", 1)
	if admitted {
		t.Fatal("a target with a zero budget admitted its first template")
	}
	if state.Used != 0 {
		t.Fatalf("used = %d, want 0", state.Used)
	}
	if !state.Exhausted || !state.Terminated {
		t.Fatalf("state = %#v, want exhausted and terminated", state)
	}
	if state.Reason != ReasonBudgetExhausted {
		t.Fatalf("reason = %q, want %q", state.Reason, ReasonBudgetExhausted)
	}
	if len(manager.Decisions()) != 1 {
		t.Fatalf("decisions = %d, want 1", len(manager.Decisions()))
	}
}

func TestBudgetExactlyUsed(t *testing.T) {
	manager := New(Config{Budget: 5})
	state, admitted := manager.Reserve("target", 5)
	if !admitted {
		t.Fatal("a template equal to the remaining budget was rejected")
	}
	if state.Used != 5 {
		t.Fatalf("used = %d, want 5", state.Used)
	}
	if !state.Exhausted || !state.Terminated {
		t.Fatalf("state = %#v, want exhausted and terminated", state)
	}
	if state.Remaining() != 0 {
		t.Fatalf("remaining = %d, want 0", state.Remaining())
	}

	state, admitted = manager.Reserve("target", 1)
	if admitted {
		t.Fatal("an exhausted target admitted another request")
	}
	if state.Used != 5 {
		t.Fatalf("used after rejection = %d, want 5", state.Used)
	}
	if len(manager.Decisions()) != 1 {
		t.Fatalf("a repeated rejection recorded another decision: %d", len(manager.Decisions()))
	}
}

func TestNegativeBenefitTerminatesEarly(t *testing.T) {
	manager := New(Config{
		Budget:                10,
		BenefitPerResult:      2,
		RequestCost:           1,
		StopOnNegativeBenefit: true,
	})
	state, admitted := manager.Reserve("target", 3)
	if !admitted {
		t.Fatal("the initial reservation was rejected")
	}
	state = manager.Settle("target", 0)
	if state.Benefit != -3 {
		t.Fatalf("benefit = %d, want -3", state.Benefit)
	}
	if !state.Terminated {
		t.Fatal("a negative benefit did not terminate the target")
	}
	if state.Reason != ReasonNegativeBenefit {
		t.Fatalf("reason = %q, want %q", state.Reason, ReasonNegativeBenefit)
	}
	if state.Exhausted {
		t.Fatal("the target was marked exhausted although budget remained")
	}
	if manager.Allow("target", 1) {
		t.Fatal("a terminated target admitted more work")
	}
	if state := manager.State("target"); state.Exhausted {
		t.Fatal("a later rejection overwrote the negative-benefit reason with exhaustion")
	}
}

func TestPositiveBenefitKeepsTargetRunning(t *testing.T) {
	manager := New(Config{
		Budget:                10,
		BenefitPerResult:      2,
		RequestCost:           1,
		StopOnNegativeBenefit: true,
	})
	_, admitted := manager.Reserve("target", 1)
	if !admitted {
		t.Fatal("the initial reservation was rejected")
	}
	state := manager.Settle("target", 3)
	if state.Benefit != 5 {
		t.Fatalf("benefit = %d, want 5", state.Benefit)
	}
	if state.Terminated {
		t.Fatal("a positive benefit terminated the target")
	}
	if !manager.Allow("target", 1) {
		t.Fatal("a target with positive benefit rejected further work")
	}
}

func TestDuplicateTargetSharesBudget(t *testing.T) {
	manager := New(Config{Budget: 5})
	first, admitted := manager.Reserve("https://example.com", 3)
	if !admitted {
		t.Fatal("the first reservation was rejected")
	}
	second, admitted := manager.Reserve(" https://example.com ", 2)
	if !admitted {
		t.Fatal("a duplicate target did not share the remaining budget")
	}
	if first.Target != second.Target {
		t.Fatalf("target keys differ: %q and %q", first.Target, second.Target)
	}
	if second.Used != 5 || !second.Exhausted {
		t.Fatalf("duplicate target state = %#v, want used 5 and exhausted", second)
	}
	if len(manager.States()) != 1 {
		t.Fatalf("duplicate target created %d states, want 1", len(manager.States()))
	}
}

func TestConcurrentReservationsDoNotExceedBudget(t *testing.T) {
	manager := New(Config{Budget: 100})
	var (
		waitGroup sync.WaitGroup
		admitted  int
		lock      sync.Mutex
	)
	for range 200 {
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			if _, ok := manager.Reserve("target", 1); ok {
				lock.Lock()
				admitted++
				lock.Unlock()
			}
		}()
	}
	waitGroup.Wait()

	if admitted != 100 {
		t.Fatalf("admitted %d requests, want 100", admitted)
	}
	state := manager.State("target")
	if state.Used != 100 {
		t.Fatalf("used = %d, want 100", state.Used)
	}
}

func TestTenThousandAdmissionsStayWithinBudget(t *testing.T) {
	const decisions = 10_000
	manager := New(Config{Budget: decisions})
	start := time.Now()
	for range decisions {
		if !manager.Allow("target", 1) {
			t.Fatal("budget check rejected work within the budget")
		}
	}
	elapsed := time.Since(start)
	if elapsed > 100*time.Millisecond {
		t.Fatalf("%d budget checks took %s, want at most 100ms", decisions, elapsed)
	}
}

func BenchmarkAllow10K(b *testing.B) {
	manager := New(Config{Budget: 1 << 40})
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		manager.Allow("target", 1)
	}
}
