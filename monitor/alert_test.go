package monitor

import (
	"testing"
	"time"
)

func TestEvaluateTargetAlertTierOnce(t *testing.T) {
	tiers := []int{30, 15, 7, 3, 1}
	now := time.Now().UTC()
	should, tier, _, _ := evaluateTargetAlert("healthy", 60, 0, nil, "tier_once", tiers, now)
	if should || tier != 0 {
		t.Fatalf("healthy should reset tier")
	}
	should, tier, _, _ = evaluateTargetAlert("info", 25, 0, nil, "tier_once", tiers, now)
	if !should || tier != 30 {
		t.Fatalf("expected first 30-day alert, got should=%v tier=%d", should, tier)
	}
	should, tier, _, _ = evaluateTargetAlert("info", 24, 30, nil, "tier_once", tiers, now)
	if should || tier != 30 {
		t.Fatalf("same tier must not repeat in tier_once, got should=%v tier=%d", should, tier)
	}
	should, _, _, _ = evaluateTargetAlert("warning", 6, 30, nil, "tier_once", tiers, now)
	if !should {
		t.Fatalf("crossing into smaller tier should alert")
	}
}

func TestParseAlertThresholds(t *testing.T) {
	got := parseAlertThresholds("7,30, 15,7,bad,0")
	want := []int{30, 15, 7}
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
}
