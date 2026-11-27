package main

import (
	"testing"
	"time"
)

func TestSubscriptionAlert(t *testing.T) {
	now := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	out := &report{Present: true, ExpiresAt: now.Add(72 * time.Hour).Unix()}
	key, alert := subscriptionAlert(out, []int{7, 3, 1}, false, now)
	if key == "" || alert == "" {
		t.Fatal("expected expiry alert")
	}
	out.AutoRenew = true
	out.RenewalAt = out.ExpiresAt
	if key, alert = subscriptionAlert(out, []int{7}, false, now); key != "" || alert != "" {
		t.Fatal("automatic renewals must not alert unless explicitly enabled")
	}
}

func TestParseThresholds(t *testing.T) {
	got, err := parseThresholds("7, 3,7,0")
	if err != nil || len(got) != 3 || got[0] != 0 || got[1] != 3 || got[2] != 7 {
		t.Fatalf("thresholds = %#v, err = %v", got, err)
	}
}
