package icloud

import "testing"

func TestFindSkillTimestamp(t *testing.T) {
	value := map[string]any{
		"wrapper": map[string]any{
			"nextChargeDate":  "2030-01-02T03:04:05Z",
			"expiration_date": float64(1893542645000),
		},
	}
	if got, want := findSkillTimestamp(value, []string{"nextChargeDate"}), int64(1893553445); got != want {
		t.Fatalf("renewal timestamp = %d, want %d", got, want)
	}
	if got, want := findSkillTimestamp(value, []string{"expirationDate"}), int64(1893542645); got != want {
		t.Fatalf("expiry timestamp = %d, want %d", got, want)
	}
}

func TestParseSkillTimestampRejectsInvalidValues(t *testing.T) {
	for _, value := range []any{"", "not-a-date", float64(1.5), float64(1), "1970-01-01"} {
		if got := parseSkillTimestamp(value); got != 0 {
			t.Fatalf("parseSkillTimestamp(%v) = %d, want 0", value, got)
		}
	}
}
