// Command icloudsubscription reads an already-authorized iCloud+ Store session.
// It never sends a purchase, plan-change, renewal, or cancellation request.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Laky-64/appleservices/icloud"
)

type report struct {
	Account        string `json:"account"`
	CheckedAt      int64  `json:"checked_at"`
	Present        bool   `json:"present"`
	SubscriptionID string `json:"subscription_id,omitempty"`
	PlanName       string `json:"plan_name,omitempty"`
	StorageAmount  string `json:"storage_amount,omitempty"`
	PaidPrice      string `json:"paid_price,omitempty"`
	AutoRenew      bool   `json:"auto_renew"`
	RenewalAt      int64  `json:"renewal_at,omitempty"`
	ExpiresAt      int64  `json:"expires_at,omitempty"`
	Alert          string `json:"alert,omitempty"`
}

type state struct {
	LastAlertKey string `json:"last_alert_key,omitempty"`
}

func main() {
	var (
		account        = flag.String("account", "", "Apple Account email bound to the Store session")
		dsid           = flag.String("dsid", "", "Apple DSID bound to the Store session")
		session        = flag.String("session", "", "private Store session file created by icloudpurchase")
		statePath      = flag.String("state", "", "optional private alert deduplication JSON file")
		webhook        = flag.String("webhook", "", "optional HTTPS webhook for alert JSON")
		warningDays    = flag.String("warning-days", "14,7,3,1,0", "comma-separated alert thresholds in days")
		alertAutoRenew = flag.Bool("alert-auto-renew", false, "also alert before an automatic renewal date")
		timeout        = flag.Duration("timeout", 30*time.Second, "Store query timeout")
	)
	flag.Parse()
	if err := run(strings.TrimSpace(*account), strings.TrimSpace(*dsid), strings.TrimSpace(*session), strings.TrimSpace(*statePath), strings.TrimSpace(*webhook), *warningDays, *alertAutoRenew, *timeout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(account, dsid, sessionPath, statePath, webhook, warningDays string, alertAutoRenew bool, timeout time.Duration) error {
	if account == "" || dsid == "" || sessionPath == "" {
		return errors.New("-account, -dsid, and -session are required")
	}
	if timeout <= 0 || timeout > 2*time.Minute {
		return errors.New("-timeout must be between zero and two minutes")
	}
	thresholds, err := parseThresholds(warningDays)
	if err != nil {
		return err
	}
	if webhook != "" {
		if err := validateWebhook(webhook); err != nil {
			return err
		}
	}
	commerce, err := icloud.LoadPrivateSkillSession(sessionPath, account, dsid)
	if err != nil {
		return fmt.Errorf("load private Store session: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	subscription, err := commerce.ReadSkillSubscription(ctx)
	if err != nil {
		return fmt.Errorf("read iCloud+ subscription: %w", err)
	}
	out := report{Account: account, CheckedAt: time.Now().UTC().Unix()}
	if subscription != nil {
		out.Present = subscription.Present
		out.SubscriptionID = subscription.SubscriptionID
		out.PlanName = subscription.PlanName
		out.StorageAmount = subscription.StorageAmount
		out.PaidPrice = subscription.PaidPrice
		out.AutoRenew = subscription.AutoRenew
		out.RenewalAt = subscription.RenewalAt
		out.ExpiresAt = subscription.ExpiresAt
	}
	alertKey, alert := subscriptionAlert(&out, thresholds, alertAutoRenew, time.Now().UTC())
	out.Alert = alert
	if err := writeReport(out); err != nil {
		return err
	}
	if alert == "" || webhook == "" {
		return nil
	}
	previous, err := loadState(statePath)
	if err != nil {
		return err
	}
	if previous.LastAlertKey == alertKey {
		return nil
	}
	if err := postWebhook(ctx, webhook, out); err != nil {
		return err
	}
	return saveState(statePath, state{LastAlertKey: alertKey})
}

func parseThresholds(raw string) ([]int, error) {
	set := map[int]struct{}{}
	for _, part := range strings.Split(raw, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || n < 0 || n > 365 {
			return nil, errors.New("-warning-days must contain whole days from 0 through 365")
		}
		set[n] = struct{}{}
	}
	if len(set) == 0 {
		return nil, errors.New("-warning-days cannot be empty")
	}
	values := make([]int, 0, len(set))
	for n := range set {
		values = append(values, n)
	}
	slices.Sort(values)
	return values, nil
}

func subscriptionAlert(out *report, thresholds []int, alertAutoRenew bool, now time.Time) (string, string) {
	if !out.Present {
		return "", ""
	}
	deadline := out.ExpiresAt
	kind := "expires"
	if out.AutoRenew {
		if !alertAutoRenew {
			return "", ""
		}
		deadline = out.RenewalAt
		kind = "renews"
	}
	if deadline == 0 {
		return "", ""
	}
	days := int(time.Unix(deadline, 0).Sub(now).Hours() / 24)
	if days < 0 {
		return fmt.Sprintf("%s:%d:past", kind, deadline), "subscription date has passed"
	}
	for _, threshold := range thresholds {
		if days <= threshold {
			return fmt.Sprintf("%s:%d:%d", kind, deadline, threshold), fmt.Sprintf("subscription %s within %d day(s)", kind, threshold)
		}
	}
	return "", ""
}

func validateWebhook(raw string) error {
	req, err := http.NewRequest(http.MethodPost, raw, nil)
	if err != nil || req.URL.Scheme != "https" || req.URL.Host == "" || req.URL.User != nil {
		return errors.New("-webhook must be an HTTPS URL without embedded credentials")
	}
	return nil
}

func writeReport(value report) error {
	data, err := json.Marshal(value)
	if err != nil {
		return errors.New("encode subscription report")
	}
	_, err = fmt.Println(string(data))
	return err
}

func loadState(path string) (state, error) {
	if path == "" {
		return state{}, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return state{}, nil
	}
	if err != nil || len(data) > 16*1024 {
		return state{}, errors.New("read alert state")
	}
	var value state
	if json.Unmarshal(data, &value) != nil {
		return state{}, errors.New("decode alert state")
	}
	return value, nil
}

func saveState(path string, value state) error {
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return errors.New("create alert state directory")
	}
	data, err := json.Marshal(value)
	if err != nil {
		return errors.New("encode alert state")
	}
	return os.WriteFile(path, data, 0600)
}

func postWebhook(ctx context.Context, endpoint string, payload report) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return errors.New("encode alert webhook")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(data))
	if err != nil {
		return errors.New("create alert webhook request")
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("send alert webhook")
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("alert webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}
