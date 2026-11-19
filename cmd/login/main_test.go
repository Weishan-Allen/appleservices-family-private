package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/Laky-64/appleservices"
)

func TestHelpAndInputValidationDoNotAuthenticate(t *testing.T) {
	t.Setenv("APPLESERVICES_APPLEID", "")
	t.Setenv("APPLESERVICES_PASSWORD", "")
	var output bytes.Buffer
	if err := run([]string{"-help"}, strings.NewReader(""), &output, &output); err != flag.ErrHelp {
		t.Fatalf("help returned %v", err)
	}
	for _, args := range [][]string{nil, {"-twofactor", "unknown"}, {"-dir", ""}, {"unexpected"}} {
		if err := run(args, strings.NewReader(""), &output, &output); err == nil {
			t.Fatal("accepted invalid input")
		}
	}
}

func TestFileSessionRoundTripAndLogout(t *testing.T) {
	s := fileStore{dir: t.TempDir()}
	sess := &appleservices.Session{AppleID: "owner@example.test", DSID: "test-dsid", Cookies: []appleservices.Cookie{
		{URL: "https://gsa.apple.com/auth", Name: "test-cookie", Value: "test-value"},
	}}
	if err := s.SaveSession(sess); err != nil {
		t.Fatal(err)
	}
	loaded, err := s.LoadSession()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.AppleID != sess.AppleID || len(loaded.Cookies) != 1 {
		t.Fatal("lost account binding or cookies")
	}
	if err := s.SaveDevice(&appleservices.Device{Identifier: make([]byte, 16)}); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := run([]string{"-dir", s.dir, "-logout"}, strings.NewReader(""), &output, &output); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.sessionPath()); !os.IsNotExist(err) {
		t.Fatal("logout did not remove local session")
	}
	if _, err := os.Stat(s.devicePath()); err != nil {
		t.Fatal("logout removed device identity")
	}
	if strings.Contains(output.String(), "test-value") {
		t.Fatal("printed session credential")
	}
}

func TestHelpDoesNotExposeEnvironmentCredentials(t *testing.T) {
	t.Setenv("APPLESERVICES_APPLEID", "private@example.test")
	t.Setenv("APPLESERVICES_PASSWORD", "test-private-password")
	var output bytes.Buffer
	if err := run([]string{"-help"}, strings.NewReader(""), &output, &output); err != flag.ErrHelp {
		t.Fatal(err)
	}
	if strings.Contains(output.String(), "private@example.test") || strings.Contains(output.String(), "test-private-password") {
		t.Fatal("help exposed environment credentials")
	}
}

type fakeTwoFactorLogin struct {
	requests  []appleservices.TwoFactorMethod
	submitted appleservices.TwoFactorMethod
	code      string
}

func (l *fakeTwoFactorLogin) RequestCode(m appleservices.TwoFactorMethod) error {
	l.requests = append(l.requests, m)
	return nil
}
func (l *fakeTwoFactorLogin) SubmitCode(m appleservices.TwoFactorMethod, code string) error {
	l.submitted, l.code = m, code
	return nil
}

func TestVerificationResendAndMethodSwitchUseSameLogin(t *testing.T) {
	l := &fakeTwoFactorLogin{}
	var output bytes.Buffer
	if err := completeTwoFactor(l, appleservices.TrustedDevice, strings.NewReader("resend\nsms\n123456\n"), &output); err != nil {
		t.Fatal(err)
	}
	if len(l.requests) != 3 || l.requests[0] != appleservices.TrustedDevice || l.requests[1] != appleservices.TrustedDevice || l.requests[2] != appleservices.SMS {
		t.Fatal("resend changed method or SMS was not requested")
	}
	if l.submitted != appleservices.SMS || l.code != "123456" {
		t.Fatal("code was not submitted with the selected verification method")
	}
	if strings.Contains(output.String(), "123456") {
		t.Fatal("printed verification code")
	}
}

func TestFamilyCheckpointRequiresBoundSessionAndPrivateFile(t *testing.T) {
	store := fileStore{dir: t.TempDir()}
	accepted := appleservices.RestoredICloudSession{DSID: "icloud-dsid", ADSID: "gsa-adsid", MMEAuthToken: "private-token"}
	if err := store.SaveAcceptedICloud(accepted); err == nil {
		t.Fatal("accepted checkpoint without a bound session")
	}
	if err := store.SaveSession(&appleservices.Session{AppleID: "owner@example.test", DSID: "gsa-adsid"}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveAcceptedICloud(accepted); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(store.dir + "/icloud-accepted.json")
	if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0600) {
		t.Fatal("checkpoint not owner-only")
	}
	var checkpoint struct {
		Session struct {
			AppleID string
			DSID    string
			Tokens  map[string]string
		}
		ADSID string `json:"adsid"`
	}
	data, err := os.ReadFile(store.dir + "/icloud-accepted.json")
	if err != nil || json.Unmarshal(data, &checkpoint) != nil || checkpoint.Session.AppleID != "owner@example.test" || checkpoint.Session.DSID != accepted.DSID || checkpoint.ADSID != accepted.ADSID || checkpoint.Session.Tokens["mmeAuthToken"] != accepted.MMEAuthToken {
		t.Fatal("checkpoint format or binding mismatch")
	}
	if err := store.SaveSession(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(store.acceptedPath()); !os.IsNotExist(err) {
		t.Fatal("logout retained the private family checkpoint")
	}
}
