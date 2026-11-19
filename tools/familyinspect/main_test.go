package main

import (
	"bytes"
	"context"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Laky-64/appleservices/anisette"
)

type fakeFamilyProvider struct {
	headers map[string]string
	state   anisette.State
}

func (p fakeFamilyProvider) Headers() (map[string]string, error) { return p.headers, nil }
func (p fakeFamilyProvider) State() anisette.State               { return p.state }

func TestFamilyAnisetteURLRequiresExplicitHTTPS(t *testing.T) {
	for _, raw := range []string{"", "http://example.test", "https://user@example.test", "https://example.test/path", "https://example.test/?secret=x"} {
		if _, err := familyAnisetteURL(raw); err == nil {
			t.Fatalf("accepted unsafe anisette URL %q", raw)
		}
	}
	if got, err := familyAnisetteURL("https://example.test/"); err != nil || got != "https://example.test" {
		t.Fatalf("unexpected anisette URL %q, %v", got, err)
	}
}

func TestFamilyRemoteStateBindsServerAccountAndDevice(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fi-anisette-remote.json")
	id := bytes.Repeat([]byte{1}, 16)
	state, err := loadFamilyRemoteState(path, "https://example.test", "account", id)
	if err != nil || !bytes.Equal(state.Identifier, id) {
		t.Fatalf("fresh bound state: %v", err)
	}
	auth := familyRemoteAuth{statePath: path, server: "https://example.test", accountHash: "account"}
	state.AdiPB = []byte("provisioned")
	if err := auth.saveState(state); err != nil {
		t.Fatal(err)
	}
	if _, err := loadFamilyRemoteState(path, "https://example.test", "account", id); err != nil {
		t.Fatalf("matching state rejected: %v", err)
	}
	for _, binding := range []struct {
		server, account string
		id              []byte
	}{
		{"https://other.test", "account", id},
		{"https://example.test", "other", id},
		{"https://example.test", "account", bytes.Repeat([]byte{2}, 16)},
	} {
		if _, err := loadFamilyRemoteState(path, binding.server, binding.account, binding.id); err == nil {
			t.Fatal("accepted state bound to another identity")
		}
	}
}

func TestFamilyRemoteHeadersFailClosedBeforeSavingState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fi-anisette-remote.json")
	state := anisette.State{Identifier: bytes.Repeat([]byte{1}, 16), AdiPB: []byte("provisioned")}
	headers := map[string]string{
		"X-Mme-Device-Id": "01010101-0101-0101-0101-010101010101",
		"X-Apple-I-MD-LU": state.MDLU(),
		"X-Apple-I-MD":    "machine-data", "X-Apple-I-MD-M": "machine-signature", "X-Apple-I-MD-RINFO": "17106176",
		"X-Mme-Client-Info": "<MacBookPro> <Mac OS X;13.1;22C65>", "User-Agent": "akd-test",
	}
	newAuth := func(h map[string]string) *familyRemoteAuth {
		return &familyRemoteAuth{
			provider: fakeFamilyProvider{headers: h, state: state}, statePath: path,
			server: "https://example.test", accountHash: "account",
			identifier: state.Identifier, serial: "serial",
		}
	}
	bad := maps.Clone(headers)
	bad["X-Mme-Device-Id"] = "02020202-0202-0202-0202-020202020202"
	if _, err := newAuth(bad).Headers(); err == nil {
		t.Fatal("accepted headers for another device")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("persisted state before validating headers")
	}
	bad = maps.Clone(headers)
	bad["X-Mme-Client-Info"] = "<Android> <Android;16>"
	if _, err := newAuth(bad).Headers(); err == nil {
		t.Fatal("accepted incompatible client-info platform")
	}
	got, err := newAuth(maps.Clone(headers)).Headers()
	if err != nil || got["X-Apple-I-SRL-NO"] != "serial" {
		t.Fatalf("bound headers rejected: %v", err)
	}
	if _, err := loadFamilyRemoteState(path, "https://example.test", "account", state.Identifier); err != nil {
		t.Fatalf("validated state was not saved: %v", err)
	}
	if _, err := newAuth(headers).Code(context.Background()); err == nil {
		t.Fatal("Linux read-only identity produced a verification code")
	}
}

func TestSafeFamilyUIFormsOmitsValuesAndResolvesAppleAction(t *testing.T) {
	origin, _ := url.Parse("https://setup.icloud.com/setup/mac/family/setupFamilyUI")
	forms := safeFamilyUIForms(origin, []byte(`<html><form method="post" action="/setup/familykit/macos/addFamilyMember"><input type="hidden" name="familyId" value="private"><input name="email" value="private@example.test"><button type="submit" name="continue" value="private">Continue</button></form></html>`))
	if len(forms) != 1 || forms[0].Method != "POST" || forms[0].Host != "setup.icloud.com" || forms[0].Path != "/setup/familykit/macos/addFamilyMember" {
		t.Fatalf("unexpected safe form summary: %#v", forms)
	}
	want := []string{"hidden:familyId", "input:email", "submit:continue"}
	if !reflect.DeepEqual(forms[0].Fields, want) {
		t.Fatalf("values leaked or fields changed: %#v", forms[0].Fields)
	}
}

func TestSafeFamilyUIScriptsAndIdentifiers(t *testing.T) {
	origin, _ := url.Parse("https://setup.icloud.com/setup/mac/family/setupFamilyUI")
	scripts := safeFamilyUIScripts(origin, []byte(`<base href="/resource/current/family/"><script src="javascript-packed.js"></script><script src="https://evil.example/family.js"></script>`))
	if len(scripts) != 1 || scripts[0].Hostname() != "setup.icloud.com" || scripts[0].EscapedPath() != "/resource/current/family/javascript-packed.js" {
		t.Fatalf("unexpected safe scripts: %#v", scripts)
	}
	want := []string{"addFamilyMember", "finishSettingUpFamily"}
	if got := safeFamilyActionIdentifiers([]byte(`function addFamilyMember(secret){return finishSettingUpFamily(secret)}`)); !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected safe identifiers: %#v", got)
	}
}

func TestSortedMapKeys(t *testing.T) {
	if got, want := sortedMapKeys(map[string]any{"z": 1, "a": 2}), []string{"a", "z"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected sorted keys: %#v", got)
	}
}

func TestNumericIDValueAcceptsAppleIntegerShapes(t *testing.T) {
	for _, value := range []any{"123", int(123), int64(123), uint64(123), float64(123)} {
		if got := numericIDValue(value); got != "123" {
			t.Fatalf("unexpected numeric ID %q for %T", got, value)
		}
	}
	for _, value := range []any{"", "12x", 0, -1, 1.5} {
		if got := numericIDValue(value); got != "" {
			t.Fatalf("invalid ID accepted: %q for %T", got, value)
		}
	}
}

func TestFamilyPushTokenIsNeverInvented(t *testing.T) {
	header := http.Header{}
	setFamilyPushToken(header, nil)
	setFamilyPushToken(header, []byte("short"))
	if header.Get("X-APNS-Push-Token") != "" {
		t.Fatal("missing APS identity produced a push token")
	}
	setFamilyPushToken(header, bytes.Repeat([]byte{0xab}, 32))
	if got := header.Get("X-APNS-Push-Token"); got != strings.Repeat("AB", 32) {
		t.Fatal("valid bound APS token was not forwarded")
	}
}

func TestFamilyDetailsErrorDiagnosticIsRedacted(t *testing.T) {
	for _, test := range []struct {
		name, contentType, body, want string
	}{
		{"json code", "application/json; charset=utf-8", `{"ec":401,"account":"private@example.test","token":"secret"}`, "format=json; code-field=ec; code=401"},
		{"plist code", "application/x-plist", `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>ErrorID</key><string>AUTH_REQUIRED</string></dict></plist>`, "format=plist; code-field=ErrorID; code=unavailable"},
		{"unsafe code", "application/json", `{"errorCode":"private@example.test","token":"secret"}`, "format=json; code-field=errorCode; code=unavailable"},
		{"opaque code", "application/json", `{"code":"ABCDEF1234567890","token":"secret"}`, "format=json; code-field=code; code=unavailable"},
		{"html", "text/html", `<html>private@example.test secret</html>`, "format=html; code-field=none; code=unavailable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: http.StatusUnauthorized, Header: http.Header{"Content-Type": {test.contentType}}, Body: io.NopCloser(strings.NewReader(test.body))}
			_, err := readFamilyDetails(resp)
			if err == nil || !strings.Contains(err.Error(), "HTTP 401; "+test.want) || strings.Contains(err.Error(), "private") || strings.Contains(err.Error(), "secret") {
				t.Fatalf("unsafe or missing diagnostic: %v", err)
			}
		})
	}
	resp := &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"members":[]}`))}
	if data, err := readFamilyDetails(resp); err != nil || string(data) != `{"members":[]}` {
		t.Fatalf("successful details changed: %v", err)
	}
}

func TestFamilyResponseErrorRecognizesHTTP200ErrorPayload(t *testing.T) {
	for _, payload := range []map[string]any{
		{"invalid-invite-code-title": "Invalid"},
		{"status-message": "invalid invitation"},
		{"success": false},
	} {
		if !familyResponseError(payload) {
			t.Fatalf("Apple error payload was accepted: %#v", payload)
		}
	}
	if familyResponseError(map[string]any{"success": true, "status-message": "success"}) {
		t.Fatal("success payload was rejected")
	}
}

func TestFindFamilyBoolMatchesOnlyRedactedSharingFlags(t *testing.T) {
	member := map[string]any{
		"member-apple-id":                "private@example.test",
		"shareMyPurchasesEnabledDefault": false,
		"nested": map[string]any{
			"location-sharing-enabled": true,
		},
	}
	purchase, purchaseKnown := findFamilyBool(member, func(key string) bool {
		return key == "sharemypurchasesenableddefault"
	})
	location, locationKnown := findFamilyBool(member, func(key string) bool {
		return key == "locationsharingenabled"
	})
	if !purchaseKnown || purchase || !locationKnown || !location {
		t.Fatalf("unexpected sharing flags purchase=%t/%t location=%t/%t", purchase, purchaseKnown, location, locationKnown)
	}
}

func TestFindFamilyIntegerAcceptsNestedStorageBytes(t *testing.T) {
	value := map[string]any{"storage": map[string]any{"storageInBytes": float64(53687091200)}}
	if got := findFamilyInteger(value, "storageInBytes"); got != 53687091200 {
		t.Fatalf("unexpected storage bytes %d", got)
	}
}

func TestSummarizeFamilyMembersAndAccountBinding(t *testing.T) {
	members := []any{
		map[string]any{"member-apple-id": "organizer@example.test", "member-is-organizer": true, "is-me": true, "member-dsid": "123"},
		map[string]any{"appleId": "member@example.test", "member-is-child-account": false, "member-dsid": float64(456)},
	}
	organizers, children, me, selfOrganizer, self := summarizeFamilyMembers(members)
	if organizers != 1 || children != 0 || me != 1 || !selfOrganizer || self == nil {
		t.Fatalf("unexpected family summary organizers=%d children=%d me=%d selfOrganizer=%t", organizers, children, me, selfOrganizer)
	}
	if got := familyMemberAppleID(members[1].(map[string]any)); got != "member@example.test" {
		t.Fatalf("unexpected member binding %q", got)
	}
}
