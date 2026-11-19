package aps

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"encoding/xml"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"howett.net/plist"
)

func TestActivateClientPush(t *testing.T) {
	fairplayKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	device := ActivationDevice{SerialNumber: "TESTSERIAL", UniqueDeviceID: "test-device-id", DeviceClass: "Mac", ProductType: "MacBookPro", ProductVersion: "13.1", BuildVersion: "22C65", Device: "MacBookPro", UserAgent: "test-activation"}
	signer := ActivationSigner{CertificateChain: []byte("test-chain"), PrivateKey: fairplayKey}
	for _, tc := range []struct {
		name     string
		mismatch bool
		status   int
		wantErr  bool
	}{
		{"success", false, 200, false}, {"mismatched certificate", true, 200, true}, {"rejected", false, 403, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Query().Get("device") != device.Device || r.UserAgent() != device.UserAgent {
					t.Error("activation request identity mismatch")
				}
				if tc.status != 200 {
					w.WriteHeader(tc.status)
					return
				}
				if err := r.ParseForm(); err != nil {
					t.Error(err)
					return
				}
				var outer map[string]any
				if _, err := plist.Unmarshal([]byte(r.FormValue("activation-info")), &outer); err != nil {
					t.Error(err)
					return
				}
				info, ok := outer["ActivationInfoXML"].([]byte)
				if !ok {
					t.Error("activation info missing")
					return
				}
				if string(outer["fair-play-cert-chain"].([]byte)) != "test-chain" {
					t.Error("FairPlay chain changed")
				}
				digest := sha1.Sum(info)
				if err := rsa.VerifyPKCS1v15(&fairplayKey.PublicKey, crypto.SHA1, digest[:], outer["fair-play-signature"].([]byte)); err != nil {
					t.Error(err)
				}
				var fields map[string]any
				if _, err := plist.Unmarshal(info, &fields); err != nil {
					t.Error(err)
					return
				}
				if fields["SerialNumber"] != device.SerialNumber || fields["ActivationState"] != "Unactivated" {
					t.Error("device identity changed")
				}
				block, _ := pem.Decode(fields["DeviceCertRequest"].([]byte))
				if block == nil {
					t.Error("CSR missing")
					return
				}
				csr, err := x509.ParseCertificateRequest(block.Bytes)
				if err != nil {
					t.Error(err)
					return
				}
				publicKey := csr.PublicKey
				if tc.mismatch {
					publicKey = &fairplayKey.PublicKey
				}
				cert, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}, &x509.Certificate{SerialNumber: big.NewInt(1)}, publicKey, fairplayKey)
				if err != nil {
					t.Error(err)
					return
				}
				payload, err := plist.Marshal(map[string]any{"device-activation": map[string]any{"activation-record": map[string]any{"DeviceCertificate": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})}}}, plist.XMLFormat)
				if err != nil {
					t.Error(err)
					return
				}
				response, err := xml.Marshal(struct {
					XMLName  xml.Name `xml:"response"`
					Protocol string   `xml:"Protocol"`
				}{Protocol: string(payload)})
				if err != nil {
					t.Error(err)
					return
				}
				_, _ = w.Write(response)
			}))
			defer server.Close()
			state, err := activateClientPush(context.Background(), server.Client(), server.URL, device, signer)
			if (err != nil) != tc.wantErr {
				t.Fatalf("unexpected result: %v", err)
			}
			if !tc.wantErr {
				if len(state.Token) != 0 {
					t.Fatal("activation invented a push token")
				}
				if _, err := NewClient(state); err != nil {
					t.Fatalf("issued certificate/key rejected: %v", err)
				}
			}
		})
	}
}

func TestActivateClientPushRequiresIdentityAndSigner(t *testing.T) {
	if _, err := ActivateClientPush(context.Background(), ActivationDevice{}, ActivationSigner{}); err == nil {
		t.Fatal("accepted empty identity")
	}
}

func TestActivateClientPushDoesNotForwardSignerOnRedirect(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	forwarded := false
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { forwarded = true }))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer source.Close()
	device := ActivationDevice{SerialNumber: "TEST", UniqueDeviceID: "test", DeviceClass: "Mac", ProductType: "MacBookPro", ProductVersion: "13.1", BuildVersion: "22C65", Device: "MacBookPro", UserAgent: "test"}
	if _, err := activateClientPush(context.Background(), source.Client(), source.URL, device, ActivationSigner{CertificateChain: []byte("test"), PrivateKey: key}); err == nil {
		t.Fatal("accepted redirect as activation")
	}
	if forwarded {
		t.Fatal("sent FairPlay signer material to redirect destination")
	}
}
