package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Laky-64/appleservices"
)

func TestLoadAcceptedICloudRequiresSameSavedAccount(t *testing.T) {
	dir := t.TempDir()
	store := fileStore{dir: dir}
	saved := &appleservices.Session{AppleID: "owner@example.test", DSID: "gsa-account", Tokens: map[string]string{"com.apple.gs.idms.pet": "pet"}}
	if err := store.SaveSession(saved); err != nil {
		t.Fatal(err)
	}
	checkpoint := map[string]any{
		"session":      appleservices.Session{AppleID: saved.AppleID, DSID: "icloud-account", Tokens: map[string]string{"mmeAuthToken": "mme", "cloudKitToken": "cloudkit"}},
		"adsid":        saved.DSID,
		"service-data": map[string]any{"quota": true},
	}
	data, _ := json.Marshal(checkpoint)
	if err := os.WriteFile(filepath.Join(dir, "icloud-accepted.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	accepted, err := store.LoadAcceptedICloud()
	if err != nil {
		t.Fatal(err)
	}
	if accepted.DSID != "icloud-account" || accepted.ADSID != saved.DSID || accepted.MMEAuthToken == "" || accepted.ServiceData == nil {
		t.Fatalf("unexpected restored checkpoint: %#v", accepted)
	}
	checkpoint["adsid"] = "other-account"
	data, _ = json.Marshal(checkpoint)
	if err := os.WriteFile(filepath.Join(dir, "icloud-accepted.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.LoadAcceptedICloud(); err == nil {
		t.Fatal("cross-account accepted checkpoint was restored")
	}
}

func TestSaveDevicePreservesIdentityWhenBindingSerial(t *testing.T) {
	store := fileStore{dir: t.TempDir()}
	device := &appleservices.Device{Identifier: make([]byte, 16), ProvisioningBlob: []byte("existing-provisioning")}
	if err := store.SaveDevice(device); err != nil {
		t.Fatal(err)
	}
	device.SerialNumber = "AS1234567890"
	if err := store.SaveDevice(device); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.LoadDevice()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.SerialNumber != device.SerialNumber || string(loaded.ProvisioningBlob) != string(device.ProvisioningBlob) || string(loaded.Identifier) != string(device.Identifier) {
		t.Fatal("binding the serial changed the device identity")
	}
}
