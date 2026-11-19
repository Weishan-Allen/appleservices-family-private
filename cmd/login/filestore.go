package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/Laky-64/appleservices"
)

type fileStore struct {
	dir string
}

func (s fileStore) devicePath() string   { return filepath.Join(s.dir, "device.json") }
func (s fileStore) sessionPath() string  { return filepath.Join(s.dir, "session.json") }
func (s fileStore) acceptedPath() string { return filepath.Join(s.dir, "icloud-accepted.json") }

func (s fileStore) LoadDevice() (*appleservices.Device, error) {
	data, err := os.ReadFile(s.devicePath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var dev appleservices.Device
	if err := json.Unmarshal(data, &dev); err != nil {
		return nil, err
	}
	return &dev, nil
}

func (s fileStore) SaveDevice(dev *appleservices.Device) error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(dev)
	if err != nil {
		return err
	}
	return os.WriteFile(s.devicePath(), data, 0o600)
}

func (s fileStore) LoadSession() (*appleservices.Session, error) {
	data, err := os.ReadFile(s.sessionPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var sess appleservices.Session
	if err := json.Unmarshal(data, &sess); err != nil {
		return nil, err
	}
	return &sess, nil
}

func (s fileStore) SaveSession(sess *appleservices.Session) error {
	if sess == nil {
		if err := os.Remove(s.sessionPath()); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := os.Remove(s.acceptedPath()); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(sess)
	if err != nil {
		return err
	}
	return os.WriteFile(s.sessionPath(), data, 0o600)
}

func (s fileStore) SaveAcceptedICloud(accepted appleservices.RestoredICloudSession) error {
	sess, err := s.LoadSession()
	if err != nil || sess == nil || sess.AppleID == "" || sess.DSID != accepted.ADSID || accepted.DSID == "" || accepted.MMEAuthToken == "" {
		return errors.New("bound iCloud family checkpoint unavailable")
	}
	checkpoint := struct {
		Session struct {
			AppleID string            `json:"AppleID"`
			DSID    string            `json:"DSID"`
			Tokens  map[string]string `json:"Tokens"`
		} `json:"session"`
		ADSID       string         `json:"adsid"`
		ServiceData map[string]any `json:"service-data"`
	}{ADSID: accepted.ADSID, ServiceData: accepted.ServiceData}
	checkpoint.Session.AppleID = sess.AppleID
	checkpoint.Session.DSID = accepted.DSID
	checkpoint.Session.Tokens = map[string]string{"mmeAuthToken": accepted.MMEAuthToken}
	data, err := json.Marshal(checkpoint)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(s.dir, ".icloud-accepted-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if err := file.Chmod(0600); err != nil {
		file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), s.acceptedPath())
}
