package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	appleservices "github.com/Laky-64/appleservices"
	"github.com/Laky-64/appleservices/anisette"
	"github.com/Laky-64/appleservices/nativeadi"
	"github.com/google/uuid"
)

type familyAuth interface {
	Headers() (map[string]string, error)
	Code(context.Context) (string, error)
	Close() error
}

type familyAnisetteProvider interface {
	Headers() (map[string]string, error)
	State() anisette.State
}

type familyRemoteState struct {
	Server      string         `json:"server"`
	AccountHash string         `json:"account_hash"`
	State       anisette.State `json:"state"`
}

type familyRemoteAuth struct {
	provider    familyAnisetteProvider
	statePath   string
	server      string
	accountHash string
	identifier  []byte
	serial      string
}

func newFamilyAuth(ctx context.Context, dir, profile string, device appleservices.Device, pushToken []byte, account, endpoint string) (familyAuth, error) {
	switch runtime.GOOS {
	case "windows":
		if endpoint != "" {
			return nil, errors.New("-anisette-url is only supported for Linux read-only inspection")
		}
		library, _ := filepath.Abs(".cache/openbubbles-store/rust_lib_bluebubbles.dll")
		native, err := nativeadi.NewClient(nativeadi.Config{
			LibraryPath: library, ProfileDir: profile, Python: "python",
			Identifier: device.Identifier, Serial: device.SerialNumber, PushToken: pushToken,
		})
		if err != nil {
			return nil, err
		}
		if err := native.Start(ctx); err != nil {
			_ = native.Close()
			return nil, err
		}
		return native, nil
	case "linux":
		server, err := familyAnisetteURL(endpoint)
		if err != nil {
			return nil, err
		}
		path := filepath.Join(dir, "fi-anisette-remote.json")
		state, err := loadFamilyRemoteState(path, server, accountBindingHash(account), device.Identifier)
		if err != nil {
			return nil, err
		}
		return &familyRemoteAuth{
			provider:  anisette.NewProviderFromState(state, []string{server}),
			statePath: path, server: server, accountHash: accountBindingHash(account),
			identifier: append([]byte(nil), device.Identifier...), serial: device.SerialNumber,
		}, nil
	default:
		return nil, errors.New("FamilyKit inspection requires Windows or Linux")
	}
}

func familyAnisetteURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("Linux read-only inspection requires an explicit HTTPS anisette-v3 server URL")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func loadFamilyRemoteState(path, server, accountHash string, identifier []byte) (anisette.State, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return anisette.State{Identifier: append([]byte(nil), identifier...)}, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > 64<<10 {
		return anisette.State{}, errors.New("private FI anisette state is not a regular bounded file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return anisette.State{}, err
	}
	var saved familyRemoteState
	if json.Unmarshal(data, &saved) != nil || saved.Server != server || saved.AccountHash != accountHash || !bytes.Equal(saved.State.Identifier, identifier) {
		return anisette.State{}, errors.New("private FI anisette state is not bound to this account, device and server")
	}
	return saved.State, nil
}

func (a *familyRemoteAuth) Headers() (map[string]string, error) {
	headers, err := a.provider.Headers()
	if err != nil {
		return nil, err
	}
	state := a.provider.State()
	deviceID, idErr := uuid.FromBytes(a.identifier)
	if idErr != nil || !state.Provisioned() || !bytes.Equal(state.Identifier, a.identifier) || !strings.EqualFold(headerValue(headers, "X-Mme-Device-Id"), deviceID.String()) ||
		headerValue(headers, "X-Apple-I-MD-LU") != state.MDLU() || headerValue(headers, "X-Apple-I-MD") == "" ||
		headerValue(headers, "X-Apple-I-MD-M") == "" || headerValue(headers, "X-Apple-I-MD-RINFO") == "" ||
		headerValue(headers, "User-Agent") == "" || !macClientInfo(headerValue(headers, "X-Mme-Client-Info")) {
		return nil, errors.New("remote anisette headers do not match the bound Mac device identity")
	}
	if err := a.saveState(state); err != nil {
		return nil, err
	}
	headers["X-Apple-I-SRL-NO"] = a.serial
	return headers, nil
}

func macClientInfo(info string) bool {
	value := strings.ToLower(info)
	return strings.Contains(value, "mac os x;") || strings.Contains(value, "macos;")
}

func (a *familyRemoteAuth) saveState(state anisette.State) error {
	data, err := json.Marshal(familyRemoteState{Server: a.server, AccountHash: a.accountHash, State: state})
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(a.statePath), ".fi-anisette-*.tmp")
	if err != nil {
		return fmt.Errorf("private FI anisette state cannot be created: %w", err)
	}
	defer os.Remove(file.Name())
	if err := file.Chmod(0o600); err != nil {
		file.Close()
		return err
	}
	_, writeErr := file.Write(data)
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		return errors.New("private FI anisette state cannot be written")
	}
	return os.Rename(file.Name(), a.statePath)
}

func (*familyRemoteAuth) Code(context.Context) (string, error) {
	return "", errors.New("Linux FI read-only identity cannot receive a verification code")
}

func (*familyRemoteAuth) Close() error { return nil }
