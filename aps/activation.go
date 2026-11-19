package aps

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"howett.net/plist"
)

const activationURL = "https://albert.apple.com/deviceservices/deviceActivation"

// ActivationDevice is the device identity to be used for subsequent account login.
type ActivationDevice struct {
	SerialNumber, UniqueDeviceID, DeviceClass, ProductType string
	ProductVersion, BuildVersion, Device, UserAgent        string
}

// ActivationSigner must be supplied by the operator; this package embeds no
// FairPlay credentials. An APNs provider certificate cannot be used here.
type ActivationSigner struct {
	CertificateChain []byte
	PrivateKey       *rsa.PrivateKey
}

// ActivateClientPush requests a client APS certificate, not an account session
// or push token. The returned key must be kept private and bound to this device.
func ActivateClientPush(ctx context.Context, device ActivationDevice, signer ActivationSigner) (State, error) {
	return activateClientPush(ctx, http.DefaultClient, activationURL, device, signer)
}

func activateClientPush(ctx context.Context, client *http.Client, endpoint string, device ActivationDevice, signer ActivationSigner) (State, error) {
	if device.SerialNumber == "" || device.UniqueDeviceID == "" || device.DeviceClass == "" || device.ProductType == "" || device.ProductVersion == "" || device.BuildVersion == "" || device.Device == "" || device.UserAgent == "" || strings.ContainsAny(device.Device, "&?#/") {
		return State{}, errors.New("aps: complete activation device identity is required")
	}
	if len(signer.CertificateChain) == 0 || signer.PrivateKey == nil {
		return State{}, errors.New("aps: operator-supplied FairPlay signer is required")
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return State{}, errors.New("aps: could not generate client push key")
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "Client Push Certificate"}, SignatureAlgorithm: x509.SHA256WithRSA}, key)
	if err != nil {
		return State{}, errors.New("aps: could not create client push request")
	}
	info, err := plist.Marshal(map[string]any{
		"ActivationRandomness": uuid.NewString(), "ActivationState": "Unactivated", "BuildVersion": device.BuildVersion,
		"DeviceCertRequest": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}),
		"DeviceClass":       device.DeviceClass, "ProductType": device.ProductType,
		"ProductVersion": device.ProductVersion, "SerialNumber": device.SerialNumber, "UniqueDeviceID": device.UniqueDeviceID,
	}, plist.XMLFormat)
	if err != nil {
		return State{}, errors.New("aps: could not encode activation identity")
	}
	digest := sha1.Sum(info)
	signature, err := rsa.SignPKCS1v15(rand.Reader, signer.PrivateKey, crypto.SHA1, digest[:])
	if err != nil {
		return State{}, errors.New("aps: could not sign activation identity")
	}
	requestData, err := plist.Marshal(map[string]any{
		"activation-info-complete": true, "ActivationInfoXML": info,
		"fair-play-cert-chain": signer.CertificateChain, "fair-play-signature": signature,
	}, plist.XMLFormat)
	if err != nil {
		return State{}, errors.New("aps: could not encode activation request")
	}
	form := url.Values{"activation-info": {string(requestData)}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"?device="+url.QueryEscape(device.Device), strings.NewReader(form.Encode()))
	if err != nil {
		return State{}, errors.New("aps: could not create activation request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", device.UserAgent)
	bounded := *client
	bounded.Timeout = 30 * time.Second
	bounded.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := bounded.Do(req)
	if err != nil {
		return State{}, errors.New("aps: activation transport failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return State{}, fmt.Errorf("aps: activation rejected (HTTP %d)", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20+1))
	if err != nil || len(data) > 1<<20 {
		return State{}, errors.New("aps: activation response unavailable or too large")
	}
	var envelope struct {
		Protocol string `xml:"Protocol"`
	}
	if xml.Unmarshal(data, &envelope) != nil || envelope.Protocol == "" {
		return State{}, errors.New("aps: activation response has no protocol record")
	}
	var record map[string]any
	if _, err := plist.Unmarshal([]byte(envelope.Protocol), &record); err != nil {
		return State{}, errors.New("aps: invalid activation protocol record")
	}
	activation, ok := record["device-activation"].(map[string]any)
	if !ok {
		return State{}, errors.New("aps: activation record missing")
	}
	issued, ok := activation["activation-record"].(map[string]any)
	if !ok {
		return State{}, errors.New("aps: activation certificate missing")
	}
	certPEM, ok := issued["DeviceCertificate"].([]byte)
	if !ok {
		return State{}, errors.New("aps: activation certificate missing")
	}
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return State{}, errors.New("aps: invalid activation certificate")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return State{}, errors.New("aps: invalid activation certificate")
	}
	publicDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil || !bytes.Equal(certificate.RawSubjectPublicKeyInfo, publicDER) {
		return State{}, errors.New("aps: issued certificate does not match generated key")
	}
	return State{CertificatePEM: pem.EncodeToMemory(block), PrivateKeyPEM: pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})}, nil
}
