package spa

import (
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"
)

const (
	// TimestampFormat is date.month.year.hour.min (DD.MM.YYYY.HH.MM) in UTC.
	TimestampFormat   = "02.01.2006.15.04"
	OpenDuration      = 30 * time.Second
	HMACTagBytes      = 32  // SHA-256 digest size
	MaxPlaintextBytes = 190 // RSA-2048 OAEP-SHA256 max plaintext size
)

// KnockToken is what gets encrypted with the server's RSA public key.
type KnockToken struct {
	Port int    `json:"port"`
	HMAC string `json:"hmac"`
}

// BuildKnockMessage builds "<DD.MM.YYYY.HH.MM>:<port>" in UTC.
// Both client and server build this exact same string independently.
func BuildKnockMessage(t time.Time, port int) []byte {
	return []byte(fmt.Sprintf("%s:%d", t.UTC().Format(TimestampFormat), port))
}

func LoadPrivateKey(path string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("failed to decode PEM block from private key")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		rsaKey, ok := key.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("not an RSA private key")
		}
		return rsaKey, nil
	}
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

func LoadPublicKey(path string) (*rsa.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("failed to decode PEM block from public key")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("unexpected public key type %T", pub)
	}
	return rsaPub, nil
}

func LoadHMACKey(path string) ([]byte, error) {
	return os.ReadFile(path)
}

func ComputeHMAC(key, msg []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(msg)
	return mac.Sum(nil)
}
