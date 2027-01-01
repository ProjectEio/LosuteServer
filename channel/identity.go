// Package channel transports bounded ICE signaling records. It never forwards IP traffic.
package channel

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"regexp"
	"time"
)

type Server struct {
	ID        string   `json:"id"`
	PublicKey string   `json:"publicKey"`
	Endpoints []string `json:"endpoints"`
}

var idPattern = regexp.MustCompile("^[a-z0-9][a-z0-9-]{0,23}$")

func (s Server) Valid() bool {
	if !idPattern.MatchString(s.ID) || len(s.Endpoints) < 1 || len(s.Endpoints) > 8 {
		return false
	}
	block, rest := pem.Decode([]byte(s.PublicKey))
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) > 0 {
		return false
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if _, ok := pub.(ed25519.PublicKey); !ok || err != nil {
		return false
	}
	for _, e := range s.Endpoints {
		u, err := url.Parse(e)
		if err != nil || u.Hostname() == "" || len(e) > 256 || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return false
		}
		switch u.Scheme {
		case "tcp", "udp":
			if _, _, err := net.SplitHostPort(u.Host); err != nil || u.Path != "" {
				return false
			}
		case "https", "http", "ws", "wss":
		default:
			return false
		}
	}
	return true
}

// A room proves possession of the invite seed via a TLS client certificate.
// The numeric display code is not the routing key. All 256 bits are used.
func roomKey(seed []byte) ed25519.PrivateKey {
	hash := sha256.New()
	hash.Write([]byte("Losute/room-auth/v1\x00"))
	hash.Write(seed)
	return ed25519.NewKeyFromSeed(hash.Sum(nil))
}
func Number(seed []byte) string {
	h := sha256.Sum256(roomKey(seed).Public().(ed25519.PublicKey))
	return fmt.Sprintf("%08d", binary.BigEndian.Uint32(h[:4])%100000000)
}
func certificate(key ed25519.PrivateKey) (tls.Certificate, error) {
	t := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, t, t, key.Public(), key)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, err
}
func clientConfig(s Server, seed []byte) (*tls.Config, error) {
	if !s.Valid() || len(seed) != 33 {
		return nil, errors.New("invalid server or room key")
	}
	pin, _ := pem.Decode([]byte(s.PublicKey))
	cert, err := certificate(roomKey(seed))
	if err != nil {
		return nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
		// The signed catalogue pins the inner TLS SPKI, independently of the outer HTTPS CA.
		InsecureSkipVerify: true, VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) != 1 || !bytes.Equal(state.PeerCertificates[0].RawSubjectPublicKeyInfo, pin.Bytes) {
				return errors.New("untrusted signaling server")
			}
			return nil
		}}, nil
}
