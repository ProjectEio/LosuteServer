package channel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testServer(t *testing.T, life time.Duration) (Server, *Broker) {
	t.Helper()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(pub)
	b, err := NewBroker(key, life, 16)
	if err != nil {
		t.Fatal(err)
	}
	return Server{ID: "test", PublicKey: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}, b
}
func TestRoundTrip(t *testing.T) {
	for _, scheme := range []string{"ws", "http", "tcp", "udp"} {
		t.Run(scheme, func(t *testing.T) {
			s, b := testServer(t, 10*time.Minute)
			switch scheme {
			case "ws", "http":
				srv := httptest.NewServer(b.Handler())
				defer srv.Close()
				s.Endpoints = []string{scheme + strings.TrimPrefix(srv.URL, "http")}
			default:
				var l net.Listener
				var err error
				if scheme == "tcp" {
					l, err = net.Listen("tcp", "127.0.0.1:0")
				} else {
					l, err = ListenUDP("127.0.0.1:0")
				}
				if err != nil {
					t.Fatal(err)
				}
				defer l.Close()
				go b.Serve(l)
				s.Endpoints = []string{scheme + "://" + l.Addr().String()}
			}
			check(t, s, true)
		})
	}
}
func check(t *testing.T, s Server, negative bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	seed := make([]byte, 33)
	rand.Read(seed)
	h, err := Open(ctx, s, seed)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if h.Lifetime != 10*time.Minute {
		t.Fatal(h.Lifetime)
	}
	go h.Serve(func(data []byte) []byte { return append([]byte("response"), data...) })
	data := make([]byte, 48000)
	rand.Read(data)
	reply, err := Exchange(ctx, s, seed, data)
	if err != nil || !bytes.Equal(reply, append([]byte("response"), data...)) {
		t.Fatal(len(reply), err)
	}
	if !negative {
		return
	}
	if _, err := Open(ctx, s, seed); err != ErrUnavailable {
		t.Fatal("duplicate host", err)
	}
	seed[1] ^= 1
	if _, err := Exchange(ctx, s, seed, data); err != ErrUnavailable {
		t.Fatal("wrong room", err)
	}
	other, _ := testServer(t, time.Minute)
	s.PublicKey = other.PublicKey
	if _, err := Open(ctx, s, seed); err == nil {
		t.Fatal("wrong pin accepted")
	}
}
func TestExpiry(t *testing.T) {
	s, b := testServer(t, time.Second)
	srv := httptest.NewServer(b.Handler())
	defer srv.Close()
	s.Endpoints = []string{srv.URL}
	seed := make([]byte, 33)
	h, err := Open(t.Context(), s, seed)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	time.Sleep(1200 * time.Millisecond)
	if _, err := Exchange(t.Context(), s, seed, []byte("late")); err != ErrUnavailable {
		t.Fatal(err)
	}
	again, err := Open(t.Context(), s, seed)
	if err != nil {
		t.Fatal(err)
	}
	again.Close()
}
