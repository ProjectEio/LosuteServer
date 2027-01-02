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

func testServer(t *testing.T, idle time.Duration) (Server, *Broker) {
	t.Helper()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(pub)
	b, err := NewBroker(key, idle, 16)
	if err != nil {
		t.Fatal(err)
	}
	return Server{ID: "test", PublicKey: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}, b
}
func TestRoundTrip(t *testing.T) {
	for _, scheme := range []string{"ws", "http", "tcp", "udp"} {
		t.Run(scheme, func(t *testing.T) {
			s, b := testServer(t, 0)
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
	ctx, cancel := context.WithTimeout(t.Context(), 72*time.Second)
	defer cancel()
	seed := make([]byte, 33)
	rand.Read(seed)
	h, err := Open(ctx, s, seed)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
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
	other, _ := testServer(t, 0)
	s.PublicKey = other.PublicKey
	if _, err := Open(ctx, s, seed); err == nil {
		t.Fatal("wrong pin accepted")
	}
}
func TestPersistentRoomAndHandoff(t *testing.T) {
	s, b := testServer(t, time.Second)
	srv := httptest.NewServer(b.Handler())
	defer srv.Close()
	s.Endpoints = []string{"ws" + strings.TrimPrefix(srv.URL, "http")}
	seed := make([]byte, 33)
	h, err := Open(t.Context(), s, seed)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.Serve(func(req []byte) []byte {
			if string(req) == handoffProbe {
				return []byte(handoffGrant)
			}
			return []byte("first")
		})
	}()
	time.Sleep(1200 * time.Millisecond)
	checkOwner := func(expected string) {
		t.Helper()
		got, err := Exchange(t.Context(), s, seed, []byte("join"))
		if err != nil || string(got) != expected || len(b.hosts) != 1 {
			t.Fatalf("want %s, got %q, %v, seats %d", expected, got, err, len(b.hosts))
		}
	}
	checkOwner("first")
	next, err := Open(t.Context(), s, seed)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	go next.Serve(func([]byte) []byte { return []byte("next") })
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("old listener not released")
	}
	checkOwner("next")
	next.Close()
	for deadline := time.Now().Add(2 * time.Second); len(b.hosts) != 0; {
		if time.Now().After(deadline) {
			t.Fatal("orphaned seat")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestSilentListenerReleasesSeat(t *testing.T) {
	s, b := testServer(t, time.Second)
	srv := httptest.NewServer(b.Handler())
	defer srv.Close()
	s.Endpoints = []string{"ws" + strings.TrimPrefix(srv.URL, "http")}
	seed := make([]byte, 33)
	stuck, err := Open(t.Context(), s, seed)
	if err != nil {
		t.Fatal(err)
	}
	defer stuck.Close()
	// The socket remains open, but no goroutine reads or answers a ping.
	for end := time.Now().Add(13 * time.Second); len(b.hosts) > 0; {
		if time.Now().After(end) {
			t.Fatal("unresponsive listener retained its seat")
		}
		time.Sleep(50 * time.Millisecond)
	}
	next, err := Open(t.Context(), s, seed)
	if err != nil {
		t.Fatal(err)
	}
	next.Close()
}

func TestListenersLeaveExchangeCapacity(t *testing.T) {
	s, b := testServer(t, 0)
	b.hosts = make(chan struct{}, 1)
	srv := httptest.NewServer(b.Handler())
	defer srv.Close()
	s.Endpoints = []string{"ws" + strings.TrimPrefix(srv.URL, "http")}
	seed := make([]byte, 33)
	host, err := Open(t.Context(), s, seed)
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	go host.Serve(func(data []byte) []byte { return data })
	other := bytes.Clone(seed)
	other[0] = 1
	if _, err = Open(t.Context(), s, other); err != ErrUnavailable {
		t.Fatal("room cap", err)
	}
	if data, err := Exchange(t.Context(), s, seed, []byte("join")); err != nil || string(data) != "join" {
		t.Fatal("starved join", err)
	}
}
