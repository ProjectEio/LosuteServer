package channel

import (
	"crypto/ed25519"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
)

type Broker struct {
	cfg      *tls.Config
	lifetime time.Duration
	slots    chan struct{}
	inputs   sync.Map
	rooms    sync.Map
}
type call struct {
	data   []byte
	result chan []byte
}
type room struct {
	until time.Time
	in    chan call
	done  chan struct{}
}

func NewBroker(key ed25519.PrivateKey, ttl time.Duration, capacity int) (*Broker, error) {
	if ttl < time.Second || ttl > 24*time.Hour || capacity < 2 || capacity > 4096 || len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid broker settings")
	}
	cert, err := certificate(key)
	if err != nil {
		return nil, err
	}
	// Any invite seed can create its own room. The TLS proof binds the session
	// to that room's full public key, never to a user-supplied route or host.
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert, SessionTicketsDisabled: true}
	return &Broker{cfg: cfg, lifetime: ttl, slots: make(chan struct{}, capacity)}, nil
}
func (b *Broker) reserve() bool {
	select {
	case b.slots <- struct{}{}:
		return true
	default:
		return false
	}
}
func (b *Broker) release() { <-b.slots }

func (b *Broker) Serve(l net.Listener) error {
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		if !b.reserve() {
			c.Close()
			continue
		}
		if udp, ok := c.(*kcp.UDPSession); ok {
			udp.SetStreamMode(true)
			udp.SetNoDelay(1, 20, 2, 1)
		}
		go func() { defer b.release(); b.handle(c) }()
	}
}
func ListenUDP(addr string) (net.Listener, error) { return kcp.ListenWithOptions(addr, nil, 0, 0) }

func (b *Broker) handle(raw net.Conn) {
	defer raw.Close()
	c := tls.Server(raw, b.cfg)
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if c.Handshake() != nil {
		return
	}
	chain := c.ConnectionState().PeerCertificates
	if len(chain) != 1 {
		return
	}
	pub, ok := chain[0].PublicKey.(ed25519.PublicKey)
	if !ok {
		return
	}
	var op [1]byte
	if _, err := io.ReadFull(c, op[:]); err != nil {
		return
	}
	id := string(pub)
	// UDP has no FIN. Keep KCP alive for retransmission until TLS close_notify.
	if _, datagram := raw.(*kcp.UDPSession); datagram {
		defer func() {
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, _ = c.Read(op[:])
		}()
	}
	switch op[0] {
	case register:
		r := &room{time.Now().Add(b.lifetime), make(chan call, 8), make(chan struct{})}
		if _, loaded := b.rooms.LoadOrStore(id, r); loaded {
			_ = binary.Write(c, binary.BigEndian, uint32(0))
			return
		}
		defer close(r.done)
		defer b.rooms.CompareAndDelete(id, r)
		if binary.Write(c, binary.BigEndian, uint32(b.lifetime.Milliseconds())) != nil {
			return
		}
		_ = c.SetDeadline(time.Time{})
		r.serve(c)
	case exchange:
		v, ok := b.rooms.Load(id)
		if !ok || time.Until(v.(*room).until) < time.Millisecond {
			_ = binary.Write(c, binary.BigEndian, uint32(0))
			return
		}
		r := v.(*room)
		remaining := time.Until(r.until)
		if remaining < time.Millisecond || binary.Write(c, binary.BigEndian, uint32(remaining.Milliseconds())) != nil {
			return
		}
		_ = c.SetReadDeadline(time.Now().Add(25 * time.Second))
		req, err := readFrame(c, MaxRequest)
		if err != nil || len(req) == 0 {
			return
		}
		job := call{req, make(chan []byte, 1)}
		select {
		case r.in <- job:
		default:
			return
		}
		select {
		case out := <-job.result:
			_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
			_ = writeFrame(c, out)
		case <-r.done:
		case <-time.After(25 * time.Second):
		}
	}
}
func (r *room) serve(c net.Conn) {
	expiry := time.NewTimer(time.Until(r.until))
	defer expiry.Stop()
	ping := time.NewTicker(15 * time.Second)
	defer ping.Stop()
	// Detect an explicit host close immediately, even with no new peers.
	replies := make(chan []byte)
	closed := make(chan struct{})
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		defer close(closed)
		for {
			data, err := readFrame(c, MaxResponse)
			if err != nil {
				return
			}
			select {
			case replies <- data:
			case <-stop:
				return
			}
		}
	}()
	for {
		var job call
		select {
		case <-expiry.C:
			return
		case <-closed:
			return
		case <-ping.C:
		case job = <-r.in:
		}
		if !time.Now().Before(r.until) {
			return
		}
		_ = c.SetWriteDeadline(time.Now().Add(8 * time.Second))
		if writeFrame(c, job.data) != nil {
			return
		}
		select {
		case data := <-replies:
			if job.result != nil {
				job.result <- data
			}
		case <-closed:
			return
		case <-expiry.C:
			return
		case <-time.After(25 * time.Second):
			return
		}
	}
}
