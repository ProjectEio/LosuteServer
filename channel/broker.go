package channel

import (
	"bytes"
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
	cfg    *tls.Config
	idle   time.Duration
	hosts  chan struct{}
	slots  chan struct{}
	inputs sync.Map
	rooms  sync.Map
}
type call struct {
	data   []byte
	result chan []byte
}
type room struct {
	retire chan struct{}
	in     chan call
	done   chan struct{}
}

// NewBroker keeps each room while its authenticated listener responds.
// Reserve capacity for arrivals even when most connections are listeners.
// The idle interval controls keepalive traffic, never the room lifetime.
func NewBroker(key ed25519.PrivateKey, idle time.Duration, capacity int) (*Broker, error) {
	if idle == 0 {
		idle = 25 * time.Second
	}
	if idle < time.Second || idle > 30*time.Second || capacity < 2 || capacity > 4096 || len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid broker settings")
	}
	cert, err := certificate(key)
	if err != nil {
		return nil, err
	}
	// Any invite seed can create its own room. The TLS proof binds the session
	// to that room's full public key, never to a user-supplied route or host.
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert, SessionTicketsDisabled: true}
	return &Broker{cfg: cfg, idle: idle, hosts: make(chan struct{}, capacity-max(1, capacity/8)), slots: make(chan struct{}, capacity)}, nil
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
		b.register(c, id)
	case exchange:
		b.exchange(c, id)
	}
}

// Registration and exchange use the same fixed nonzero success marker.
const persistent = ^uint32(0)

// An ordinary directory request starts with a non-zero codec version.
// An older listener rejects this optional control message, retaining its seat.
const handoffProbe = "\x00Losute/handoff/1"
const handoffGrant = "\x00Losute/granted/1"

func (b *Broker) register(c net.Conn, id string) {
	r := &room{make(chan struct{}), make(chan call, 8), make(chan struct{})}
	if !b.claim(id, r) {
		_ = binary.Write(c, binary.BigEndian, uint32(0))
		return
	}
	defer close(r.done)
	defer func() {
		if b.rooms.CompareAndDelete(id, r) {
			<-b.hosts
		}
	}()
	if binary.Write(c, binary.BigEndian, persistent) != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	r.serve(c, b.idle)
}

func (b *Broker) claim(id string, r *room) bool {
	// Account for the seat before publication. A replacement inherits the
	// existing seat. Only the last owner of the map entry releases it.
	v, loaded := b.rooms.Load(id)
	if !loaded {
		select {
		case b.hosts <- struct{}{}:
		default:
			return false
		}
		v, loaded = b.rooms.LoadOrStore(id, r)
		if !loaded {
			return true
		}
		<-b.hosts
	}
	old := v.(*room)
	reply, ok := old.request([]byte(handoffProbe), 3*time.Second)
	if !ok || !bytes.Equal(reply, []byte(handoffGrant)) || !b.rooms.CompareAndSwap(id, old, r) {
		return false
	}
	close(old.retire)
	return true
}

func (b *Broker) exchange(c net.Conn, id string) {
	if _, ok := b.rooms.Load(id); !ok {
		_ = binary.Write(c, binary.BigEndian, uint32(0))
		return
	}
	if binary.Write(c, binary.BigEndian, persistent) != nil {
		return
	}
	_ = c.SetReadDeadline(time.Now().Add(25 * time.Second))
	req, err := readFrame(c, MaxRequest)
	if err != nil || len(req) == 0 || bytes.Equal(req, []byte(handoffProbe)) {
		return
	}
	// A slow upload can span a handoff. Resolve the current listener again.
	v, ok := b.rooms.Load(id)
	if !ok {
		return
	}
	out, ok := v.(*room).request(req, 25*time.Second)
	if !ok {
		// A queued request may have raced the atomic swap. Retry only on
		// the successor and never loop on a saturated or dead listener.
		if next, found := b.rooms.Load(id); found && next != v {
			out, ok = next.(*room).request(req, 25*time.Second)
		}
	}
	if ok {
		_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
		_ = writeFrame(c, out)
	}
}

func (r *room) request(data []byte, timeout time.Duration) ([]byte, bool) {
	job := call{data, make(chan []byte, 1)}
	select {
	case r.in <- job:
	default:
		return nil, false
	}
	select {
	case out := <-job.result:
		return out, true
	case <-r.done:
	case <-time.After(timeout):
	}
	return nil, false
}

func (r *room) serve(c net.Conn, idle time.Duration) {
	ping := time.NewTimer(idle)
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
		case <-r.retire:
			return
		case <-closed:
			return
		case <-ping.C:
		case job = <-r.in:
		}
		_ = c.SetWriteDeadline(time.Now().Add(8 * time.Second))
		if writeFrame(c, job.data) != nil {
			return
		}
		select {
		case data := <-replies:
			ping.Reset(idle)
			if job.result != nil {
				job.result <- data
			}
		case <-closed:
			return
		case <-r.retire:
			return
		case <-time.After(8 * time.Second):
			return
		}
	}
}
