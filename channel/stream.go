package channel

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/coder/websocket"
	kcp "github.com/xtaci/kcp-go/v5"
)

const (
	MaxRequest  = 1 << 20
	MaxResponse = 20 << 20
	register    = 1
	exchange    = 2
)

func readFrame(r io.Reader, limit uint32) ([]byte, error) {
	var size uint32
	if err := binary.Read(r, binary.BigEndian, &size); err != nil {
		return nil, err
	}
	if size > limit {
		return nil, errors.New("invalid frame length")
	}
	// Do not allocate the announced maximum before the sender transmits it.
	b, err := io.ReadAll(io.LimitReader(r, int64(size)))
	if err == nil && len(b) != int(size) {
		err = io.ErrUnexpectedEOF
	}
	return b, err
}
func writeFrame(w io.Writer, b []byte) error {
	if len(b) > MaxResponse {
		return errors.New("signal too large")
	}
	if err := binary.Write(w, binary.BigEndian, uint32(len(b))); err != nil {
		return err
	}
	if len(b) == 0 {
		return nil
	}
	_, err := w.Write(b)
	return err
}

func dial(ctx context.Context, addr string) (net.Conn, error) {
	u, err := url.Parse(addr)
	if err != nil {
		return nil, err
	}
	switch u.Scheme {
	case "tcp":
		return (&net.Dialer{}).DialContext(ctx, "tcp", u.Host)
	case "udp":
		host, port, err := net.SplitHostPort(u.Host)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupHost(ctx, host)
		if err != nil || len(ips) == 0 {
			return nil, errors.New("invalid UDP endpoint")
		}
		c, err := kcp.DialWithOptions(net.JoinHostPort(ips[0], port), nil, 0, 0)
		if err != nil {
			return nil, err
		}
		c.SetStreamMode(true)
		c.SetNoDelay(1, 20, 2, 1)
		return c, nil
	case "wss", "ws":
		c, _, err := websocket.Dial(ctx, strings.TrimRight(addr, "/")+"/ws", &websocket.DialOptions{HTTPClient: noRedirect})
		if err != nil {
			return nil, err
		}
		return websocket.NetConn(context.Background(), c, websocket.MessageBinary), nil
	default:
		return dialEvents(ctx, strings.TrimRight(addr, "/"))
	}
}

type Handler func([]byte) []byte
type Host struct {
	conn net.Conn
}

func (h *Host) Close() { _ = h.conn.Close() }
func (h *Host) Serve(handle Handler) error {
	defer h.Close()
	for {
		_ = h.conn.SetDeadline(time.Now().Add(45 * time.Second))
		req, err := readFrame(h.conn, MaxRequest)
		if err != nil {
			return err
		}
		var response []byte
		if len(req) > 0 {
			response = handle(req)
		}
		if err = writeFrame(h.conn, response); err != nil {
			return err
		}
	}
}

func connect(parent context.Context, s Server, seed []byte, op byte) (net.Conn, error) {
	cfg, err := clientConfig(s, seed)
	if err != nil {
		return nil, err
	}
	var cause error
	for _, addr := range s.Endpoints {
		if parent.Err() != nil {
			return nil, parent.Err()
		}
		ctx, cancel := context.WithTimeout(parent, 7*time.Second)
		raw, err := dial(ctx, addr)
		if err != nil {
			cancel()
			cause = err
			continue
		}
		c := tls.Client(raw, cfg)
		until, _ := ctx.Deadline()
		_ = c.SetDeadline(until)
		stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
		var status uint32
		if err = c.HandshakeContext(ctx); err == nil {
			if _, err = c.Write([]byte{op}); err == nil {
				err = binary.Read(c, binary.BigEndian, &status)
			}
		}
		stopped := stop()
		cancel()
		if err == nil && stopped {
			if status == 0 {
				_ = c.Close()
				return nil, ErrUnavailable
			}
			_ = c.SetDeadline(time.Time{})
			if status != persistent {
				_ = c.Close()
				return nil, errors.New("unexpected broker reply")
			}
			return c, nil
		}
		_ = raw.Close()
		cause = err
	}
	if cause == nil {
		cause = ErrUnavailable
	}
	return nil, cause
}

var ErrUnavailable = errors.New("channel busy or offline")

func Open(ctx context.Context, s Server, seed []byte) (*Host, error) {
	c, err := connect(ctx, s, seed, register)
	if err != nil {
		return nil, err
	}
	return &Host{c}, nil
}
func Exchange(ctx context.Context, s Server, seed, request []byte) ([]byte, error) {
	if len(request) == 0 || len(request) > MaxRequest {
		return nil, errors.New("invalid signaling request")
	}
	c, err := connect(ctx, s, seed, exchange)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	_ = c.SetDeadline(time.Now().Add(40 * time.Second))
	if err = writeFrame(c, request); err != nil {
		return nil, err
	}
	return readFrame(c, MaxResponse)
}
