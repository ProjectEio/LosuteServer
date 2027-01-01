package channel

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"
)

var noRedirect = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

const streamHeader = "X-Losute-Stream"

// Events carry encrypted TLS records down, sequential POSTs carry them up.
// The random stream handle never appears in a URL or an access log.
func dialEvents(ctx context.Context, base string) (net.Conn, error) {
	life, end := context.WithCancel(context.Background())
	stop := context.AfterFunc(ctx, end)
	defer stop()
	var nonce [24]byte
	rand.Read(nonce[:])
	id := hex.EncodeToString(nonce[:])
	req, err := http.NewRequestWithContext(life, "GET", base+"/events", nil)
	if err != nil {
		end()
		return nil, err
	}
	req.Header.Set(streamHeader, id)
	req.Header.Set("Accept", "text/event-stream")
	res, err := noRedirect.Do(req)
	if err != nil {
		end()
		return nil, err
	}
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "text/event-stream" {
		end()
		res.Body.Close()
		return nil, fmt.Errorf("events: HTTP %d", res.StatusCode)
	}
	client, wire := net.Pipe()
	go func() {
		defer end()
		defer wire.Close()
		defer res.Body.Close()
		scan := bufio.NewScanner(res.Body)
		for scan.Scan() {
			line := scan.Bytes()
			if !bytes.HasPrefix(line, []byte("data:")) {
				continue
			}
			data, err := base64.StdEncoding.DecodeString(string(line[5:]))
			if err != nil {
				return
			}
			if _, err = wire.Write(data); err != nil {
				return
			}
		}
	}()
	go func() {
		defer end()
		defer wire.Close()
		b := make([]byte, 24576)
		for {
			n, err := wire.Read(b)
			if err != nil {
				return
			}
			// Combine adjacent TLS records into one POST, without waiting for a
			// full buffer when the peer is awaiting a handshake response.
			_ = wire.SetReadDeadline(time.Now().Add(3 * time.Millisecond))
			for n < len(b) {
				k, readErr := wire.Read(b[n:])
				n += k
				if readErr != nil {
					break
				}
			}
			_ = wire.SetReadDeadline(time.Time{})
			// The HTTP transport may finish reading the request after returning a response.
			post, err := http.NewRequestWithContext(life, "POST", base+"/post", bytes.NewReader(bytes.Clone(b[:n])))
			if err != nil {
				return
			}
			post.Header.Set(streamHeader, id)
			post.Header.Set("Content-Type", "application/octet-stream")
			ack, err := noRedirect.Do(post)
			if err != nil {
				return
			}
			ack.Body.Close()
			if ack.StatusCode != 204 {
				return
			}
		}
	}()
	return client, nil
}

type input struct {
	net.Conn
	mu sync.Mutex
}

func (b *Broker) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /ws", func(w http.ResponseWriter, r *http.Request) {
		if !b.reserve() {
			w.WriteHeader(503)
			return
		}
		defer b.release()
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		b.handle(websocket.NetConn(r.Context(), c, websocket.MessageBinary))
	})
	mux.HandleFunc("GET /events", func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get(streamHeader)
		if _, err := hex.DecodeString(id); len(id) != 48 || err != nil {
			w.WriteHeader(400)
			return
		}
		if !b.reserve() {
			w.WriteHeader(503)
			return
		}
		defer b.release()
		stream, wire := net.Pipe()
		defer stream.Close()
		defer wire.Close()
		if _, loaded := b.inputs.LoadOrStore(id, &input{Conn: wire}); loaded {
			w.WriteHeader(409)
			return
		}
		defer b.inputs.Delete(id)
		w.Header().Set("Cache-Control", "no-cache, no-store, no-transform")
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("X-Accel-Buffering", "no")
		ctl := http.NewResponseController(w)
		if _, err := io.WriteString(w, ": ready\n\n"); err != nil || ctl.Flush() != nil {
			return
		}
		stop := context.AfterFunc(r.Context(), func() { wire.Close() })
		defer stop()
		go b.handle(stream)
		buf := make([]byte, 24576)
		for {
			n, err := wire.Read(buf)
			if err != nil {
				return
			}
			_ = ctl.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if _, err = fmt.Fprintf(w, "data:%s\n\n", base64.StdEncoding.EncodeToString(buf[:n])); err != nil || ctl.Flush() != nil {
				return
			}
			_ = ctl.SetWriteDeadline(time.Time{})
		}
	})
	mux.HandleFunc("POST /post", func(w http.ResponseWriter, r *http.Request) {
		value, ok := b.inputs.Load(r.Header.Get(streamHeader))
		if !ok {
			w.WriteHeader(404)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 24576))
		if err != nil || len(raw) == 0 {
			w.WriteHeader(400)
			return
		}
		in := value.(*input)
		if !in.mu.TryLock() {
			w.WriteHeader(409)
			return
		}
		defer in.mu.Unlock()
		_ = in.SetWriteDeadline(time.Now().Add(8 * time.Second))
		if _, err = in.Write(raw); err != nil {
			w.WriteHeader(410)
			return
		}
		w.WriteHeader(204)
	})
	return mux
}
