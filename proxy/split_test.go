package proxy

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type countingConn struct {
	net.Conn
	readBytes  atomic.Int64
	writeBytes atomic.Int64
}

func (c *countingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.readBytes.Add(int64(n))
	return n, err
}

func (c *countingConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.writeBytes.Add(int64(n))
	return n, err
}

func acceptSplitPair(t *testing.T, upServer, downServer net.Conn, psk []byte, replay *ReplayFilter, hub *SplitHub, timeout time.Duration) <-chan handshakeResult {
	t.Helper()
	ch := make(chan handshakeResult, 1)
	var wg sync.WaitGroup
	wg.Add(2)
	run := func(conn net.Conn) {
		defer wg.Done()
		c, err := ServerAccept(conn, psk, replay, hub, timeout)
		if err != nil {
			ch <- handshakeResult{err: err}
			return
		}
		if c != nil {
			ch <- handshakeResult{conn: c}
		}
	}
	go run(upServer)
	go run(downServer)
	return ch
}

func TestSplitHandshakeUpAndDownOrders(t *testing.T) {
	for _, tc := range []struct {
		name      string
		downFirst bool
	}{
		{name: "up-first", downFirst: false},
		{name: "down-first", downFirst: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			psk := newPSK()
			replay := NewReplayFilter()
			hub := NewSplitHub()

			upClientRaw, upServerRaw := tcpPair(t)
			downClientRaw, downServerRaw := tcpPair(t)
			upClientCount := &countingConn{Conn: upClientRaw}
			downClientCount := &countingConn{Conn: downClientRaw}

			var serverCh <-chan handshakeResult
			if tc.downFirst {
				ch := make(chan handshakeResult, 1)
				go func() {
					c, err := ServerAccept(downServerRaw, psk, replay, hub, 2*time.Second)
					if err != nil || c != nil {
						ch <- handshakeResult{conn: c, err: err}
					}
				}()
				time.Sleep(25 * time.Millisecond)
				go func() {
					c, err := ServerAccept(upServerRaw, psk, replay, hub, 2*time.Second)
					ch <- handshakeResult{conn: c, err: err}
				}()
				serverCh = ch
			} else {
				ch := make(chan handshakeResult, 1)
				go func() {
					c, err := ServerAccept(upServerRaw, psk, replay, hub, 2*time.Second)
					ch <- handshakeResult{conn: c, err: err}
				}()
				time.Sleep(25 * time.Millisecond)
				go func() {
					c, err := ServerAccept(downServerRaw, psk, replay, hub, 2*time.Second)
					if err != nil || c != nil {
						ch <- handshakeResult{conn: c, err: err}
					}
				}()
				serverCh = ch
			}

			client, err := ClientSplitHandshake(upClientCount, downClientCount, psk)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()

			// Send 0-RTT payload immediately behind helloSplitUp.
			upPayload := make([]byte, 3*maxChunk+17)
			rand.Read(upPayload)
			if _, err := client.Write(upPayload); err != nil {
				t.Fatal(err)
			}

			srvRes := <-serverCh
			if srvRes.err != nil {
				t.Fatal(srvRes.err)
			}
			if srvRes.conn == nil {
				t.Fatal("expected paired server Conn")
			}
			defer srvRes.conn.Close()

			gotUp := make([]byte, len(upPayload))
			if _, err := io.ReadFull(srvRes.conn, gotUp); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(gotUp, upPayload) {
				t.Fatal("uplink payload mismatch")
			}

			downPayload := make([]byte, 2*maxChunk+91)
			rand.Read(downPayload)
			go srvRes.conn.Write(downPayload)
			gotDown := make([]byte, len(downPayload))
			if _, err := io.ReadFull(client, gotDown); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(gotDown, downPayload) {
				t.Fatal("downlink payload mismatch")
			}

			if upClientCount.readBytes.Load() != 0 {
				t.Fatalf("expected 0 bytes read from uplink conn, got %d", upClientCount.readBytes.Load())
			}
			// Downlink conn should only write the 1-byte helloSplitDown handshake (~67 bytes).
			if downClientCount.writeBytes.Load() > 100 {
				t.Fatalf("expected only handshake written on downlink conn, got %d bytes", downClientCount.writeBytes.Load())
			}
		})
	}
}

func TestSplitHandshakeReplayAndTimeout(t *testing.T) {
	psk := newPSK()
	replay := NewReplayFilter()
	hub := NewSplitHub()

	upC, upS := tcpPair(t)
	downC, downS := tcpPair(t)

	// Capture raw split handshakes so we can replay them.
	upBuf := make([]byte, saltSize+2+16+1+16)
	downBuf := make([]byte, saltSize+2+16+1+16)

	client, err := ClientSplitHandshake(upC, downC, psk)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	if _, err := io.ReadFull(upS, upBuf); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(downS, downBuf); err != nil {
		t.Fatal(err)
	}

	// First accept succeeds.
	srvCh := acceptSplitPair(t, newReplayPipe(t, upBuf), newReplayPipe(t, downBuf), psk, replay, hub, time.Second)
	res := <-srvCh
	if res.err != nil {
		t.Fatal(res.err)
	}
	res.conn.Close()

	// Replaying either uplink or downlink must fail with ErrReplay.
	if _, err := ServerAccept(newReplayPipe(t, upBuf), psk, replay, hub, time.Second); !errors.Is(err, ErrReplay) {
		t.Fatalf("expected ErrReplay for replayed uplink, got %v", err)
	}
	if _, err := ServerAccept(newReplayPipe(t, downBuf), psk, replay, hub, time.Second); !errors.Is(err, ErrReplay) {
		t.Fatalf("expected ErrReplay for replayed downlink, got %v", err)
	}

	// Unpaired uplink times out with ErrSplitTimeout.
	orphanUpC, orphanUpS := tcpPair(t)
	orphanDownC, _ := tcpPair(t)
	oc, err := ClientSplitHandshake(orphanUpC, orphanDownC, psk)
	if err != nil {
		t.Fatal(err)
	}
	defer oc.Close()
	if _, err := ServerAccept(orphanUpS, psk, replay, hub, 80*time.Millisecond); !errors.Is(err, ErrSplitTimeout) {
		t.Fatalf("expected ErrSplitTimeout for orphan uplink, got %v", err)
	}
}

func newReplayPipe(t *testing.T, data []byte) net.Conn {
	t.Helper()
	c, s := tcpPair(t)
	go c.Write(data)
	return s
}
