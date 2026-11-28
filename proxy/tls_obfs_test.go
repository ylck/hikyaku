package proxy

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestTLSObfsSymmetricRoundTripAndWireFormat(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	psk := []byte("tls-obfs-psk")
	replay := NewReplayFilter()
	srvErr := make(chan error, 1)
	srvPayload := make(chan []byte, 1)

	go func() {
		raw, err := ln.Accept()
		if err != nil {
			srvErr <- err
			return
		}
		defer raw.Close()
		sc, err := ServerAccept(raw, psk, replay, nil, 0)
		if err != nil {
			srvErr <- err
			return
		}
		defer sc.Close()
		buf := make([]byte, 128<<10)
		n, err := io.ReadFull(sc, buf[:64<<10])
		if err != nil {
			srvErr <- err
			return
		}
		srvPayload <- buf[:n]
		if _, err := sc.Write(bytes.Repeat([]byte{0x5a}, 48<<10)); err != nil {
			srvErr <- err
			return
		}
		srvErr <- nil
	}()

	rawClient, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer rawClient.Close()

	// Inspect first flight on the wire by wrapping rawClient before handshake.
	var firstFlight bytes.Buffer
	tap := &writeTapConn{Conn: rawClient, tap: &firstFlight}

	cc, err := ClientHandshakeTLS(tap, psk, "www.cloudflare.com")
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()

	wire := firstFlight.Bytes()
	if len(wire) < 100 || wire[0] != 0x16 || wire[1] != 0x03 || wire[2] != 0x01 || wire[5] != 0x01 {
		t.Fatalf("first flight is not TLS ClientHello: %x", wire[:min(16, len(wire))])
	}
	if !bytes.Contains(wire, []byte("www.cloudflare.com")) {
		t.Fatal("ClientHello missing SNI")
	}

	req := bytes.Repeat([]byte{0xa5}, 64<<10)
	if _, err := cc.Write(req); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 48<<10)
	if _, err := io.ReadFull(cc, resp); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(resp, bytes.Repeat([]byte{0x5a}, 48<<10)) {
		t.Fatal("unexpected server response payload")
	}
	if !cc.Acked() {
		t.Fatal("expected Acked() after Read")
	}
	if err := <-srvErr; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(<-srvPayload, req) {
		t.Fatal("unexpected request payload on server")
	}
}

func TestTLSObfsSplitMode(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	psk := []byte("tls-split-psk")
	replay := NewReplayFilter()
	hub := NewSplitHub()
	srvConnCh := make(chan *Conn, 1)
	srvErr := make(chan error, 2)

	go func() {
		for range 2 {
			raw, err := ln.Accept()
			if err != nil {
				srvErr <- err
				return
			}
			go func(c net.Conn) {
				sc, err := ServerAccept(c, psk, replay, hub, 2*time.Second)
				if err != nil {
					c.Close()
					srvErr <- err
					return
				}
				if sc != nil {
					srvConnCh <- sc
				}
			}(raw)
		}
	}()

	up, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	down, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer down.Close()

	cc, err := ClientSplitHandshakeTLS(up, down, psk, "www.apple.com")
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()

	msg := []byte("split-tls-payload-0rtt")
	if _, err := cc.Write(msg); err != nil {
		t.Fatal(err)
	}

	var sc *Conn
	select {
	case sc = <-srvConnCh:
	case err := <-srvErr:
		t.Fatal(err)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for paired server conn")
	}
	defer sc.Close()

	got := make([]byte, len(msg))
	if _, err := io.ReadFull(sc, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("got %q, want %q", got, msg)
	}
	reply := []byte("downlink-tls-reply")
	if _, err := sc.Write(reply); err != nil {
		t.Fatal(err)
	}
	gotReply := make([]byte, len(reply))
	if _, err := io.ReadFull(cc, gotReply); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotReply, reply) {
		t.Fatalf("got reply %q, want %q", gotReply, reply)
	}
}

type writeTapConn struct {
	net.Conn
	tap *bytes.Buffer
}

func (c *writeTapConn) Write(b []byte) (int, error) {
	c.tap.Write(b)
	return c.Conn.Write(b)
}
