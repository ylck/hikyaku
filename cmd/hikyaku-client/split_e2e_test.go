package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
)

type relayProxy struct {
	addr      string
	c2sBytes  atomic.Int64
	s2cBytes  atomic.Int64
	closeFunc func()
}

type countWriter struct {
	w io.Writer
	n *atomic.Int64
}

func (cw countWriter) Write(p []byte) (int, error) {
	n, err := cw.w.Write(p)
	cw.n.Add(int64(n))
	return n, err
}

func startForwarder(t *testing.T, target string) *relayProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rp := &relayProxy{
		addr:      ln.Addr().String(),
		closeFunc: func() { ln.Close() },
	}
	t.Cleanup(rp.closeFunc)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(src net.Conn) {
				defer src.Close()
				dst, err := net.Dial("tcp", target)
				if err != nil {
					return
				}
				defer dst.Close()
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					io.Copy(countWriter{w: dst, n: &rp.c2sBytes}, src)
				}()
				go func() {
					defer wg.Done()
					io.Copy(countWriter{w: src, n: &rp.s2cBytes}, dst)
				}()
				wg.Wait()
			}(c)
		}
	}()
	return rp
}

func TestSplitEndToEnd(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	psk := base64.StdEncoding.EncodeToString(key)

	serverAddr := startServer(t, psk)
	upProxy := startForwarder(t, serverAddr)
	downProxy := startForwarder(t, serverAddr)

	p := newSplitPool(upProxy.addr, downProxy.addr, []byte(psk), 2)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go (&inbound{pool: p}).serve(ln)
	client := socksClient{addr: ln.Addr().String()}

	payload := make([]byte, 512<<10)
	rand.Read(payload)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(payload)
	}))
	defer origin.Close()

	httpClient := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return client.DialContext(ctx, network, addr)
		},
	}}
	resp, err := httpClient.Get(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("download mismatch: got %d bytes, want %d", len(got), len(payload))
	}

	// Verify directional split: uplink carries requests/acks only; downlink carries the 512 KiB payload.
	if upProxy.s2cBytes.Load() != 0 {
		t.Fatalf("expected 0 s2c bytes on uplink proxy, got %d", upProxy.s2cBytes.Load())
	}
	if downProxy.s2cBytes.Load() < int64(len(payload)) {
		t.Fatalf("expected >= %d s2c bytes on downlink proxy, got %d", len(payload), downProxy.s2cBytes.Load())
	}
	if downProxy.c2sBytes.Load() > 256 {
		t.Fatalf("expected only split handshake on downlink c2s, got %d bytes", downProxy.c2sBytes.Load())
	}
}
