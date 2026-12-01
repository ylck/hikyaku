package proxy

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
)

const (
	tlsRecordHandshake  = 0x16
	tlsRecordChangeSpec = 0x14
	tlsRecordAppData    = 0x17
	tlsHandshakeClient  = 0x01
	tlsHandshakeServer  = 0x02
	tlsMaxRecordPayload = 16384
	tlsMaxHandshakeSize = 16384
)

var (
	tlsChangeCipherSpec = []byte{tlsRecordChangeSpec, 0x03, 0x03, 0x00, 0x01, 0x01}
	errInvalidTLS       = errors.New("invalid TLS obfuscation framing")
)

type prefixConn struct {
	net.Conn
	prefix []byte
}

func (c *prefixConn) Read(b []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(b, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(b)
}

// tlsRecordConn wraps a TCP carrier in TLS 1.3 record framing (0x17 0x03 0x03 <len>)
// with a synthetic ServerHello emitted once on the server's initial response write
// and consumed transparently before the client's first read.
type tlsRecordConn struct {
	net.Conn

	rmu         sync.Mutex
	isClient    bool
	gotSrvHello bool
	readPending []byte
	readBuf     []byte

	wmu             sync.Mutex
	needSrvHello    bool
	needClientCCS   bool
	clientSessionID [saltSize]byte
}

func newTLSClientConn(conn net.Conn) *tlsRecordConn {
	return &tlsRecordConn{
		Conn:          conn,
		isClient:      true,
		needClientCCS: true,
	}
}

func newTLSServerConn(conn net.Conn, clientSessionID [saltSize]byte) *tlsRecordConn {
	return &tlsRecordConn{
		Conn:            conn,
		needSrvHello:    true,
		clientSessionID: clientSessionID,
	}
}

func (c *tlsRecordConn) Read(b []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()

	if len(c.readPending) > 0 {
		n := copy(b, c.readPending)
		c.readPending = c.readPending[n:]
		return n, nil
	}

	if c.isClient && !c.gotSrvHello {
		serverSalt, err := readTLSServerHello(c.Conn)
		if err != nil {
			return 0, err
		}
		c.gotSrvHello = true
		n := copy(b, serverSalt)
		if n < len(serverSalt) {
			c.readPending = append(c.readPending[:0], serverSalt[n:]...)
		}
		return n, nil
	}

	for {
		var hdr [5]byte
		if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
			return 0, err
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen == 0 || recLen > tlsMaxRecordPayload+256 {
			return 0, fmt.Errorf("%w: record length %d", errInvalidTLS, recLen)
		}
		switch hdr[0] {
		case tlsRecordChangeSpec:
			if _, err := io.CopyN(io.Discard, c.Conn, int64(recLen)); err != nil {
				return 0, err
			}
			continue
		case tlsRecordAppData:
			if recLen <= len(b) {
				if _, err := io.ReadFull(c.Conn, b[:recLen]); err != nil {
					return 0, err
				}
				return recLen, nil
			}
			if cap(c.readBuf) < recLen {
				c.readBuf = make([]byte, recLen)
			}
			payload := c.readBuf[:recLen]
			if _, err := io.ReadFull(c.Conn, payload); err != nil {
				return 0, err
			}
			n := copy(b, payload)
			c.readPending = append(c.readPending[:0], payload[n:]...)
			return n, nil
		default:
			return 0, fmt.Errorf("%w: unexpected record type 0x%02x", errInvalidTLS, hdr[0])
		}
	}
}

func (c *tlsRecordConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()

	total := len(p)
	var stackBufs [12][]byte
	bufs := net.Buffers(stackBufs[:0])

	if c.needClientCCS {
		c.needClientCCS = false
		bufs = append(bufs, tlsChangeCipherSpec)
	}

	var srvHelloStack [192]byte
	if c.needSrvHello {
		if len(p) < saltSize {
			return 0, fmt.Errorf("%w: missing server salt", errInvalidTLS)
		}
		c.needSrvHello = false
		sh := appendTLSServerHello(srvHelloStack[:0], p[:saltSize], c.clientSessionID[:])
		sh = append(sh, tlsChangeCipherSpec...)
		bufs = append(bufs, sh)
		p = p[saltSize:]
	}

	var hdrStack [4][5]byte
	hdrIdx := 0
	for len(p) > 0 {
		n := min(len(p), tlsMaxRecordPayload)
		var hdr []byte
		if hdrIdx < len(hdrStack) {
			hdr = hdrStack[hdrIdx][:]
			hdrIdx++
		} else {
			hdr = make([]byte, 5)
		}
		hdr[0], hdr[1], hdr[2], hdr[3], hdr[4] = tlsRecordAppData, 0x03, 0x03, byte(n>>8), byte(n)
		bufs = append(bufs, hdr, p[:n])
		p = p[n:]
	}

	if len(bufs) == 0 {
		return total, nil
	}
	if _, err := bufs.WriteTo(c.Conn); err != nil {
		return 0, err
	}
	return total, nil
}

func isTLSClientHelloPrefix(head []byte) bool {
	return len(head) >= 6 &&
		head[0] == tlsRecordHandshake &&
		head[1] == 0x03 &&
		(head[2] == 0x01 || head[2] == 0x03) &&
		head[5] == tlsHandshakeClient
}

func buildTLSClientHello(sni string, clientSalt, helloBytes []byte) []byte {
	var ext bytes.Buffer
	// server_name (0x0000)
	if sni != "" {
		sniBytes := []byte(sni)
		writeUint16(&ext, 0x0000)
		writeUint16(&ext, uint16(len(sniBytes)+5))
		writeUint16(&ext, uint16(len(sniBytes)+3))
		ext.WriteByte(0x00)
		writeUint16(&ext, uint16(len(sniBytes)))
		ext.Write(sniBytes)
	}
	// ec_point_formats (0x000b): uncompressed
	ext.Write([]byte{0x00, 0x0b, 0x00, 0x02, 0x01, 0x00})
	// supported_groups (0x000a): x25519, secp256r1
	ext.Write([]byte{0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17})
	// alpn (0x0010): h2, http/1.1
	ext.Write([]byte{0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c, 0x02, 'h', '2', 0x08, 'h', 't', 't', 'p', '/', '1', '.', '1'})
	// signature_algorithms (0x000d)
	ext.Write([]byte{0x00, 0x0d, 0x00, 0x08, 0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01})
	// supported_versions (0x002b): TLS 1.3, TLS 1.2
	ext.Write([]byte{0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03})
	// psk_key_exchange_modes (0x002d): psk_dhe_ke
	ext.Write([]byte{0x00, 0x2d, 0x00, 0x02, 0x01, 0x01})
	// key_share (0x0033): x25519 32B carrying helloBytes[32:]
	var keyShare [32]byte
	rand.Read(keyShare[:])
	copy(keyShare[:], helloBytes[saltSize:])
	ext.Write([]byte{0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20})
	ext.Write(keyShare[:])

	var hs bytes.Buffer
	hs.Write([]byte{0x03, 0x03}) // legacy_version TLS 1.2
	hs.Write(clientSalt[:saltSize])
	hs.WriteByte(saltSize)
	hs.Write(helloBytes[:saltSize]) // legacy_session_id = helloBytes[0:32]
	// cipher_suites: TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256
	hs.Write([]byte{0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03})
	// compression_methods: null
	hs.Write([]byte{0x01, 0x00})
	writeUint16(&hs, uint16(ext.Len()))
	hs.Write(ext.Bytes())

	hsLen := hs.Len()
	recLen := 4 + hsLen
	out := make([]byte, 0, 5+recLen)
	out = append(out, tlsRecordHandshake, 0x03, 0x01, byte(recLen>>8), byte(recLen))
	out = append(out, tlsHandshakeClient, byte(hsLen>>16), byte(hsLen>>8), byte(hsLen))
	out = append(out, hs.Bytes()...)
	return out
}

func readTLSClientHello(r io.Reader, head []byte) (clientSalt []byte, sessionID [saltSize]byte, keyShare []byte, err error) {
	recLen := int(binary.BigEndian.Uint16(head[3:5]))
	if recLen < 43 || recLen > tlsMaxHandshakeSize {
		return nil, sessionID, nil, fmt.Errorf("%w: ClientHello record length %d", errInvalidTLS, recLen)
	}
	rec := make([]byte, recLen)
	copied := copy(rec, head[5:])
	if _, err := io.ReadFull(r, rec[copied:]); err != nil {
		return nil, sessionID, nil, err
	}
	if rec[0] != tlsHandshakeClient {
		return nil, sessionID, nil, fmt.Errorf("%w: handshake type 0x%02x", errInvalidTLS, rec[0])
	}
	hsLen := int(rec[1])<<16 | int(rec[2])<<8 | int(rec[3])
	if 4+hsLen > len(rec) || hsLen < 2+saltSize+1+saltSize+2+1+2 {
		return nil, sessionID, nil, fmt.Errorf("%w: ClientHello length %d", errInvalidTLS, hsLen)
	}
	pos := 4
	pos += 2 // legacy_version
	clientSalt = append([]byte(nil), rec[pos:pos+saltSize]...)
	pos += saltSize
	sessLen := int(rec[pos])
	pos++
	if sessLen != saltSize || pos+sessLen+2 > len(rec) {
		return nil, sessionID, nil, fmt.Errorf("%w: session id length %d", errInvalidTLS, sessLen)
	}
	copy(sessionID[:], rec[pos:pos+saltSize])
	pos += sessLen

	csLen := int(binary.BigEndian.Uint16(rec[pos : pos+2]))
	pos += 2
	if pos+csLen+1 > len(rec) {
		return nil, sessionID, nil, fmt.Errorf("%w: cipher suites truncated", errInvalidTLS)
	}
	pos += csLen

	compLen := int(rec[pos])
	pos++
	if pos+compLen+2 > len(rec) {
		return nil, sessionID, nil, fmt.Errorf("%w: compression methods truncated", errInvalidTLS)
	}
	pos += compLen

	extLen := int(binary.BigEndian.Uint16(rec[pos : pos+2]))
	pos += 2
	if pos+extLen > len(rec) {
		return nil, sessionID, nil, fmt.Errorf("%w: extensions truncated", errInvalidTLS)
	}
	extEnd := pos + extLen
	for pos+4 <= extEnd {
		eType := binary.BigEndian.Uint16(rec[pos : pos+2])
		eLen := int(binary.BigEndian.Uint16(rec[pos+2 : pos+4]))
		pos += 4
		if pos+eLen > extEnd {
			return nil, sessionID, nil, fmt.Errorf("%w: extension 0x%04x truncated", errInvalidTLS, eType)
		}
		eBody := rec[pos : pos+eLen]
		pos += eLen
		if eType == 0x0033 && len(eBody) >= 2 {
			sharesLen := int(binary.BigEndian.Uint16(eBody[:2]))
			if 2+sharesLen <= len(eBody) && sharesLen >= 4 {
				kLen := int(binary.BigEndian.Uint16(eBody[4:6]))
				if 6+kLen <= 2+sharesLen && kLen > 0 {
					keyShare = append([]byte(nil), eBody[6:6+kLen]...)
					break
				}
			}
		}
	}
	if len(keyShare) == 0 {
		return nil, sessionID, nil, fmt.Errorf("%w: missing key_share payload", errInvalidTLS)
	}
	return clientSalt, sessionID, keyShare, nil
}

func appendTLSServerHello(dst, serverSalt, sessionID []byte) []byte {
	var keyShare [32]byte
	rand.Read(keyShare[:])

	const extLen = 6 + 40
	hsLen := 2 + saltSize + 1 + len(sessionID) + 2 + 1 + 2 + extLen
	recLen := 4 + hsLen

	dst = append(dst, tlsRecordHandshake, 0x03, 0x03, byte(recLen>>8), byte(recLen))
	dst = append(dst, tlsHandshakeServer, byte(hsLen>>16), byte(hsLen>>8), byte(hsLen))
	dst = append(dst, 0x03, 0x03) // legacy_version TLS 1.2
	dst = append(dst, serverSalt[:saltSize]...)
	dst = append(dst, byte(len(sessionID)))
	dst = append(dst, sessionID...)
	dst = append(dst, 0x13, 0x01) // TLS_AES_128_GCM_SHA256
	dst = append(dst, 0x00)       // compression null
	dst = append(dst, byte(extLen>>8), byte(extLen))
	// supported_versions (0x002b): TLS 1.3
	dst = append(dst, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04)
	// key_share (0x0033): x25519 32B
	dst = append(dst, 0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20)
	dst = append(dst, keyShare[:]...)
	return dst
}

func readTLSServerHello(r io.Reader) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != tlsRecordHandshake {
		return nil, fmt.Errorf("%w: expected ServerHello record, got 0x%02x", errInvalidTLS, hdr[0])
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen < 4+2+saltSize || recLen > tlsMaxHandshakeSize {
		return nil, fmt.Errorf("%w: ServerHello length %d", errInvalidTLS, recLen)
	}
	rec := make([]byte, recLen)
	if _, err := io.ReadFull(r, rec); err != nil {
		return nil, err
	}
	if rec[0] != tlsHandshakeServer {
		return nil, fmt.Errorf("%w: expected ServerHello handshake, got 0x%02x", errInvalidTLS, rec[0])
	}
	salt := make([]byte, saltSize)
	copy(salt, rec[6:6+saltSize])
	return salt, nil
}

func writeUint16(buf *bytes.Buffer, v uint16) {
	buf.WriteByte(byte(v >> 8))
	buf.WriteByte(byte(v))
}
