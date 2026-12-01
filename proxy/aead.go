package proxy

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	saltSize = 32
	// maxChunk is the longest chunk a sender writes.
	maxChunk = maxRecvChunk
	// maxRecvChunk is the longest chunk a receiver accepts, the most a 15-bit length
	// holds.
	maxRecvChunk = 1<<15 - 1
	// readBuffer is the carrier's read buffer; a server allocates it only once the
	// client's hello authenticates.
	readBuffer = 64 << 10
	// helloVersion is the wire protocol version; every format before the first
	// release is 0, and numbering starts there.
	helloVersion = 0
	// helloSplitUp and helloSplitDown identify the two halves of a split
	// uplink/downlink carrier carrying the same encrypted framing and smux stream.
	helloSplitUp   = 0x80
	helloSplitDown = 0x81

	replayGeneration     = 12 * time.Hour
	replayGenerationSize = 100_000

	// controlFlag marks a chunk as a carrier control message rather than smux data;
	// chunks are at most maxRecvChunk long, so the length's top bit is free.
	controlFlag = 0x8000
)

var (
	ErrReplay       = errors.New("replayed handshake")
	ErrSplitTimeout = errors.New("split carrier pairing timed out")
)

// ReplayFilter remembers client salts in two generations: a new one starts once the
// current one is replayGeneration old or holds replayGenerationSize salts, and the
// oldest is dropped, so a salt is remembered for one to two generations. Salts are
// random, so their first 8 bytes are key enough.
type ReplayFilter struct {
	mu       sync.Mutex
	current  map[uint64]struct{}
	previous map[uint64]struct{}
	started  time.Time
}

func NewReplayFilter() *ReplayFilter {
	return &ReplayFilter{current: make(map[uint64]struct{}), previous: make(map[uint64]struct{}), started: time.Now()}
}

func (f *ReplayFilter) seen(salt []byte) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := binary.BigEndian.Uint64(salt)
	if _, ok := f.current[key]; ok {
		return true
	}
	_, ok := f.previous[key]
	return ok
}

func (f *ReplayFilter) firstSeen(salt []byte, now time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := binary.BigEndian.Uint64(salt)
	if _, ok := f.current[key]; ok {
		return false
	}
	if _, ok := f.previous[key]; ok {
		return false
	}
	if now.Sub(f.started) >= replayGeneration || len(f.current) >= replayGenerationSize {
		f.previous, f.current, f.started = f.current, make(map[uint64]struct{}), now
	}
	f.current[key] = struct{}{}
	return true
}

// SplitHub pairs split uplink and downlink TCP connections carrying the same client salt.
type SplitHub struct {
	mu    sync.Mutex
	slots map[[saltSize]byte]*splitSlot
}

type splitSlot struct {
	downConn net.Conn
	taken    chan struct{}
	downCh   chan net.Conn
}

func NewSplitHub() *SplitHub {
	return &SplitHub{slots: make(map[[saltSize]byte]*splitSlot)}
}

func (h *SplitHub) pairUp(salt [saltSize]byte, timeout time.Duration) (net.Conn, error) {
	h.mu.Lock()
	slot := h.slots[salt]
	if slot != nil && slot.downConn != nil {
		down := slot.downConn
		delete(h.slots, salt)
		close(slot.taken)
		h.mu.Unlock()
		return down, nil
	}
	if slot != nil {
		h.mu.Unlock()
		return nil, ErrReplay
	}
	slot = &splitSlot{downCh: make(chan net.Conn, 1)}
	h.slots[salt] = slot
	h.mu.Unlock()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case down := <-slot.downCh:
		return down, nil
	case <-timer.C:
		h.mu.Lock()
		if h.slots[salt] == slot {
			delete(h.slots, salt)
			h.mu.Unlock()
			return nil, ErrSplitTimeout
		}
		h.mu.Unlock()
		return <-slot.downCh, nil
	}
}

func (h *SplitHub) pairDown(salt [saltSize]byte, down net.Conn, replay *ReplayFilter, timeout time.Duration) error {
	h.mu.Lock()
	slot := h.slots[salt]
	if slot != nil {
		if slot.downCh == nil {
			h.mu.Unlock()
			return errors.New("duplicate split downlink")
		}
		delete(h.slots, salt)
		slot.downCh <- down
		h.mu.Unlock()
		return nil
	}
	if replay.seen(salt[:]) {
		h.mu.Unlock()
		return ErrReplay
	}
	slot = &splitSlot{downConn: down, taken: make(chan struct{})}
	h.slots[salt] = slot
	h.mu.Unlock()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-slot.taken:
		return nil
	case <-timer.C:
		h.mu.Lock()
		if h.slots[salt] == slot {
			delete(h.slots, salt)
			h.mu.Unlock()
			return ErrSplitTimeout
		}
		h.mu.Unlock()
		<-slot.taken
		return nil
	}
}

// Conn encrypts a carrier with AES-256-GCM in length-prefixed chunks. Each Write
// becomes as few chunks as possible, so a smux frame never straddles two chunks.
// Reads are expected from one goroutine at a time, as smux does; writes are
// serialized, so control messages can go out while smux writes.
// In split mode, Conn writes to Conn (uplink on client, downlink on server) and
// reads from readConn (downlink on client, uplink on server).
type Conn struct {
	net.Conn
	readConn net.Conn
	r        *bufio.Reader

	open      cipher.AEAD
	openNonce [12]byte
	rbuf      []byte
	pending   []byte

	wmu       sync.Mutex
	seal      cipher.AEAD
	sealNonce [12]byte
	wbuf      []byte
	wlen      [2]byte

	psk        []byte
	clientSalt []byte
	acked      atomic.Bool

	control  func(cmd byte, body []byte)
	lastRead atomic.Int64 // unix nanoseconds of the last authenticated chunk
	lastData atomic.Int64 // unix nanoseconds of the last chunk carrying smux data
	lastSent atomic.Int64 // unix nanoseconds of the last smux data written
	// receiving is set while a smux data chunk's payload is still arriving.
	receiving atomic.Bool
	readErr   atomic.Pointer[error]
}

// ClientHandshake sends the client salt and hello and returns at once, so streams
// can follow in the same flight. The server's acknowledgement is checked on the
// first Read; until then the PSK is unconfirmed.
func ClientHandshake(conn net.Conn, psk []byte) (*Conn, error) {
	return ClientHandshakeTLS(conn, psk, "")
}

// ClientHandshakeTLS behaves like ClientHandshake, optionally wrapping the carrier
// in a synthetic TLS 1.3 ClientHello/ServerHello and ApplicationData record stream
// when tlsSNI is non-empty.
func ClientHandshakeTLS(conn net.Conn, psk []byte, tlsSNI string) (*Conn, error) {
	clientSalt := make([]byte, saltSize)
	rand.Read(clientSalt)
	seal, err := newAEAD(psk, clientSalt, "hikyaku c2s")
	if err != nil {
		return nil, err
	}
	var nonce [12]byte
	helloBytes, nextNonce := sealHello(seal, nonce, helloVersion)

	wireConn := conn
	if tlsSNI != "" {
		pkt := buildTLSClientHello(tlsSNI, clientSalt, helloBytes)
		if _, err := conn.Write(pkt); err != nil {
			return nil, err
		}
		wireConn = newTLSClientConn(conn)
	} else {
		buf := make([]byte, 0, len(clientSalt)+len(helloBytes))
		buf = append(buf, clientSalt...)
		buf = append(buf, helloBytes...)
		if _, err := conn.Write(buf); err != nil {
			return nil, err
		}
	}

	c := newConn(wireConn)
	c.r = bufio.NewReaderSize(wireConn, readBuffer)
	c.psk = psk
	c.clientSalt = clientSalt
	c.seal = seal
	c.sealNonce = nextNonce
	return c, nil
}

// ClientSplitHandshake sends split uplink and downlink hellos sharing one clientSalt,
// keeping the exact encrypted chunk and smux framing while separating write (upConn)
// and read (downConn) paths.
func ClientSplitHandshake(upConn, downConn net.Conn, psk []byte) (*Conn, error) {
	return ClientSplitHandshakeTLS(upConn, downConn, psk, "")
}

// ClientSplitHandshakeTLS behaves like ClientSplitHandshake, optionally wrapping both
// half-connections in TLS 1.3 record framing when tlsSNI is non-empty.
func ClientSplitHandshakeTLS(upConn, downConn net.Conn, psk []byte, tlsSNI string) (*Conn, error) {
	clientSalt := make([]byte, saltSize)
	rand.Read(clientSalt)
	seal, err := newAEAD(psk, clientSalt, "hikyaku c2s")
	if err != nil {
		return nil, err
	}
	downSeal, err := newAEAD(psk, clientSalt, "hikyaku down")
	if err != nil {
		return nil, err
	}

	var nonce [12]byte
	upHello, nextNonce := sealHello(seal, nonce, helloSplitUp)
	var downNonce [12]byte
	downHello, _ := sealHello(downSeal, downNonce, helloSplitDown)

	wireUp, wireDown := upConn, downConn
	if tlsSNI != "" {
		if _, err := upConn.Write(buildTLSClientHello(tlsSNI, clientSalt, upHello)); err != nil {
			return nil, err
		}
		if _, err := downConn.Write(buildTLSClientHello(tlsSNI, clientSalt, downHello)); err != nil {
			return nil, err
		}
		wireUp = newTLSClientConn(upConn)
		wireDown = newTLSClientConn(downConn)
	} else {
		upBuf := make([]byte, 0, len(clientSalt)+len(upHello))
		upBuf = append(upBuf, clientSalt...)
		upBuf = append(upBuf, upHello...)
		if _, err := upConn.Write(upBuf); err != nil {
			return nil, err
		}
		downBuf := make([]byte, 0, len(clientSalt)+len(downHello))
		downBuf = append(downBuf, clientSalt...)
		downBuf = append(downBuf, downHello...)
		if _, err := downConn.Write(downBuf); err != nil {
			return nil, err
		}
	}

	c := newSplitConn(wireUp, wireDown)
	c.r = bufio.NewReaderSize(wireDown, readBuffer)
	c.psk = psk
	c.clientSalt = clientSalt
	c.seal = seal
	c.sealNonce = nextNonce
	return c, nil
}

func sealHello(seal cipher.AEAD, nonce [12]byte, hello byte) ([]byte, [12]byte) {
	var wlen [2]byte
	binary.BigEndian.PutUint16(wlen[:], 1)
	buf := make([]byte, 0, 2+seal.Overhead()+1+seal.Overhead())
	buf = seal.Seal(buf, nonce[:], wlen[:], nil)
	increment(&nonce)
	buf = seal.Seal(buf, nonce[:], []byte{hello}, nil)
	increment(&nonce)
	return buf, nonce
}

func ServerHandshake(conn net.Conn, psk []byte, replay *ReplayFilter) (*Conn, error) {
	return ServerAccept(conn, psk, replay, nil, 0)
}

// ServerAccept handles both symmetric carriers and paired split uplink/downlink
// carriers. For a split downlink half that was handed off to its uplink carrier, it
// returns (nil, nil), and the caller must leave conn open for the paired Conn.
func ServerAccept(conn net.Conn, psk []byte, replay *ReplayFilter, hub *SplitHub, pairTimeout time.Duration) (*Conn, error) {
	var head [6]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return nil, err
	}

	var (
		clientSalt []byte
		header     []byte
		payload    []byte
		wireConn   net.Conn
		c2sOpen    cipher.AEAD
		err        error
	)

	if isTLSClientHelloPrefix(head[:]) {
		var sessionID [saltSize]byte
		var keyShare []byte
		clientSalt, sessionID, keyShare, err = readTLSClientHello(conn, head[:])
		if err != nil {
			return nil, err
		}
		c2sOpen, err = newAEAD(psk, clientSalt, "hikyaku c2s")
		if err != nil {
			return nil, err
		}
		overhead := c2sOpen.Overhead()
		need := 2 + overhead + 1 + overhead
		if saltSize+len(keyShare) < need {
			return nil, fmt.Errorf("read client hello: %w", errInvalidTLS)
		}
		rawHello := make([]byte, 0, saltSize+len(keyShare))
		rawHello = append(rawHello, sessionID[:]...)
		rawHello = append(rawHello, keyShare...)
		header = rawHello[:2+overhead]
		payload = rawHello[2+overhead : need]
		wireConn = newTLSServerConn(conn, sessionID)
	} else {
		rawConn := &prefixConn{Conn: conn, prefix: head[:]}
		clientSalt = make([]byte, saltSize)
		if _, err := io.ReadFull(rawConn, clientSalt); err != nil {
			return nil, err
		}
		c2sOpen, err = newAEAD(psk, clientSalt, "hikyaku c2s")
		if err != nil {
			return nil, err
		}
		overhead := c2sOpen.Overhead()
		header = make([]byte, 2+overhead)
		if _, err := io.ReadFull(rawConn, header); err != nil {
			return nil, fmt.Errorf("read client hello: %w", err)
		}
		payload = make([]byte, 1+overhead)
		if _, err := io.ReadFull(rawConn, payload); err != nil {
			return nil, fmt.Errorf("read client hello: %w", err)
		}
		wireConn = conn
	}

	hello, c2sNonce, c2sErr := decryptHello(c2sOpen, header, payload)
	if c2sErr == nil {
		if hello == helloSplitUp {
			if hub == nil {
				return nil, errors.New("split carrier not enabled")
			}
			if replay.seen(clientSalt) {
				return nil, ErrReplay
			}
			var saltKey [saltSize]byte
			copy(saltKey[:], clientSalt)
			downConn, err := hub.pairUp(saltKey, pairTimeout)
			if err != nil {
				return nil, err
			}
			if !replay.firstSeen(clientSalt, time.Now()) {
				downConn.Close()
				return nil, ErrReplay
			}
			downConn.SetDeadline(time.Time{})
			wireConn.SetDeadline(time.Time{})
			c := newSplitConn(downConn, wireConn)
			c.open = c2sOpen
			c.openNonce = c2sNonce
			c.r = bufio.NewReaderSize(wireConn, readBuffer)
			serverSalt := make([]byte, saltSize)
			rand.Read(serverSalt)
			if c.seal, err = newAEAD(psk, append(serverSalt, clientSalt...), "hikyaku s2c"); err != nil {
				downConn.Close()
				return nil, err
			}
			if err := c.writeWithPrefix(serverSalt, []byte{helloVersion}, 0); err != nil {
				downConn.Close()
				return nil, err
			}
			return c, nil
		}
		if !replay.firstSeen(clientSalt, time.Now()) {
			return nil, ErrReplay
		}

		c := newConn(wireConn)
		c.open = c2sOpen
		c.openNonce = c2sNonce
		c.r = bufio.NewReaderSize(wireConn, readBuffer)
		version := min(hello, helloVersion)
		serverSalt := make([]byte, saltSize)
		rand.Read(serverSalt)
		if c.seal, err = newAEAD(psk, append(serverSalt, clientSalt...), "hikyaku s2c"); err != nil {
			return nil, err
		}
		if err := c.writeWithPrefix(serverSalt, []byte{version}, 0); err != nil {
			return nil, err
		}
		return c, nil
	}

	if hub != nil {
		downOpen, err := newAEAD(psk, clientSalt, "hikyaku down")
		if err == nil {
			downHello, _, downErr := decryptHello(downOpen, header, payload)
			if downErr == nil && downHello == helloSplitDown {
				var saltKey [saltSize]byte
				copy(saltKey[:], clientSalt)
				if err := hub.pairDown(saltKey, wireConn, replay, pairTimeout); err != nil {
					return nil, err
				}
				return nil, nil
			}
		}
	}

	return nil, fmt.Errorf("read client hello: %w", c2sErr)
}

func decryptHello(open cipher.AEAD, header, payload []byte) (byte, [12]byte, error) {
	var nonce [12]byte
	var lenBuf [2]byte
	length, err := open.Open(lenBuf[:0], nonce[:], header, nil)
	if err != nil {
		return 0, nonce, err
	}
	increment(&nonce)
	if binary.BigEndian.Uint16(length) != 1 {
		return 0, nonce, errors.New("unexpected client hello")
	}
	var helloBuf [1]byte
	hello, err := open.Open(helloBuf[:0], nonce[:], payload, nil)
	if err != nil {
		return 0, nonce, err
	}
	increment(&nonce)
	return hello[0], nonce, nil
}

// readHello reads the client's one-byte hello chunk with exact reads, before the
// server has any buffers.
func (c *Conn) readHello() (byte, error) {
	overhead := c.open.Overhead()
	header := make([]byte, 2+overhead)
	if _, err := io.ReadFull(c.Conn, header); err != nil {
		return 0, err
	}
	payload := make([]byte, 1+overhead)
	if _, err := io.ReadFull(c.Conn, payload); err != nil {
		return 0, err
	}
	hello, nonce, err := decryptHello(c.open, header, payload)
	c.openNonce = nonce
	return hello, err
}

func newConn(conn net.Conn) *Conn {
	return newSplitConn(conn, conn)
}

func newSplitConn(writeConn, readConn net.Conn) *Conn {
	c := &Conn{Conn: writeConn, readConn: readConn}
	// Counting from creation makes a carrier that never hears back look silent.
	c.lastRead.Store(time.Now().UnixNano())
	c.lastData.Store(c.lastRead.Load())
	return c
}

func (c *Conn) Close() error {
	err := c.Conn.Close()
	if c.readConn != nil && c.readConn != c.Conn {
		return errors.Join(err, c.readConn.Close())
	}
	return err
}

func (c *Conn) SetDeadline(t time.Time) error {
	err := c.Conn.SetDeadline(t)
	if c.readConn != nil && c.readConn != c.Conn {
		return errors.Join(err, c.readConn.SetDeadline(t))
	}
	return err
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	if c.readConn != nil {
		return c.readConn.SetReadDeadline(t)
	}
	return c.Conn.SetReadDeadline(t)
}

func newAEAD(psk, salt []byte, info string) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, psk, salt, info, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// LastRead reports when the peer's most recent chunk arrived.
func (c *Conn) LastRead() time.Time {
	return time.Unix(0, c.lastRead.Load())
}

// LastData reports when the peer's most recent smux data arrived; control messages
// do not count.
func (c *Conn) LastData() time.Time {
	return time.Unix(0, c.lastData.Load())
}

// ReceivingData reports whether a chunk of smux data is partly received, which
// LastData only shows once the whole chunk has arrived.
func (c *Conn) ReceivingData() bool {
	return c.receiving.Load()
}

// LastSent reports when smux data was last written; control messages do not count.
func (c *Conn) LastSent() time.Time {
	return time.Unix(0, c.lastSent.Load())
}

// Acked reports whether the server has acknowledged a client handshake.
func (c *Conn) Acked() bool {
	return c.acked.Load()
}

// OnControl sets the handler for the peer's control messages; set it before smux
// starts reading. It runs on the reading goroutine, so it must not block, and body
// is only valid during the call.
func (c *Conn) OnControl(handle func(cmd byte, body []byte)) {
	c.control = handle
}

// WriteControl sends a control message, which smux on the other side never sees.
func (c *Conn) WriteControl(cmd byte, body []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	var stack [64]byte
	if 1+len(body) <= len(stack) {
		stack[0] = cmd
		copy(stack[1:], body)
		return c.writeWithPrefix(nil, stack[:1+len(body)], controlFlag)
	}
	return c.writeWithPrefix(nil, append([]byte{cmd}, body...), controlFlag)
}

// ReadErr returns the first error the carrier hit while reading, if any.
func (c *Conn) ReadErr() error {
	if err := c.readErr.Load(); err != nil {
		return *err
	}
	return nil
}

func (c *Conn) Read(b []byte) (int, error) {
	// Errors are sticky, so a failed acknowledgement can never be skipped by reading again.
	if err := c.ReadErr(); err != nil {
		return 0, err
	}
	if len(c.pending) == 0 {
		err := c.awaitAck()
		var p []byte
		if err == nil {
			p, err = c.readChunk(true)
		}
		if err != nil {
			// smux ends streams with frames of its own, so the carrier itself ending,
			// even cleanly between chunks, cuts off whatever its streams were sending.
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			// Storing &err would move err to the heap on every read that fetches a chunk.
			stored := err
			c.readErr.CompareAndSwap(nil, &stored)
			return 0, err
		}
		c.pending = p
	}
	n := copy(b, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

// awaitAck finishes a client handshake on the first Read: the server salt and
// acknowledgement arrive after whatever the client already sent behind its hello.
func (c *Conn) awaitAck() error {
	if c.open != nil {
		return nil
	}
	serverSalt := make([]byte, saltSize)
	if _, err := io.ReadFull(c.r, serverSalt); err != nil {
		return err
	}
	// Binding the client salt keeps a recorded server response from being replayed to a new carrier.
	open, err := newAEAD(c.psk, append(serverSalt, c.clientSalt...), "hikyaku s2c")
	if err != nil {
		return err
	}
	c.open = open
	ack, err := c.readChunk(false)
	if err != nil {
		return fmt.Errorf("read server acknowledgement: %w", err)
	}
	if len(ack) != 1 {
		return errors.New("unexpected server acknowledgement")
	}
	if ack[0] != helloVersion {
		return fmt.Errorf("server speaks protocol version %d, this client speaks %d", ack[0], helloVersion)
	}
	c.acked.Store(true)
	return nil
}

func (c *Conn) Write(b []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.lastSent.Store(time.Now().UnixNano())
	if err := c.writeWithPrefix(nil, b, 0); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *Conn) writeWithPrefix(prefix, b []byte, flag uint16) error {
	c.wbuf = append(c.wbuf[:0], prefix...)
	for len(b) > 0 {
		n := min(len(b), maxChunk)
		binary.BigEndian.PutUint16(c.wlen[:], uint16(n)|flag)
		c.wbuf = c.seal.Seal(c.wbuf, c.sealNonce[:], c.wlen[:], nil)
		increment(&c.sealNonce)
		c.wbuf = c.seal.Seal(c.wbuf, c.sealNonce[:], b[:n], nil)
		increment(&c.sealNonce)
		b = b[n:]
	}
	_, err := c.Conn.Write(c.wbuf)
	return err
}

// readChunk returns the next chunk of smux data, handing control messages that
// arrive before it to the control handler, or failing on one unless controlAllowed.
func (c *Conn) readChunk(controlAllowed bool) ([]byte, error) {
	overhead := c.open.Overhead()
	if cap(c.rbuf) < maxRecvChunk+overhead {
		c.rbuf = make([]byte, maxRecvChunk+overhead)
	}
	for {
		header := c.rbuf[:2+overhead]
		if _, err := io.ReadFull(c.r, header); err != nil {
			return nil, err
		}
		length, err := c.open.Open(header[:0], c.openNonce[:], header, nil)
		if err != nil {
			return nil, err
		}
		increment(&c.openNonce)
		n := int(binary.BigEndian.Uint16(length))
		control := n&controlFlag != 0
		n &^= controlFlag
		if n == 0 || n > maxRecvChunk {
			return nil, fmt.Errorf("invalid chunk length %d", n)
		}
		payload := c.rbuf[:n+overhead]
		c.receiving.Store(!control)
		_, err = io.ReadFull(c.r, payload)
		c.receiving.Store(false)
		if err != nil {
			return nil, err
		}
		plain, err := c.open.Open(payload[:0], c.openNonce[:], payload, nil)
		if err != nil {
			return nil, err
		}
		increment(&c.openNonce)
		now := time.Now().UnixNano()
		c.lastRead.Store(now)
		if !control {
			c.lastData.Store(now)
			return plain, nil
		}
		if !controlAllowed {
			return nil, errors.New("unexpected control message")
		}
		if c.control != nil {
			c.control(plain[0], plain[1:])
		}
	}
}

func increment(nonce *[12]byte) {
	for i := range nonce {
		nonce[i]++
		if nonce[i] != 0 {
			return
		}
	}
}
