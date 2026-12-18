package model

import (
	"bytes"
	"crypto/sha1"
	"encoding/binary"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/http/httphi"
	"github.com/soypat/lneto/http/httpraw"
	"github.com/soypat/lneto/http/websocket"
)

// wsFrame is a frame as read by nextWSFrame, payload unmasked.
type wsFrame struct {
	op      websocket.FrameType
	fin     bool
	whole   bool // Payload was not cut short.
	payload []byte
}

// nextWSFrame decodes the leading frame of wire as RFC 6455 5.2 has it, independently of lneto.
// cutBad is set if wire ends within a header that already broke the protocol: both errors are right.
func nextWSFrame(wire []byte, masked bool) (f wsFrame, rest []byte, cutBad bool, err error) {
	if len(wire) < 2 {
		return f, nil, false, io.ErrUnexpectedEOF
	}
	f.op, f.fin = websocket.FrameType(wire[0]&0xf), wire[0]&0x80 != 0
	isMasked, isControl := wire[1]&0x80 != 0, f.op >= 8
	length := uint64(wire[1] & 0x7f)
	bad := wire[0]&0x70 != 0 || isMasked != masked || f.op > 2 && f.op < 8 || f.op > 10 || isControl && (!f.fin || length > 125)
	keyAt := 2
	if length == 126 {
		keyAt += 2
		if len(wire) >= keyAt {
			length = uint64(binary.BigEndian.Uint16(wire[2:]))
			bad = bad || length < 126
		}
	} else if length == 127 {
		keyAt += 8
		if len(wire) >= keyAt {
			length = binary.BigEndian.Uint64(wire[2:])
			bad = bad || length <= 0xffff || length>>63 != 0
		}
	}
	size := keyAt
	if isMasked {
		size += 4
	}
	if len(wire) < size {
		return f, nil, bad, io.ErrUnexpectedEOF
	} else if bad {
		return f, nil, false, websocket.StatusProtocolError
	}
	var key [4]byte
	copy(key[:], wire[keyAt:size])
	body := wire[size:]
	f.whole = uint64(len(body)) >= length
	if f.whole {
		body, rest = body[:length], body[length:]
	}
	f.payload = bytes.Clone(body)
	for i := range f.payload {
		f.payload[i] ^= key[i%4]
	}
	return f, rest, false, nil
}

type wsMessage struct {
	op      websocket.FrameType
	whole   bool
	dropped bool // Not read to its end: data is the start of it.
	data    []byte
	late    []byte // Read after failing to skip what remained, so from anywhere past data.
}

// wsOutcome is what a peer sending wire is to result in.
type wsOutcome struct {
	msgs    []wsMessage
	replies []wsFrame // Pongs and the Close frame.
	err     error
	cutBad  bool
	status  websocket.StatusCode
	reason  []byte
}

func wsReceive(wire []byte, masked bool) (out wsOutcome) {
	fail := func() wsOutcome {
		out.err = websocket.StatusProtocolError
		out.replies = append(out.replies, wsFrame{op: websocket.FrameClose, payload: []byte{1002 >> 8, 1002 & 0xff}})
		return out
	}
	inMsg := false
	for {
		f, rest, cutBad, err := nextWSFrame(wire, masked)
		if err == websocket.StatusProtocolError {
			return fail()
		} else if err != nil || f.op >= 8 && !f.whole {
			out.err, out.cutBad = io.ErrUnexpectedEOF, cutBad
			return out
		}
		switch f.op {
		case websocket.FramePing:
			out.replies = append(out.replies, wsFrame{op: websocket.FramePong, payload: f.payload})
		case websocket.FramePong:
		case websocket.FrameClose:
			out.status = websocket.StatusNoStatusRcvd
			if len(f.payload) == 1 {
				return fail()
			} else if len(f.payload) > 0 {
				code := binary.BigEndian.Uint16(f.payload)
				if code < 1000 || code >= 1004 && code <= 1006 || code >= 1015 && code < 3000 || code > 4999 {
					return fail()
				}
				out.status, out.reason = websocket.StatusCode(code), f.payload[2:]
			}
			out.replies = append(out.replies, wsFrame{op: f.op, payload: f.payload[:min(2, len(f.payload))]})
			out.err = io.EOF
			return out
		default:
			if (f.op == websocket.FrameContinuation) != inMsg {
				return fail()
			} else if !inMsg {
				out.msgs = append(out.msgs, wsMessage{op: f.op})
			}
			msg := &out.msgs[len(out.msgs)-1]
			msg.data = append(msg.data, f.payload...)
			if !f.whole {
				out.err = io.ErrUnexpectedEOF
				return out
			}
			msg.whole = f.fin
			inMsg = !f.fin
		}
		wire = rest
	}
}

// wsScript decides the size of reads and which time out. Past its end none do.
type wsScript struct{ b []byte }

func (s *wsScript) next() (v byte) {
	if len(s.b) == 0 {
		return 0xff
	}
	v, s.b = s.b[0], s.b[1:]
	return v
}

var wsSizes = [8]int{1, 2, 3, 7, 60, 131, 300, 80000}

// wsTransport reads in and writes to out, in memory.
type wsTransport struct {
	script    *wsScript
	in, out   *[]byte
	onEmpty   func() // Called on reading with in empty.
	interrupt bool   // Reads may time out.
	open      bool   // Reading with in empty times out instead of ending.
}

func (tr *wsTransport) Read(b []byte) (int, error) {
	s := tr.script.next()
	if tr.interrupt && s&0xf == 0 {
		return 0, os.ErrDeadlineExceeded
	} else if len(*tr.in) == 0 && tr.onEmpty != nil {
		tr.onEmpty()
	}
	n := copy(b[:min(len(b), wsSizes[s>>5])], *tr.in)
	*tr.in = (*tr.in)[n:]
	if len(*tr.in) == 0 && !tr.open && (n == 0 || s&0x10 != 0) {
		return n, io.EOF // Along with the last of the data too.
	} else if n == 0 {
		return 0, os.ErrDeadlineExceeded
	}
	return n, nil
}

func (tr *wsTransport) Write(b []byte) (int, error) {
	*tr.out = append(*tr.out, b...)
	return len(b), nil
}
func (tr *wsTransport) Close() error                     { return nil }
func (tr *wsTransport) SetDeadline(time.Time) error      { return nil }
func (tr *wsTransport) SetReadDeadline(time.Time) error  { return nil }
func (tr *wsTransport) SetWriteDeadline(time.Time) error { return nil }

func newWSConn(t *testing.T, rxSize, txSize int) *websocket.Conn {
	var ctr byte
	conn := new(websocket.Conn)
	err := conn.Configure(make([]byte, rxSize), make([]byte, txSize), websocket.Config{Entropy: func(dst []byte) (int, error) {
		for i := range dst {
			ctr += 0x35
			dst[i] = ctr
		}
		return len(dst), nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

func openWSClient(conn *websocket.Conn, tr *wsTransport) error {
	var hdr httpraw.HeaderV1
	hdr.Reset(make([]byte, 0, 512), 16)
	hdr.SetRequestTarget("/")
	hdr.Set("Host", "h")
	return conn.OpenClient(tr, &hdr, sha1.New())
}

// appendWSResponse appends the response that accepts req, the request of a client.
func appendWSResponse(dst, req []byte) []byte {
	_, req, _ = bytes.Cut(req, []byte("Sec-WebSocket-Key:"))
	key, _, _ := bytes.Cut(bytes.TrimSpace(req), []byte("\r\n"))
	dst = append(dst, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "...)
	return append(httpraw.AppendWebsocketAccept(dst, key, sha1.New()), "\r\n\r\n"...)
}

// FuzzWebsocketRecv has a websocket.Conn receive anything from its peer, through any buffer size and in reads of any size
// which may time out halfway. Messages, answers and errors must be those of the RFC, as read by wsReceive.
//
//	go test -run XXX -fuzz 'FuzzWebsocketRecv$' -fuzztime 5m -parallel 4 ./model/
func FuzzWebsocketRecv(f *testing.F) {
	for _, isClient := range []bool{false, true} {
		frame := func(b0 byte, payload string) (b []byte) {
			b = append(b, b0, byte(len(payload)))
			if len(payload) > 125 {
				b = binary.BigEndian.AppendUint16(append(b[:1], 126), uint16(len(payload)))
			}
			if !isClient {
				b[1] |= 0x80
				b = append(b, 0, 0, 0, 0)
			}
			return append(b, payload...)
		}
		long := string(bytes.Repeat([]byte("0123456789"), 40))
		hello := frame(0x81, "hello")
		fragmented := bytes.Join([][]byte{frame(0x02, long), frame(0x89, "ping"), frame(0x00, ""), frame(0x80, long)}, nil)
		closing := frame(0x88, "\x03\xe8bye")
		f.Add(isClient, uint8(0), []byte{}, bytes.Join([][]byte{hello, fragmented, closing}, nil))
		f.Add(isClient, uint8(1), []byte{1, 0x21, 0, 0x41, 2, 0x81, 0, 0x80, 0xff}, bytes.Join([][]byte{fragmented, hello, frame(0x88, "")}, nil))
		f.Add(isClient, uint8(0), []byte{3, 0x61, 0}, bytes.Join([][]byte{frame(0x01, "cut by close"), closing}, nil))
		f.Add(isClient, uint8(9), []byte{0x82}, bytes.Join([][]byte{hello, frame(0x80, "continues nothing")}, nil))
		f.Add(isClient, uint8(9), []byte{}, frame(0x88, "\x03\xf7")) // Status 1015 is not for sending.
		f.Add(isClient, uint8(9), []byte{0xe2, 0xff, 0}, fragmented[:500])
	}
	// Read returned the frame that followed as data, after a timeout skipping the rest of the message.
	f.Add(false, uint8(0), []byte("7"), []byte("\x01\x8c0000000000000000\x88\xe80000000"))
	f.Add(false, uint8(91), []byte("71a01"), []byte("\x81\x850000000000"))
	f.Fuzz(func(t *testing.T, isClient bool, rxSize uint8, script, wire []byte) {
		if len(wire) > 4096 || len(script) > 1024 {
			return
		}
		want := wsReceive(wire, !isClient)
		rx := &wsScript{b: script}
		var out []byte
		in := bytes.Clone(wire)
		tr := &wsTransport{script: rx, in: &in, out: &out}
		conn := newWSConn(t, websocket.MinBufferSize+int(rxSize), 512)
		if isClient {
			tr.onEmpty = func() {
				in = append(appendWSResponse(in, out), wire...)
				tr.onEmpty = nil
			}
			in = nil
			if err := openWSClient(conn, tr); err != nil {
				t.Fatal("opening client:", err)
			}
			out = nil
		} else if err := conn.OpenServer(tr); err != nil {
			t.Fatal(err)
		}
		tr.interrupt = true

		msgs, err := readWSMessages(t, conn, rx)
		if err != want.err && !(want.cutBad && err == websocket.StatusProtocolError) {
			t.Fatalf("want error %v, got %v", want.err, err)
		}
		if len(msgs) != len(want.msgs) {
			t.Fatalf("want %d messages, got %d:\n%+v\n%+v", len(want.msgs), len(msgs), want.msgs, msgs)
		}
		for i, got := range msgs {
			want := want.msgs[i]
			if !bytes.Contains(want.data[min(len(got.data), len(want.data)):], got.late) {
				t.Fatalf("message %d: read %q after %q of %q", i, got.late, got.data, want.data)
			}
			if got.dropped {
				want.data, want.whole = want.data[:min(len(got.data), len(want.data))], false
			}
			if got.op != want.op || got.whole != want.whole || !bytes.Equal(got.data, want.data) {
				t.Fatalf("message %d: want %v whole=%v %q, got %v whole=%v %q", i, want.op, want.whole, want.data, got.op, got.whole, got.data)
			}
		}
		if status, reason := conn.CloseStatus(nil); want.err == io.EOF && (status != want.status || !bytes.Equal(reason, want.reason)) ||
			want.err != io.EOF && status != 0 {
			t.Fatalf("want close status %d %q, got %d %q", want.status, want.reason, status, reason)
		}
		replies := want.replies
		if err != want.err {
			replies = append(replies, wsFrame{op: websocket.FrameClose, payload: []byte{1002 >> 8, 1002 & 0xff}})
		}
		for i, want := range replies {
			got, rest, _, err := nextWSFrame(out, isClient)
			if err != nil || !got.whole || got.op != want.op || !bytes.Equal(got.payload, want.payload) {
				t.Fatalf("answer %d: want %v %q, got %v %q (%v)", i, want.op, want.payload, got.op, got.payload, err)
			}
			out = rest
		}
		if len(out) > 0 {
			t.Fatalf("sent more than the %d answers due: %q", len(replies), out)
		}
	})
}

// readWSMessages reads until an error other than a timeout, in ways script picks.
func readWSMessages(t *testing.T, conn *websocket.Conn, script *wsScript) (msgs []wsMessage, err error) {
	isTimeout := func(err error) bool { return err == os.ErrDeadlineExceeded }
	// Called on failing to get to the next message.
	readNoMessage := func() {
		b := make([]byte, 300)
		n, err := conn.Read(b)
		if len(msgs) > 0 && !msgs[len(msgs)-1].whole {
			if last := &msgs[len(msgs)-1]; last.late == nil {
				last.late = b[:n]
			}
		} else if n != 0 || err != lneto.ErrBadState {
			t.Fatalf("read %d bytes at no message: %v", n, err)
		}
	}
	for {
		how := script.next()
		size := wsSizes[how>>5]
		var msg wsMessage
		if how&3 == 0 {
			dst := make([]byte, size-1)
			n, op, err := conn.ReadMessage(dst)
			if op == websocket.FrameContinuation {
				readNoMessage()
				if isTimeout(err) {
					continue
				}
				return msgs, err
			}
			msg.op, msg.data, msg.whole = op, dst[:n:n], err == nil
			if err != nil && err != lneto.ErrShortBuffer && !isTimeout(err) {
				msgs = append(msgs, msg)
				continue // Cut short, the next call tells why.
			}
		} else {
			op, err := conn.NextMessage()
			if err != nil {
				readNoMessage()
			}
			if isTimeout(err) {
				continue
			} else if err != nil {
				return msgs, err
			}
			msg.op = op
		}
		for !msg.whole {
			p := make([]byte, size)
			n, err := conn.Read(p)
			msg.data = append(msg.data, p[:n]...)
			if err == io.EOF {
				msg.whole = true
			} else if n == 0 && err == nil {
				t.Fatal("read nothing without error")
			} else if err != nil && !isTimeout(err) {
				break
			} else if how&3 == 3 {
				msg.dropped = true
				break
			}
		}
		msgs = append(msgs, msg)
	}
}

// FuzzWebsocketPair connects a client to a server through httphi and has both write, ping, read and close as script has it.
// Each message accepted for writing must be received as written, pings answered and neither may tell the other broke the protocol.
//
//	go test -run XXX -fuzz 'FuzzWebsocketPair$' -fuzztime 5m -parallel 4 ./model/
func FuzzWebsocketPair(f *testing.F) {
	f.Add(uint16(0), []byte{}, []byte{0, 10, 1, 200, 6, 0, 7, 0, 4, 0, 5, 0, 0, 255, 10, 3, 11, 4})
	f.Add(uint16(0x4321), []byte{0, 0x21, 0, 0x41}, []byte{2, 100, 4, 0, 2, 101, 0, 7, 1, 254, 9, 0x21, 8, 0x61, 10, 0})
	f.Add(uint16(0x0404), []byte{0xe1}, []byte{0, 255, 1, 255, 9, 0xe0, 5, 0, 11, 1, 1, 3, 0, 4})
	f.Fuzz(func(t *testing.T, sizes uint16, reads, script []byte) {
		if len(script) > 128 || len(reads) > 1024 {
			return
		}
		testWebsocketPair(t, sizes, reads, script)
	})
}

type wsPeer struct {
	conn    *websocket.Conn
	sent    []wsMessage // The last is being sent in fragments if not whole.
	rcvd    []wsMessage // As above.
	key     uint32      // Last returned by Ping. Only FuzzWebsocketNested.
	ping    uint32
	pinged  bool
	closed  bool // Wrote a Close frame.
	readErr error
}

func testWebsocketPair(t *testing.T, sizes uint16, reads, script []byte) {
	bufSize := func(sel uint16) int {
		return [8]int{websocket.MinBufferSize, 132, 200, 257, 1024, 70000, 131, 140}[sel&7]
	}
	rscript := &wsScript{b: reads}
	var toServer, toClient []byte
	clTr := &wsTransport{script: rscript, in: &toClient, out: &toServer, open: true}
	svTr := &wsTransport{script: rscript, in: &toServer, out: &toClient, open: true}
	// A client's request must fit its send buffer, OpenClient.
	peers := [2]wsPeer{
		{conn: newWSConn(t, bufSize(sizes), bufSize(sizes>>4)+128)},
		{conn: newWSConn(t, bufSize(sizes>>8), bufSize(sizes>>12))},
	}
	clTr.onEmpty = func() {
		clTr.onEmpty = nil
		var exch httphi.Exchange
		exch.Configure(httphi.ExchangeConfig{RawBuf: make([]byte, 1024), RequestBufferLim: 512, NumHeaderKVCap: 16})
		exch.Acquire(svTr)
		var mux httphi.MuxSlice
		mux.Handle("/", func(exch *httphi.Exchange) {
			if err := exch.AcceptWebsocket(peers[1].conn, sha1.New(), httphi.WebsocketConfig{}); err != nil {
				t.Fatal("accepting:", err)
			}
		})
		if err := httphi.Handle(&exch, &mux, backoffNone); err != nil {
			t.Fatal("serving handshake:", err)
		}
	}
	if err := openWSClient(peers[0].conn, clTr); err != nil {
		t.Fatal("opening client:", err)
	}
	clTr.interrupt, svTr.interrupt = true, true

	for i := 0; i+1 < len(script); i += 2 {
		who, arg := script[i]&1, script[i+1]
		p := &peers[who]
		switch script[i] >> 1 % 6 {
		case 0:
			p.write(t, arg, true)
		case 1:
			p.write(t, arg, arg&2 != 0)
		case 2:
			key, err := p.conn.Ping()
			if err == nil {
				p.ping, p.pinged = key, true
			} else if !p.closed && p.readErr == nil {
				t.Fatal("ping:", err)
			}
		case 3:
			for p.read(t, 80000) {
			}
		case 4:
			p.read(t, wsSizes[arg>>5])
		case 5:
			err := p.conn.CloseWrite(websocket.StatusCode(3000+int(arg)), "bye")
			if (err != nil) != (p.closed || p.readErr != nil) || err != nil && err != net.ErrClosed {
				t.Fatalf("close: %v, closed=%v readErr=%v", err, p.closed, p.readErr)
			}
			p.closed = true
		}
	}
	rscript.b = nil // No more timeouts.
	for range 3 {   // Messages, then the answers to what came among them.
		for i := range peers {
			for peers[i].read(t, 80000) {
			}
		}
	}
	for i := range peers {
		p, peer := &peers[i], &peers[1-i]
		if len(p.sent) != len(peer.rcvd) {
			t.Fatalf("peer %d sent %d messages, %d received", i, len(p.sent), len(peer.rcvd))
		}
		for j, want := range p.sent {
			got := peer.rcvd[j]
			if got.op != want.op || got.whole != want.whole || !bytes.Equal(got.data, want.data) {
				t.Fatalf("peer %d message %d: sent %v whole=%v len=%d, received %v whole=%v len=%d", i, j, want.op, want.whole, len(want.data), got.op, got.whole, len(got.data))
			}
		}
		if p.closed != (peer.readErr != nil) && !(peer.closed && peer.readErr != nil) {
			t.Fatalf("peer %d closed=%v, the other read error %v", i, p.closed, peer.readErr)
		}
		if p.pinged {
			done, err := p.conn.PingDone(p.ping)
			if !done && !p.closed && !peer.closed {
				t.Fatalf("peer %d: ping %d not answered: %v", i, p.ping, err)
			}
		}
	}
}

// write writes a message or fragment, whose length and type arg picks.
func (p *wsPeer) write(t *testing.T, arg byte, fin bool) {
	n := int(arg) * 2
	if arg == 255 {
		n = 70000 // Has a 64 bit length if the send buffer fits it.
	}
	inMsg := len(p.sent) > 0 && !p.sent[len(p.sent)-1].whole
	op := websocket.FrameText + websocket.FrameType(arg&1)
	if inMsg {
		op = p.sent[len(p.sent)-1].op
	}
	data := make([]byte, n)
	for i := range data {
		data[i] = arg + byte(len(p.sent)+i)
	}
	err := p.conn.WriteFragment(op, data, fin)
	if (err != nil) != (p.closed || p.readErr != nil) || err != nil && err != net.ErrClosed {
		t.Fatalf("write: %v, closed=%v readErr=%v", err, p.closed, p.readErr)
	} else if err != nil {
		return
	}
	if !inMsg {
		p.sent = append(p.sent, wsMessage{op: op})
	}
	msg := &p.sent[len(p.sent)-1]
	msg.data = append(msg.data, data...)
	msg.whole = fin
}

// read makes one call to read, returning false if there is nothing to receive.
func (p *wsPeer) read(t *testing.T, size int) bool {
	if p.readErr != nil {
		return false
	}
	var err error
	if len(p.rcvd) == 0 || p.rcvd[len(p.rcvd)-1].whole {
		var op websocket.FrameType
		op, err = p.conn.NextMessage()
		if err == nil {
			p.rcvd = append(p.rcvd, wsMessage{op: op})
			return true
		}
	} else {
		msg := &p.rcvd[len(p.rcvd)-1]
		b := make([]byte, size)
		var n int
		n, err = p.conn.Read(b)
		msg.data = append(msg.data, b[:n]...)
		if err == nil {
			return true
		} else if err == io.EOF {
			msg.whole = true
			return true
		} else if err == io.ErrUnexpectedEOF {
			_, err = p.conn.NextMessage() // Closed before the end of the message.
		}
	}
	if err == os.ErrDeadlineExceeded {
		return false
	} else if err != io.EOF {
		t.Fatal("read:", err)
	}
	p.readErr = err
	return false
}

// FuzzWebsocketNested has a websocket.Conn read while blocked on writing and write while blocked on reading, both from within the calls
// to its transport, as goroutines sharing it may. Writes to the transport and entropy may fail. What it sends must be whole messages
// as written, nothing after one cut short, and answers to all that its peer sent.
//
//	go test -run XXX -fuzz 'FuzzWebsocketNested$' -fuzztime 5m -parallel 4 ./model/
func FuzzWebsocketNested(f *testing.F) {
	for _, isClient := range []bool{false, true} {
		f.Add(isClient, uint8(0), []byte{0, 5, 1, 41, 5, 0, 3, 200, 0xe1, 2, 0, 0xe0, 4, 30, 0xe0, 3, 10, 0xe0, 7, 0})
		f.Add(isClient, uint8(0x35), []byte{2, 7, 0xe3, 3, 90, 0xe0, 5, 0, 0xe0, 0, 100, 0xe0, 1, 6, 6, 3, 0xe0, 2, 0xff})
		f.Add(isClient, uint8(0xff), []byte{9, 1, 3, 250, 0xe0, 0x20, 3, 1, 8, 2, 0, 9, 3, 250, 0xe1, 2, 0, 0xe0})
	}
	// Next message went on with one cut short for lack of entropy to send a ping within it.
	f.Add(true, uint8(0xff), []byte("01!A17000"))
	f.Fuzz(func(t *testing.T, isClient bool, sizes uint8, script []byte) {
		if len(script) > 256 {
			return
		}
		testWebsocketNested(t, isClient, sizes, script)
	})
}

type wsFault string

func (err wsFault) Error() string { return string(err) }

const (
	errWSEntropy wsFault = "entropy failed"
	errWSWrite   wsFault = "write failed"
)

// wsNested is the transport of its wsPeer and runs script on every call to it.
type wsNested struct {
	wsTransport      // For what it does not override.
	t                *testing.T
	p                wsPeer
	script           *wsScript
	isClient, isOpen bool
	rheld, wheld     bool // Reading or writing would wait on the call being made.

	in       []byte
	fed      []wsMessage // As wsPeer.sent.
	pings    [][]byte    // Payload of those fed.
	fedClose bool

	out        []byte    // Yet to make a whole frame.
	frames     []wsFrame // Sent by p.
	answered   int       // Pings fed up to the last answered.
	inMsg      bool      // Last data frame in frames has another follow.
	closing    bool      // Close frame is being or was sent.
	cut        bool      // A message was sent in part and can not go on.
	failed     bool      // A write to the transport did.
	entropyOps int       // Calls until one fails, 0 for none.
	writeOps   int
	noEntropy  int // Failed calls.
}

func (m *wsNested) Read(b []byte) (int, error) {
	if !m.isOpen {
		if len(m.out) > 0 {
			m.in, m.out = appendWSResponse(nil, m.out), nil
		}
		n := copy(b, m.in)
		m.in = m.in[n:]
		return n, nil
	}
	how := m.script.next()
	for range how & 3 {
		m.act()
	}
	n := copy(b[:min(len(b), wsSizes[how>>5])], m.in)
	m.in = m.in[n:]
	if n == 0 {
		return 0, os.ErrDeadlineExceeded
	}
	return n, nil
}

func (m *wsNested) Write(b []byte) (int, error) {
	if !m.isOpen {
		m.out = append(m.out, b...)
		return len(b), nil
	} else if m.failed {
		m.t.Fatalf("wrote %q after failing to write", b)
	}
	defer func(held bool) { m.wheld = held }(m.wheld)
	m.wheld = true
	m.closing = m.closing || b[0]&0xf == byte(websocket.FrameClose)
	how := m.script.next()
	for range how & 3 {
		m.act()
	}
	if m.writeOps > 0 {
		m.writeOps--
		if m.writeOps == 0 {
			m.failed = true
			return int(how) % len(b), errWSWrite
		}
	}
	m.out = append(m.out, b...)
	for len(m.out) > 0 {
		f, rest, _, err := nextWSFrame(m.out, m.isClient)
		if err == io.ErrUnexpectedEOF || err == nil && !f.whole {
			break
		} else if err != nil {
			m.t.Fatalf("sent invalid frame %q", m.out)
		}
		m.out = rest
		m.sent(f)
	}
	return len(b), nil
}

// sent checks a frame sent may follow those before.
func (m *wsNested) sent(f wsFrame) {
	if m.p.closed {
		m.t.Fatalf("sent %v after closing", f.op)
	}
	switch f.op {
	case websocket.FramePong:
		i := m.answered
		for i < len(m.pings) && !bytes.Equal(m.pings[i], f.payload) {
			i++
		}
		if i == len(m.pings) {
			m.t.Fatalf("pong %q answers no ping", f.payload)
		}
		m.answered = i + 1
	case websocket.FramePing:
		if len(f.payload) != 4 || binary.BigEndian.Uint32(f.payload) < m.p.ping {
			m.t.Fatalf("sent ping %q after %d", f.payload, m.p.ping)
		}
		m.p.ping, m.p.pinged = binary.BigEndian.Uint32(f.payload), true
	case websocket.FrameClose:
		m.p.closed = true
	default:
		if m.cut {
			m.t.Fatalf("sent %v %q after a message cut short", f.op, f.payload)
		} else if (f.op == websocket.FrameContinuation) != m.inMsg {
			m.t.Fatalf("sent %v with message begun=%v", f.op, m.inMsg)
		}
		m.inMsg = !f.fin
	}
	m.frames = append(m.frames, f)
}

func (m *wsNested) entropy(dst []byte) (int, error) {
	if m.entropyOps > 0 {
		m.entropyOps--
		if m.entropyOps == 0 {
			m.noEntropy++
			return 0, errWSEntropy
		}
	}
	for i := range dst {
		dst[i] = byte(len(m.frames)*7 + i + 1)
	}
	return len(dst), nil
}

// feed has p be sent a frame.
func (m *wsNested) feed(b0 byte, payload []byte) {
	if m.fedClose {
		return
	}
	m.fedClose = b0&0xf == byte(websocket.FrameClose)
	var key [4]byte
	mask := byte(0)
	if !m.isClient {
		key, mask = [4]byte{0x51, 0xa2, 0x13, 0xf4}, 0x80
	}
	if len(payload) > 125 {
		m.in = binary.BigEndian.AppendUint16(append(m.in, b0, mask|126), uint16(len(payload)))
	} else {
		m.in = append(m.in, b0, mask|byte(len(payload)))
	}
	if !m.isClient {
		m.in = append(m.in, key[:]...)
	}
	for i, c := range payload {
		m.in = append(m.in, c^key[i%4])
	}
}

// act does what script has next, if p does not block on it.
func (m *wsNested) act() {
	if len(m.script.b) == 0 {
		return
	}
	op, arg := m.script.next(), m.script.next()
	noEntropy := m.noEntropy
	switch op % 10 {
	case 0:
		if !m.fedClose {
			ping := append(bytes.Repeat([]byte{arg}, int(arg)%124), byte(len(m.pings))) // Told from those before.
			m.pings = append(m.pings, ping)
			m.feed(0x89, ping)
		}
	case 1:
		if m.fedClose {
			return
		}
		typ, fin := websocket.FrameContinuation, arg&1
		if len(m.fed) == 0 || m.fed[len(m.fed)-1].whole {
			typ = websocket.FrameText
			m.fed = append(m.fed, wsMessage{op: typ})
		}
		payload := bytes.Repeat([]byte{arg}, int(arg)*2)
		msg := &m.fed[len(m.fed)-1]
		msg.data, msg.whole = append(msg.data, payload...), fin != 0
		m.feed(fin<<7|byte(typ), payload)
	case 2:
		if !m.rheld {
			m.rheld = true
			m.p.read(m.t, wsSizes[arg>>5])
			m.rheld = false
		}
	case 3, 4:
		if !m.wheld {
			m.write(arg, op%10 == 3)
			m.checkPinged(noEntropy)
		}
	case 5:
		wasEnded := m.ended()
		key, err := m.p.conn.Ping()
		m.p.key = max(m.p.key, key) // Another may have been called meanwhile.
		if err == nil && wasEnded || err != nil && !m.ended() && m.noEntropy == noEntropy {
			m.t.Fatalf("ping: %v, after end=%v", err, wasEnded)
		}
		m.checkPinged(noEntropy)
	case 6:
		if !m.wheld {
			m.wheld = true
			wasClosed := m.p.closed
			err := m.p.conn.CloseWrite(websocket.StatusCode(3000+int(arg)), "bye")
			if err == nil && (wasClosed || !m.p.closed) || err != nil && !m.ended() && m.noEntropy == noEntropy {
				m.t.Fatalf("close: %v, closed before=%v after=%v", err, wasClosed, m.p.closed)
			}
			m.wheld = false
		}
	case 7:
		m.feed(0x88, []byte{3000 >> 8, 3000 & 0xff, 'x'})
	case 8:
		m.entropyOps = int(arg&7) + 1
	case 9:
		m.writeOps = int(arg&7) + 1
	}
}

// checkPinged checks that no ping is left for another call to send, unless for lack of entropy since it was as given.
func (m *wsNested) checkPinged(noEntropy int) {
	if !m.wheld && !m.ended() && m.noEntropy == noEntropy && m.p.ping < m.p.key {
		m.t.Fatalf("ping %d left unsent, last was %d", m.p.key, m.p.ping)
	}
}

// ended returns true if p is to fail writing a message.
func (m *wsNested) ended() bool { return m.failed || m.cut || m.closing || m.p.readErr != nil }

func (m *wsNested) write(arg byte, fin bool) {
	m.wheld = true
	defer func() { m.wheld = false }()
	data := make([]byte, int(arg)*4)
	for i := range data {
		data[i] = arg ^ byte(i>>3)
	}
	wasEnded, noEntropy, first := m.ended(), m.noEntropy, len(m.frames)
	err := m.p.conn.WriteFragment(websocket.FrameBinary, data, fin)
	var sent []byte
	frames := 0
	for _, f := range m.frames[first:] {
		if f.op <= websocket.FrameBinary {
			sent = append(sent, f.payload...)
			frames++
		}
	}
	switch {
	case !bytes.HasPrefix(data, sent):
		m.t.Fatalf("sent %q of %q", sent, data)
	case err == nil && (wasEnded || frames == 0 || len(sent) != len(data) || m.inMsg == fin):
		m.t.Fatalf("wrote %d/%d bytes in %d frames, fin=%v, after end=%v", len(sent), len(data), frames, fin, wasEnded)
	case err != nil && !m.ended() && m.noEntropy == noEntropy:
		m.t.Fatal("write:", err)
	case err != nil && frames > 0:
		m.cut = true
	}
	if werr := m.p.conn.Err(); (werr != nil) != m.ended() {
		m.t.Fatalf("after write error %v of %d/%d bytes sent: next is to fail with %v, want failure=%v", err, len(sent), len(data), werr, m.ended())
	}
}

func testWebsocketNested(t *testing.T, isClient bool, sizes uint8, script []byte) {
	m := &wsNested{t: t, isClient: isClient, script: &wsScript{b: script}}
	conn := new(websocket.Conn)
	txSize := websocket.MinBufferSize + int(sizes>>4)
	if isClient {
		txSize += 100 // For the request to fit.
	}
	err := conn.Configure(make([]byte, websocket.MinBufferSize+int(sizes&0xf)), make([]byte, txSize), websocket.Config{Entropy: m.entropy})
	if err != nil {
		t.Fatal(err)
	}
	m.p.conn = conn
	if isClient {
		var hdr httpraw.HeaderV1
		hdr.Reset(make([]byte, 0, 512), 16)
		hdr.SetRequestTarget("/")
		hdr.Set("Host", "h")
		err = conn.OpenClient(m, &hdr, sha1.New())
	} else {
		err = conn.OpenServer(m)
	}
	if err != nil {
		t.Fatal(err)
	}
	m.isOpen = true
	for len(m.script.b) > 0 {
		m.act()
	}

	// Nothing fails from here on, so all that is owed is to be sent.
	m.entropyOps, m.writeOps = 0, 0
	m.rheld = true
	for m.p.read(t, 80000) {
	}
	if m.p.readErr != nil { // Its answer may have lacked entropy before.
		if _, err := conn.NextMessage(); err != m.p.readErr {
			t.Fatalf("read error %v, then %v", m.p.readErr, err)
		}
	}
	if len(m.p.rcvd) != len(m.fed) {
		t.Fatalf("received %d messages of %d", len(m.p.rcvd), len(m.fed))
	}
	for i, want := range m.fed {
		if got := m.p.rcvd[i]; got.op != want.op || got.whole != want.whole || !bytes.Equal(got.data, want.data) {
			t.Fatalf("message %d: want %v whole=%v %q, got %v whole=%v %q", i, want.op, want.whole, want.data, got.op, got.whole, got.data)
		}
	}
	switch {
	case m.fedClose != (m.p.readErr != nil):
		t.Fatalf("sent Close=%v, read error %v", m.fedClose, m.p.readErr)
	case m.failed || m.cut || m.p.closed:
	case m.fedClose:
		t.Fatal("Close not answered")
	case m.answered != len(m.pings):
		t.Fatalf("answered up to ping %d of %d", m.answered, len(m.pings))
	case m.p.key != 0:
		if !m.p.pinged || m.p.ping != m.p.key {
			t.Fatalf("ping %d not sent, last was %d", m.p.key, m.p.ping)
		}
		m.feed(0x8a, binary.BigEndian.AppendUint32(nil, m.p.key))
		m.p.read(t, 80000)
		if done, err := conn.PingDone(m.p.key); !done || err != nil {
			t.Fatalf("ping answered, got %v %v", done, err)
		}
	}
	ended := m.failed || m.cut
	if conn.Close(); !ended && !m.p.closed {
		t.Fatal("closed without Close frame")
	} else if err := conn.Err(); err != net.ErrClosed {
		t.Fatal("after closing:", err)
	}
}
