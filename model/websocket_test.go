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
				_, req, _ := bytes.Cut(out, []byte("Sec-WebSocket-Key:"))
				key, _, _ := bytes.Cut(bytes.TrimSpace(req), []byte("\r\n"))
				in = append(in, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "...)
				in = append(httpraw.AppendWebsocketAccept(in, key, sha1.New()), "\r\n\r\n"...)
				in = append(in, wire...)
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
