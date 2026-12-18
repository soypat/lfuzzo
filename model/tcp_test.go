package model

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/soypat/lneto/tcp"
	"github.com/soypat/lneto/tcp/congestion"
	"github.com/soypat/lneto/tcp/rto"
	"github.com/soypat/lneto/tcp/sack"
	"github.com/soypat/lneto/tcp/timestamps"
)

// Policies of FuzzTCPHostile, or'd together.
const (
	hostileActive = 1 << iota
	hostileSACK
	hostileTimestamps
	hostileRTO
	hostileCUBIC
	hostileBBR
	hostileRaw   // Does not complete the handshake first.
	hostileSmall // Buffers of few bytes.
)

// hostileTCP is a connection whose peer sends any segment, true to its stream only: an octet of a sequence number never changes.
type hostileTCP struct {
	t       *testing.T
	h       tcp.Handler
	iss     tcp.Value // Of h.
	irs     tcp.Value // Of the peer.
	written []byte
	read    int
	now     int64
	buf     [2048]byte
}

// FuzzTCPHostile: a tcp.Handler with any policies does not panic whatever the peer sends, with sequence numbers, acknowledgements and
// options close to the right ones. What is read is the peer's stream in order and what is sent that written.
//
//	go test -run XXX -fuzz 'FuzzTCPHostile$' -fuzztime 5m ./model/
func FuzzTCPHostile(f *testing.F) {
	const all = hostileSACK | hostileTimestamps | hostileRTO
	// Ops of hostileTCP.step: segment is [0, flags, seq, ack, window, options, payload].
	const ack, finAck, synAck, rst = 0x10, 0x11, 0x12, 0x04
	// What is sent is acknowledged a round trip later, over and over.
	var stream []byte
	for range 12 {
		stream = append(stream, 1, 255, 7, 255, 4, 30, 0, ack, 0, 80, 255, 0, 0, 7, 255, 4, 30, 0, ack, 0, 96, 255, 0, 0)
	}
	// The second and third eighths in flight are lost, then found.
	var holes []byte
	for range 3 {
		holes = append(holes, 1, 255, 7, 255, 4, 20, 0, ack, 0, 68, 255, 0x10, 0xf0, 0, 0, ack, 0, 64, 255, 0x10, 0xf9, 0, 7, 255, 4, 20, 0, ack, 0, 84, 255, 0x10, 0xe0, 0, 7, 255, 4, 250, 7, 255, 0, ack, 0, 96, 255, 0, 0)
	}
	talk := []byte{1, 100, 3, 200, 0, ack, 0, 100, 9, 0, 40, 2, 255, 3, 200, 0, ack, 60, 0, 9, 0x10, 30, 3, 200, 0, ack, 0, 0, 9, 0x20, 60, 2, 255, 3, 200}
	lossy := []byte{1, 200, 3, 80, 3, 80, 3, 80, 3, 80, 3, 80, 0, ack, 0, 0, 9, 0x11, 0, 0, ack, 0, 0, 9, 0x12, 0, 0, ack, 0, 0, 9, 0x13, 0, 0, ack, 0, 0, 9, 0x13, 0, 3, 200, 3, 200, 4, 250, 3, 200, 3, 200}
	// Closed by h first, by the peer first and by both at once, with data from both, then a new connection.
	closing := [][]byte{
		{1, 20, 5, 0, 7, 255, 0, ack, 0, 96, 255, 0, 10, 3, 200, 0, finAck, 0, 64, 255, 0, 21, 3, 200, 2, 255, 5, 3, 9, 9, 1, 20, 3, 200},
		{0, finAck, 0, 64, 255, 0, 21, 1, 20, 7, 255, 2, 255, 5, 0, 7, 255, 0, ack, 0, 96, 255, 0, 0, 4, 255, 3, 200, 5, 3, 9, 9, 1, 20, 3, 200},
		{1, 20, 7, 255, 5, 0, 7, 255, 0, finAck, 0, 64, 255, 0, 21, 3, 200, 0, ack, 0, 96, 255, 0, 0, 4, 255, 3, 200, 5, 3, 9, 9, 1, 20, 3, 200},
	}
	// The window closes, is probed, and opens.
	closedWindow := []byte{1, 255, 7, 255, 0, ack, 0, 96, 0, 0, 0, 4, 250, 7, 255, 4, 250, 7, 255, 0, ack, 0, 64, 0, 0, 0, 4, 250, 7, 255, 0, ack, 0, 96, 255, 0, 0, 7, 255}
	// Segments of the peer come last first, then the first two over them all.
	reordered := []byte{0, ack, 60, 0, 99, 0, 20, 3, 200, 0, ack, 40, 0, 99, 0, 20, 3, 200, 0, ack, 20, 0, 99, 0, 20, 3, 200, 0, ack, 0, 0, 99, 0, 30, 3, 200, 2, 10, 0, ack, 246, 0, 99, 0, 100, 3, 200, 2, 255}
	// Three duplicate acknowledgements, recovery, then silence until timeouts.
	timeout := []byte{1, 255, 7, 255, 4, 30, 0, ack, 0, 96, 255, 0, 0, 7, 255, 0, ack, 0, 0, 255, 0, 0, 0, ack, 0, 0, 255, 0, 0, 0, ack, 0, 0, 255, 0, 0, 7, 255, 4, 30, 0, ack, 0, 80, 255, 0, 0, 7, 255, 4, 250, 7, 255, 4, 250, 7, 255, 4, 30, 0, ack, 0, 96, 255, 0, 0}
	timeout = append(timeout, stream...)
	for _, cfg := range []uint8{0, hostileActive, all, all | hostileActive, hostileCUBIC | hostileSACK, hostileBBR | hostileTimestamps | hostileActive, all | hostileSmall} {
		f.Add(cfg, uint32(0xffffffc0), uint32(0xffffff80), talk)
		f.Add(cfg, uint32(100), uint32(300), lossy)
		for _, script := range closing {
			f.Add(cfg, uint32(100), uint32(300), script)
		}
		f.Add(cfg, uint32(100), uint32(300), closedWindow)
		f.Add(cfg, uint32(0xfffffc00), uint32(300), stream)
		f.Add(cfg, uint32(100), uint32(300), holes)
		f.Add(cfg, uint32(100), uint32(0xffffffe0), reordered)
		f.Add(cfg, uint32(100), uint32(300), timeout)
	}
	// Options of SYN segments past a buffer that fits the header, by Handler and by policies.
	for _, cfg := range []uint8{0, hostileSACK, hostileTimestamps} {
		f.Add(cfg|hostileRaw|hostileActive, uint32(1), uint32(2), []byte{3, 0})
	}
	// A zero window probe past a buffer that fits the header.
	f.Add(uint8(hostileRTO), uint32(100), uint32(300), []byte{1, 5, 7, 255, 0, ack, 0, 96, 0, 0, 0, 1, 5, 3, 0})
	// Data after the FIN was read, in order and held since before it.
	f.Add(uint8(0), uint32(100), uint32(300), []byte{0, finAck, 0, 64, 255, 0, 48, 0, ack, 0, 64, 255, 0, 48, 2, 255})
	f.Add(uint8(0), uint32(100), uint32(300), []byte{0, ack, 22, 64, 255, 0, 20, 0, finAck, 0, 64, 255, 0, 21, 2, 255})
	f.Add(uint8(all|hostileRaw), uint32(1), uint32(2), []byte{0, 2, 255, 0, 9, 0x40, 8, 3, 0, 3, 200, 0, synAck, 0, 0, 9, 0, 0, 0, rst, 0, 0, 9, 0, 0})
	f.Fuzz(func(t *testing.T, cfg uint8, iss, irs uint32, script []byte) {
		if len(script) > 1024 {
			return
		}
		m := &hostileTCP{t: t, now: 1}
		nanotime := func() int64 { return m.now }
		var policies tcp.Policies
		var timer *rto.Timer
		var err error
		if cfg&hostileCUBIC != 0 {
			c := new(congestion.CUBIC)
			err = c.Configure(congestion.CUBICConfig{Nanotime: nanotime, FastConvergence: true, InitialCwnd: 2})
			policies, timer = append(policies, c), c.Timer()
		} else if cfg&hostileBBR != 0 {
			c := new(congestion.BBR)
			err = c.Configure(congestion.BBRConfig{Nanotime: nanotime})
			policies, timer = append(policies, c), c.Timer()
		} else if cfg&hostileRTO != 0 {
			timer = new(rto.Timer)
			err = timer.Configure(nanotime)
			policies = append(policies, timer)
		}
		if err != nil {
			t.Fatal(err)
		}
		if cfg&hostileSACK != 0 {
			policies = append(policies, new(sack.Policy))
		}
		if cfg&hostileTimestamps != 0 {
			ts := new(timestamps.Policy)
			if err := ts.Configure(timestamps.Config{Nanotime: nanotime, PAWS: true, Timer: timer}); err != nil {
				t.Fatal(err)
			}
			policies = append(policies, ts)
		}
		size, packets := 8192, 32
		if cfg&hostileSmall != 0 {
			size, packets = 16, 5
		}
		if err := m.h.SetBuffers(make([]byte, size), make([]byte, size), packets); err != nil {
			t.Fatal(err)
		}
		if len(policies) > 0 {
			m.h.SetPolicy(policies)
		}
		m.open(cfg, tcp.Value(iss), tcp.Value(irs))
		for len(script) > 0 {
			script = m.step(cfg, script)
			if free := m.h.FreeOutput(); free < 0 || free > m.h.SizeOutput() || m.h.BufferedInput() > m.h.SizeInput() {
				t.Fatalf("%d bytes free of %d, %d received in %d", free, m.h.SizeOutput(), m.h.BufferedInput(), m.h.SizeInput())
			}
		}
	})
}

func (m *hostileTCP) open(cfg uint8, iss, irs tcp.Value) {
	m.iss, m.irs, m.written, m.read = iss, irs, nil, 0
	active := cfg&hostileActive != 0
	var err error
	if active {
		err = m.h.OpenActive(80, 81, iss)
	} else {
		err = m.h.OpenListen(80, iss)
	}
	if err != nil {
		m.t.Fatal(err)
	}
	if cfg&hostileRaw != 0 {
		return
	}
	// Maximum segment size of 100, window scale, selective acknowledgement and timestamps.
	options := []byte{2, 4, 0, 100, 1, 3, 3, 2, 4, 2, 1, 1, 1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0}
	if active {
		m.send(200)
		m.recv(tcp.FlagSYN|tcp.FlagACK, irs, iss+1, 1000, options, 0)
		m.send(200)
	} else {
		m.recv(tcp.FlagSYN, irs, 0, 1000, options, 0)
		m.send(200)
		m.recv(tcp.FlagACK, irs+1, iss+1, 1000, options[12:], 0)
	}
	if m.h.State() != tcp.StateEstablished {
		m.t.Fatal("handshake ended in", m.h.State())
	}
}

// peerByte returns the octet at offset i of the stream of the peer.
func peerByte(i tcp.Value) byte { return byte(i*7) ^ byte(i>>8) }

// recv has h receive a segment with n octets of the stream of the peer.
func (m *hostileTCP) recv(flags tcp.Flags, seq, ack tcp.Value, wnd uint16, options []byte, n int) {
	options = options[:len(options)&^3]
	pkt := make([]byte, 20+len(options)+n)
	frm, err := tcp.NewFrame(pkt)
	if err != nil {
		m.t.Fatal(err)
	}
	frm.SetSourcePort(81)
	frm.SetDestinationPort(80)
	frm.SetSeq(seq)
	frm.SetAck(ack)
	frm.SetWindowSize(wnd)
	frm.SetOffsetAndFlags(uint8(5+len(options)/4), flags)
	copy(pkt[20:], options)
	start := seq - (m.irs + 1)
	if flags.HasAny(tcp.FlagSYN) {
		start++
	}
	for i := range pkt[20+len(options):] {
		pkt[20+len(options)+i] = peerByte(start + tcp.Value(i))
	}
	before := m.h.State()
	m.h.Recv(pkt)
	if now := m.h.State(); now != before && (before == tcp.StateListen || before == tcp.StateSynSent) && now != tcp.StateClosed {
		m.irs = seq // Synchronized.
	}
}

// send has h send a segment of at most size bytes and checks its payload.
func (m *hostileTCP) send(size int) {
	b := m.buf[:size:size]
	n, err := m.h.Send(b)
	if err != nil || n == 0 {
		return
	}
	frm, err := tcp.NewFrame(b[:n])
	if err != nil {
		m.t.Fatalf("sent %d bytes: %v", n, err)
	}
	if frm.HeaderLength() > n {
		m.t.Fatalf("sent %d bytes with a header of %d", n, frm.HeaderLength())
	}
	payload := frm.Payload()
	off := int(int32(frm.Seq() - (m.iss + 1)))
	if len(payload) > 0 && (off < 0 || off+len(payload) > len(m.written) || string(m.written[off:off+len(payload)]) != string(payload)) {
		m.t.Fatalf("sent %d bytes at %d of %d written which are not those", len(payload), off, len(m.written))
	}
}

func (m *hostileTCP) step(cfg uint8, script []byte) (rest []byte) {
	// next returns zeros past the end.
	next := func() (v byte) {
		if len(script) > 0 {
			v, script = script[0], script[1:]
		}
		return v
	}
	// near returns an offset of up to 63 to either side or far from it.
	near := func(v byte) tcp.Value {
		switch {
		case v < 64:
			return tcp.Value(v)
		case v < 128:
			return tcp.Value(v-64) * 16
		case v < 192:
			return -tcp.Value(v-128) * 16
		}
		return -tcp.Value(256 - int(v))
	}
	op, arg := next(), next()
	scb := m.h.ControlBlock()
	switch op % 8 {
	case 0:
		seq := scb.RecvNext() + near(next())
		if scb.RecvNext() == 0 {
			seq += m.irs // Not synchronized.
		}
		una, flight := scb.SendUNA(), tcp.Sizeof(scb.SendUNA(), scb.SendNext())
		ack := una
		if v := next(); v >= 64 && v < 128 {
			ack += tcp.Value(flight * tcp.Size(v-64) / 32) // Up to twice what is in flight.
		} else {
			ack += near(v)
		}
		wnd := next()
		sel := next()
		if cfg&hostileTimestamps != 0 {
			sel ^= 0x20 // Segments without are dropped.
		}
		var sacked byte
		if sel&0x10 != 0 {
			sacked = next()
		}
		options := m.options(sel, sacked)
		m.recv(tcp.Flags(arg), seq, ack, uint16(wnd)<<(wnd&7), options, int(next()))
	case 1:
		p := make([]byte, int(arg)*8)
		for i := range p {
			p[i] = byte(len(m.written)+i)*3 ^ byte((len(m.written)+i)>>8)
		}
		if n, err := m.h.Write(p); err == nil {
			m.written = append(m.written, p[:n]...)
		}
	case 2:
		p := make([]byte, int(arg)*8)
		n, _ := m.h.Read(p)
		for i, got := range p[:n] {
			if want := peerByte(tcp.Value(m.read + i)); got != want {
				m.t.Fatalf("octet %d read is %#x, want %#x", m.read+i, got, want)
			}
		}
		m.read += n
	case 3:
		m.send(20 + int(arg)*2)
	case 4:
		unit := time.Millisecond
		if arg >= 128 {
			unit *= 50
		}
		m.now += int64(arg) * int64(unit)
	case 5:
		switch arg % 4 {
		case 0, 1:
			m.h.Close()
		case 2:
			m.h.ShutdownRead()
			m.read = 1 << 30 // What was received is lost.
		case 3:
			m.h.Abort()
			m.open(cfg, m.iss+near(next()), m.irs+near(next()))
		}
	case 6:
		switch arg % 4 {
		case 0:
			m.h.RequeueControl()
		case 1:
			m.h.LinearizeInput()
		case 2:
			n, _ := m.h.ReadDiscard(int(arg))
			m.read += n
		}
	case 7:
		for range arg >> 3 {
			m.send(52 + int(arg&7)*64)
		}
	}
	return script
}

// options returns options of a segment, those set in the high bits of sel. The set bits of sacked are the eighths
// of what is in flight that are selectively acknowledged, off by the low bits of sel.
func (m *hostileTCP) options(sel, sacked byte) (opts []byte) {
	if sel&0x10 != 0 {
		scb := m.h.ControlBlock()
		una, flight := scb.SendUNA()+tcp.Value(sel&0xf), tcp.Sizeof(scb.SendUNA(), scb.SendNext())
		opts = append(opts, 1, 1, 5, 2)
		for i := tcp.Size(0); i < 8 && len(opts) < 28; i++ {
			from := i
			for i < 8 && sacked&(1<<i) != 0 {
				i++
			}
			if from != i {
				opts = binary.BigEndian.AppendUint32(opts, uint32(tcp.Add(una, flight*from/8)))
				opts = binary.BigEndian.AppendUint32(opts, uint32(tcp.Add(una, flight*i/8)))
				opts[3] += 8
			}
		}
	}
	if sel&0x20 != 0 && len(opts) <= 28 {
		opts = append(opts, 1, 1, 8, 10)
		opts = binary.BigEndian.AppendUint32(opts, uint32(m.now>>20)+2)
		opts = binary.BigEndian.AppendUint32(opts, uint32(m.now/int64(time.Millisecond)))
	}
	if sel&0x40 != 0 && len(opts) <= 32 {
		opts = append(opts, 3, 3, sel, 2, 4, 0, sel&0xf, 0)
	}
	if sel&0x80 != 0 && len(opts) <= 36 {
		opts = append(opts, sel&0xf, sel&0x3f, sel, 0) // Any length.
	}
	return opts
}
