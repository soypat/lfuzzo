package model

import (
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/ipv4"
	"github.com/soypat/lneto/ipv6"
	"github.com/soypat/lneto/udp"
)

// datagram is one queued in a udp.Mux, its payload given by datagramPayload.
type datagram struct {
	id    byte
	n     int
	lport uint16
	raddr netip.AddrPort
}

func datagramPayload(id byte, n int) []byte {
	p := make([]byte, n)
	for i := range p {
		p[i] = id + byte(i)*3
	}
	return p
}

// FuzzUDPMux: a udp.Mux does not panic and hands over datagrams whole, in order and with their addresses, as two queues would,
// whatever the order of calls and the size of buffers. What it refuses to queue leaves no trace.
//
//	go test -run XXX -fuzz 'FuzzUDPMux$' -fuzztime 5m ./model/
func FuzzUDPMux(f *testing.F) {
	// Ops of two octets and their arguments: receive [0, size, ports and layer], send [1, room], read [2, size], write [3, size, ports],
	// close [4, 0], abort and open [4, 1, remote], add ports [5, count, start].
	f.Add(uint8(40), uint8(3), uint8(0), []byte{0, 10, 0, 0, 30, 1, 0, 1, 2, 2, 255, 0, 5, 0, 2, 4, 2, 255, 3, 12, 0, 3, 20, 1, 1, 255, 1, 4, 4, 0, 1, 255, 1, 255, 4, 1, 1, 3, 8, 0, 1, 255})
	f.Add(uint8(16), uint8(1), uint8(1), []byte{0, 0, 0, 2, 0, 0, 16, 0, 2, 0, 0, 17, 0, 3, 16, 0, 1, 24, 3, 0, 0, 1, 8, 5, 3, 4, 0, 4, 2, 2, 9})
	f.Add(uint8(255), uint8(9), uint8(6), []byte{0, 9, 4, 0, 9, 8, 0, 9, 12, 3, 9, 16, 1, 100, 2, 9, 2, 9, 2, 9, 4, 1, 0, 3, 9, 4, 1, 255})
	// Written after closing, with a datagram yet to be sent.
	f.Add(uint8(40), uint8(3), uint8(0), []byte{3, 5, 0, 4, 0, 3, 5, 0})
	f.Fuzz(func(t *testing.T, size, queue, cfg uint8, script []byte) {
		if size == 0 || queue == 0 || len(script) > 1024 {
			return
		}
		var mux udp.Mux
		allowEmpty := cfg&1 != 0
		err := mux.Configure(udp.ConnConfig{
			RxBuf: make([]byte, size), TxBuf: make([]byte, size), RxQueueSize: int(queue), TxQueueSize: int(queue),
			MTU: 1280, AllowEmptyDatagramsRx: allowEmpty,
		})
		if err != nil {
			t.Fatal(err)
		}
		next := func() (v byte) {
			if len(script) > 0 {
				v, script = script[0], script[1:]
			}
			return v
		}
		peers := [...]netip.AddrPort{
			netip.MustParseAddrPort("10.0.0.2:53"), netip.MustParseAddrPort("10.0.0.3:54"),
			netip.MustParseAddrPort("[fe80::2]:53"), netip.MustParseAddrPort("[::ffff:10.0.0.2]:53"),
		}
		const firstPort = 1000
		var rx, tx []datagram
		var rxBytes, txBytes, ports int
		var remote netip.AddrPort
		var id byte
		closed := false
		open := func(sel byte) {
			remote, closed, ports = netip.AddrPort{}, false, 1
			if sel&1 != 0 {
				remote = peers[sel>>1%4]
			}
			rx, tx, rxBytes, txBytes = nil, nil, 0, 0
			if err := mux.Open(firstPort, 1, remote); err != nil {
				t.Fatal(err)
			}
		}
		open(cfg >> 1)
		var buf [512]byte
		for len(script) > 0 {
			op, arg := next(), next()
			id++
			switch op % 6 {
			case 0:
				sel := next()
				d := datagram{id: id, n: int(arg), lport: firstPort + uint16(sel&3), raddr: peers[sel>>2%4]}
				off := putIP(t, buf[:], d.raddr.Addr(), sel&0x10 != 0)
				ufrm, _ := udp.NewFrame(buf[off:])
				ufrm.SetSourcePort(d.raddr.Port())
				ufrm.SetDestinationPort(d.lport)
				ufrm.SetLength(uint16(8 + d.n))
				copy(buf[off+8:], datagramPayload(id, d.n))
				err := mux.Demux(buf[:off+8+d.n], off)
				accept := !closed && int(d.lport) < firstPort+ports && (d.n > 0 || allowEmpty) && len(rx) < int(queue) && rxBytes+d.n <= int(size)
				if off == 0 {
					d.raddr = netip.AddrPortFrom(netip.Addr{}, d.raddr.Port()) // Address not known.
					accept = accept && (!remote.IsValid() || remote.Port() == d.raddr.Port())
				} else {
					accept = accept && (!remote.IsValid() || remote == d.raddr)
				}
				if accept != (err == nil) {
					t.Fatalf("%+v received: %v, want accepted %v", d, err, accept)
				} else if accept {
					rx, rxBytes = append(rx, d), rxBytes+d.n
				}
			case 1:
				var v6 bool
				if len(tx) > 0 {
					v6 = tx[0].raddr.Addr().Is6()
				}
				addr := peers[0].Addr()
				if v6 {
					addr = peers[2].Addr()
				}
				off := putIP(t, buf[:], addr, false)
				n, err := mux.Encapsulate(buf[:off+int(arg)], 0, off)
				if len(tx) == 0 {
					if n != 0 || closed != errors.Is(err, net.ErrClosed) || !closed && err != nil {
						t.Fatalf("nothing to send: %d, %v with closed=%v", n, err, closed)
					}
					continue
				} else if arg < 8 {
					if err == nil {
						t.Fatalf("sent %d in %d bytes", n, arg)
					}
					continue // Still queued.
				}
				d := tx[0]
				tx, txBytes = tx[1:], txBytes-d.n
				if 8+d.n > int(arg) {
					if !errors.Is(err, lneto.ErrShortBuffer) {
						t.Fatalf("%+v sent in %d bytes: %d, %v", d, arg, n, err)
					}
					continue // Dropped.
				}
				ufrm, _ := udp.NewFrame(buf[off:])
				if err != nil || n != 8+d.n || ufrm.SourcePort() != d.lport || ufrm.DestinationPort() != d.raddr.Port() ||
					int(ufrm.Length()) != n || string(buf[off+8:off+n]) != string(datagramPayload(d.id, d.n)) || destination(buf[:]) != d.raddr.Addr() {
					t.Fatalf("%+v sent as %d, %v: % x", d, n, err, buf[:off+max(n, 0)])
				}
			case 2:
				if next := mux.BufferedInputNext(); len(rx) > 0 && next != rx[0].n {
					t.Fatalf("next is %d bytes, want %+v", next, rx[0])
				}
				p := make([]byte, arg)
				n, lport, raddr, err := mux.ReadNext(p)
				if len(rx) == 0 {
					if err == nil || closed != errors.Is(err, net.ErrClosed) {
						t.Fatalf("nothing to read: %v with closed=%v", err, closed)
					}
					continue
				}
				d := rx[0]
				rx, rxBytes = rx[1:], rxBytes-d.n
				if err != nil || lport != d.lport || raddr != d.raddr || string(p[:n]) != string(datagramPayload(d.id, d.n)[:min(d.n, int(arg))]) {
					t.Fatalf("%+v read as %x, %d, %v, %v", d, p[:n], lport, raddr, err)
				}
			case 3:
				sel := next()
				d := datagram{id: id, n: int(arg), lport: firstPort + uint16(sel&3), raddr: peers[sel>>2%4]}
				accept := !closed && int(d.lport) < firstPort+ports && (!remote.IsValid() || remote == d.raddr)
				if sel&0x10 != 0 {
					d.lport, d.raddr = firstPort, remote
					accept = !closed && remote.IsValid()
					err = mux.Write(datagramPayload(id, d.n))
				} else {
					err = mux.WriteTo(datagramPayload(id, d.n), d.lport, d.raddr)
				}
				// Writes are refused once the last datagram before closing is sent, not queued after it.
				if accept = accept && len(tx) < int(queue) && txBytes+d.n <= int(size); accept != (err == nil) {
					t.Fatalf("%+v written: %v, want accepted %v with closed=%v", d, err, accept, closed)
				} else if accept {
					tx, txBytes = append(tx, d), txBytes+d.n
				}
			case 4:
				if arg%2 == 0 {
					mux.Close()
					closed = true
				} else {
					mux.Abort()
					open(next())
				}
			case 5:
				start := next() % 4
				if mux.AddLocalPortRange(firstPort+uint16(start), uint16(arg%4)) == nil {
					if int(start) > ports {
						return // Not a single range.
					}
					ports = max(ports, int(start)+int(arg%4))
				}
			}
			if mux.BufferedInput() != rxBytes || mux.BufferedOutput() != txBytes || mux.BufferedInputQueue() != len(rx) ||
				mux.BufferedOutputQueue() != len(tx) || mux.FreeInputQueue() != int(queue)-len(rx) || mux.FreeOutputQueue() != int(queue)-len(tx) {
				t.Fatalf("buffered %d bytes of %d in and %d of %d out, want %d of %d and %d of %d", mux.BufferedInput(), mux.BufferedInputQueue(),
					mux.BufferedOutput(), mux.BufferedOutputQueue(), rxBytes, len(rx), txBytes, len(tx))
			}
		}
	})
}

// putIP writes an IP header from addr and returns its length, zero if there is to be none.
func putIP(t *testing.T, buf []byte, addr netip.Addr, none bool) int {
	clear(buf)
	if none {
		return 0
	}
	if addr.Is4() {
		ifrm, err := ipv4.NewFrame(buf)
		if err != nil {
			t.Fatal(err)
		}
		ifrm.SetVersionAndIHL(4, 5)
		*ifrm.SourceAddr() = addr.As4()
		return 20
	}
	ifrm, err := ipv6.NewFrame(buf)
	if err != nil {
		t.Fatal(err)
	}
	ifrm.SetVersionTrafficAndFlow(6, 0, 0)
	*ifrm.SourceAddr() = addr.As16()
	return 40
}

// destination returns the destination address of the IP header in buf.
func destination(buf []byte) netip.Addr {
	if buf[0]>>4 == 4 {
		return netip.AddrFrom4([4]byte(buf[16:20]))
	}
	return netip.AddrFrom16([16]byte(buf[24:40]))
}
