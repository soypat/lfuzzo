package synth

import (
	"testing"

	"github.com/soypat/lneto/internet/pcap"
)

// FuzzCapture: breaking down and formatting any two packets, with the memory of the first reused, does not panic.
// Both are built by buildPkt, so that they get past the checks of their headers.
//
//	go test -run XXX -fuzz 'FuzzCapture$' -fuzztime 5m ./synth/
func FuzzCapture(f *testing.F) {
	dnsMsg := []byte{0, 53, 0, 53, 0, 0, 0, 0, 0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 1, 'a', 0, 0, 1, 0, 1, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 9, 0, 4, 1, 2, 3, 4}
	dhcp := make([]byte, 8+240, 8+260)
	dhcp[8], dhcp[9], dhcp[10] = 2, 1, 6
	copy(dhcp[8+236:], []byte{0x63, 0x82, 0x53, 0x63})
	dhcp = append(dhcp, 53, 1, 2, 12, 2, 'h', 'i', 255)
	http := append([]byte{0, 80, 4, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x18, 1, 0, 0, 0, 0, 0}, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nhi"...)
	arp := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 0, 0, 0, 0, 2, 8, 6, 0, 1, 8, 0, 6, 4, 0, 2, 2, 0, 0, 0, 0, 2, 10, 0, 0, 2, 2, 0, 0, 0, 0, 1, 10, 0, 0, 1}
	tls := []byte{22, 3, 3, 0, 8, 2, 0, 0, 4, 3, 3, 1, 2, 21, 3, 3, 0, 2, 2, 40}
	f.Add(uint8(0), uint8(0x04), uint8(0), uint8(0x01), uint8(20), dnsMsg, dhcp)
	f.Add(uint8(0), uint8(0x10), uint8(2), uint8(0), uint8(5), http, arp)
	f.Add(uint8(1), uint8(0x04), uint8(3), uint8(0), uint8(9), dnsMsg, tls)
	f.Add(uint8(1), uint8(0x30), uint8(0), uint8(0x20), uint8(0), []byte{135, 0, 0, 0, 0, 0, 0, 0}, []byte{8, 0, 0, 0, 0, 1, 0, 1, 'h', 'i'})
	f.Add(uint8(7), uint8(0), uint8(7), uint8(1), uint8(30), []byte(tlsClientExts), []byte(tlsServerExts))
	f.Fuzz(func(t *testing.T, mode1, sel1, mode2, sel2, limit uint8, data1, data2 []byte) {
		ports := []uint16{0, 68, 67, 123, 53, 80, 5353}
		pc := pcap.PacketBreakdown{SubfieldLimit: int(limit)}
		format := pcap.Formatter{SubfieldLimit: int(limit / 2), DisableLegacyFilter: limit&1 != 0}
		var frames []pcap.Frame
		var text []byte
		for _, pkt := range []struct {
			mode, sel uint8
			data      []byte
		}{{mode1, sel1, data1}, {mode2, sel2, data2}} {
			wire := pkt.data
			capture := pc.CaptureTLS
			if pkt.mode&3 != 3 {
				wire = buildPkt(pkt.mode&3, pkt.sel, pkt.data, ports)
				capture = pc.CaptureEthernet
			} else if pkt.mode&4 != 0 {
				wire = buildTLSHello(pkt.sel&1 != 0, pkt.data)
			}
			frames, _ = capture(frames[:0], wire, 0)
			text, _ = format.FormatFrames(text[:0], frames, wire)
			for _, frm := range frames {
				text = frm.AppendString(text[:0])
				for i, field := range frm.Fields {
					text, _ = frm.AppendField(text[:0], i, wire)
					frm.FieldAsUint(i, wire)
					frm.FieldByClass(field.Class)
					for _, sub := range field.SubFields {
						text, _ = format.FormatField(text[:0], frm.PacketBitOffset, sub, wire)
					}
				}
			}
		}
	})
}
