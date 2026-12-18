package synth

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/dhcp/dhcpv4"
	"github.com/soypat/lneto/dhcp/dhcpv6"
	"github.com/soypat/lneto/dns"
	"github.com/soypat/lneto/dns/mdns"
	"github.com/soypat/lneto/ipv4"
	"github.com/soypat/lneto/ipv4/linklocal4"
)

// node is a StackNode receiving packets without a stack in front of it.
type node struct {
	lneto.StackNode
	fix   func(pkt []byte)           // Writes what a peer knows to a packet, i.e. the transaction ID.
	build func(fields []byte) []byte // Makes a packet of fields, see nextField, with lengths and counts that are right.
	read  func()                     // Reads all results.
}

// nextField decodes the leading [type, len, data...] of b.
func nextField(b []byte) (typ byte, data, rest []byte) {
	if len(b) < 2 {
		return 0, nil, nil
	}
	n := min(int(b[1]), len(b)-2)
	return b[0], b[2 : 2+n], b[2+n:]
}

// buildMDNS makes a response of resource records if the first byte is odd, else a query. Fields have a type of two nibbles:
// the resource type and the name.
func buildMDNS(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	names := [...]string{"\x01a\x05_http\x04_tcp\x05local\x00", "\x05_http\x04_tcp\x05local\x00", "\x01a\x05local\x00", "\x01b\x05local\x00", "\xc0\x0c", "\x01z\xc0\x0c", "\x00", "\xc0\xff"}
	types := [...]dns.Type{dns.TypeALL, dns.TypePTR, dns.TypeSRV, dns.TypeTXT, dns.TypeA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeNS}
	isResponse := b[0]&1 != 0
	b = b[1:]
	msg := make([]byte, dns.SizeHeader)
	countAt := 4
	if isResponse {
		msg[2], countAt = 0x84, 6
	}
	for n := uint16(1); len(b) >= 2; n++ {
		var typ byte
		var data []byte
		typ, data, b = nextField(b)
		msg = append(msg, names[typ&7]...)
		msg = binary.BigEndian.AppendUint16(msg, uint16(types[typ>>4&7]))
		msg = append(msg, 0, 1)
		if isResponse {
			msg = append(msg, 0, 0, 0, 9, 0, byte(len(data)))
			msg = append(msg, data...)
		}
		binary.BigEndian.PutUint16(msg[countAt:], n)
	}
	return msg
}

// buildDHCPv6 makes a message of the type of the first byte with fields as options.
func buildDHCPv6(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	msg := []byte{b[0], 0, 0, 0}
	for b = b[1:]; len(b) >= 2; {
		var typ byte
		var data []byte
		typ, data, b = nextField(b)
		msg = append(msg, 0, typ, 0, byte(len(data)))
		msg = append(msg, data...)
	}
	return msg
}

// buildDHCPv4 makes a message of any options, which are fields on the wire.
func buildDHCPv4(options []byte) []byte {
	msg := make([]byte, 240, 240+len(options))
	msg[0], msg[1], msg[2] = 1, 1, 6
	copy(msg[28:], fzPeer[:])
	return append(msg, options...)
}

// newFuzzNode returns the nodes that newFuzzStack does not have or only reaches past a checksum.
func newFuzzNode(t *testing.T, sel uint8, now *time.Time) node {
	var err error
	var n node
	fixCookie := func(pkt []byte) {
		if len(pkt) >= 240 {
			binary.BigEndian.PutUint32(pkt[236:], dhcpv4.MagicCookie)
		}
	}
	switch sel % 5 {
	case 0:
		c := new(mdns.Client)
		name := dns.MustNewName("a._http._tcp.local")
		host := dns.MustNewName("a.local")
		err = c.Configure(mdns.ClientConfig{
			LocalPort: mdns.Port, MulticastAddr: []byte{224, 0, 0, 251},
			Services: []mdns.Service{{Name: name, Host: host, TXTData: []byte("\x03a=b"), Addr: fzIP4[:], Port: 80}, {Host: dns.MustNewName("b.local"), Addr: fzIP6[:]}},
		})
		if err == nil {
			err = c.StartResolve(mdns.ResolveConfig{Questions: []dns.Question{{Name: name, Type: dns.TypeALL, Class: dns.ClassINET}}, MaxResponseAnswers: 3})
		}
		ans := make([]dns.Resource, 2)
		n = node{c, func(pkt []byte) { clear(pkt[:min(2, len(pkt))]) }, buildMDNS, func() {
			got, _, _ := c.AnswersCopyTo(ans)
			for i := range ans[:got] {
				_ = ans[i].String()
			}
		}}
	case 1:
		c := new(dhcpv6.Client)
		err = c.BeginRequest(0x010203, dhcpv6.RequestConfig{ClientHardwareAddr: fzMAC, Limits: dhcpv6.Limits{MaxDNSServers: 1, MaxNTPServerNames: 2}})
		n = node{c, func(pkt []byte) {
			if len(pkt) >= 4 {
				copy(pkt[1:], []byte{1, 2, 3})
			}
		}, buildDHCPv6, func() {
			c.AssignedAddr()
			c.AppendDNSServers(nil)
			c.AppendDelegatedPrefixes(nil)
			for _, name := range append(c.AppendDomainSearch(nil), c.AppendNTPServerNames(nil)...) {
				_ = name.String()
			}
			c.AppendNTPServers(nil)
			c.AppendNTPMulticastServers(nil)
		}}
	case 2:
		sv := new(dhcpv4.Server)
		err = sv.Configure(dhcpv4.ServerConfig{ServerAddr: fzIP4, Gateway: fzIP4, DNS: fzIP4, Subnet: ipv4.PrefixFrom(fzIP4, 29)})
		n = node{sv, fixCookie, buildDHCPv4, func() {}}
	case 3:
		c := new(dhcpv4.Client)
		err = c.BeginRequest(0x01020304, dhcpv4.RequestConfig{RequestedAddr: fzIP4, ClientHardwareAddr: fzMAC, Hostname: "fz-1", ClientID: "fz"})
		n = node{c, func(pkt []byte) {
			fixCookie(pkt)
			if len(pkt) >= 8 {
				copy(pkt[4:], []byte{1, 2, 3, 4})
			}
		}, buildDHCPv4, func() {
			c.AssignedAddr()
			c.AppendDNSServers([]netip.Addr(nil))
			c.Subnet()
			c.SubnetCIDRBits()
			c.SubnetPrefix()
			c.RouterAddr()
			c.DNSServerFirst()
			c.RenewalSeconds()
		}}
	case 4:
		h := new(linklocal4.Handler)
		err = h.Reset(linklocal4.Config{HardwareAddr: fzMAC, Seed: 1, Now: func() time.Time { return *now }, FirstCandidate: [4]byte{169, 254, 1, 1}})
		n = node{h, func([]byte) {}, bytes.Clone, func() { h.Addr() }}
	}
	if err != nil {
		t.Fatal(sel%5, err)
	}
	return n
}

// FuzzNode: nodes of protocols do not panic on any sequence of packets, with or without an IP header before them,
// sending to buffers of any size in between.
//
//	go test -run XXX -fuzz 'FuzzNode$' -fuzztime 5m ./synth/
func FuzzNode(f *testing.F) {
	const (
		send  = 0x80 | 7
		wait  = 0x40
		build = 0x10
	)
	script := func(pkts ...[]byte) (b []byte) {
		for _, pkt := range pkts {
			if len(pkt) > 255 {
				f.Fatal("packet too long")
			}
			b = append(append(b, send, 255, build, byte(len(pkt))), pkt...)
		}
		return append(b, send, 255)
	}
	ip6 := "\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x07"
	f.Add(uint8(0), script([]byte("\x00\x00\x00\x11\x00\x20\x00\x30\x00\x42\x00"), []byte("\x01\x42\x04\x01\x02\x03\x04\x15\x04\x01x\xc0\x0c")))
	options := "\x02\x03\x01\x02\x03" + // Server ID.
		"\x03\x28\x02\x00\x00\x00\x00\x00\x00\x09\x00\x00\x00\x09\x00\x05\x00\x18" + ip6 + "\x00\x00\x00\x09\x00\x00\x00\x09" +
		"\x17\x10" + ip6 + "\x18\x09\x01a\x05local\x00" +
		"\x19\x29\x00\x00\x00\x01\x00\x00\x00\x09\x00\x00\x00\x09\x00\x1a\x00\x19\x00\x00\x00\x09\x00\x00\x00\x09\x30" + ip6 +
		"\x38\x1b\x00\x01\x00\x10" + ip6 + "\x00\x03\x00\x03\x01a\x00"
	reconfigure := "\x0a\x02\x03\x01\x02\x03\x01\x0a\x00\x03\x00\x01" + string(fzMAC[:]) + "\x13\x01\x05"
	f.Add(uint8(1), script([]byte("\x02"+options), []byte("\x07"+options), []byte(reconfigure)))
	f.Add(uint8(2), script([]byte("\x35\x01\x01\x32\x04\x0a\x00\x00\x03\x0c\x01a\x37\x02\x01\x03"), []byte("\x35\x01\x03\x36\x04\x0a\x00\x00\x01"), []byte("\x35\x01\x07")))
	offer := "\x36\x04\x0a\x00\x00\x01\x01\x04\xff\xff\xff\x00\x03\x04\x0a\x00\x00\x01\x06\x08\x0a\x00\x00\x01\x0a\x00\x00\x02\x33\x04\x00\x00\x00\x09\x3a\x04\x00\x00\x00\x04\x0c\x01a\xff"
	f.Add(uint8(3), script([]byte("\x35\x01\x02"+offer), []byte("\x35\x01\x05"+offer)))
	arp := []byte{0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 2, 169, 254, 1, 1, 0, 0, 0, 0, 0, 0, 169, 254, 1, 1}
	f.Add(uint8(4), script(arp, arp))
	f.Add(uint8(4), append(append([]byte{wait | send, 255, wait | send, 255, wait | send, 255, wait | send, 255, wait | send, 255, wait | send, 255, 0, byte(len(arp))}, arp...), send, 64))
	for sel := range uint8(5) {
		f.Add(sel|128&^7, []byte{0, 8, 1, 2, 3, 4, 5, 6, 7, 8, send, 60}) // Behind an IP header.
	}
	f.Fuzz(func(t *testing.T, sel uint8, script []byte) {
		now := time.Unix(1, 0)
		n := newFuzzNode(t, sel, &now)
		// The frame follows an IPv4 and UDP header if asked for.
		offset, offsetToIP := 0, -1
		if sel >= 128 {
			offset, offsetToIP = 28, 0
		}
		carrier := func(size int) []byte {
			b := make([]byte, offset+size)
			if offset > 0 {
				b[0], b[9] = 0x45, 17
				binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
				copy(b[12:], fzPIP4[:])
				copy(b[16:], fzIP4[:])
			}
			return b
		}
		for len(script) >= 2 {
			op, size := script[0], int(script[1])
			script = script[2:]
			if op&wait != 0 {
				now = now.Add(time.Duration(size) * 50 * time.Millisecond)
			}
			if op&0x80 != 0 {
				b := carrier(size * (1 + int(op&7)))
				if m, err := n.Encapsulate(b, offsetToIP, offset); m < 0 || m > len(b)-offset {
					t.Fatalf("sent %d bytes in %d: %v", m, len(b)-offset, err)
				}
				continue
			}
			size = min(size*(1+int(op&7)), len(script))
			pkt := script[:size]
			script = script[size:]
			if op&build != 0 {
				pkt = n.build(pkt)
			}
			b := carrier(len(pkt))
			copy(b[offset:], pkt)
			if op&0x20 == 0 {
				n.fix(b[offset:])
			}
			n.Demux(b[:len(b):len(b)], offset)
			n.read()
		}
	})
}
