package synth

import (
	"encoding/binary"
	"testing"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/crypto/sshraw"
	"github.com/soypat/lneto/crypto/tlsraw"
)

// next calls fn on what remains of list until it fails, which fn must do or consume some.
func next(t *testing.T, name string, list []byte, fn func(list []byte) (int, error)) {
	for len(list) > 0 {
		n, err := fn(list)
		if err != nil {
			return
		} else if n <= 0 || n > len(list) {
			t.Fatalf("%s consumed %d of %d bytes without error", name, n, len(list))
		}
		list = list[n:]
	}
}

// FuzzSSHParse: parsing any bytes as any SSH message does not panic and lists end.
//
//	go test -run XXX -fuzz 'FuzzSSHParse$' -fuzztime 5m ./synth/
func FuzzSSHParse(f *testing.F) {
	f.Add([]byte("SSH-2.0-OpenSSH_9.6 comment\r\n"))
	f.Add([]byte("\x00\x00\x00\x0c\x06\x05\x00\x00\x00\x01a\x00\x00\x00\x00\x00"))
	f.Add([]byte("\x14" + "0123456789abcdef" + "\x00\x00\x00\x01a\x00\x00\x00\x01b\x00\x00\x00\x01c\x00\x00\x00\x01d\x00\x00\x00\x01e\x00\x00\x00\x01f\x00\x00\x00\x01g\x00\x00\x00\x01h\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"))
	f.Add([]byte("\x62\x00\x00\x00\x00\x00\x00\x00\x07pty-req\x01\x00\x00\x00\x02vt\x00\x00\x00\x50\x00\x00\x00\x18\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x06\x03\x00\x00\x00\x7f\x00"))
	f.Add([]byte("\x3c\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x02p:\x00"))
	f.Add([]byte("\x32\x00\x00\x00\x01u\x00\x00\x00\x0essh-connection\x00\x00\x00\x08password\x00\x00\x00\x00\x01p"))
	f.Fuzz(func(t *testing.T, b []byte) {
		next(t, "NextIdentLine", b, func(b []byte) (int, error) {
			line, n, err := sshraw.NextIdentLine(b)
			if err == nil && n > 0 {
				if proto, software, comments, err := sshraw.ParseIdent(line, false); err == nil {
					sshraw.ValidateIdentFormat(proto, software, comments)
				}
			} else if err == nil {
				return 0, lneto.ErrTruncatedFrame // Needs more.
			}
			return n, err
		})
		if frm, err := sshraw.NewFrame(b); err == nil {
			var vld lneto.Validator
			frm.ValidateSize(&vld, 0, 8)
			if !vld.HasError() {
				frm.Payload()
				frm.Padding()
				frm.MsgType()
			}
		}
		var kex, own sshraw.KexInitMsg
		if _, err := kex.Decode(b); err == nil {
			own.Decode(b)
			kex.WrongGuess(&own, true)
			for _, list := range [][]byte{kex.KexAlgorithms(), kex.HostKeyAlgorithms(), kex.CiphersClientToServer(), kex.MACsServerToClient(), kex.LanguagesServerToClient(), kex.RawReserved()} {
				sshraw.Negotiate(list, kex.CompressionClientToServer())
				sshraw.HasName(list, []byte("a"))
				sshraw.ValidateNameList(list)
			}
		}
		if exts, err := sshraw.ValidateExtInfo(b); err == nil {
			next(t, "NextExtInfo", exts, func(b []byte) (int, error) { _, _, n, err := sshraw.NextExtInfo(b); return n, err })
		}
		if _, _, _, prompts, err := sshraw.ValidateUserauthInfoRequest(b); err == nil {
			next(t, "NextUserauthPrompt", prompts, func(b []byte) (int, error) { _, _, n, err := sshraw.NextUserauthPrompt(b); return n, err })
		}
		if responses, err := sshraw.ValidateUserauthInfoResponse(b); err == nil {
			next(t, "NextUserauthResponse", responses, func(b []byte) (int, error) { _, n, err := sshraw.NextUserauthResponse(b); return n, err })
		}
		parseModes := func(modes []byte) {
			if ops, err := sshraw.ValidateTerminalModes(modes); err == nil {
				next(t, "NextTerminalMode", ops, func(b []byte) (int, error) { _, _, n, err := sshraw.NextTerminalMode(b); return n, err })
			}
		}
		parseModes(b)
		parseRequest := func(data []byte) {
			if _, _, _, _, _, modes, err := sshraw.ParsePtyReq(data); err == nil {
				parseModes(modes)
			}
			sshraw.ParseEnvReq(data)
			sshraw.ParseExitSignal(data)
			sshraw.ParseExitStatus(data)
			sshraw.ParseRequestString(data)
			sshraw.ParseWindowChange(data)
			sshraw.ParseTCPIPForward(data)
			sshraw.ParseChannelOpenTCPIP(data)
			sshraw.ParseKeyboardInteractiveAuth(data)
			sshraw.ParsePasswordAuth(data)
			if _, _, pubKey, sig, err := sshraw.ParsePublicKeyAuth(data); err == nil {
				sshraw.ParseSignature(sig)
				sshraw.ParseRSAPublicKey(pubKey)
			}
			sshraw.ParseECDSAPublicKey(data)
			sshraw.ParseECDSASignature(data)
			sshraw.ParseEd25519PublicKey(data)
			sshraw.ParseRSAPublicKey(data)
			sshraw.ParseSignature(data)
		}
		parseRequest(b)
		if _, _, _, data, err := sshraw.ParseChannelRequest(b); err == nil {
			parseRequest(data)
		}
		if _, _, _, data, err := sshraw.ParseUserauthRequest(b); err == nil {
			parseRequest(data)
		}
		if _, _, _, _, data, err := sshraw.ParseChannelOpen(b); err == nil {
			parseRequest(data)
		}
		if _, _, data, err := sshraw.ParseGlobalRequest(b); err == nil {
			parseRequest(data)
		}
		sshraw.ParseChannelData(b)
		sshraw.ParseChannelExtendedData(b)
		sshraw.ParseChannelOpenConfirmation(b)
		sshraw.ParseChannelOpenFailure(b)
		sshraw.ParseChannelRecipient(b)
		sshraw.ParseChannelWindowAdjust(b)
		sshraw.ParseDebug(b)
		sshraw.ParseDisconnect(b)
		sshraw.ParseIgnore(b)
		sshraw.ParseKexECDHInit(b)
		sshraw.ParseKexECDHReply(b)
		sshraw.ParseNewKeys(b)
		sshraw.ParseRequestFailure(b)
		sshraw.ParseRequestSuccess(b)
		sshraw.ParseServiceName(b)
		sshraw.ParseUnimplemented(b)
		sshraw.ParseUserauthBanner(b)
		sshraw.ParseUserauthFailure(b)
		sshraw.ParseUserauthPKOK(b)
		sshraw.ParseUserauthPasswdChangeReq(b)
		sshraw.ParseUserauthSuccess(b)
	})
}

// FuzzTLSParse: parsing any bytes as any TLS record, message or extension does not panic and lists end.
//
//	go test -run XXX -fuzz 'FuzzTLSParse$' -fuzztime 5m ./synth/
func FuzzTLSParse(f *testing.F) {
	const random = "0123456789abcdef0123456789abcdef"
	f.Add(uint8(40), []byte("\x16\x03\x03\x00\x05\x08\x00\x00\x01a\x15\x03\x03\x00\x02\x02\x28"))
	f.Add(uint8(0), []byte("\x03\x03"+random+"\x00\x00\x02\x13\x01\x01\x00\x00\x0d\x00\x33\x00\x09\x00\x07\x00\x1d\x00\x03abc"))
	f.Add(uint8(0), []byte("\x03\x03"+random+"\x00\x13\x01\x00\x00\x0b\x00\x33\x00\x07\x00\x1d\x00\x03abc"))
	f.Add(uint8(0), []byte("\x00\x00\x00\x08\x00\x00\x03abc\x00\x00"))
	f.Add(uint8(0), []byte("\x08\x07\x00\x03sig"))
	f.Add(uint8(255), buildTLSHello(false, []byte(tlsClientExts)))
	f.Add(uint8(255), buildTLSHello(true, []byte(tlsServerExts)))
	f.Add(uint8(0), buildTLSHello(false, []byte(tlsClientExts))[9:])
	f.Fuzz(func(t *testing.T, bufSize uint8, b []byte) {
		parseExts := func(exts []byte) {
			next(t, "NewExtensionFrame", exts, func(b []byte) (int, error) {
				ef, err := tlsraw.NewExtensionFrame(b)
				if err != nil {
					return 0, err
				}
				var vld lneto.Validator
				for _, sentByServer := range []bool{false, true} {
					vld.ResetErr()
					if checked := ef.ValidateType(&vld, sentByServer); !checked || vld.HasError() || ef.Type() != tlsraw.ExtKeyShare {
						continue
					}
					list := ef.Data()
					if !sentByServer {
						list = list[2:] // Length, validated.
					}
					next(t, "NextKeyShare", list, func(b []byte) (int, error) { _, _, n, err := tlsraw.NextKeyShare(b, sentByServer); return n, err })
				}
				return len(ef.RawData()), nil
			})
		}
		parseBody := func(b []byte) {
			var ch tlsraw.HelloClientMsg
			if _, err := ch.Decode(b); err == nil {
				ch.Compressions()
				ch.Random()
				ch.SessionID()
				ch.Suites()
				parseExts(ch.Extensions())
			}
			var sh tlsraw.HelloServerMsg
			if _, err := sh.Decode(b); err == nil {
				sh.CipherSuite()
				sh.Compression()
				sh.Random()
				sh.SessionID()
				parseExts(sh.Extensions())
			}
			if _, list, err := tlsraw.DecodeCertificate(b); err == nil {
				next(t, "NextCertificateEntry", list, func(b []byte) (int, error) {
					_, exts, n, err := tlsraw.NextCertificateEntry(b)
					if err == nil {
						parseExts(exts)
					}
					return n, err
				})
			}
			tlsraw.DecodeCertificateVerify(b)
			parseExts(b)
		}
		parseBody(b)
		var hr tlsraw.HandshakeReader
		hr.Reset(make([]byte, bufSize))
		next(t, "NextRecord", b, func(b []byte) (int, error) {
			_, content, n, err := tlsraw.NextRecord(b)
			if err != nil || n == 0 {
				return 0, lneto.ErrTruncatedFrame
			}
			for len(content) > 0 {
				m := hr.Fill(content)
				content = content[m:]
				msg, err := hr.Next()
				if err != nil || m == 0 && msg == nil {
					return 0, lneto.ErrInvalidField // Message larger than the buffer.
				} else if len(msg) >= tlsraw.SizeHeaderHandshake {
					parseBody(msg[tlsraw.SizeHeaderHandshake:])
				}
			}
			return n, nil
		})
	})
}

// buildTLSHello makes the record of a ClientHello or ServerHello with fields as extensions.
func buildTLSHello(sentByServer bool, fields []byte) []byte {
	const random = "0123456789abcdef0123456789abcdef"
	var exts []byte
	for len(fields) >= 2 {
		var typ byte
		var data []byte
		typ, data, fields = nextField(fields)
		exts = append(exts, 0, typ, 0, byte(len(data)))
		exts = append(exts, data...)
	}
	msg := append([]byte{1, 0, 0, 0, 3, 3}, random...)
	if sentByServer {
		msg[0] = 2
		msg = append(msg, 0, 0x13, 1, 0)
	} else {
		msg = append(msg, 1, 0xaa, 0, 4, 0x13, 1, 0x13, 3, 1, 0)
	}
	msg = append(binary.BigEndian.AppendUint16(msg, uint16(len(exts))), exts...)
	binary.BigEndian.PutUint16(msg[2:], uint16(len(msg)-4))
	return append([]byte{22, 3, 3, byte(len(msg) >> 8), byte(len(msg))}, msg...)
}

// Extensions of a ClientHello and a ServerHello, see buildTLSHello.
const (
	tlsClientExts = "\x00\x06\x00\x04\x00\x00\x01a\x0a\x04\x00\x02\x00\x1d\x0d\x04\x00\x02\x08\x07\x10\x05\x00\x03\x02h2\x2b\x03\x02\x03\x04\x33\x09\x00\x07\x00\x1d\x00\x03abc\x2d\x02\x01\x01"
	tlsServerExts = "\x2b\x02\x03\x04\x33\x07\x00\x1d\x00\x03abc"
)
