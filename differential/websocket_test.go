package differential

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/http/httphi"
	"github.com/soypat/lneto/http/httpraw"
	"github.com/soypat/lneto/http/websocket"
)

// Opening handshake of the example in RFC 6455 1.3.
const (
	wsNonce  = "the sample nonce"
	wsFields = "Upgrade: websocket\r\nConnection: Upgrade\r\n"
	wsKey    = "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
	wsAccept = "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"
)

// wsTransport receives in, at most chunk bytes at once, and keeps what is written.
type wsTransport struct {
	in    []byte
	chunk int
	out   []byte
}

func (tr *wsTransport) Read(b []byte) (int, error) {
	if len(tr.in) == 0 {
		return 0, io.EOF
	}
	n := copy(b[:min(len(b), tr.chunk)], tr.in)
	tr.in = tr.in[n:]
	return n, nil
}
func (tr *wsTransport) Write(b []byte) (int, error) {
	tr.out = append(tr.out, b...)
	return len(b), nil
}
func (tr *wsTransport) Close() error                     { return nil }
func (tr *wsTransport) SetDeadline(time.Time) error      { return nil }
func (tr *wsTransport) SetReadDeadline(time.Time) error  { return nil }
func (tr *wsTransport) SetWriteDeadline(time.Time) error { return nil }

func newWSConn(t *testing.T) *websocket.Conn {
	conn := new(websocket.Conn)
	err := conn.Configure(make([]byte, 512), make([]byte, 512), websocket.Config{Entropy: func(dst []byte) (int, error) {
		return copy(dst, wsNonce), nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

func wsAcceptOf(key string) string {
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// hasToken returns true if the comma separated lists of the field have token. fold has it ignore case.
func hasToken(h http.Header, field, token string, fold bool) bool {
	for _, v := range h[field] {
		for item := range strings.SplitSeq(v, ",") {
			item = strings.Trim(item, " \t")
			if item == token || fold && strings.EqualFold(item, token) {
				return true
			}
		}
	}
	return false
}

// FuzzWebsocketAccept: httphi opens a websocket connection exactly for the requests that RFC 6455 4.2.1 has a server accept,
// as read by net/http, and from no other origin. Its response is one net/http reads as such.
//
//	go test -run XXX -fuzz 'FuzzWebsocketAccept$' ./differential/ -known=value-ctl,value-crlfnul,obs-fold
func FuzzWebsocketAccept(f *testing.F) {
	const version = "Sec-WebSocket-Version: 13\r\n"
	f.Add([]byte("GET /chat HTTP/1.1\r\nHost: h\r\n" + wsFields + wsKey + version + "\r\n"))
	f.Add([]byte("GET / HTTP/1.1\r\nHost: h:80\r\norigin: http://h:80\r\nSec-WebSocket-Protocol: a, b\r\nSec-WebSocket-Protocol: chat\r\n" + wsFields + wsKey + version + "\r\n"))
	// Accepted, with the body that follows received as frames.
	f.Add([]byte("GET / HTTP/1.1\r\nHost: h\r\nContent-Length: 7\r\n" + wsFields + wsKey + version + "\r\n"))
	f.Add([]byte("GET / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n" + wsFields + wsKey + version + "\r\n"))
	// Answered chat, which was not offered.
	f.Add([]byte("GET / HTTP/1.1\r\nHost: h\r\nSec-WebSocket-Protocol: Chat\r\n" + wsFields + wsKey + version + "\r\n"))
	f.Add([]byte("GET / HTTP/1.1\r\nHost: h\r\nOrigin: http://evil\r\n" + wsFields + wsKey + version + "\r\n"))
	f.Add([]byte("GET / HTTP/1.1\r\nHost: h\r\nConnection: keep-alive, upgrade\r\nupgrade: h2c, WebSocket\r\n" + wsKey + version + "\r\n"))
	f.Add([]byte("GET / HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\n" + wsFields + wsKey + version + "\r\n\x81\x80"))
	f.Add([]byte("POST / HTTP/1.1\r\nHost: h\r\n" + wsFields + wsKey + "Sec-WebSocket-Version: 8\r\n\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1024 {
			return
		}
		tr := &wsTransport{in: data, chunk: len(data)}
		conn := newWSConn(t)
		var exch httphi.Exchange
		exch.Configure(httphi.ExchangeConfig{RawBuf: make([]byte, 4096), RequestBufferLim: 2048, NumHeaderKVCap: 64})
		exch.Acquire(tr)
		var mux httphi.MuxSlice
		served, class := false, ""
		var acceptErr error
		mux.Handle("/", func(exch *httphi.Exchange) {
			served = true
			class, _ = headerValueClass(exch.RequestHeaderV1Raw())
			acceptErr = exch.AcceptWebsocket(conn, sha1.New(), httphi.WebsocketConfig{Subprotocol: "chat"})
		})
		httphi.Handle(&exch, &mux, nil)
		if !served {
			return
		}
		accepted := acceptErr == nil
		if isOpen := conn.Err() != lneto.ErrBadState; isOpen != accepted {
			t.Fatalf("websocket open=%v after %v", isOpen, acceptErr)
		}
		resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(tr.out)), nil)
		if err != nil {
			t.Fatalf("response %q: %v", tr.out, err)
		} else if (resp.StatusCode == 101) != accepted {
			t.Fatalf("answered %s with error %v", resp.Status, acceptErr)
		}
		if class != "" {
			mismatch(t, class, data, "value net/http refuses")
			return
		}
		req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(trimEmptyLines(data))))
		if err != nil {
			if accepted {
				mismatch(t, "accept-reject:"+goErrClass(err), data, err.Error())
			}
			return
		}
		key := req.Header.Get("Sec-WebSocket-Key")
		sameOrigin := true
		if origin := req.Header["Origin"]; origin != nil {
			_, host, ok := strings.Cut(origin[0], "://") // The scheme is not for the server to know.
			sameOrigin = ok && strings.EqualFold(host, req.Host)
		}
		// The key need not be decoded, RFC 6455 4.2.2, so only its length counts.
		valid := req.Method == "GET" && req.ContentLength == 0 && req.ProtoAtLeast(1, 1) && len(key) == 24 && req.Header.Get("Sec-WebSocket-Version") == "13" &&
			hasToken(req.Header, "Upgrade", "websocket", true) && hasToken(req.Header, "Connection", "upgrade", true)
		switch {
		case accepted && !valid:
			mismatch(t, "accepts-invalid", data, "accepted")
		case accepted && !sameOrigin:
			mismatch(t, "accepts-origin", data, req.Header.Get("Origin"))
		case !accepted && valid && sameOrigin && bytes.HasSuffix(data, []byte("\r\n\r\n")):
			mismatch(t, "refuses-valid", data, acceptErr.Error())
		}
		if !accepted {
			return
		}
		if got, want := resp.Header.Get("Sec-WebSocket-Accept"), wsAcceptOf(key); got != want {
			mismatch(t, "accept-key", data, got+" vs "+want)
		}
		if !hasToken(resp.Header, "Upgrade", "websocket", true) || !hasToken(resp.Header, "Connection", "upgrade", true) || resp.Header["Sec-Websocket-Extensions"] != nil {
			t.Fatalf("response %q does not open a websocket", tr.out)
		}
		if protocol, offered := resp.Header.Get("Sec-WebSocket-Protocol"), hasToken(req.Header, "Sec-Websocket-Protocol", "chat", false); (protocol == "chat") != offered {
			mismatch(t, "subprotocol", data, protocol)
		}
	})
}

// FuzzWebsocketOpen: websocket.Conn takes exactly the responses that RFC 6455 4.1 has a client accept, as read by net/http,
// and what follows them as the first frames.
//
//	go test -run XXX -fuzz 'FuzzWebsocketOpen$' ./differential/ -known=value-ctl,value-crlfnul,obs-fold
func FuzzWebsocketOpen(f *testing.F) {
	const status = "HTTP/1.1 101 Switching Protocols\r\n"
	const hello = "\x81\x05hello\x88\x00"
	f.Add(uint8(255), []byte(status+wsFields+wsAccept+"\r\n"+hello))
	f.Add(uint8(0), []byte(status+"connection: x, upgrade\r\nupgrade: WebSocket\r\n"+wsAccept+"\r\n"+hello))
	f.Add(uint8(9), []byte(status+wsFields+wsAccept+"Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n"+hello))
	f.Add(uint8(9), []byte(status+wsFields+wsAccept+"Sec-WebSocket-Protocol: chat\r\n\r\n"+hello))
	f.Add(uint8(9), []byte(status+wsFields+"Sec-WebSocket-Accept: s3pplmbitxaq9kygzzhzrbk+xoo=\r\n\r\n"+hello))
	f.Add(uint8(9), []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"))
	f.Fuzz(func(t *testing.T, chunk uint8, data []byte) {
		if len(data) > 1024 {
			return
		}
		tr := &wsTransport{in: data, chunk: int(chunk) + 1}
		conn := newWSConn(t)
		var hdr httpraw.HeaderV1
		hdr.Reset(make([]byte, 0, 2048), 64)
		hdr.SetRequestTarget("/")
		hdr.Set("Host", "h")
		openErr := conn.OpenClient(tr, &hdr, sha1.New())
		if isOpen := conn.Err() != lneto.ErrBadState; isOpen != (openErr == nil) {
			t.Fatalf("open=%v after %v", isOpen, openErr)
		}
		if class, _ := headerValueClass(&hdr); class != "" {
			mismatch(t, class, data, "value net/http refuses")
			return
		}
		trimmed := trimEmptyLines(data)
		r := bufio.NewReader(bytes.NewReader(trimmed))
		resp, err := http.ReadResponse(r, nil)
		if err != nil {
			if openErr == nil {
				mismatch(t, "accept-reject:"+goErrClass(err), data, err.Error())
			}
			return
		}
		valid := resp.StatusCode == 101 && hasToken(resp.Header, "Upgrade", "websocket", true) && hasToken(resp.Header, "Connection", "upgrade", true) &&
			resp.Header.Get("Sec-WebSocket-Accept") == strings.TrimSuffix(strings.TrimPrefix(wsAccept, "Sec-WebSocket-Accept: "), "\r\n") &&
			resp.Header["Sec-Websocket-Protocol"] == nil && !slices.ContainsFunc(resp.Header["Sec-Websocket-Extensions"], func(v string) bool { return v != "" })
		if openErr == nil && !valid {
			mismatch(t, "opens-invalid", data, "opened")
		} else if openErr != nil && valid && resp.ProtoAtLeast(1, 1) && new(httpraw.HeaderV1).ParseBytes(true, data) == nil {
			mismatch(t, "refuses-valid", data, openErr.Error())
		}
		if openErr != nil {
			return
		}
		frames, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		// A whole unfragmented message is enough to tell the frames begin where they should.
		if len(frames) < 2 || frames[0] != 0x81 || frames[1] > 125 || len(frames) < 2+int(frames[1]) {
			return
		}
		want := frames[2 : 2+int(frames[1])]
		got := make([]byte, 126)
		if n, _, err := conn.ReadMessage(got); err != nil || !bytes.Equal(got[:n], want) {
			mismatch(t, "first-message", data, string(got[:n])+" vs "+string(want))
		}
	})
}

// wsHandshake is the transport of a client whose request is served on reading the response to it.
type wsHandshake struct {
	wsTransport
	serve func(request []byte) (response []byte)
}

func (tr *wsHandshake) Read(b []byte) (int, error) {
	if tr.serve != nil {
		tr.in = tr.serve(tr.out)
		tr.serve = nil
	}
	return tr.wsTransport.Read(b)
}

// wsArena returns size bytes with capacity for more and a function that returns true if those past size were written to.
func wsArena(size int) (buf []byte, overran func() bool) {
	const spare = 1024
	arena := bytes.Repeat([]byte{0xa5}, size+spare)
	return arena[:size], func() bool { return len(bytes.Trim(arena[size:], "\xa5")) != 0 }
}

// FuzzWebsocketHandshake opens a websocket between a client and a server which may lack memory, with any fields sent along.
// Either fails to, having sent nothing or what net/http reads whole, or the first message is received.
//
//	go test -run XXX -fuzz 'FuzzWebsocketHandshake$' -fuzztime 5m -parallel 4 ./differential/
func FuzzWebsocketHandshake(f *testing.F) {
	f.Add(uint16(512), uint8(16), uint8(200), uint16(400), uint8(255), false, []byte{})
	f.Add(uint16(300), uint8(6), uint8(120), uint16(200), uint8(30), true, []byte{0x29, 'a', 0x52, 'b'})
	f.Add(uint16(1000), uint8(5), uint8(255), uint16(130), uint8(0), true, []byte{0x13, 'a', 0x0c, 'b', 0xd0, 'c', 0x2d, 'd'})
	// Request was written past the end of a send buffer with capacity to spare.
	f.Add(uint16(300), uint8(6), uint8('O'), uint16(200), uint8(30), true, []byte("00A0"))
	// Requested without a version, which did not fit the header, over a key set by the caller.
	f.Add(uint16(535), uint8(3), uint8(209), uint16(400), uint8(232), true, []byte("\x940"))
	names := [8]string{"Origin", "Cookie", "X-A", "Authorization", "Sec-WebSocket-Key", "Sec-WebSocket-Version", "Connection", "Upgrade"}
	f.Fuzz(func(t *testing.T, hdrSize uint16, hdrFields, txSize uint8, respSize uint16, chunk uint8, noGrowth bool, fields []byte) {
		if len(fields) > 32 {
			return
		}
		const host = "example.com"
		var hdr httpraw.HeaderV1
		hdr.ConfigBufferGrowth(!noGrowth)
		hdr.Reset(make([]byte, 0, 64+int(hdrSize&0x3ff)), 1+int(hdrFields&0x1f))
		hdr.SetRequestTarget("/")
		if !hdr.Set("Host", host) {
			return
		}
		want := http.Header{}
		for ; len(fields) >= 2; fields = fields[2:] {
			name, value := names[fields[0]&7], strings.Repeat(string('a'+rune(fields[1]%26)), 1+int(fields[0]>>3)*3)
			if name == "Origin" {
				value = "http://" + host // Server refuses others.
			}
			if !hdr.Set(name, value) {
				return
			}
			want.Set(name, value)
		}

		rx, rxOverran := wsArena(websocket.MinBufferSize + int(chunk&0xf))
		tx, txOverran := wsArena(websocket.MinBufferSize + int(txSize))
		client, server := new(websocket.Conn), newWSConn(t)
		err := client.Configure(rx, tx, websocket.Config{Entropy: func(dst []byte) (int, error) { return copy(dst, wsNonce), nil }})
		if err != nil {
			t.Fatal(err)
		}
		served := false
		var acceptErr error
		tr := &wsHandshake{wsTransport: wsTransport{chunk: int(chunk) + 1}}
		tr.serve = func(request []byte) []byte {
			served = true
			req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(request)))
			if err != nil {
				t.Fatalf("request %q: %v", request, err)
			}
			want.Set("Upgrade", "websocket")
			want.Set("Connection", "Upgrade")
			want.Set("Sec-WebSocket-Version", "13")
			want.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString([]byte(wsNonce)))
			if req.Method != "GET" || !req.ProtoAtLeast(1, 1) || req.Host != host || !maps.EqualFunc(req.Header, want, slices.Equal) {
				t.Fatalf("request %q does not have fields %v", request, want)
			}
			const requestLim = 2048
			raw, rawOverran := wsArena(requestLim + int(respSize&0x1ff))
			svTr := &wsTransport{in: request, chunk: len(request)}
			var exch httphi.Exchange
			exch.Configure(httphi.ExchangeConfig{RawBuf: raw, RequestBufferLim: requestLim, NumHeaderKVCap: 64})
			exch.Acquire(svTr)
			var mux httphi.MuxSlice
			mux.Handle("/", func(exch *httphi.Exchange) {
				if respSize&0x200 != 0 {
					exch.StageHeader("X-Staged", strings.Repeat("s", int(respSize>>10)))
				}
				acceptErr = exch.AcceptWebsocket(server, sha1.New(), httphi.WebsocketConfig{})
				if acceptErr == nil {
					acceptErr = server.WriteMessage(websocket.FrameText, []byte("hello"))
				}
			})
			httphi.Handle(&exch, &mux, nil)
			if acceptErr != nil && (acceptErr != lneto.ErrBufferFull || len(svTr.out) > 0) {
				t.Fatalf("accept: %v, responded %q", acceptErr, svTr.out)
			} else if rawOverran() {
				t.Fatal("exchange wrote past its buffer")
			}
			return svTr.out
		}
		err = client.OpenClient(tr, &hdr, sha1.New())
		switch {
		case rxOverran():
			t.Fatal("wrote past the receive buffer")
		case txOverran():
			t.Fatal("wrote past the send buffer")
		case !served && (err == nil || len(tr.out) > 0):
			t.Fatalf("opened with %v after sending %q", err, tr.out)
		case err == nil && acceptErr != nil:
			t.Fatal("opened to a server that did not:", acceptErr)
		case err != nil && served && acceptErr == nil && hdrSize&0x3ff >= 512 && hdrFields&0x1f >= 8:
			t.Fatal("failed with memory to spare:", err)
		case err != nil:
			return
		}
		var msg [8]byte
		if n, op, err := client.ReadMessage(msg[:]); err != nil || op != websocket.FrameText || string(msg[:n]) != "hello" {
			t.Fatalf("first message %v %q: %v", op, msg[:n], err)
		}
	})
}
