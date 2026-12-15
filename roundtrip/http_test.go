package roundtrip

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/soypat/lneto/http/httpraw"
)

// FuzzHeaderV1Roundtrip parses data as a request or response header three ways:
// ParseBytes, Parse in place over a copy, and TryParse fed mode&0x7f+1 bytes per
// read, all read-only if mode&0x80 is set. All three must agree on error, first
// line, fields, Body and ConnectionClose. Parse may only write SP over a
// response's obs-fold CR/LF and nothing at all read-only. A read-only parse must
// agree with an editing parse unless the editing parse unfolded an obs-fold. On
// success field names are tokens, values hold no CTL but HTAB, at most one Host
// is accepted, and appending then reparsing gives the same first line and fields.
//
//	go test -run XXX -fuzz 'FuzzHeaderV1Roundtrip$' -fuzztime 5m ./roundtrip/
func FuzzHeaderV1Roundtrip(f *testing.F) {
	for _, s := range []struct {
		data       string
		asResponse bool
	}{
		{data: "GET / HTTP/1.1\r\nHost: h\r\n\r\n"},
		{data: "\r\n\r\nGET /a?b=c HTTP/1.1\r\nhost: h\r\nAccept: */*\r\n\r\n"},
		{data: "POST /p HTTP/1.0\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\nbody"},
		{data: "GET / HTTP/1.1\r\nHost:1\r\nhost:2\r\n\r\n"},
		{data: "GET / HTTP/1.1\r\nX: a\r\n b\r\n\r\n"},
		{data: "GET / HTTP/1.1\nX: a\n\tb\n\n"},
		{data: "GET / HTTP/1.1\r\nX: a\x80b\r\nX: \tc \r\n\r\n"},
		{data: "GET / HTTP/1.1\r\nX: a\rb\r\n\r\n"},
		{data: "HTTP/1.1 200 OK\r\nX: a\r\n b\r\n c\r\nY: d\r\n\r\nbody", asResponse: true},
		{data: "HTTP/1.1 200 OK\r\nX: a\n\tb\n\n", asResponse: true},
		{data: "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", asResponse: true},
		{data: "HTTP/1.0 301 Moved\r\nLocation: /x\r\nX:\r\n \r\n\r\n", asResponse: true},
	} {
		for _, mode := range []uint8{0, 6, 0x80} {
			f.Add([]byte(s.data), s.asResponse, mode)
		}
	}
	f.Fuzz(func(t *testing.T, data []byte, asResponse bool, mode uint8) {
		if len(data) == 0 || len(data) > 4096 {
			return // Empty is io.ErrNoProgress to ReadFromBytes, not a parse.
		}
		readOnly := mode&0x80 != 0
		var whole httpraw.HeaderV1
		whole.ConfigParseReadOnly(readOnly)
		errWhole := whole.ParseBytes(asResponse, data)
		want := headerState(&whole)

		// Editing parse in place: the only writes allowed are SP over a response's obs-fold.
		edited := slices.Clone(data)
		var editing httpraw.HeaderV1
		editing.Reset(edited, 0)
		errEdit := editing.Parse(asResponse)
		unfolded := false
		for i := range edited {
			if edited[i] == data[i] {
				continue
			} else if !asResponse || edited[i] != ' ' || (data[i] != '\r' && data[i] != '\n') {
				t.Fatalf("Parse wrote %q over %q at %d", edited[i], data[i], i)
			}
			unfolded = true
		}
		if !readOnly {
			sameParse(t, "Parse in place", errWhole, errEdit, want, headerState(&editing))
		} else if !unfolded {
			sameParse(t, "read-only vs editing", errEdit, errWhole, headerState(&editing), want)
		} else if errWhole == nil {
			t.Fatalf("read-only parse accepted what an editing parse unfolded: fields %q", want.fields)
		}

		if readOnly {
			ro := slices.Clone(data)
			var inplace httpraw.HeaderV1
			inplace.ConfigParseReadOnly(true)
			inplace.Reset(ro, 0)
			err := inplace.Parse(asResponse)
			sameParse(t, "read-only Parse in place", errWhole, err, want, headerState(&inplace))
			if !bytes.Equal(ro, data) {
				t.Fatalf("read-only Parse wrote to buffer: %q", ro)
			}
		}

		var incr httpraw.HeaderV1
		incr.ConfigBufferGrowth(false)
		incr.ConfigParseReadOnly(readOnly)
		// Room for every field: no ErrHeaderTooMany. Growth off needs MinimumHeaderV1BufferLength.
		incr.Reset(make([]byte, 0, max(len(data), httpraw.MinimumHeaderV1BufferLength)), len(data)/2+1)
		step := int(mode&0x7f) + 1
		needMore := true
		var err error
		for off := 0; needMore && off < len(data); off += step {
			if err = incr.ReadFromBytes(data[off:min(off+step, len(data))]); err != nil {
				t.Fatalf("ReadFromBytes at %d: %v", off, err)
			}
			needMore, err = incr.TryParse(asResponse)
		}
		sameParse(t, "TryParse", errWhole, err, want, headerState(&incr))
		if errWhole != nil {
			return
		}
		if incr.ConnectionClose() != whole.ConnectionClose() {
			t.Fatalf("ConnectionClose: TryParse %v, ParseBytes %v", incr.ConnectionClose(), whole.ConnectionClose())
		}
		// Body is what follows the header: same for every parse path and ending data.
		body, err := whole.Body()
		if err != nil {
			t.Fatalf("Body after successful parse: %v", err)
		} else if !bytes.HasSuffix(data, body) || whole.BufferParsed()+len(body) != len(data) {
			t.Fatalf("Body %q at %d does not end input %q", body, whole.BufferParsed(), data)
		}
		incrBody, _ := incr.Body()
		if hdrLen := whole.BufferParsed(); incr.BufferParsed() != hdrLen || !bytes.HasPrefix(body, incrBody) {
			t.Fatalf("TryParse Body %q at %d, ParseBytes Body %q at %d", incrBody, incr.BufferParsed(), body, hdrLen)
		}

		hosts := 0
		for _, kv := range want.fields {
			if !isToken(kv[0]) {
				t.Fatalf("field name %q not a token", kv[0])
			} else if i := strings.IndexFunc(kv[1], func(r rune) bool { return r < 0x20 && r != '\t' || r == 0x7f }); i >= 0 {
				t.Fatalf("field %q value %q holds CTL at %d", kv[0], kv[1], i)
			} else if strings.EqualFold(kv[0], "Host") {
				hosts++
			}
		}
		if hosts > 1 {
			t.Fatalf("%d Host fields accepted", hosts)
		}

		var out []byte
		if asResponse {
			out, err = whole.AppendResponse(nil)
		} else {
			out, err = whole.AppendRequest(nil)
		}
		if err != nil {
			t.Fatalf("append of parsed header: %v", err)
		}
		var re httpraw.HeaderV1
		err = re.ParseBytes(asResponse, out)
		sameParse(t, "reparse of "+string(out), nil, err, want, headerState(&re))
	})
}

type parsedHeader struct {
	first  [3]string
	fields [][2]string
}

func headerState(h *httpraw.HeaderV1) (s parsedHeader) {
	if code, text := h.Status(); len(code) > 0 {
		s.first = [3]string{string(h.Protocol()), string(code), string(text)}
	} else {
		s.first = [3]string{string(h.Method()), string(h.RequestTarget()), string(h.Protocol())}
	}
	h.ForEach(func(k, v []byte) bool {
		s.fields = append(s.fields, [2]string{string(k), string(v)})
		return true
	})
	return s
}

func sameParse(t *testing.T, how string, wantErr, gotErr error, want, got parsedHeader) {
	t.Helper()
	if !errors.Is(gotErr, wantErr) {
		t.Fatalf("%s: error %v, want %v", how, gotErr, wantErr)
	} else if gotErr != nil {
		return
	} else if got.first != want.first {
		t.Fatalf("%s: first line %q, want %q", how, got.first, want.first)
	} else if !slices.Equal(got.fields, want.fields) {
		t.Fatalf("%s: fields %q, want %q", how, got.fields, want.fields)
	}
}

// isToken reports whether s is a non-empty RFC 9110 5.6.2 token. Kept apart
// from the parser's own byte set so a wrong set fails here.
func isToken(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		alnum := c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		if !alnum && strings.IndexByte("!#$%&'*+-.^_`|~", c) < 0 {
			return false
		}
	}
	return len(s) > 0
}
