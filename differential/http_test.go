package differential

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/soypat/lneto/http/httpraw"
)

var known = flag.String("known", "", "comma-separated mismatch classes to ignore so fuzzing finds the next class")

// FuzzHTTPRequest: a request httpraw.HeaderV1 accepts must be accepted by
// net/http and framed the same: method, target, version, Host, field values,
// Connection close and Content-Length.
//
//	go test -run XXX -fuzz 'FuzzHTTPRequest$' ./differential/ -known=obs-fold,value-ctl,value-crlfnul,host-missing,accept-reject:target
func FuzzHTTPRequest(f *testing.F) {
	f.Add([]byte("GET / HTTP/1.1\r\nHost: h\r\n\r\n"))
	f.Add([]byte("POST /f?a=1 HTTP/1.1\r\nHost: h\r\nContent-Type: text/plain\r\nContent-Length: 3\r\n\r\nabc"))
	f.Add([]byte("GET / HTTP/1.1\r\nHost: h\r\nConnection: keep-alive\r\nConnection: close\r\n\r\n"))
	f.Add([]byte("GET / HTTP/1.0\r\nHost: h\r\nConnection: TE\r\nConnection: Keep-Alive\r\n\r\n"))
	f.Add([]byte("GET http://a/b HTTP/1.1\r\nHost: a\r\nX: \tv \r\n\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		var h httpraw.HeaderV1
		h.ConfigBufferGrowth(true)
		if h.ParseBytes(false, data) != nil {
			return
		}
		cl, clPresent, err := h.ContentLength()
		if err != nil {
			return // Users of lneto refuse the request on a Content-Length error.
		}
		if class, value := headerValueClass(&h); class != "" {
			mismatch(t, class, data, strconv.Quote(value))
			return // The value explains why net/http refuses data.
		}
		goReq, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(trimEmptyLines(data))))
		if err != nil {
			mismatch(t, "accept-reject:"+goErrClass(err), data, err.Error())
			return
		}
		if string(h.Method()) != goReq.Method {
			mismatch(t, "method", data, string(h.Method())+" vs "+goReq.Method)
		}
		if string(h.RequestTarget()) != goReq.RequestURI {
			mismatch(t, "target", data, string(h.RequestTarget())+" vs "+goReq.RequestURI)
		}
		if string(h.Protocol()) != goReq.Proto {
			mismatch(t, "proto", data, string(h.Protocol())+" vs "+goReq.Proto)
		}
		if h.ConnectionClose() != goReq.Close {
			mismatch(t, "close", data, strconv.FormatBool(h.ConnectionClose())+" vs "+strconv.FormatBool(goReq.Close))
		}
		host := h.GetFold("Host")
		if host == nil && goReq.ProtoAtLeast(1, 1) && goReq.Method != "CONNECT" {
			mismatch(t, "host-missing", data, "httphi and net/http answer 400, RFC 9112 3.2; httpraw leaves it to the server")
		} else if target := h.RequestTarget(); host != nil && (target[0] == '/' || string(target) == "*") {
			compareValues(t, "host", data, []string{string(host)}, []string{goReq.Host})
		}
		if goReq.TransferEncoding != nil {
			return // lneto does not decode transfer codings; Content-Length does not apply.
		}
		goHasCL := len(goReq.Header["Content-Length"]) > 0
		if clPresent != goHasCL {
			mismatch(t, "cl-presence", data, strconv.FormatBool(clPresent)+" vs "+strconv.FormatBool(goHasCL))
		} else if clPresent && cl != goReq.ContentLength {
			mismatch(t, "cl-value", data, strconv.FormatInt(cl, 10)+" vs "+strconv.FormatInt(goReq.ContentLength, 10))
		}
		compareFields(t, data, &h, goReq.Header, "Host")
	})
}

// FuzzHTTPResponse: a response httpraw.HeaderV1 accepts must be accepted by
// net/http and framed the same: version, status, field values, Connection
// close and Content-Length. Responses unfold obs-fold, so values compare with
// whitespace runs collapsed under class value-ws.
//
//	go test -run XXX -fuzz 'FuzzHTTPResponse$' ./differential/ -known=value-ctl,value-crlfnul,value-ws
func FuzzHTTPResponse(f *testing.F) {
	f.Add([]byte("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc"))
	f.Add([]byte("HTTP/1.0 404 Not Found\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n"))
	f.Add([]byte("HTTP/1.1 204\r\nX: a\r\n b\r\n\r\n"))
	f.Add([]byte("HTTP/1.1 301 Moved\r\nLocation: /x\r\nConnection: keep-alive\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		var h httpraw.HeaderV1
		h.ConfigBufferGrowth(true)
		if h.ParseBytes(true, data) != nil {
			return
		}
		cl, clPresent, err := h.ContentLength()
		if err != nil {
			return // Users of lneto refuse the response on a Content-Length error.
		}
		if class, value := headerValueClass(&h); class != "" {
			mismatch(t, class, data, strconv.Quote(value))
			return
		}
		goResp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(trimEmptyLines(data))), nil)
		if err != nil {
			mismatch(t, "accept-reject:"+goErrClass(err), data, err.Error())
			return
		}
		code, text := h.Status()
		if string(h.Protocol()) != goResp.Proto {
			mismatch(t, "proto", data, string(h.Protocol())+" vs "+goResp.Proto)
		}
		goCode, goText, _ := strings.Cut(goResp.Status, " ")
		if string(code) != goCode || string(text) != goText {
			mismatch(t, "status", data, strconv.Quote(string(code)+" "+string(text))+" vs "+strconv.Quote(goResp.Status))
		}
		bodyless := goResp.StatusCode/100 == 1 || goResp.StatusCode == 204 || goResp.StatusCode == 304
		if (clPresent || bodyless) && h.ConnectionClose() != goResp.Close {
			// Without a length the body ends at close, RFC 9112 6.3, which net/http folds into Close.
			mismatch(t, "close", data, strconv.FormatBool(h.ConnectionClose())+" vs "+strconv.FormatBool(goResp.Close))
		}
		if goResp.TransferEncoding == nil && !bodyless {
			if clPresent != (goResp.ContentLength >= 0) {
				mismatch(t, "cl-presence", data, strconv.FormatBool(clPresent)+" vs "+strconv.FormatInt(goResp.ContentLength, 10))
			} else if clPresent && cl != goResp.ContentLength {
				mismatch(t, "cl-value", data, strconv.FormatInt(cl, 10)+" vs "+strconv.FormatInt(goResp.ContentLength, 10))
			}
		}
		if goResp.TransferEncoding != nil || bodyless {
			return // net/http drops framing fields it does not use here.
		}
		compareFields(t, data, &h, goResp.Header, "Connection")
	})
}

// FuzzQuery: httpraw's percent decoding, query pair splitting and Form must
// agree with net/url. CopyDecodedPercentURL fails where url.QueryUnescape or
// url.PathUnescape fails and decodes to the same bytes otherwise, and
// EqualDecodedPercentURL agrees with it. A query whose pairs all decode gives
// the same pairs as url.ParseQuery, and the same through Form.
//
//	go test -run XXX -fuzz 'FuzzQuery$' ./differential/
func FuzzQuery(f *testing.F) {
	for _, s := range []string{"a=1&b=2", "q=a+b%20c&q=%2B", "debug&x=&=v&&", "a%3db=1&a+b=2", "%zz=1", "a=%2", "a;b=c"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, query string) {
		data := []byte(query)
		for _, plus := range []bool{true, false} {
			unescape, name := url.PathUnescape, "path"
			if plus {
				unescape, name = url.QueryUnescape, "query"
			}
			want, goErr := unescape(query)
			dst := make([]byte, len(query))
			n, err := httpraw.CopyDecodedPercentURL(dst, data, plus)
			if (err == nil) != (goErr == nil) {
				mismatch(t, "decode-err:"+name, data, errStr(err)+" vs "+errStr(goErr))
			} else if err == nil && string(dst[:n]) != want {
				mismatch(t, "decode:"+name, data, strconv.Quote(string(dst[:n]))+" vs "+strconv.Quote(want))
			}
			if err == nil && !httpraw.EqualDecodedPercentURL(data, want, plus) {
				mismatch(t, "equal-decoded:"+name, data, "false for "+strconv.Quote(want))
			} else if err == nil && httpraw.EqualDecodedPercentURL(data, want+"x", plus) {
				mismatch(t, "equal-decoded:"+name, data, "true for "+strconv.Quote(want+"x"))
			} else if err != nil && httpraw.EqualDecodedPercentURL(data, string(dst[:n]), plus) {
				mismatch(t, "equal-decoded:"+name, data, "true for malformed escape")
			}
		}

		var pairs [][2]string
		decoded := true
		rawkey, rawval, rest := httpraw.NextQueryPair(data)
		for ; rawkey != nil; rawkey, rawval, rest = httpraw.NextQueryPair(rest) {
			k, kerr := decodeQuery(rawkey)
			v, verr := decodeQuery(rawval)
			decoded = decoded && kerr == nil && verr == nil
			pairs = append(pairs, [2]string{k, v})
		}
		var form httpraw.Form
		form.EnableBufferGrowth(true)
		if err := form.ParseBytes(bytes.Clone(data)); err != nil {
			mismatch(t, "form-parse", data, err.Error())
		} else if err = form.Decode(); (err == nil) != decoded {
			mismatch(t, "form-decode-err", data, errStr(err))
		} else if err == nil {
			var formPairs [][2]string
			for i := range form.Len() {
				k, v := form.Pair(i)
				formPairs = append(formPairs, [2]string{string(k), string(v)})
			}
			if !slices.Equal(formPairs, pairs) {
				mismatch(t, "form-pairs", data, strconv.Quote(pairString(formPairs))+" vs NextQueryPair "+strconv.Quote(pairString(pairs)))
			}
		}
		goValues, goErr := url.ParseQuery(query)
		if !decoded || goErr != nil {
			return // net/url also refuses ';', which httpraw leaves in a key.
		}
		ours := make(url.Values)
		for _, kv := range pairs {
			ours[kv[0]] = append(ours[kv[0]], kv[1])
		}
		if !mapsEqual(ours, goValues) {
			mismatch(t, "query-pairs", data, strconv.Quote(pairString(pairs))+" vs "+strconv.Quote(goValues.Encode()))
		}
	})
}

// FuzzMultipart: a multipart/form-data body httpraw.Multipart parses to the
// closing delimiter must be parsed by mime/multipart into the same parts: name,
// filename and content. Parsing through a buffer of bufLen bytes, compacted as
// the Multipart doc shows, must give the same parts as parsing the whole body.
//
//	go test -run XXX -fuzz 'FuzzMultipart$' ./differential/ -known=multipart-lf,multipart-close-junk,multipart-accept-reject:field,multipart-fold,boundary-rfc2231,multipart-disposition-rfc2231
func FuzzMultipart(f *testing.F) {
	const ct = "multipart/form-data; boundary=b0undary"
	f.Add(ct, []byte("--b0undary\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nbody\r\n--b0undary--\r\n"), uint8(0))
	f.Add(ct, []byte("pre\r\n--b0undary\r\nContent-Disposition: form-data; name=a; filename=\"x.txt\"\r\nContent-Type: text/plain\r\n\r\n1\r\n--b0undary\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n\r\n--b0undary--"), uint8(8))
	f.Add(`multipart/form-data; boundary="q b"`, []byte("--q b\r\n\r\nx\r\n--q b--"), uint8(3))
	// Found a delimiter matched mid-line, giving a part mime/multipart skips as preamble.
	f.Add(ct, []byte("x--b0undary\r\nContent-Disposition: form-data; name=\"admin\"\r\n\r\ntrue\r\n--b0undary--"), uint8(0))
	// Found a part with no fields having its content parsed as its header block.
	f.Add(ct, []byte("--b0undary\r\n\r\nContent-Disposition: form-data; name=\"admin\"\r\n\r\ntrue\r\n--b0undary--"), uint8(0))
	// Found a part with no body, its delimiter right after the blank line, swallowing the next part.
	f.Add(ct, []byte("--b0undary\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n--b0undary\r\nContent-Disposition: form-data; name=\"admin\"\r\n\r\ntrue\r\n--b0undary--"), uint8(0))
	// Junk after the closing delimiter: class multipart-close-junk.
	f.Add(ct, []byte("--b0undary--X\r\n--b0undary\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nv\r\n--b0undary--"), uint8(0))
	// Found a part with no fields ended by a bare LF blank line parsed as a header block.
	f.Add(ct, []byte("--b0undary\r\n\nContent-Disposition: form-data; name=\"admin\"\r\n\r\ntrue\r\n--b0undary--"), uint8(0))
	// Found names taken from a disposition that is not form-data, or not token / quoted-string.
	f.Add(ct, []byte("--b0undary\r\nContent-Disposition: ;name=admin\r\n\r\ntrue\r\n--b0undary--"), uint8(0))
	f.Add(ct, []byte("--b0undary\r\nContent-Disposition: form-data; name=admin\"\r\n\r\ntrue\r\n--b0undary--"), uint8(0))
	// Found a boundary outside bchars, which mime trims to another delimiter.
	f.Add("multipart/form-data; boundary=\f0", []byte("--0\r\n\r\n--\f0\r\nContent-Disposition: form-data; name=\"admin\"\r\n\r\ntrue\r\n--\f0--\r\n--0--"), uint8(0))
	f.Fuzz(func(t *testing.T, contentType string, body []byte, bufLen uint8) {
		var m httpraw.Multipart
		if m.SetContentType([]byte(contentType)) != nil {
			return
		}
		_, params, err := mime.ParseMediaType(contentType)
		if err != nil {
			return // mime also checks the media type, which SetContentType leaves to MediaTypeIs.
		} else if params["boundary"] != string(m.Boundary) {
			c := "boundary"
			if strings.Contains(contentType, "*") {
				c = "boundary-rfc2231" // mime lets "boundary*=" and "boundary*0=" override "boundary=", httpraw ignores them.
			}
			mismatch(t, c, body, strconv.Quote(string(m.Boundary))+" vs "+strconv.Quote(params["boundary"]))
			return
		}
		parts, err := multipartParts(&m, body, len(body))
		if err != nil {
			return
		}
		if small := len(m.Boundary) + 8 + int(bufLen); small < len(body) {
			streamed, err := multipartParts(&m, body, small)
			if err == nil && !slices.Equal(streamed, parts) {
				mismatch(t, "multipart-stream", body, "buffer "+strconv.Itoa(small)+": "+partsString(streamed)+" vs "+partsString(parts))
			}
		}
		class := func(c string) string { return c }
		if bareLFDelimiter(body, m.Boundary) {
			// Bare LF after a delimiter puts mime/multipart in LF mode: parts end at LF--boundary
			// and CRLF delimiter lines are refused. httpraw keeps CRLF.
			class = func(string) string { return "multipart-lf" }
		} else if closeJunk(body, m.Boundary) {
			// "--boundary--X" is the end of the body to httpraw, which cannot tell the body's end from
			// a read that stopped before X. mime/multipart takes the line as no delimiter at all.
			class = func(string) string { return "multipart-close-junk" }
		}
		dispClass := func(c string) string {
			if bytes.Contains(body, []byte("\n ")) || bytes.Contains(body, []byte("\n\t")) {
				return class("multipart-fold") // mime unfolds an obs-fold in a part's fields, httpraw reads the first line only.
			} else if bytes.Contains(body, []byte("*")) {
				return class("multipart-disposition-rfc2231") // As boundary-rfc2231, for "name*=" and "filename*=".
			}
			return class(c)
		}
		mr := multipart.NewReader(bytes.NewReader(body), string(m.Boundary))
		var goParts []part
		for {
			p, err := mr.NextRawPart()
			if err == io.EOF {
				break
			} else if errors.Is(err, bufio.ErrBufferFull) {
				return // mime/multipart refuses a preamble line longer than its 4096 byte buffer.
			} else if err != nil {
				mismatch(t, class("multipart-accept-reject:"+goErrClass(err)), body, err.Error()+" after "+partsString(goParts))
				return
			}
			content, err := io.ReadAll(p)
			if err != nil {
				mismatch(t, class("multipart-accept-reject:"+goErrClass(err)), body, err.Error())
				return
			}
			var gp part
			gp.content = string(content)
			if disp := p.Header.Get("Content-Disposition"); disp != "" {
				if typ, dparams, err := mime.ParseMediaType(disp); err == nil && typ == "form-data" {
					gp.name, gp.filename = dparams["name"], dparams["filename"] // As net/http's Part.FormName.
				} else if err != nil {
					gp.dispErr = err.Error()
				}
			}
			goParts = append(goParts, gp)
		}
		if len(parts) != len(goParts) {
			mismatch(t, class("multipart-count"), body, partsString(parts)+" vs "+partsString(goParts))
			return
		}
		for i := range parts {
			if parts[i].content != goParts[i].content {
				mismatch(t, class("multipart-content"), body, partsString(parts)+" vs "+partsString(goParts))
			} else if goParts[i].dispErr != "" && (parts[i].name != "" || parts[i].filename != "") {
				// mime refuses the field, so net/http's FormName and FileName are empty.
				mismatch(t, dispClass("multipart-disposition-invalid"), body, partsString(parts)+" vs "+goParts[i].dispErr)
			} else if goParts[i].dispErr == "" && (parts[i].name != goParts[i].name || parts[i].filename != goParts[i].filename) {
				mismatch(t, dispClass("multipart-disposition"), body, partsString(parts)+" vs "+partsString(goParts))
			}
		}
	})
}

type part struct{ name, filename, content, dispErr string }

// closeJunk reports whether a close-delimiter line in body holds more than
// transport-padding after the close-delimiter, RFC 2046 5.1.1.
func closeJunk(body, boundary []byte) bool {
	closing := slices.Concat([]byte("--"), boundary, []byte("--"))
	for line := range bytes.Lines(body) {
		rest, ok := bytes.CutPrefix(line, closing)
		if rest = bytes.TrimLeft(rest, " \t"); ok && len(rest) > 0 && string(rest) != "\n" && string(rest) != "\r\n" {
			return true
		}
	}
	return false
}

// bareLFDelimiter reports whether a delimiter or close-delimiter line in body
// ends in LF without CR.
func bareLFDelimiter(body, boundary []byte) bool {
	dash := append([]byte("--"), boundary...)
	for i := bytes.Index(body, dash); i >= 0; {
		rest := bytes.TrimLeft(bytes.TrimPrefix(body[i+len(dash):], []byte("--")), " \t")
		if len(rest) > 0 && rest[0] == '\n' {
			return true
		}
		j := bytes.Index(body[i+1:], dash)
		if j < 0 {
			break
		}
		i += 1 + j
	}
	return false
}

// multipartParts reads body through a buffer of bufLen bytes as the
// httpraw.Multipart doc loop does, compacting consumed bytes away.
func multipartParts(m *httpraw.Multipart, body []byte, bufLen int) (parts []part, err error) {
	buf := make([]byte, bufLen)
	n := 0
	fill := func() { k := copy(buf[n:], body); body, n = body[k:], n+k }
	var hdr httpraw.MultipartHeader
	for {
		fill()
		parsed, err := m.NextHeader(&hdr, buf[:n])
		if err == io.EOF {
			return parts, nil
		} else if err == httpraw.ErrNeedMoreData {
			if len(body) == 0 || n == len(buf) {
				return parts, io.ErrUnexpectedEOF
			}
			continue
		} else if err != nil {
			return parts, err
		}
		p := part{name: string(hdr.Name), filename: string(hdr.Filename)}
		n = copy(buf, buf[parsed:n])
		for {
			fill()
			bodyLen, restOff, done := m.NextBody(buf[:n])
			p.content += string(buf[:bodyLen])
			n = copy(buf, buf[restOff:n])
			if done {
				break
			} else if restOff == 0 && (len(body) == 0 || n == len(buf)) {
				return parts, io.ErrUnexpectedEOF
			}
		}
		parts = append(parts, p)
	}
}

func partsString(parts []part) string {
	var b strings.Builder
	for _, p := range parts {
		b.WriteString(strconv.Quote(p.name) + "," + strconv.Quote(p.filename) + "," + strconv.Quote(p.content) + ";")
	}
	return b.String()
}

func decodeQuery(raw []byte) (string, error) {
	dst := make([]byte, len(raw))
	n, err := httpraw.CopyDecodedPercentURL(dst, raw, true)
	return string(dst[:n]), err
}

func pairString(pairs [][2]string) string {
	var b strings.Builder
	for _, kv := range pairs {
		b.WriteString(kv[0] + "=" + kv[1] + "&")
	}
	return b.String()
}

func mapsEqual(a, b url.Values) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if !slices.Equal(v, b[k]) {
			return false
		}
	}
	return true
}

func errStr(err error) string {
	if err == nil {
		return "<nil>"
	}
	return err.Error()
}

// compareFields compares every field httpraw parsed to net/http's header map,
// skipping keys net/http consumes.
func compareFields(t *testing.T, data []byte, h *httpraw.HeaderV1, goHeader http.Header, skip ...string) {
	t.Helper()
	ours := make(http.Header)
	h.ForEach(func(k, v []byte) bool {
		key := textproto.CanonicalMIMEHeaderKey(string(k))
		ours[key] = append(ours[key], string(v))
		return true
	})
	for _, k := range skip {
		delete(ours, k)
		delete(goHeader, k)
	}
	if ours["Cache-Control"] == nil && goHeader.Get("Pragma") == "no-cache" {
		delete(goHeader, "Cache-Control") // net/http adds it for Pragma: no-cache.
	}
	keys := make([]string, 0, len(ours)+len(goHeader))
	for k := range ours {
		keys = append(keys, k)
	}
	for k := range goHeader {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range slices.Compact(keys) {
		compareValues(t, "field "+k, data, ours[k], goHeader[k])
	}
}

// compareValues classes a field value mismatch: value-ows when httpraw kept
// whitespace RFC 9112 5 excludes from the value, value-ws when only inner
// whitespace runs differ, else field.
func compareValues(t *testing.T, what string, data []byte, ours, theirs []string) {
	t.Helper()
	if slices.Equal(ours, theirs) {
		return
	}
	class := "field"
	trim := func(v string) string { return strings.Trim(v, " \t") }
	collapse := func(v string) string { return strings.Join(strings.Fields(v), " ") }
	if len(ours) == len(theirs) {
		switch {
		case slices.Equal(mapStrings(ours, trim), theirs):
			class = "value-ows"
		case slices.Equal(mapStrings(ours, collapse), mapStrings(theirs, collapse)):
			class = "value-ws"
		}
	}
	mismatch(t, class, data, what+": "+strconv.Quote(strings.Join(ours, "|"))+" vs "+strconv.Quote(strings.Join(theirs, "|")))
}

func mapStrings(s []string, fn func(string) string) []string {
	out := make([]string, len(s))
	for i := range s {
		out[i] = fn(s[i])
	}
	return out
}

func mismatch(t *testing.T, class string, data []byte, detail string) {
	t.Helper()
	if strings.Contains(","+*known+",", ","+class+",") {
		return
	}
	t.Fatalf("class=%s input=%q: %s", class, data, detail)
}

// trimEmptyLines drops the empty lines before the request-line that RFC 9112 2.2
// lets a server ignore and net/http does not.
func trimEmptyLines(data []byte) []byte {
	for {
		if rest, ok := bytes.CutPrefix(data, []byte("\r\n")); ok {
			data = rest
		} else if rest, ok := bytes.CutPrefix(data, []byte("\n")); ok {
			data = rest
		} else {
			return data
		}
	}
}

// goErrClass buckets a net/http error by its text before the quoted input.
func goErrClass(err error) string {
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return "unexpected-eof"
	}
	s, _, _ := strings.Cut(err.Error(), `"`)
	for _, c := range [][2]string{
		{"malformed HTTP request", "request-line"},
		{"malformed HTTP response", "status-line"},
		{"malformed HTTP status code", "status-code"},
		{"malformed HTTP version", "version"},
		{"invalid method", "method"},
		{"parse ", "target"},
		{"MIME header", "field"},
		{"Content-Length", "content-length"},
		{"transfer encoding", "transfer-encoding"},
	} {
		if strings.Contains(s, c[0]) {
			return c[1]
		}
	}
	return strings.ReplaceAll(strings.TrimSpace(s), " ", "-")
}

// headerValueClass returns the class of the first field value net/http's
// server refuses, see valueClass.
func headerValueClass(h *httpraw.HeaderV1) (class, value string) {
	h.ForEach(func(k, v []byte) bool {
		class, value = valueClass(v), string(v)
		return class == ""
	})
	return class, value
}

// valueClass names the rule a field value breaks that net/http's server enforces, most severe first.
func valueClass(v []byte) string {
	unfolded := v
	for _, fold := range []string{"\r\n ", "\r\n\t", "\n ", "\n\t"} {
		unfolded = bytes.ReplaceAll(unfolded, []byte(fold), nil)
	}
	switch {
	case bytes.ContainsAny(unfolded, "\r\n\x00"):
		return "value-crlfnul" // RFC 9110 5.5: reject or replace with SP.
	case len(unfolded) != len(v):
		return "obs-fold" // RFC 9112 5.2: reject or replace with SP.
	case bytes.ContainsFunc(v, func(r rune) bool { return r < ' ' && r != '\t' || r == 0x7f }):
		return "value-ctl" // httpguts.ValidHeaderFieldValue.
	}
	return ""
}
