package main

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"io"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

const maxDecoded = 32 << 20

// decodeBody undoes Content-Encoding. Bodies may be truncated, so whatever decodes
// before an error is returned along with the error.
func decodeBody(raw []byte, encoding string) ([]byte, error) {
	encs := strings.Split(strings.ToLower(encoding), ",")
	data := raw
	for i := len(encs) - 1; i >= 0; i-- {
		var r io.Reader
		var err error
		switch strings.TrimSpace(encs[i]) {
		case "", "identity":
			continue
		case "gzip", "x-gzip":
			r, err = gzip.NewReader(bytes.NewReader(data))
		case "deflate":
			if zr, zerr := zlib.NewReader(bytes.NewReader(data)); zerr == nil {
				r = zr
			} else {
				r = flate.NewReader(bytes.NewReader(data))
			}
		case "br":
			r = brotli.NewReader(bytes.NewReader(data))
		case "zstd":
			d, derr := zstd.NewReader(bytes.NewReader(data), zstd.WithDecoderLowmem(true), zstd.WithDecoderMaxMemory(64<<20))
			if derr != nil {
				return data, derr
			}
			defer d.Close()
			r = d
		default:
			return data, nil
		}
		if err != nil {
			return data, err
		}
		out, rerr := io.ReadAll(io.LimitReader(r, maxDecoded))
		if rerr != nil && len(out) == 0 {
			return data, rerr
		}
		data = out
		if rerr != nil && rerr != io.ErrUnexpectedEOF {
			return data, rerr
		}
	}
	return data, nil
}

type wsMessage struct {
	Dir    string `json:"dir"` // up (client→server) or down
	Op     string `json:"op"`
	Len    uint64 `json:"len"`
	Text   string `json:"text,omitempty"`
	Base64 string `json:"base64,omitempty"`
	off    int64  // where the frame starts in its direction's stream
}

// parseWSFrames decodes a recorded WebSocket byte stream (one direction).
func parseWSFrames(b []byte, dir string) []wsMessage {
	var out []wsMessage
	var off int64
	for len(b) >= 2 {
		op := b[0] & 0x0f
		masked := b[1]&0x80 != 0
		n := uint64(b[1] & 0x7f)
		i := 2
		switch n {
		case 126:
			if len(b) < 4 {
				return out
			}
			n, i = uint64(binary.BigEndian.Uint16(b[2:])), 4
		case 127:
			if len(b) < 10 {
				return out
			}
			n, i = binary.BigEndian.Uint64(b[2:]), 10
		}
		var key []byte
		if masked {
			if len(b) < i+4 {
				return out
			}
			key, i = b[i:i+4], i+4
		}
		end := len(b) // truncated recording, or a bogus length
		if n <= uint64(len(b)-i) {
			end = i + int(n)
		}
		payload := append([]byte(nil), b[i:end]...)
		for j := range payload {
			if masked {
				payload[j] ^= key[j%4]
			}
		}
		m := wsMessage{Dir: dir, Op: wsOpName(op), Len: n, off: off}
		if (op == 1 || op == 8 || op == 0) && utf8.Valid(payload) {
			m.Text = string(payload)
		} else if len(payload) > 0 {
			m.Base64 = base64.StdEncoding.EncodeToString(payload)
		}
		out = append(out, m)
		b = b[end:]
		off += int64(end)
	}
	return out
}

// orderWSMessages puts the frames of both directions into the order they crossed the
// proxy, using the order log written by orderLog. Without one (older recordings) it
// keeps device frames first, then server frames.
func orderWSMessages(up, down []wsMessage, order []byte) []wsMessage {
	msgs := append(append([]wsMessage(nil), up...), down...)
	if len(order) < 9 {
		return msgs
	}
	// Per direction: the chunk start offsets and each chunk's position in the log.
	var starts [2][]int64
	var seq [2][]int
	for i := 0; i+9 <= len(order); i += 9 {
		d := order[i] & 1
		starts[d] = append(starts[d], int64(binary.BigEndian.Uint64(order[i+1:])))
		seq[d] = append(seq[d], i/9)
	}
	key := func(m wsMessage) int {
		d := 0
		if m.Dir == "down" {
			d = 1
		}
		// The chunk the frame starts in: the last one starting at or before it.
		j := sort.Search(len(starts[d]), func(k int) bool { return starts[d][k] > m.off }) - 1
		if j < 0 {
			return -1
		}
		return seq[d][j]
	}
	sort.SliceStable(msgs, func(a, b int) bool { return key(msgs[a]) < key(msgs[b]) })
	return msgs
}

func wsOpName(op byte) string {
	switch op {
	case 0:
		return "continuation"
	case 1:
		return "text"
	case 2:
		return "binary"
	case 8:
		return "close"
	case 9:
		return "ping"
	case 10:
		return "pong"
	}
	return "op" + strconv.Itoa(int(op))
}

func xmlEscape(w io.Writer, s string) error { return xml.EscapeText(w, []byte(s)) }
