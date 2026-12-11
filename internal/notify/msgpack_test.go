package notify

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"testing"
	"time"
)

func TestMsgpackVectors(t *testing.T) {
	big := bytes.Repeat([]byte{'a'}, 300)
	tests := []struct {
		name string
		do   func(*mpEncoder)
		want []byte
	}{
		{"nil", func(e *mpEncoder) { e.Nil() }, []byte{0xc0}},
		{"false", func(e *mpEncoder) { e.Bool(false) }, []byte{0xc2}},
		{"true", func(e *mpEncoder) { e.Bool(true) }, []byte{0xc3}},
		{"uint 0", func(e *mpEncoder) { e.Uint(0) }, []byte{0x00}},
		{"uint 127", func(e *mpEncoder) { e.Uint(127) }, []byte{0x7f}},
		{"uint 128", func(e *mpEncoder) { e.Uint(128) }, []byte{0xcc, 0x80}},
		{"uint 255", func(e *mpEncoder) { e.Uint(255) }, []byte{0xcc, 0xff}},
		{"uint 256", func(e *mpEncoder) { e.Uint(256) }, []byte{0xcd, 0x01, 0x00}},
		{"uint 65536", func(e *mpEncoder) { e.Uint(65536) }, []byte{0xce, 0, 1, 0, 0}},
		{"uint 2^32", func(e *mpEncoder) { e.Uint(1 << 32) }, []byte{0xcf, 0, 0, 0, 1, 0, 0, 0, 0}},
		{"int -1", func(e *mpEncoder) { e.Int(-1) }, []byte{0xff}},
		{"int -32", func(e *mpEncoder) { e.Int(-32) }, []byte{0xe0}},
		{"int -33", func(e *mpEncoder) { e.Int(-33) }, []byte{0xd0, 0xdf}},
		{"int -128", func(e *mpEncoder) { e.Int(-128) }, []byte{0xd0, 0x80}},
		{"int -129", func(e *mpEncoder) { e.Int(-129) }, []byte{0xd1, 0xff, 0x7f}},
		{"int -32769", func(e *mpEncoder) { e.Int(-32769) }, []byte{0xd2, 0xff, 0xff, 0x7f, 0xff}},
		{"int min64", func(e *mpEncoder) { e.Int(math.MinInt64) }, []byte{0xd3, 0x80, 0, 0, 0, 0, 0, 0, 0}},
		{"int 5 is positive fixint", func(e *mpEncoder) { e.Int(5) }, []byte{0x05}},
		{"empty str", func(e *mpEncoder) { e.Str("") }, []byte{0xa0}},
		{"str abc", func(e *mpEncoder) { e.Str("abc") }, []byte{0xa3, 'a', 'b', 'c'}},
		{"str 31", func(e *mpEncoder) { e.Str(string(big[:31])) }, append([]byte{0xbf}, big[:31]...)},
		{"str 32", func(e *mpEncoder) { e.Str(string(big[:32])) }, append([]byte{0xd9, 32}, big[:32]...)},
		{"str 300", func(e *mpEncoder) { e.Str(string(big)) }, append([]byte{0xda, 0x01, 0x2c}, big...)},
		{"bin 3", func(e *mpEncoder) { e.Bin([]byte{1, 2, 3}) }, []byte{0xc4, 3, 1, 2, 3}},
		{"bin 300", func(e *mpEncoder) { e.Bin(big) }, append([]byte{0xc5, 0x01, 0x2c}, big...)},
		{"array 0", func(e *mpEncoder) { e.ArrayHeader(0) }, []byte{0x90}},
		{"array 15", func(e *mpEncoder) { e.ArrayHeader(15) }, []byte{0x9f}},
		{"array 16", func(e *mpEncoder) { e.ArrayHeader(16) }, []byte{0xdc, 0, 16}},
		{"array 70000", func(e *mpEncoder) { e.ArrayHeader(70000) }, []byte{0xdd, 0, 1, 0x11, 0x70}},
		{"map 0", func(e *mpEncoder) { e.MapHeader(0) }, []byte{0x80}},
		{"map 16", func(e *mpEncoder) { e.MapHeader(16) }, []byte{0xde, 0, 16}},
		{"ext fixext1", func(e *mpEncoder) { e.Ext(5, []byte{9}) }, []byte{0xd4, 5, 9}},
		{"ext 3 bytes", func(e *mpEncoder) { e.Ext(5, []byte{1, 2, 3}) }, []byte{0xc7, 3, 5, 1, 2, 3}},
		// 2026-06-01T12:00:00Z = 1780315200 s, 0 ns: nanos<<34 | secs in 8 bytes.
		{"timestamp", func(e *mpEncoder) { e.Timestamp(time.Unix(1780315200, 0)) },
			append([]byte{0xd7, 0xff}, be64(1780315200)...)},
		{"timestamp with nanos", func(e *mpEncoder) { e.Timestamp(time.Unix(1, 500)) },
			append([]byte{0xd7, 0xff}, be64(500<<34|1)...)},
		// Outside 34 bits of seconds: 12-byte layout.
		{"timestamp far future", func(e *mpEncoder) { e.Timestamp(time.Unix(1<<34, 7)) },
			append(append([]byte{0xc7, 12, 0xff}, 0, 0, 0, 7), be64(1<<34)...)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := &mpEncoder{}
			tt.do(e)
			if !bytes.Equal(e.Bytes(), tt.want) {
				t.Fatalf("got % x\nwant % x", e.Bytes(), tt.want)
			}
		})
	}
}

func be64(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }

// Round trip through the test decoder (which implements the spec
// independently of the encoder's switch statements).
func TestMsgpackRoundTrip(t *testing.T) {
	for _, v := range []int64{0, 1, 127, 128, 255, 256, 65535, 65536, 1 << 31, 1 << 40, -1, -32, -33, -128, -129, -32768, -32769, -1 << 31, -1<<31 - 1, math.MinInt64, math.MaxInt64} {
		e := &mpEncoder{}
		e.Int(v)
		got, rest, err := mpDecode(e.Bytes())
		if err != nil || len(rest) != 0 || got != v {
			t.Errorf("int %d: got %v rest %d err %v", v, got, len(rest), err)
		}
	}
	for _, n := range []int{0, 1, 31, 32, 255, 256, 65535, 65536} {
		s := string(bytes.Repeat([]byte("x"), n))
		e := &mpEncoder{}
		e.Str(s)
		got, _, err := mpDecode(e.Bytes())
		if err != nil || got != s {
			t.Errorf("str len %d: err %v", n, err)
		}
	}
	for _, ts := range []time.Time{time.Unix(0, 0), time.Unix(1780315200, 123456789), time.Unix(1<<34+5, 9), time.Unix(-5, 3)} {
		e := &mpEncoder{}
		e.Timestamp(ts)
		got, _, err := mpDecode(e.Bytes())
		if err != nil || !got.(time.Time).Equal(ts) {
			t.Errorf("timestamp %v: got %v err %v", ts, got, err)
		}
	}
}

// mpDecode is a small test-only MessagePack decoder: maps become
// map[string]any, arrays []any, ints int64, ext -1 time.Time.
func mpDecode(b []byte) (v any, rest []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("truncated: %v", r)
		}
	}()
	c := b[0]
	b = b[1:]
	take := func(n int) []byte { x := b[:n]; b = b[n:]; return x }
	str := func(n int) (any, []byte, error) { return string(take(n)), b, nil }
	arr := func(n int) (any, []byte, error) {
		out := make([]any, 0, n)
		for i := 0; i < n; i++ {
			var x any
			var err error
			x, b, err = mpDecode(b)
			if err != nil {
				return nil, nil, err
			}
			out = append(out, x)
		}
		return out, b, nil
	}
	mp := func(n int) (any, []byte, error) {
		out := map[string]any{}
		for i := 0; i < n; i++ {
			var k, x any
			var err error
			k, b, err = mpDecode(b)
			if err != nil {
				return nil, nil, err
			}
			x, b, err = mpDecode(b)
			if err != nil {
				return nil, nil, err
			}
			out[k.(string)] = x
		}
		return out, b, nil
	}
	ext := func(n int) (any, []byte, error) {
		typ := int8(take(1)[0])
		d := take(n)
		if typ != -1 {
			return nil, nil, fmt.Errorf("ext %d", typ)
		}
		switch n {
		case 4:
			return time.Unix(int64(binary.BigEndian.Uint32(d)), 0), b, nil
		case 8:
			x := binary.BigEndian.Uint64(d)
			return time.Unix(int64(x&(1<<34-1)), int64(x>>34)), b, nil
		case 12:
			return time.Unix(int64(binary.BigEndian.Uint64(d[4:])), int64(binary.BigEndian.Uint32(d))), b, nil
		}
		return nil, nil, fmt.Errorf("timestamp len %d", n)
	}
	switch {
	case c <= 0x7f:
		return int64(c), b, nil
	case c >= 0xe0:
		return int64(int8(c)), b, nil
	case c&0xe0 == 0xa0:
		return str(int(c & 0x1f))
	case c&0xf0 == 0x90:
		return arr(int(c & 0xf))
	case c&0xf0 == 0x80:
		return mp(int(c & 0xf))
	}
	switch c {
	case 0xc0:
		return nil, b, nil
	case 0xc2:
		return false, b, nil
	case 0xc3:
		return true, b, nil
	case 0xcc:
		return int64(take(1)[0]), b, nil
	case 0xcd:
		return int64(binary.BigEndian.Uint16(take(2))), b, nil
	case 0xce:
		return int64(binary.BigEndian.Uint32(take(4))), b, nil
	case 0xcf:
		return int64(binary.BigEndian.Uint64(take(8))), b, nil
	case 0xd0:
		return int64(int8(take(1)[0])), b, nil
	case 0xd1:
		return int64(int16(binary.BigEndian.Uint16(take(2)))), b, nil
	case 0xd2:
		return int64(int32(binary.BigEndian.Uint32(take(4)))), b, nil
	case 0xd3:
		return int64(binary.BigEndian.Uint64(take(8))), b, nil
	case 0xd9:
		return str(int(take(1)[0]))
	case 0xda:
		return str(int(binary.BigEndian.Uint16(take(2))))
	case 0xdb:
		return str(int(binary.BigEndian.Uint32(take(4))))
	case 0xdc:
		return arr(int(binary.BigEndian.Uint16(take(2))))
	case 0xde:
		return mp(int(binary.BigEndian.Uint16(take(2))))
	case 0xd6:
		return ext(4)
	case 0xd7:
		return ext(8)
	case 0xc7:
		return ext(int(take(1)[0]))
	}
	return nil, nil, fmt.Errorf("unsupported type byte %#x", c)
}
