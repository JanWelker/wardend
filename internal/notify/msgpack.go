package notify

import (
	"encoding/binary"
	"math"
	"time"
)

// A minimal MessagePack encoder: just the types SignalR frames need (nil,
// bool, ints, str, bin, array, map and the timestamp extension). It always
// picks the smallest encoding, like the reference implementations.
// https://github.com/msgpack/msgpack/blob/master/spec.md

type mpEncoder struct{ b []byte }

func (e *mpEncoder) Bytes() []byte { return e.b }

func (e *mpEncoder) Nil() *mpEncoder { e.b = append(e.b, 0xc0); return e }

func (e *mpEncoder) Bool(v bool) *mpEncoder {
	if v {
		e.b = append(e.b, 0xc3)
	} else {
		e.b = append(e.b, 0xc2)
	}
	return e
}

// twos returns the two's complement bit pattern of v, which is what the
// msgpack signed integer encodings carry.
func twos(v int64) uint64 {
	return uint64(v) //nolint:gosec // G115: reinterpreting the sign bit is the point
}

// u64 converts a non-negative int, mapping negatives to 0.
func u64(n int) uint64 {
	if n < 0 {
		return 0
	}
	return uint64(n)
}

// u32 converts a length to uint32, saturating (msgpack cannot encode more).
func u32(n int) uint32 {
	if n < 0 {
		return 0
	}
	if int64(n) > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(n)
}

// lowByte returns the low 8 bits of a small non-negative count.
func lowByte(n int) byte { return byte(u32(n) & 0xff) }

// Int writes a signed integer in its smallest encoding.
func (e *mpEncoder) Int(v int64) *mpEncoder {
	switch {
	case v >= 0:
		return e.Uint(uint64(v))
	case v >= -32:
		e.b = append(e.b, byte(twos(v)&0xff))
	case v >= math.MinInt8:
		e.b = append(e.b, 0xd0, byte(twos(v)&0xff))
	case v >= math.MinInt16:
		e.b = binary.BigEndian.AppendUint16(append(e.b, 0xd1), uint16(twos(v)&0xffff))
	case v >= math.MinInt32:
		e.b = binary.BigEndian.AppendUint32(append(e.b, 0xd2), uint32(twos(v)&0xffffffff))
	default:
		e.b = binary.BigEndian.AppendUint64(append(e.b, 0xd3), twos(v))
	}
	return e
}

// Uint writes an unsigned integer in its smallest encoding.
func (e *mpEncoder) Uint(v uint64) *mpEncoder {
	switch {
	case v <= 0x7f:
		e.b = append(e.b, byte(v))
	case v <= math.MaxUint8:
		e.b = append(e.b, 0xcc, byte(v))
	case v <= math.MaxUint16:
		e.b = binary.BigEndian.AppendUint16(append(e.b, 0xcd), uint16(v))
	case v <= math.MaxUint32:
		e.b = binary.BigEndian.AppendUint32(append(e.b, 0xce), uint32(v))
	default:
		e.b = binary.BigEndian.AppendUint64(append(e.b, 0xcf), v)
	}
	return e
}

func (e *mpEncoder) Str(s string) *mpEncoder {
	n := len(s)
	switch {
	case n <= 31:
		e.b = append(e.b, 0xa0|lowByte(n))
	case n <= math.MaxUint8:
		e.b = append(e.b, 0xd9, byte(n))
	case n <= math.MaxUint16:
		e.b = binary.BigEndian.AppendUint16(append(e.b, 0xda), uint16(n))
	default:
		e.b = binary.BigEndian.AppendUint32(append(e.b, 0xdb), u32(n))
	}
	e.b = append(e.b, s...)
	return e
}

func (e *mpEncoder) Bin(p []byte) *mpEncoder {
	n := len(p)
	switch {
	case n <= math.MaxUint8:
		e.b = append(e.b, 0xc4, byte(n))
	case n <= math.MaxUint16:
		e.b = binary.BigEndian.AppendUint16(append(e.b, 0xc5), uint16(n))
	default:
		e.b = binary.BigEndian.AppendUint32(append(e.b, 0xc6), u32(n))
	}
	e.b = append(e.b, p...)
	return e
}

// ArrayHeader starts an array of n elements, which the caller writes next.
func (e *mpEncoder) ArrayHeader(n int) *mpEncoder {
	switch {
	case n <= 15:
		e.b = append(e.b, 0x90|lowByte(n))
	case n <= math.MaxUint16:
		e.b = binary.BigEndian.AppendUint16(append(e.b, 0xdc), uint16(n))
	default:
		e.b = binary.BigEndian.AppendUint32(append(e.b, 0xdd), u32(n))
	}
	return e
}

// MapHeader starts a map of n key/value pairs (2n elements follow).
func (e *mpEncoder) MapHeader(n int) *mpEncoder {
	switch {
	case n <= 15:
		e.b = append(e.b, 0x80|lowByte(n))
	case n <= math.MaxUint16:
		e.b = binary.BigEndian.AppendUint16(append(e.b, 0xde), uint16(n))
	default:
		e.b = binary.BigEndian.AppendUint32(append(e.b, 0xdf), u32(n))
	}
	return e
}

// Ext writes an extension value with the given type code.
func (e *mpEncoder) Ext(typ int8, data []byte) *mpEncoder {
	switch n := len(data); {
	case n == 1:
		e.b = append(e.b, 0xd4)
	case n == 2:
		e.b = append(e.b, 0xd5)
	case n == 4:
		e.b = append(e.b, 0xd6)
	case n == 8:
		e.b = append(e.b, 0xd7)
	case n == 16:
		e.b = append(e.b, 0xd8)
	case n <= math.MaxUint8:
		e.b = append(e.b, 0xc7, byte(n))
	case n <= math.MaxUint16:
		e.b = binary.BigEndian.AppendUint16(append(e.b, 0xc8), uint16(n))
	default:
		e.b = binary.BigEndian.AppendUint32(append(e.b, 0xc9), u32(n))
	}
	e.b = append(e.b, byte(twos(int64(typ))&0xff))
	e.b = append(e.b, data...)
	return e
}

// Timestamp writes t as the timestamp extension (type -1). Like vaultwarden
// it uses the 8-byte layout nanoseconds<<34 | seconds whenever the seconds
// fit in 34 bits, and the 12-byte layout otherwise.
func (e *mpEncoder) Timestamp(t time.Time) *mpEncoder {
	sec, nsec := t.Unix(), u64(t.Nanosecond())
	if sec >= 0 && sec < 1<<34 {
		return e.Ext(-1, binary.BigEndian.AppendUint64(nil, nsec<<34|twos(sec)))
	}
	d := binary.BigEndian.AppendUint32(nil, uint32(nsec&0xffffffff))
	return e.Ext(-1, binary.BigEndian.AppendUint64(d, twos(sec)))
}

// Key/value helpers for payload maps.

func (e *mpEncoder) KeyStr(k, v string) *mpEncoder { return e.Str(k).Str(v) }
func (e *mpEncoder) KeyNil(k string) *mpEncoder    { return e.Str(k).Nil() }
func (e *mpEncoder) KeyInt(k string, v int64) *mpEncoder {
	return e.Str(k).Int(v)
}
func (e *mpEncoder) KeyTime(k string, t time.Time) *mpEncoder { return e.Str(k).Timestamp(t) }
