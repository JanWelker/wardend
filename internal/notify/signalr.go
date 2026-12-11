package notify

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"

	"github.com/JanWelker/wardend/internal/app"
)

// SignalR over websocket with the MessagePack protocol, as far as the
// official clients need it:
//
//   - handshake: the client sends the text message
//     {"protocol":"messagepack","version":1} followed by 0x1e; the server
//     answers {} followed by 0x1e;
//   - afterwards every message is a binary frame: a VarInt length prefix and
//     the MessagePack encoding of an array whose first element is the message
//     type (1 invocation, 6 ping).

const (
	recordSeparator = 0x1e
	msgTypeInvoke   = 1
	msgTypePing     = 6

	// maxHandshake bounds the handshake text message.
	maxHandshake = 1024
	// maxClientFrame bounds a single frame sent by a client (ping, close).
	maxClientFrame = 1024
	// maxClientMessage is the websocket read limit: clients only send the
	// handshake and tiny control frames.
	maxClientMessage = 4096
)

var (
	handshakeResponse = []byte{'{', '}', recordSeparator}
	pingFrame         = []byte{0x02, 0x91, msgTypePing}
)

// ErrBadHandshake is returned for a handshake that is not messagepack v1.
var ErrBadHandshake = errors.New("notify: unsupported signalr handshake")

// ParseHandshake validates the client's handshake text message.
func ParseHandshake(msg []byte) error {
	if len(msg) == 0 || len(msg) > maxHandshake {
		return ErrBadHandshake
	}
	msg = bytes.TrimSuffix(msg, []byte{recordSeparator})
	var h struct {
		Protocol string `json:"protocol"`
		Version  int    `json:"version"`
	}
	dec := json.NewDecoder(bytes.NewReader(msg))
	if err := dec.Decode(&h); err != nil || dec.More() {
		return ErrBadHandshake
	}
	if h.Protocol != "messagepack" || h.Version != 1 {
		return ErrBadHandshake
	}
	return nil
}

// ErrBadFrame is returned for a malformed or oversized frame.
var ErrBadFrame = errors.New("notify: malformed signalr frame")

// AppendFrame appends the VarInt length prefix (7 bits per byte, low group
// first, high bit = more) and payload to dst.
func AppendFrame(dst, payload []byte) []byte {
	n := uint64(len(payload))
	for {
		b := byte(n & 0x7f)
		n >>= 7
		if n > 0 {
			b |= 0x80
		}
		dst = append(dst, b)
		if n == 0 {
			break
		}
	}
	return append(dst, payload...)
}

// SplitFrame reads one frame from the front of b. It returns the payload and
// the rest, or ErrBadFrame when the prefix is invalid (more than 5 bytes or
// truncated) or the payload is longer than limit or incomplete.
func SplitFrame(b []byte, limit int) (payload, rest []byte, err error) {
	var n uint64
	for i := 0; ; i++ {
		if i >= 5 || i >= len(b) {
			return nil, nil, ErrBadFrame
		}
		n |= uint64(b[i]&0x7f) << (7 * uint(i))
		if b[i]&0x80 == 0 {
			b = b[i+1:]
			break
		}
	}
	if n > u64(limit) || n > uint64(len(b)) {
		return nil, nil, ErrBadFrame
	}
	return b[:n], b[n:], nil
}

// CheckClientMessage validates a binary message from a client: a sequence of
// frames, each a MessagePack array. The server needs nothing from them
// (clients only send pings and close messages), but a malformed stream means
// a broken or hostile peer.
func CheckClientMessage(b []byte) error {
	if len(b) == 0 {
		return ErrBadFrame
	}
	for len(b) > 0 {
		p, rest, err := SplitFrame(b, maxClientFrame)
		if err != nil {
			return err
		}
		if len(p) == 0 || (p[0]&0xf0 != 0x90 && p[0] != 0xdc && p[0] != 0xdd) {
			return ErrBadFrame
		}
		b = rest
	}
	return nil
}

// invocation builds the frame of a "ReceiveMessage" invocation:
// [1, {}, nil, "ReceiveMessage", [ {ContextId, Type, Payload} ]].
func invocation(contextID string, t app.UpdateType, payload func(*mpEncoder)) []byte {
	e := &mpEncoder{}
	e.ArrayHeader(5).Int(msgTypeInvoke).MapHeader(0).Nil().Str("ReceiveMessage")
	e.ArrayHeader(1).MapHeader(3)
	if contextID == "" {
		e.KeyNil("ContextId")
	} else {
		e.KeyStr("ContextId", contextID)
	}
	e.KeyInt("Type", int64(t))
	e.Str("Payload")
	payload(e)
	return AppendFrame(nil, e.Bytes())
}

// anonymousInvocation builds the frame sent to the anonymous hub. The target
// name carries a spelling error that the official server and clients share; it
// must stay that way.
func anonymousInvocation(t app.UpdateType, userID, requestID string) []byte {
	e := &mpEncoder{}
	e.ArrayHeader(5).Int(msgTypeInvoke).MapHeader(0).Nil().Str("AuthRequestResponseRecieved")
	e.ArrayHeader(1).MapHeader(3)
	e.KeyInt("Type", int64(t))
	e.Str("Payload").MapHeader(2).KeyStr("Id", requestID).KeyStr("UserId", userID)
	e.KeyStr("UserId", userID)
	return AppendFrame(nil, e.Bytes())
}

func userDatePayload(userID string, date time.Time) func(*mpEncoder) {
	return func(e *mpEncoder) {
		e.MapHeader(2).KeyStr("UserId", userID).KeyTime("Date", date)
	}
}

func idUserDatePayload(id, userID string, date time.Time) func(*mpEncoder) {
	return func(e *mpEncoder) {
		e.MapHeader(3).KeyStr("Id", id).KeyStr("UserId", userID).KeyTime("RevisionDate", date)
	}
}

func idUserPayload(id, userID string) func(*mpEncoder) {
	return func(e *mpEncoder) {
		e.MapHeader(2).KeyStr("Id", id).KeyStr("UserId", userID)
	}
}
