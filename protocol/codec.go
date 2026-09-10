// Package protocol implements the P6DP v1 binary wire format.
package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	Magic         uint16 = 0x5036
	Version       uint8  = 1
	HeaderSize           = 14
	MaxPacketSize        = 1232
)

type Opcode uint8

const (
	Register           Opcode = 0x01
	Discover           Opcode = 0x02
	Refresh            Opcode = 0x03
	Unregister         Opcode = 0x04
	Ping               Opcode = 0x10
	RegisterResponse   Opcode = 0x81
	DiscoverResponse   Opcode = 0x82
	RefreshResponse    Opcode = 0x83
	UnregisterResponse Opcode = 0x84
	Pong               Opcode = 0x90
)
const FlagMore uint16 = 1

type ResponseCode uint16

const (
	Success ResponseCode = iota
	MalformedPacket
	UnsupportedVersion
	UnknownOpcode
	InvalidSignature
	InvalidPeerID
	InvalidService
	InvalidPort
	InvalidTTL
	ExpiredTimestamp
	ReplayDetected
	RegistrationNotFound
	RateLimited
	IPv6Required
	TooManyRegistrations
	PacketTooLarge
	ServerError
	RetryWithCookie
)

type TLVType uint8

const (
	TLVPeerID       TLVType = 0x01
	TLVPublicKey    TLVType = 0x02
	TLVService      TLVType = 0x03
	TLVPort         TLVType = 0x04
	TLVTransport    TLVType = 0x05
	TLVVersion      TLVType = 0x06
	TLVCapability   TLVType = 0x07
	TLVTTL          TLVType = 0x08
	TLVTimestamp    TLVType = 0x09
	TLVNonce        TLVType = 0x0a
	TLVSignature    TLVType = 0x0b
	TLVIPv6         TLVType = 0x10
	TLVExpiresAt    TLVType = 0x11
	TLVPeerRecord   TLVType = 0x12
	TLVCursor       TLVType = 0x20
	TLVLimit        TLVType = 0x21
	TLVCookie       TLVType = 0x22
	TLVErrorMessage TLVType = 0x30
)

type Header struct {
	Magic         uint16
	Version       uint8
	Opcode        Opcode
	TransactionID uint32
	Flags         uint16
	ResponseCode  ResponseCode
	PayloadLength uint16
}
type TLV struct {
	Type  TLVType
	Value []byte
}
type Packet struct {
	Header Header
	TLVs   []TLV
}

var (
	ErrMalformed = errors.New("malformed P6DP packet")
	ErrTooLarge  = errors.New("P6DP packet exceeds 1232 bytes")
)

func Encode(p Packet) ([]byte, error) {
	payload := make([]byte, 0)
	for _, t := range p.TLVs {
		if len(t.Value) > 65535 {
			return nil, ErrTooLarge
		}
		payload = append(payload, byte(t.Type), 0, 0)
		binary.BigEndian.PutUint16(payload[len(payload)-2:], uint16(len(t.Value)))
		payload = append(payload, t.Value...)
	}
	if HeaderSize+len(payload) > MaxPacketSize {
		return nil, ErrTooLarge
	}
	b := make([]byte, HeaderSize, len(payload)+HeaderSize)
	binary.BigEndian.PutUint16(b[0:2], Magic)
	b[2] = Version
	b[3] = byte(p.Header.Opcode)
	binary.BigEndian.PutUint32(b[4:8], p.Header.TransactionID)
	binary.BigEndian.PutUint16(b[8:10], p.Header.Flags)
	binary.BigEndian.PutUint16(b[10:12], uint16(p.Header.ResponseCode))
	binary.BigEndian.PutUint16(b[12:14], uint16(len(payload)))
	return append(b, payload...), nil
}
func Decode(b []byte) (Packet, error) {
	var p Packet
	if len(b) > MaxPacketSize {
		return p, ErrTooLarge
	}
	if len(b) < HeaderSize {
		return p, ErrMalformed
	}
	p.Header = Header{binary.BigEndian.Uint16(b[:2]), b[2], Opcode(b[3]), binary.BigEndian.Uint32(b[4:8]), binary.BigEndian.Uint16(b[8:10]), ResponseCode(binary.BigEndian.Uint16(b[10:12])), binary.BigEndian.Uint16(b[12:14])}
	if int(p.Header.PayloadLength) != len(b)-HeaderSize {
		return p, ErrMalformed
	}
	for off := HeaderSize; off < len(b); {
		if len(b)-off < 3 {
			return p, ErrMalformed
		}
		typ := TLVType(b[off])
		if typ >= 0x80 {
			return p, fmt.Errorf("%w: unknown critical TLV %02x", ErrMalformed, typ)
		}
		n := int(binary.BigEndian.Uint16(b[off+1 : off+3]))
		off += 3
		if n > len(b)-off {
			return p, ErrMalformed
		}
		v := append([]byte(nil), b[off:off+n]...)
		p.TLVs = append(p.TLVs, TLV{typ, v})
		off += n
	}
	return p, nil
}
func Bytes(t TLVType, v []byte) TLV  { return TLV{t, append([]byte(nil), v...)} }
func String(t TLVType, v string) TLV { return Bytes(t, []byte(v)) }
func U8(t TLVType, v uint8) TLV      { return Bytes(t, []byte{v}) }
func U16(t TLVType, v uint16) TLV {
	b := make([]byte, 2)
	binary.BigEndian.PutUint16(b, v)
	return Bytes(t, b)
}
func U32(t TLVType, v uint32) TLV {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return Bytes(t, b)
}
func U64(t TLVType, v uint64) TLV {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, v)
	return Bytes(t, b)
}
func One(ts []TLV, t TLVType) ([]byte, error) {
	var v []byte
	for _, x := range ts {
		if x.Type == t {
			if v != nil {
				return nil, fmt.Errorf("%w: duplicate TLV %02x", ErrMalformed, t)
			}
			v = x.Value
		}
	}
	if v == nil {
		return nil, fmt.Errorf("%w: missing TLV %02x", ErrMalformed, t)
	}
	return v, nil
}
func Optional(ts []TLV, t TLVType) []byte {
	for _, x := range ts {
		if x.Type == t {
			return x.Value
		}
	}
	return nil
}
func Uint16(v []byte) (uint16, error) {
	if len(v) != 2 {
		return 0, ErrMalformed
	}
	return binary.BigEndian.Uint16(v), nil
}
func Uint32(v []byte) (uint32, error) {
	if len(v) != 4 {
		return 0, ErrMalformed
	}
	return binary.BigEndian.Uint32(v), nil
}
func Uint64(v []byte) (uint64, error) {
	if len(v) != 8 {
		return 0, ErrMalformed
	}
	return binary.BigEndian.Uint64(v), nil
}
