package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"felipemateus.dev/protocol-p2p/pkg/types"
	"net/netip"
	"sort"
	"time"
)

type Mutation struct {
	PeerID       [32]byte
	PublicKey    [32]byte
	Service      string
	Port         uint16
	Transport    types.Transport
	Version      string
	Capabilities []string
	TTL          uint32
	Timestamp    int64
	Nonce        []byte
	Signature    []byte
}

func transportByte(t types.Transport) byte {
	switch t {
	case types.TransportTCP:
		return 1
	case types.TransportUDP:
		return 2
	case types.TransportQUIC:
		return 3
	}
	return 0
}
func Transport(v byte) (types.Transport, error) {
	switch v {
	case 1:
		return types.TransportTCP, nil
	case 2:
		return types.TransportUDP, nil
	case 3:
		return types.TransportQUIC, nil
	}
	return "", errors.New("invalid transport")
}
func ParseMutation(p Packet) (Mutation, error) {
	var m Mutation
	pid, e := One(p.TLVs, TLVPeerID)
	if e != nil || len(pid) != 32 {
		return m, ErrMalformed
	}
	copy(m.PeerID[:], pid)
	pub, e := One(p.TLVs, TLVPublicKey)
	if e != nil || len(pub) != 32 {
		return m, ErrMalformed
	}
	copy(m.PublicKey[:], pub)
	s, e := One(p.TLVs, TLVService)
	if e != nil {
		return m, e
	}
	m.Service = string(s)
	tv, e := One(p.TLVs, TLVTransport)
	if e != nil || len(tv) != 1 {
		return m, ErrMalformed
	}
	m.Transport, e = Transport(tv[0])
	if e != nil {
		return m, e
	}
	if v := Optional(p.TLVs, TLVPort); v != nil {
		m.Port, e = Uint16(v)
		if e != nil {
			return m, e
		}
	}
	m.Version = string(Optional(p.TLVs, TLVVersion))
	for _, x := range p.TLVs {
		if x.Type == TLVCapability {
			m.Capabilities = append(m.Capabilities, string(x.Value))
		}
	}
	if v := Optional(p.TLVs, TLVTTL); v != nil {
		m.TTL, e = Uint32(v)
		if e != nil {
			return m, e
		}
	}
	v, e := One(p.TLVs, TLVTimestamp)
	if e != nil {
		return m, e
	}
	ts, e := Uint64(v)
	if e != nil {
		return m, e
	}
	m.Timestamp = int64(ts)
	m.Nonce, e = One(p.TLVs, TLVNonce)
	if e != nil {
		return m, e
	}
	m.Signature, e = One(p.TLVs, TLVSignature)
	return m, e
}
func MutationTLVs(m Mutation, signature bool) []TLV {
	t := []TLV{Bytes(TLVPeerID, m.PeerID[:]), Bytes(TLVPublicKey, m.PublicKey[:]), String(TLVService, m.Service)}
	if m.Port != 0 {
		t = append(t, U16(TLVPort, m.Port))
	}
	t = append(t, U8(TLVTransport, transportByte(m.Transport)))
	if m.Version != "" {
		t = append(t, String(TLVVersion, m.Version))
	}
	cs := append([]string(nil), m.Capabilities...)
	sort.Strings(cs)
	for _, c := range cs {
		t = append(t, String(TLVCapability, c))
	}
	t = append(t, U32(TLVTTL, m.TTL), U64(TLVTimestamp, uint64(m.Timestamp)), Bytes(TLVNonce, m.Nonce))
	if signature {
		t = append(t, Bytes(TLVSignature, m.Signature))
	}
	return t
}
func SigningBytes(op Opcode, tx uint32, m Mutation) []byte {
	var b bytes.Buffer
	b.WriteString("P6DP-SIG-V1")
	b.WriteByte(byte(op))
	_ = binary.Write(&b, binary.BigEndian, tx)
	b.Write(m.PeerID[:])
	put := func(v []byte) { _ = binary.Write(&b, binary.BigEndian, uint16(len(v))); b.Write(v) }
	put([]byte(m.Service))
	_ = binary.Write(&b, binary.BigEndian, m.Port)
	b.WriteByte(transportByte(m.Transport))
	put([]byte(m.Version))
	cs := append([]string(nil), m.Capabilities...)
	sort.Strings(cs)
	for _, c := range cs {
		put([]byte(c))
	}
	_ = binary.Write(&b, binary.BigEndian, m.TTL)
	_ = binary.Write(&b, binary.BigEndian, uint64(m.Timestamp))
	put(m.Nonce)
	return b.Bytes()
}
func PeerID(pub []byte) [32]byte { return sha256.Sum256(pub) }

type PeerRecord struct {
	PeerID       [32]byte
	IP           netip.Addr
	Port         uint16
	Transport    types.Transport
	Version      string
	Capabilities []string
	ExpiresAt    time.Time
}

func EncodePeerRecord(r PeerRecord) (TLV, error) {
	a := r.IP.As16()
	ts := []TLV{Bytes(TLVPeerID, r.PeerID[:]), Bytes(TLVIPv6, a[:]), U16(TLVPort, r.Port), U8(TLVTransport, transportByte(r.Transport))}
	if r.Version != "" {
		ts = append(ts, String(TLVVersion, r.Version))
	}
	for _, c := range r.Capabilities {
		ts = append(ts, String(TLVCapability, c))
	}
	ts = append(ts, U64(TLVExpiresAt, uint64(r.ExpiresAt.Unix())))
	p, e := Encode(Packet{Header: Header{Opcode: DiscoverResponse}, TLVs: ts})
	if e != nil {
		return TLV{}, e
	}
	return Bytes(TLVPeerRecord, p[HeaderSize:]), nil
}
func DecodePeerRecord(v []byte) (PeerRecord, error) {
	if len(v) > MaxPacketSize-HeaderSize {
		return PeerRecord{}, ErrTooLarge
	}
	b := make([]byte, HeaderSize+len(v))
	binary.BigEndian.PutUint16(b[:2], Magic)
	b[2] = Version
	b[3] = byte(DiscoverResponse)
	binary.BigEndian.PutUint16(b[12:14], uint16(len(v)))
	copy(b[14:], v)
	p, e := Decode(b)
	if e != nil {
		return PeerRecord{}, e
	}
	var r PeerRecord
	pid, e := One(p.TLVs, TLVPeerID)
	if e != nil || len(pid) != 32 {
		return r, ErrMalformed
	}
	copy(r.PeerID[:], pid)
	ip, e := One(p.TLVs, TLVIPv6)
	if e != nil || len(ip) != 16 {
		return r, ErrMalformed
	}
	var a [16]byte
	copy(a[:], ip)
	r.IP = netip.AddrFrom16(a)
	pv, e := One(p.TLVs, TLVPort)
	if e != nil {
		return r, e
	}
	r.Port, e = Uint16(pv)
	tv, e := One(p.TLVs, TLVTransport)
	if e != nil || len(tv) != 1 {
		return r, ErrMalformed
	}
	r.Transport, e = Transport(tv[0])
	r.Version = string(Optional(p.TLVs, TLVVersion))
	for _, x := range p.TLVs {
		if x.Type == TLVCapability {
			r.Capabilities = append(r.Capabilities, string(x.Value))
		}
	}
	ev, e := One(p.TLVs, TLVExpiresAt)
	if e != nil {
		return r, e
	}
	n, e := Uint64(ev)
	r.ExpiresAt = time.Unix(int64(n), 0)
	return r, e
}
