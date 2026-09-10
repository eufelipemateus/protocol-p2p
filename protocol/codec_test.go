package protocol

import (
	"bytes"
	"felipemateus.dev/protocol-p2p/pkg/types"
	"net/netip"
	"testing"
	"time"
)

func TestCodec(t *testing.T) {
	p := Packet{Header: Header{Opcode: Discover, TransactionID: 0x12345678}, TLVs: []TLV{String(TLVService, "chat/v1"), U16(TLVLimit, 20)}}
	b, e := Encode(p)
	if e != nil {
		t.Fatal(e)
	}
	q, e := Decode(b)
	if e != nil || q.Header.TransactionID != p.Header.TransactionID || !bytes.Equal(q.TLVs[0].Value, []byte("chat/v1")) {
		t.Fatalf("%#v %v", q, e)
	}
	b[len(b)-1] ^= 1
	if _, e = Decode(b[:len(b)-1]); e == nil {
		t.Fatal("truncation accepted")
	}
}
func TestPeerRecord(t *testing.T) {
	var id [32]byte
	id[0] = 1
	r := PeerRecord{PeerID: id, IP: netip.MustParseAddr("2001:db8::1"), Port: 9000, Transport: types.TransportTCP, Version: "1", Capabilities: []string{"text"}, ExpiresAt: time.Unix(123, 0)}
	x, e := EncodePeerRecord(r)
	if e != nil {
		t.Fatal(e)
	}
	got, e := DecodePeerRecord(x.Value)
	if e != nil || got.IP != r.IP || got.Port != r.Port {
		t.Fatalf("%#v %v", got, e)
	}
}
func FuzzDecodePacket(f *testing.F) {
	b, _ := Encode(Packet{Header: Header{Opcode: Ping, TransactionID: 1}})
	f.Add(b)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = Decode(b) })
}
func FuzzDecodePeerRecord(f *testing.F) {
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = DecodePeerRecord(b) })
}
