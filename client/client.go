// Package client is the small reference P6DP UDP/IPv6 client.
package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"felipemateus.dev/protocol-p2p/pkg/types"
	p "felipemateus.dev/protocol-p2p/protocol"
	"fmt"
	"net"
	"net/netip"
	"time"
)

type Identity struct {
	Public  ed25519.PublicKey
	Private ed25519.PrivateKey
}
type Registration struct {
	Service      string
	Port         uint16
	Transport    types.Transport
	Version      string
	Capabilities []string
	TTL          uint32
}
type Client struct {
	server  *net.UDPAddr
	Timeout time.Duration
	Retries int
}

func New(server string) (*Client, error) {
	a, e := net.ResolveUDPAddr("udp6", server)
	if e != nil {
		return nil, e
	}
	ip, ok := netip.AddrFromSlice(a.IP)
	if !ok || !ip.Is6() || ip.Is4In6() {
		return nil, errors.New("P6DP server must be IPv6")
	}
	return &Client{a, time.Second, 3}, nil
}
func txid() (uint32, error) {
	var b [4]byte
	_, e := rand.Read(b[:])
	return binary.BigEndian.Uint32(b[:]), e
}
func nonce() ([]byte, error) { b := make([]byte, 24); _, e := rand.Read(b); return b, e }
func (c *Client) exchange(ctx context.Context, req p.Packet) (p.Packet, error) {
	b, e := p.Encode(req)
	if e != nil {
		return p.Packet{}, e
	}
	var last error
	for i := 0; i < c.Retries; i++ {
		conn, e := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6unspecified})
		if e != nil {
			return p.Packet{}, e
		}
		deadline := time.Now().Add(c.Timeout + time.Duration(i)*100*time.Millisecond)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		_ = conn.SetDeadline(deadline)
		_, e = conn.WriteToUDP(b, c.server)
		if e == nil {
			buf := make([]byte, p.MaxPacketSize)
			var n int
			var from *net.UDPAddr
			n, from, e = conn.ReadFromUDP(buf)
			if e == nil && (from.Port != c.server.Port || !from.IP.Equal(c.server.IP)) {
				e = errors.New("response from unexpected server")
			}
			if e == nil {
				var res p.Packet
				res, e = p.Decode(buf[:n])
				if e == nil && res.Header.TransactionID == req.Header.TransactionID {
					conn.Close()
					return res, nil
				}
				if e == nil {
					e = errors.New("transaction ID mismatch")
				}
			}
		}
		conn.Close()
		last = e
		select {
		case <-ctx.Done():
			return p.Packet{}, ctx.Err()
		default:
		}
	}
	return p.Packet{}, last
}
func signed(op p.Opcode, id Identity, r Registration, service string, transport types.Transport, ttl uint32) (p.Packet, error) {
	tx, e := txid()
	if e != nil {
		return p.Packet{}, e
	}
	n, e := nonce()
	if e != nil {
		return p.Packet{}, e
	}
	m := p.Mutation{Service: service, Port: r.Port, Transport: transport, Version: r.Version, Capabilities: r.Capabilities, TTL: ttl, Timestamp: time.Now().Unix(), Nonce: n}
	copy(m.PublicKey[:], id.Public)
	m.PeerID = p.PeerID(id.Public)
	m.Signature = ed25519.Sign(id.Private, p.SigningBytes(op, tx, m))
	return p.Packet{Header: p.Header{Magic: p.Magic, Version: p.Version, Opcode: op, TransactionID: tx}, TLVs: p.MutationTLVs(m, true)}, nil
}
func (c *Client) Register(ctx context.Context, id Identity, r Registration) (p.Packet, error) {
	q, e := signed(p.Register, id, r, r.Service, r.Transport, r.TTL)
	if e != nil {
		return p.Packet{}, e
	}
	return c.exchange(ctx, q)
}
func (c *Client) Refresh(ctx context.Context, id Identity, service string, t types.Transport, ttl uint32) (p.Packet, error) {
	q, e := signed(p.Refresh, id, Registration{}, service, t, ttl)
	if e != nil {
		return p.Packet{}, e
	}
	return c.exchange(ctx, q)
}
func (c *Client) Unregister(ctx context.Context, id Identity, service string, t types.Transport) (p.Packet, error) {
	q, e := signed(p.Unregister, id, Registration{}, service, t, 0)
	if e != nil {
		return p.Packet{}, e
	}
	return c.exchange(ctx, q)
}
func (c *Client) Discover(ctx context.Context, service string, limit uint16) ([]p.PeerRecord, error) {
	tx, e := txid()
	if e != nil {
		return nil, e
	}
	base := []p.TLV{p.String(p.TLVService, service), p.U16(p.TLVLimit, limit)}
	cursor := uint16(0)
	var out []p.PeerRecord
	for {
		tlvs := append([]p.TLV(nil), base...)
		if cursor > 0 {
			tlvs = append(tlvs, p.U16(p.TLVCursor, cursor))
		}
		req := p.Packet{Header: p.Header{Magic: p.Magic, Version: p.Version, Opcode: p.Discover, TransactionID: tx}, TLVs: tlvs}
		res, e := c.exchange(ctx, req)
		if e != nil {
			return nil, e
		}
		if res.Header.ResponseCode == p.RetryWithCookie {
			cookie := p.Optional(res.TLVs, p.TLVCookie)
			if cookie == nil {
				return nil, errors.New("server requested retry without cookie")
			}
			base = append(base, p.Bytes(p.TLVCookie, cookie))
			continue
		}
		if res.Header.ResponseCode != p.Success {
			return nil, fmt.Errorf("P6DP response code %d", res.Header.ResponseCode)
		}
		for _, x := range res.TLVs {
			if x.Type == p.TLVPeerRecord {
				r, e := p.DecodePeerRecord(x.Value)
				if e != nil {
					return nil, e
				}
				out = append(out, r)
			}
		}
		if res.Header.Flags&p.FlagMore == 0 {
			return out, nil
		}
		v := p.Optional(res.TLVs, p.TLVCursor)
		n, e := p.Uint16(v)
		if e != nil || n <= cursor {
			return nil, errors.New("invalid pagination cursor")
		}
		cursor = n
	}
}
func PeerIDString(id [32]byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(id[:])
}
