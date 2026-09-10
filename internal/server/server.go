package server

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"felipemateus.dev/protocol-p2p/internal/config"
	"felipemateus.dev/protocol-p2p/internal/identity"
	"felipemateus.dev/protocol-p2p/internal/registry"
	"felipemateus.dev/protocol-p2p/internal/validation"
	"felipemateus.dev/protocol-p2p/pkg/types"
	p "felipemateus.dev/protocol-p2p/protocol"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"time"
)

type datagram struct {
	b    []byte
	addr *net.UDPAddr
}
type Server struct {
	conn *net.UDPConn
	reg  registry.Registry
	cfg  config.Config
	log  *slog.Logger
	q    chan datagram
}

func New(conn *net.UDPConn, r registry.Registry, c config.Config, l *slog.Logger) *Server {
	return &Server{conn: conn, reg: r, cfg: c, log: l, q: make(chan datagram, c.Queue)}
}
func (s *Server) Serve(ctx context.Context) error {
	go func() { <-ctx.Done(); _ = s.conn.Close() }()
	for i := 0; i < s.cfg.Workers; i++ {
		go s.worker(ctx)
	}
	buf := make([]byte, p.MaxPacketSize+1)
	for {
		n, a, e := s.conn.ReadFromUDP(buf)
		if e != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
				return e
			}
		}
		if n > p.MaxPacketSize {
			continue
		}
		select {
		case s.q <- datagram{append([]byte(nil), buf[:n]...), a}:
		default:
		}
	}
}
func (s *Server) worker(ctx context.Context) {
	for {
		select {
		case d := <-s.q:
			s.handle(ctx, d)
		case <-ctx.Done():
			return
		}
	}
}
func (s *Server) handle(ctx context.Context, d datagram) {
	ip, ok := netip.AddrFromSlice(d.addr.IP)
	if !ok || !ip.Is6() || ip.Is4In6() {
		return
	}
	req, e := p.Decode(d.b)
	if e != nil || req.Header.Magic != p.Magic {
		return
	}
	if req.Header.Version != p.Version {
		s.respond(d.addr, p.Packet{Header: p.Header{Opcode: p.Opcode(byte(req.Header.Opcode) | 0x80), TransactionID: req.Header.TransactionID, ResponseCode: p.UnsupportedVersion}})
		return
	}
	var res p.Packet
	switch req.Header.Opcode {
	case p.Register:
		res = s.mutate(ctx, req, ip, p.Register)
	case p.Refresh:
		res = s.mutate(ctx, req, ip, p.Refresh)
	case p.Unregister:
		res = s.mutate(ctx, req, ip, p.Unregister)
	case p.Discover:
		res = s.discover(ctx, req, ip)
	case p.Ping:
		res = p.Packet{Header: p.Header{Opcode: p.Pong, TransactionID: req.Header.TransactionID}}
	default:
		res = p.Packet{Header: p.Header{Opcode: p.Opcode(byte(req.Header.Opcode) | 0x80), TransactionID: req.Header.TransactionID, ResponseCode: p.UnknownOpcode}}
	}
	s.respond(d.addr, res)
}
func (s *Server) respond(a *net.UDPAddr, res p.Packet) {
	res.Header.Magic = p.Magic
	res.Header.Version = p.Version
	b, e := p.Encode(res)
	if e == nil {
		_, _ = s.conn.WriteToUDP(b, a)
	}
}
func ttl(c config.Config, n uint32) (time.Duration, error) {
	if n == 0 {
		return c.DefaultTTL, nil
	}
	d := time.Duration(n) * time.Second
	if d < c.MinTTL || d > c.MaxTTL {
		return 0, errors.New("ttl")
	}
	return d, nil
}
func peerString(id [32]byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(id[:])
}
func (s *Server) limit(ctx context.Context, kind string, ip netip.Addr, peer string) (bool, error) {
	key := netip.PrefixFrom(ip, s.cfg.RatePrefixBits).Masked().String()
	if peer != "" {
		key += "/" + peer
	}
	rate, burst := s.cfg.MutationRate, s.cfg.MutationBurst
	if kind == "discover" {
		rate, burst = s.cfg.DiscoverRate, s.cfg.DiscoverBurst
	}
	return s.reg.Allow(ctx, kind, key, rate, burst)
}
func (s *Server) mutate(ctx context.Context, req p.Packet, ip netip.Addr, op p.Opcode) p.Packet {
	out := p.Packet{Header: p.Header{Opcode: p.Opcode(byte(op) | 0x80), TransactionID: req.Header.TransactionID}}
	m, e := p.ParseMutation(req)
	if e != nil {
		out.Header.ResponseCode = p.MalformedPacket
		return out
	}
	peer := peerString(m.PeerID)
	ok, e := s.limit(ctx, "mutation", ip, peer)
	if e != nil {
		out.Header.ResponseCode = p.ServerError
		return out
	}
	if !ok {
		out.Header.ResponseCode = p.RateLimited
		return out
	}
	if !validation.Service(m.Service) {
		out.Header.ResponseCode = p.InvalidService
		return out
	}
	if op == p.Register && m.Port == 0 {
		out.Header.ResponseCode = p.InvalidPort
		return out
	}
	d, e := ttl(s.cfg, m.TTL)
	if e != nil && op != p.Unregister {
		out.Header.ResponseCode = p.InvalidTTL
		return out
	}
	now := time.Now()
	delta := now.Sub(time.Unix(m.Timestamp, 0))
	if delta > s.cfg.TimestampSkew || delta < -s.cfg.TimestampSkew {
		out.Header.ResponseCode = p.ExpiredTimestamp
		return out
	}
	if len(m.Nonce) < 16 || len(m.Nonce) > 64 || len(m.Signature) != ed25519.SignatureSize {
		out.Header.ResponseCode = p.InvalidSignature
		return out
	}
	if p.PeerID(m.PublicKey[:]) != m.PeerID {
		out.Header.ResponseCode = p.InvalidPeerID
		return out
	}
	if !ed25519.Verify(ed25519.PublicKey(m.PublicKey[:]), p.SigningBytes(op, req.Header.TransactionID, m), m.Signature) {
		out.Header.ResponseCode = p.InvalidSignature
		return out
	}
	if e = s.reg.UseNonce(ctx, peer, identity.Encode(m.Nonce), 5*time.Minute); e != nil {
		if errors.Is(e, registry.ErrReplay) {
			out.Header.ResponseCode = p.ReplayDetected
		} else {
			out.Header.ResponseCode = p.ServerError
		}
		return out
	}
	switch op {
	case p.Register:
		if len(m.Capabilities) > 16 || !validation.ASCII(m.Version, 32) {
			out.Header.ResponseCode = p.MalformedPacket
			return out
		}
		for _, c := range m.Capabilities {
			if !validation.ASCII(c, 32) {
				out.Header.ResponseCode = p.MalformedPacket
				return out
			}
		}
		x := types.ServiceRegistration{PeerID: peer, PublicKey: identity.Encode(m.PublicKey[:]), Service: m.Service, IPv6: ip, Port: m.Port, Transport: m.Transport, Version: m.Version, Capabilities: m.Capabilities, CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(d)}
		x, e = s.reg.Register(ctx, x, registry.Limits{MaxPerPeer: s.cfg.MaxPerPeer, MaxPerIP: s.cfg.MaxPerIP})
		if errors.Is(e, registry.ErrTooMany) {
			out.Header.ResponseCode = p.TooManyRegistrations
			return out
		}
		if e != nil {
			out.Header.ResponseCode = p.ServerError
			return out
		}
		a := x.IPv6.As16()
		out.TLVs = []p.TLV{p.Bytes(p.TLVPeerID, m.PeerID[:]), p.String(p.TLVService, x.Service), p.Bytes(p.TLVIPv6, a[:]), p.U16(p.TLVPort, x.Port), p.U32(p.TLVTTL, uint32(d.Seconds())), p.U64(p.TLVExpiresAt, uint64(x.ExpiresAt.Unix()))}
	case p.Refresh:
		x, e := s.reg.Refresh(ctx, peer, m.Service, m.Transport, ip, now, now.Add(d))
		if errors.Is(e, registry.ErrNotFound) {
			out.Header.ResponseCode = p.RegistrationNotFound
			return out
		}
		if e != nil {
			out.Header.ResponseCode = p.ServerError
			return out
		}
		a := x.IPv6.As16()
		out.TLVs = []p.TLV{p.Bytes(p.TLVPeerID, m.PeerID[:]), p.String(p.TLVService, x.Service), p.Bytes(p.TLVIPv6, a[:]), p.U16(p.TLVPort, x.Port), p.U32(p.TLVTTL, uint32(d.Seconds())), p.U64(p.TLVExpiresAt, uint64(x.ExpiresAt.Unix()))}
	case p.Unregister:
		e = s.reg.Unregister(ctx, peer, m.Service, m.Transport)
		if errors.Is(e, registry.ErrNotFound) {
			out.Header.ResponseCode = p.RegistrationNotFound
		} else if e != nil {
			out.Header.ResponseCode = p.ServerError
		}
	}
	return out
}
func (s *Server) cookie(ip netip.Addr, tx uint32, bucket int64) []byte {
	h := hmac.New(sha256.New, s.cfg.CookieSecret)
	a := ip.As16()
	h.Write(a[:])
	var b [12]byte
	binary.BigEndian.PutUint32(b[:4], tx)
	binary.BigEndian.PutUint64(b[4:], uint64(bucket))
	h.Write(b[:])
	return h.Sum(nil)[:16]
}
func (s *Server) validCookie(ip netip.Addr, tx uint32, v []byte) bool {
	bucket := time.Now().Unix() / int64(s.cfg.CookiePeriod.Seconds())
	return hmac.Equal(v, s.cookie(ip, tx, bucket)) || hmac.Equal(v, s.cookie(ip, tx, bucket-1))
}
func (s *Server) discover(ctx context.Context, req p.Packet, ip netip.Addr) p.Packet {
	out := p.Packet{Header: p.Header{Opcode: p.DiscoverResponse, TransactionID: req.Header.TransactionID}}
	service, e := p.One(req.TLVs, p.TLVService)
	if e != nil || !validation.Service(string(service)) {
		out.Header.ResponseCode = p.InvalidService
		return out
	}
	ok, e := s.limit(ctx, "discover", ip, "")
	if e != nil {
		out.Header.ResponseCode = p.ServerError
		return out
	}
	if !ok {
		out.Header.ResponseCode = p.RateLimited
		return out
	}
	if !s.validCookie(ip, req.Header.TransactionID, p.Optional(req.TLVs, p.TLVCookie)) {
		bucket := time.Now().Unix() / int64(s.cfg.CookiePeriod.Seconds())
		out.Header.ResponseCode = p.RetryWithCookie
		out.TLVs = []p.TLV{p.Bytes(p.TLVCookie, s.cookie(ip, req.Header.TransactionID, bucket))}
		return out
	}
	limit := 20
	if v := p.Optional(req.TLVs, p.TLVLimit); v != nil {
		n, x := p.Uint16(v)
		if x != nil || n == 0 {
			out.Header.ResponseCode = p.MalformedPacket
			return out
		}
		limit = min(int(n), s.cfg.MaxLimit)
	}
	cursor := 0
	if v := p.Optional(req.TLVs, p.TLVCursor); v != nil {
		n, x := p.Uint16(v)
		if x != nil {
			out.Header.ResponseCode = p.MalformedPacket
			return out
		}
		cursor = int(n)
	}
	xs, e := s.reg.Discover(ctx, string(service), types.DiscoverFilter{Limit: s.cfg.MaxLimit}, time.Now())
	if e != nil {
		out.Header.ResponseCode = p.ServerError
		return out
	}
	sort.Slice(xs, func(i, j int) bool { return xs[i].PeerID < xs[j].PeerID })
	out.TLVs = []p.TLV{p.String(p.TLVService, string(service))}
	count := 0
	i := cursor
	for ; i < len(xs) && count < limit; i++ {
		raw, e := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(xs[i].PeerID)
		if e != nil || len(raw) != 32 {
			continue
		}
		var id [32]byte
		copy(id[:], raw)
		rec, e := p.EncodePeerRecord(p.PeerRecord{PeerID: id, IP: xs[i].IPv6, Port: xs[i].Port, Transport: xs[i].Transport, Version: xs[i].Version, Capabilities: xs[i].Capabilities, ExpiresAt: xs[i].ExpiresAt})
		if e != nil {
			continue
		}
		candidate := append(append([]p.TLV(nil), out.TLVs...), rec)
		if _, e = p.Encode(p.Packet{Header: out.Header, TLVs: candidate}); e != nil {
			break
		}
		out.TLVs = candidate
		count++
	}
	if i < len(xs) {
		out.Header.Flags |= p.FlagMore
		out.TLVs = append(out.TLVs, p.U16(p.TLVCursor, uint16(i)))
	}
	return out
}
