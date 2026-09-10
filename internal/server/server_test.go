package server

import (
	"context"
	"felipemateus.dev/protocol-p2p/client"
	"felipemateus.dev/protocol-p2p/internal/config"
	"felipemateus.dev/protocol-p2p/internal/identity"
	"felipemateus.dev/protocol-p2p/internal/registry/memory"
	"felipemateus.dev/protocol-p2p/pkg/types"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"
)

func TestUDP6RegisterDiscover(t *testing.T) {
	conn, e := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})
	if e != nil {
		t.Skipf("IPv6 unavailable: %v", e)
	}
	cfg := config.Config{MinTTL: time.Second, DefaultTTL: time.Minute, MaxTTL: time.Hour, MaxPerPeer: 20, MaxPerIP: 50, MaxLimit: 100, Workers: 2, Queue: 16, CleanupInterval: time.Minute, TimestampSkew: 2 * time.Minute, CookiePeriod: 30 * time.Second, MutationRate: 100, DiscoverRate: 100, MutationBurst: 100, DiscoverBurst: 100, RatePrefixBits: 64, CookieSecret: []byte("01234567890123456789012345678901")}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- New(conn, memory.New(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil))).Serve(ctx)
	}()
	pub, priv, _ := identity.Generate()
	c, e := client.New(conn.LocalAddr().String())
	if e != nil {
		t.Fatal(e)
	}
	c.Timeout = time.Second
	r, e := c.Register(context.Background(), client.Identity{Public: pub, Private: priv}, client.Registration{Service: "test/echo/v1", Port: 9000, Transport: types.TransportTCP, TTL: 60})
	if e != nil || r.Header.ResponseCode != 0 {
		t.Fatalf("register: %#v %v", r.Header, e)
	}
	peers, e := c.Discover(context.Background(), "test/echo/v1", 20)
	if e != nil || len(peers) != 1 || peers[0].Port != 9000 {
		t.Fatalf("discover: %#v %v", peers, e)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("server did not stop")
	}
}
