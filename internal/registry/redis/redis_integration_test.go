package redis

import (
	"context"
	"net/netip"
	"os"
	"testing"
	"time"

	"felipemateus.dev/protocol-p2p/internal/registry"
	"felipemateus.dev/protocol-p2p/pkg/types"
)

func TestIntegration(t *testing.T) {
	u := os.Getenv("TEST_REDIS_URL")
	if u == "" {
		t.Skip("TEST_REDIS_URL is not set")
	}
	r, e := New(u, "test-p2pd:")
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	ctx := context.Background()
	now := time.Now()
	x := types.ServiceRegistration{PeerID: "peer", PublicKey: "pub", Service: "chat/v1", IPv6: netip.MustParseAddr("2001:db8::1"), Port: 4747, Transport: "quic", CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(time.Minute)}
	x, e = r.Register(ctx, x, registry.Limits{MaxPerPeer: 2, MaxPerIP: 2})
	if e != nil {
		t.Fatal(e)
	}
	xs, e := r.Discover(ctx, x.Service, types.DiscoverFilter{Limit: 10}, now)
	if e != nil || len(xs) != 1 || xs[0].IPv6 != x.IPv6 {
		t.Fatalf("discover: %#v %v", xs, e)
	}
	x, e = r.Refresh(ctx, x.PeerID, x.Service, x.Transport, netip.MustParseAddr("2001:db8::2"), now, now.Add(2*time.Minute))
	if e != nil || x.IPv6.String() != "2001:db8::2" {
		t.Fatalf("refresh: %#v %v", x, e)
	}
	if e = r.UseNonce(ctx, "peer", "nonce", time.Minute); e != nil {
		t.Fatal(e)
	}
	if e = r.UseNonce(ctx, "peer", "nonce", time.Minute); e != registry.ErrReplay {
		t.Fatalf("replay: %v", e)
	}
	if e = r.Unregister(ctx, x.PeerID, x.Service, x.Transport); e != nil {
		t.Fatal(e)
	}
}
