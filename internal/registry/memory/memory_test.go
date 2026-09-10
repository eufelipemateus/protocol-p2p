package memory

import (
	"context"
	base "felipemateus.dev/protocol-p2p/internal/registry"
	"felipemateus.dev/protocol-p2p/pkg/types"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func record() types.ServiceRegistration {
	n := time.Now()
	return types.ServiceRegistration{PeerID: "p", Service: "chat/v1", IPv6: netip.MustParseAddr("2001:db8::1"), Port: 9, Transport: "tcp", CreatedAt: n, UpdatedAt: n, ExpiresAt: n.Add(time.Minute)}
}
func TestLifecycle(t *testing.T) {
	m := New()
	ctx := context.Background()
	r := record()
	if _, e := m.Register(ctx, r, base.Limits{MaxPerPeer: 2, MaxPerIP: 2}); e != nil {
		t.Fatal(e)
	}
	xs, _ := m.Discover(ctx, r.Service, types.DiscoverFilter{Limit: 10}, time.Now())
	if len(xs) != 1 {
		t.Fatal(len(xs))
	}
	if _, e := m.Refresh(ctx, r.PeerID, r.Service, r.Transport, netip.MustParseAddr("2001:db8::2"), time.Now(), time.Now().Add(time.Minute)); e != nil {
		t.Fatal(e)
	}
	if e := m.Unregister(ctx, r.PeerID, r.Service, r.Transport); e != nil {
		t.Fatal(e)
	}
}
func TestExpirationAndReplay(t *testing.T) {
	m := New()
	r := record()
	r.ExpiresAt = time.Now().Add(-time.Second)
	_, _ = m.Register(context.Background(), r, base.Limits{MaxPerPeer: 2, MaxPerIP: 2})
	xs, _ := m.Discover(context.Background(), r.Service, types.DiscoverFilter{}, time.Now())
	if len(xs) != 0 {
		t.Fatal("expired returned")
	}
	if e := m.UseNonce(context.Background(), "p", "n", time.Minute); e != nil {
		t.Fatal(e)
	}
	if e := m.UseNonce(context.Background(), "p", "n", time.Minute); e != base.ErrReplay {
		t.Fatal(e)
	}
}
func TestConcurrent(t *testing.T) {
	m := New()
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := record()
			_, _ = m.Register(context.Background(), r, base.Limits{MaxPerPeer: 2, MaxPerIP: 2})
			_, _ = m.Discover(context.Background(), r.Service, types.DiscoverFilter{}, time.Now())
		}()
	}
	wg.Wait()
}

func TestFiltersLimitsAndRate(t *testing.T) {
	m := New()
	ctx := context.Background()
	r := record()
	r.Capabilities = []string{"text"}
	r.Version = "1"
	_, _ = m.Register(ctx, r, base.Limits{MaxPerPeer: 2, MaxPerIP: 2})
	xs, _ := m.Discover(ctx, r.Service, types.DiscoverFilter{Transport: "quic", Limit: 10}, time.Now())
	if len(xs) != 0 {
		t.Fatal("transport filter")
	}
	xs, _ = m.Discover(ctx, r.Service, types.DiscoverFilter{Version: "1", Capability: "text", Limit: 1}, time.Now())
	if len(xs) != 1 {
		t.Fatal("filters")
	}
	ok, _ := m.Allow(ctx, "discover", "ip", 0, 1)
	if !ok {
		t.Fatal("first token")
	}
	ok, _ = m.Allow(ctx, "discover", "ip", 0, 1)
	if ok {
		t.Fatal("rate limit")
	}
}

func TestDiscoverOrderIsDeterministic(t *testing.T) {
	m := New()
	ctx := context.Background()
	for _, peer := range []string{"peer-c", "peer-a", "peer-b"} {
		r := record()
		r.PeerID = peer
		if _, err := m.Register(ctx, r, base.Limits{MaxPerPeer: 10, MaxPerIP: 10}); err != nil {
			t.Fatal(err)
		}
	}

	for i := 0; i < 3; i++ {
		xs, err := m.Discover(ctx, "chat/v1", types.DiscoverFilter{Limit: 10}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if len(xs) != 3 || xs[0].PeerID != "peer-a" || xs[1].PeerID != "peer-b" || xs[2].PeerID != "peer-c" {
			t.Fatalf("unstable discovery order: %#v", xs)
		}
	}
}
