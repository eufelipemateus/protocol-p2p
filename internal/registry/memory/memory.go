package memory

import (
	"context"
	"felipemateus.dev/protocol-p2p/internal/registry"
	"felipemateus.dev/protocol-p2p/pkg/types"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"time"
)

type bucket struct {
	tokens float64
	at     time.Time
}
type Registry struct {
	mu      sync.RWMutex
	records map[string]types.ServiceRegistration
	nonces  map[string]time.Time
	buckets map[string]bucket
}

func New() *Registry {
	return &Registry{records: map[string]types.ServiceRegistration{}, nonces: map[string]time.Time{}, buckets: map[string]bucket{}}
}
func clone(r types.ServiceRegistration) types.ServiceRegistration {
	r.Capabilities = append([]string(nil), r.Capabilities...)
	if r.Metadata != nil {
		m := map[string]string{}
		for k, v := range r.Metadata {
			m[k] = v
		}
		r.Metadata = m
	}
	return r
}
func (m *Registry) Register(_ context.Context, r types.ServiceRegistration, l registry.Limits) (types.ServiceRegistration, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := r.Key()
	old, exists := m.records[key]
	if !exists {
		pc, ic := 0, 0
		for _, x := range m.records {
			if time.Now().Before(x.ExpiresAt) {
				if x.PeerID == r.PeerID {
					pc++
				}
				if x.IPv6 == r.IPv6 {
					ic++
				}
			}
		}
		if pc >= l.MaxPerPeer || ic >= l.MaxPerIP {
			return r, registry.ErrTooMany
		}
	} else {
		r.CreatedAt = old.CreatedAt
	}
	m.records[key] = clone(r)
	return clone(r), nil
}
func (m *Registry) Refresh(_ context.Context, p, s string, t types.Transport, ip netip.Addr, now, expires time.Time) (types.ServiceRegistration, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := types.ServiceRegistration{PeerID: p, Service: s, Transport: t}.Key()
	r, ok := m.records[k]
	if !ok || !now.Before(r.ExpiresAt) {
		delete(m.records, k)
		return r, registry.ErrNotFound
	}
	r.IPv6 = ip
	r.UpdatedAt = now
	r.ExpiresAt = expires
	m.records[k] = r
	return clone(r), nil
}
func (m *Registry) Unregister(_ context.Context, p, s string, t types.Transport) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := types.ServiceRegistration{PeerID: p, Service: s, Transport: t}.Key()
	if _, ok := m.records[k]; !ok {
		return registry.ErrNotFound
	}
	delete(m.records, k)
	return nil
}
func (m *Registry) Discover(_ context.Context, s string, f types.DiscoverFilter, now time.Time) ([]types.ServiceRegistration, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := []types.ServiceRegistration{}
	for _, r := range m.records {
		if r.Service != s || !now.Before(r.ExpiresAt) {
			continue
		}
		if f.Transport != "" && r.Transport != f.Transport || f.Version != "" && r.Version != f.Version || f.Capability != "" && !slices.Contains(r.Capabilities, f.Capability) {
			continue
		}
		out = append(out, clone(r))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].PeerID != out[j].PeerID {
			return out[i].PeerID < out[j].PeerID
		}
		return out[i].Transport < out[j].Transport
	})
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, nil
}
func (m *Registry) UseNonce(_ context.Context, p, n string, d time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	k := p + "\x00" + n
	if x, ok := m.nonces[k]; ok && now.Before(x) {
		return registry.ErrReplay
	}
	m.nonces[k] = now.Add(d)
	return nil
}
func (m *Registry) Allow(_ context.Context, kind, key string, rate float64, burst int) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	k := kind + "\x00" + key
	b := m.buckets[k]
	if b.at.IsZero() {
		b.tokens = float64(burst)
		b.at = now
	}
	b.tokens = min(float64(burst), b.tokens+now.Sub(b.at).Seconds()*rate)
	b.at = now
	if b.tokens < 1 {
		m.buckets[k] = b
		return false, nil
	}
	b.tokens--
	m.buckets[k] = b
	return true, nil
}
func (m *Registry) Cleanup(_ context.Context, now time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for k, r := range m.records {
		if !now.Before(r.ExpiresAt) {
			delete(m.records, k)
			n++
		}
	}
	for k, x := range m.nonces {
		if !now.Before(x) {
			delete(m.nonces, k)
		}
	}
	for k, b := range m.buckets {
		if now.Sub(b.at) > time.Hour {
			delete(m.buckets, k)
		}
	}
	return n, nil
}
func (m *Registry) Ready(context.Context) error { return nil }
func (m *Registry) Close() error                { return nil }
