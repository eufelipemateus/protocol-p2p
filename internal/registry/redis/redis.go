package redis

import (
	"context"
	"crypto/sha1" // Redis Lua exposes SHA-1; this only compacts non-secret index keys.
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"sort"
	"time"

	"felipemateus.dev/protocol-p2p/internal/registry"
	"felipemateus.dev/protocol-p2p/pkg/types"
	goredis "github.com/redis/go-redis/v9"
)

type Registry struct {
	c      *goredis.Client
	prefix string
}

func New(url, prefix string) (*Registry, error) {
	o, e := goredis.ParseURL(url)
	if e != nil {
		return nil, e
	}
	if prefix == "" {
		prefix = "p2pd:"
	}
	return &Registry{goredis.NewClient(o), prefix}, nil
}
func (r *Registry) id(p, s string, t types.Transport) string {
	h := sha256.Sum256([]byte(p + "\x00" + s + "\x00" + string(t)))
	return hex.EncodeToString(h[:])
}
func (r *Registry) rk(id string) string { return r.prefix + "reg:" + id }
func (r *Registry) sk(s string) string {
	h := sha256.Sum256([]byte(s))
	return r.prefix + "svc:" + hex.EncodeToString(h[:])
}
func (r *Registry) pk(p string) string { return r.prefix + "peer:" + p }
func (r *Registry) ik(ip netip.Addr) string {
	h := sha1.Sum([]byte(ip.String()))
	return r.prefix + "ip:" + hex.EncodeToString(h[:])
}

var registerScript = goredis.NewScript(`
local function compact(k) local ms=redis.call('SMEMBERS',k);for _,m in ipairs(ms) do if redis.call('EXISTS',m)==0 then redis.call('SREM',k,m) end end end
compact(KEYS[3]);compact(KEYS[4]);local exists=redis.call('EXISTS',KEYS[1]); local payload=ARGV[1]
if exists==0 then
 if redis.call('SCARD',KEYS[3])>=tonumber(ARGV[3]) or redis.call('SCARD',KEYS[4])>=tonumber(ARGV[4]) then return {err='LIMIT'} end
 redis.call('SADD',KEYS[2],KEYS[1]); redis.call('SADD',KEYS[3],KEYS[1]); redis.call('SADD',KEYS[4],KEYS[1])
else local o=cjson.decode(redis.call('GET',KEYS[1]));local n=cjson.decode(payload);n.created_at=o.created_at;payload=cjson.encode(n);local oldip=ARGV[5]..redis.sha1hex(o.ipv6);if oldip~=KEYS[4] then redis.call('SREM',oldip,KEYS[1]);redis.call('SADD',KEYS[4],KEYS[1]) end end
redis.call('SET',KEYS[1],payload,'PX',ARGV[2]);return payload`)

func (r *Registry) Register(ctx context.Context, x types.ServiceRegistration, l registry.Limits) (types.ServiceRegistration, error) {
	id := r.id(x.PeerID, x.Service, x.Transport)
	b, _ := json.Marshal(x)
	ttl := time.Until(x.ExpiresAt)
	v, e := registerScript.Run(ctx, r.c, []string{r.rk(id), r.sk(x.Service), r.pk(x.PeerID), r.ik(x.IPv6)}, string(b), ttl.Milliseconds(), l.MaxPerPeer, l.MaxPerIP, r.prefix+"ip:").Text()
	if e != nil {
		if errors.Is(e, goredis.Nil) {
			return x, nil
		}
		if e.Error() == "LIMIT" {
			return x, registry.ErrTooMany
		}
		return x, e
	}
	if e = json.Unmarshal([]byte(v), &x); e != nil {
		return x, e
	}
	return x, nil
}

var refreshScript = goredis.NewScript(`local v=redis.call('GET',KEYS[1]);if not v then return {err='NOTFOUND'} end;local o=cjson.decode(v);local old=ARGV[5]..redis.sha1hex(o.ipv6);if old~=KEYS[2] then redis.call('SREM',old,KEYS[1]);redis.call('SADD',KEYS[2],KEYS[1]) end;o.ipv6=ARGV[1];o.updated_at=ARGV[2];o.expires_at=ARGV[3];local n=cjson.encode(o);redis.call('SET',KEYS[1],n,'PX',ARGV[4]);return n`)

func (r *Registry) Refresh(ctx context.Context, p, s string, t types.Transport, ip netip.Addr, now, exp time.Time) (types.ServiceRegistration, error) {
	id := r.id(p, s, t)
	v, e := refreshScript.Run(ctx, r.c, []string{r.rk(id), r.ik(ip)}, ip.String(), now.Format(time.RFC3339Nano), exp.Format(time.RFC3339Nano), time.Until(exp).Milliseconds(), r.prefix+"ip:").Text()
	if e != nil {
		if e.Error() == "NOTFOUND" {
			return types.ServiceRegistration{}, registry.ErrNotFound
		}
		return types.ServiceRegistration{}, e
	}
	var x types.ServiceRegistration
	e = json.Unmarshal([]byte(v), &x)
	return x, e
}

var unregisterScript = goredis.NewScript(`local v=redis.call('GET',KEYS[1]);if not v then return {err='NOTFOUND'} end;redis.call('DEL',KEYS[1]);redis.call('SREM',KEYS[2],KEYS[1]);redis.call('SREM',KEYS[3],KEYS[1]);local o=cjson.decode(v);redis.call('SREM',ARGV[1]..redis.sha1hex(o.ipv6),KEYS[1]);return 1`)

func (r *Registry) Unregister(ctx context.Context, p, s string, t types.Transport) error {
	id := r.id(p, s, t)
	e := unregisterScript.Run(ctx, r.c, []string{r.rk(id), r.sk(s), r.pk(p)}, r.prefix+"ip:").Err()
	if e != nil && e.Error() == "NOTFOUND" {
		return registry.ErrNotFound
	}
	return e
}
func (r *Registry) Discover(ctx context.Context, s string, f types.DiscoverFilter, now time.Time) ([]types.ServiceRegistration, error) {
	keys, e := r.c.SMembers(ctx, r.sk(s)).Result()
	if e != nil {
		return nil, e
	}
	if len(keys) == 0 {
		return []types.ServiceRegistration{}, nil
	}
	vals, e := r.c.MGet(ctx, keys...).Result()
	if e != nil {
		return nil, e
	}
	out := []types.ServiceRegistration{}
	for i, v := range vals {
		if v == nil {
			_ = r.c.SRem(ctx, r.sk(s), keys[i]).Err()
			continue
		}
		var x types.ServiceRegistration
		if json.Unmarshal([]byte(v.(string)), &x) != nil || !now.Before(x.ExpiresAt) {
			continue
		}
		if f.Transport != "" && x.Transport != f.Transport || f.Version != "" && x.Version != f.Version {
			continue
		}
		if f.Capability != "" {
			ok := false
			for _, c := range x.Capabilities {
				if c == f.Capability {
					ok = true
				}
			}
			if !ok {
				continue
			}
		}
		out = append(out, x)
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
func (r *Registry) UseNonce(ctx context.Context, p, n string, d time.Duration) error {
	k := r.prefix + "nonce:" + p + ":" + n
	ok, e := r.c.SetNX(ctx, k, "1", d).Result()
	if e == nil && !ok {
		return registry.ErrReplay
	}
	return e
}

var rateScript = goredis.NewScript(`local t=redis.call('TIME');local now=t[1]+t[2]/1000000;local v=redis.call('HMGET',KEYS[1],'tokens','at');local tokens=tonumber(v[1]) or tonumber(ARGV[2]);local at=tonumber(v[2]) or now;tokens=math.min(tonumber(ARGV[2]),tokens+(now-at)*tonumber(ARGV[1]));local ok=0;if tokens>=1 then tokens=tokens-1;ok=1 end;redis.call('HSET',KEYS[1],'tokens',tokens,'at',now);redis.call('EXPIRE',KEYS[1],3600);return ok`)

func (r *Registry) Allow(ctx context.Context, kind, key string, rate float64, burst int) (bool, error) {
	h := sha256.Sum256([]byte(key))
	n, e := rateScript.Run(ctx, r.c, []string{r.prefix + "rate:" + kind + ":" + hex.EncodeToString(h[:])}, rate, burst).Int()
	return n == 1, e
}
func (r *Registry) Cleanup(context.Context, time.Time) (int, error) { return 0, nil }
func (r *Registry) Ready(ctx context.Context) error                 { return r.c.Ping(ctx).Err() }
func (r *Registry) Close() error                                    { return r.c.Close() }
