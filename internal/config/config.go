package config

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"time"
)

type Config struct {
	Listen, Storage, RedisURL, RedisPrefix, LogLevel string
	MinTTL, DefaultTTL, MaxTTL                       time.Duration
	MaxPerPeer, MaxPerIP, MaxLimit, Workers, Queue   int
	CleanupInterval, TimestampSkew, CookiePeriod     time.Duration
	MutationRate, DiscoverRate                       float64
	MutationBurst, DiscoverBurst, RatePrefixBits     int
	CookieSecret                                     []byte
}

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
func integer(k string, d int) (int, error) { return strconv.Atoi(env(k, strconv.Itoa(d))) }
func dur(k string, d time.Duration) (time.Duration, error) {
	v := env(k, d.String())
	if n, e := strconv.ParseInt(v, 10, 64); e == nil {
		return time.Duration(n) * time.Second, nil
	}
	return time.ParseDuration(v)
}
func num(k string, d float64) (float64, error) { return strconv.ParseFloat(env(k, fmt.Sprint(d)), 64) }

func cookieSecret() ([]byte, error) {
	v := os.Getenv("COOKIE_SECRET")
	if v == "" {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		return b, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil || len(b) < 32 {
		return nil, fmt.Errorf("COOKIE_SECRET must be unpadded base64url encoding at least 32 bytes")
	}
	return b, nil
}

func Load() (Config, error) {
	c := Config{Listen: env("LISTEN_ADDR", "[::]:11"), Storage: env("STORAGE", "memory"), RedisURL: env("REDIS_URL", "redis://localhost:6379/0"), RedisPrefix: env("REDIS_PREFIX", "p6dp:"), LogLevel: env("LOG_LEVEL", "info")}
	var e error
	c.MinTTL, e = dur("MIN_TTL", 30*time.Second)
	if e != nil {
		return c, e
	}
	c.DefaultTTL, e = dur("DEFAULT_TTL", 300*time.Second)
	if e != nil {
		return c, e
	}
	c.MaxTTL, e = dur("MAX_TTL", time.Hour)
	if e != nil {
		return c, e
	}
	c.CleanupInterval, _ = dur("CLEANUP_INTERVAL", 30*time.Second)
	c.TimestampSkew, _ = dur("TIMESTAMP_SKEW", 120*time.Second)
	c.CookiePeriod, _ = dur("COOKIE_PERIOD", 30*time.Second)
	c.MaxPerPeer, _ = integer("MAX_SERVICES_PER_PEER", 20)
	c.MaxPerIP, _ = integer("MAX_REGISTRATIONS_PER_IPV6", 50)
	c.MaxLimit, _ = integer("MAX_PEERS_PER_SERVICE", 100)
	c.Workers, _ = integer("WORKERS", 32)
	c.Queue, _ = integer("PACKET_QUEUE", 1024)
	c.MutationRate, _ = num("RATE_LIMIT_MUTATION", 1)
	c.DiscoverRate, _ = num("RATE_LIMIT_DISCOVER", 5)
	c.MutationBurst, _ = integer("RATE_BURST_MUTATION", 10)
	c.DiscoverBurst, _ = integer("RATE_BURST_DISCOVER", 30)
	c.RatePrefixBits, _ = integer("RATE_PREFIX_BITS", 64)
	c.CookieSecret, e = cookieSecret()
	if e != nil {
		return c, e
	}
	if c.Storage != "memory" && c.Storage != "redis" {
		return c, fmt.Errorf("STORAGE must be memory or redis")
	}
	if c.MinTTL <= 0 || c.MinTTL > c.DefaultTTL || c.DefaultTTL > c.MaxTTL || c.MaxLimit < 1 || c.MaxLimit > 65535 || c.Workers < 1 || c.Queue < 1 || c.RatePrefixBits < 1 || c.RatePrefixBits > 128 {
		return c, fmt.Errorf("invalid configuration")
	}
	if a, e := netip.ParseAddrPort(c.Listen); e != nil || !a.Addr().Is6() || a.Addr().Is4In6() {
		return c, fmt.Errorf("LISTEN_ADDR must be an IPv6 address:port")
	}
	return c, nil
}
