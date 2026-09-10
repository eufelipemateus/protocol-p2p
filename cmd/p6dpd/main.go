package main

import (
	"context"
	"felipemateus.dev/protocol-p2p/internal/config"
	ireg "felipemateus.dev/protocol-p2p/internal/registry"
	"felipemateus.dev/protocol-p2p/internal/registry/memory"
	redisreg "felipemateus.dev/protocol-p2p/internal/registry/redis"
	"felipemateus.dev/protocol-p2p/internal/server"
	"flag"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	cfg, e := config.Load()
	if e != nil {
		slog.Error("configuration", "error", e)
		os.Exit(1)
	}
	listen := flag.String("listen", cfg.Listen, "UDP6 listen address")
	flag.Parse()
	cfg.Listen = *listen
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	var reg ireg.Registry
	if cfg.Storage == "redis" {
		reg, e = redisreg.New(cfg.RedisURL, cfg.RedisPrefix)
	} else {
		reg = memory.New()
	}
	if e != nil {
		log.Error("registry", "error", e)
		os.Exit(1)
	}
	defer reg.Close()
	addr, e := net.ResolveUDPAddr("udp6", cfg.Listen)
	if e != nil {
		log.Error("address", "error", e)
		os.Exit(1)
	}
	conn, e := net.ListenUDP("udp6", addr)
	if e != nil {
		log.Error("listen UDP6", "error", e)
		os.Exit(1)
	}
	defer conn.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	go func() {
		t := time.NewTicker(cfg.CleanupInterval)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				_, _ = reg.Cleanup(ctx, time.Now())
			case <-ctx.Done():
				return
			}
		}
	}()
	log.Info("P6DP server started", "network", "udp6", "address", cfg.Listen, "max_packet", 1232)
	if e = server.New(conn, reg, cfg, log).Serve(ctx); e != nil {
		log.Error("server", "error", e)
		os.Exit(1)
	}
}
