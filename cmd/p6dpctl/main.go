package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"felipemateus.dev/protocol-p2p/client"
	"felipemateus.dev/protocol-p2p/internal/identity"
	"felipemateus.dev/protocol-p2p/pkg/types"
	p "felipemateus.dev/protocol-p2p/protocol"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func die(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...); os.Exit(1) }
func path() string {
	d, e := os.UserConfigDir()
	if e != nil {
		return "p6dp.key"
	}
	return filepath.Join(d, "p6dp", "identity.key")
}
func load(s string) client.Identity {
	b, e := os.ReadFile(s)
	if e != nil {
		die("identity: %v", e)
	}
	raw, e := base64.RawURLEncoding.DecodeString(strings.TrimSpace(string(b)))
	if e != nil || len(raw) != ed25519.PrivateKeySize {
		die("invalid identity file")
	}
	priv := ed25519.PrivateKey(raw)
	return client.Identity{Public: priv.Public().(ed25519.PublicKey), Private: priv}
}
func cli(args []string, op string) {
	f := flag.NewFlagSet(strings.ToLower(op), flag.ExitOnError)
	server := f.String("server", "[::1]:11", "P6DP UDP6 server")
	service := f.String("service", "", "service namespace")
	transport := f.String("transport", "tcp", "tcp, udp or quic")
	key := f.String("identity", path(), "identity file")
	ttl := f.Uint("ttl", 300, "TTL seconds")
	port := f.Uint("port", 0, "service port")
	version := f.String("version", "", "version")
	caps := f.String("capabilities", "", "comma-separated")
	limit := f.Uint("limit", 20, "discover limit")
	_ = f.Parse(args)
	c, e := client.New(*server)
	if e != nil {
		die("server: %v", e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if op == "DISCOVER" {
		peers, e := c.Discover(ctx, *service, uint16(*limit))
		if e != nil {
			die("discover: %v", e)
		}
		fmt.Printf("SERVICE %s\n\n", *service)
		for _, x := range peers {
			fmt.Printf("PEER\nID        %s\nIPv6      %s\nPORT      %d\nTRANSPORT %s\nTTL       %d\n\n", client.PeerIDString(x.PeerID), x.IP, x.Port, strings.ToUpper(string(x.Transport)), max(0, int(time.Until(x.ExpiresAt).Seconds())))
		}
		return
	}
	id := load(*key)
	t := types.Transport(*transport)
	var res p.Packet
	switch op {
	case "REGISTER":
		if *port < 1 || *port > 65535 {
			die("invalid port")
		}
		r := client.Registration{Service: *service, Port: uint16(*port), Transport: t, Version: *version, TTL: uint32(*ttl)}
		if *caps != "" {
			r.Capabilities = strings.Split(*caps, ",")
		}
		res, e = c.Register(ctx, id, r)
	case "REFRESH":
		res, e = c.Refresh(ctx, id, *service, t, uint32(*ttl))
	case "UNREGISTER":
		res, e = c.Unregister(ctx, id, *service, t)
	}
	if e != nil {
		die("%s: %v", strings.ToLower(op), e)
	}
	if res.Header.ResponseCode != p.Success {
		die("server response code: %d", res.Header.ResponseCode)
	}
	fmt.Printf("%s OK transaction=%08x\n", op, res.Header.TransactionID)
}
func main() {
	if len(os.Args) < 2 {
		die("usage: p6dpctl keygen|register|discover|refresh|unregister")
	}
	switch os.Args[1] {
	case "keygen":
		f := flag.NewFlagSet("keygen", flag.ExitOnError)
		out := f.String("identity", path(), "identity file")
		_ = f.Parse(os.Args[2:])
		pub, priv, e := identity.Generate()
		if e != nil {
			die("keygen: %v", e)
		}
		if e = os.MkdirAll(filepath.Dir(*out), 0700); e != nil {
			die("keygen: %v", e)
		}
		if e = os.WriteFile(*out, []byte(base64.RawURLEncoding.EncodeToString(priv)+"\n"), 0600); e != nil {
			die("keygen: %v", e)
		}
		fmt.Printf("Identity: %s\nPeer ID: %s\nPublic key: %s\n", *out, identity.PeerID(pub), identity.Encode(pub))
	case "register":
		cli(os.Args[2:], "REGISTER")
	case "discover":
		cli(os.Args[2:], "DISCOVER")
	case "refresh":
		cli(os.Args[2:], "REFRESH")
	case "unregister":
		cli(os.Args[2:], "UNREGISTER")
	default:
		die("unknown command")
	}
}
