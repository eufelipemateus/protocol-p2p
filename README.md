# P6DP — Peer IPv6 Discovery Protocol

P6DP is a small open-source binary rendezvous protocol for P2P service discovery over UDP/IPv6. It is not HTTP, a proxy, VPN, relay, STUN/TURN server, message broker, DHT, or P2P transport.

```text
DISCOVERY PLANE                 DATA PLANE
Peer A ── REGISTER ──► P6DP     Peer A ◄────────────► Peer B
Peer B ── DISCOVER ─► Server              IPv6 direct
             UDP/IPv6 :11
```

The default port is **11/UDP**, configurable through `LISTEN_ADDR`. P6DP accepts only native IPv6; IPv4 and IPv4-mapped IPv6 are rejected.

## Run

```sh
docker compose up --build
make build
./bin/p6dpctl keygen --identity ./peer.key
./bin/p6dpctl register --server "[SERVER_IPV6]:11" --identity ./peer.key --service test/echo/v1 --port 9000 --transport tcp
./bin/p6dpctl discover --server "[SERVER_IPV6]:11" --service test/echo/v1
```

Memory storage is the default. Start the optional shared Redis backend with `docker compose --profile redis up redis discovery-redis`.

## Horizontal scaling

Multiple server instances can share registrations, replay protection and rate
limits through Redis. All instances in the same pool must use the same
Redis URL, Redis prefix and cookie secret. Set `COOKIE_SECRET` to the unpadded
base64url encoding of at least 32 random bytes; generate one, for example, with:

```sh
openssl rand -base64 32 | tr '+/' '-_' | tr -d '='
```

When `COOKIE_SECRET` is omitted, the server generates an ephemeral secret. That
default is suitable for a single instance only. Put a UDP/IPv6-capable load
balancer in front of replicated instances and keep Redis private. Discovery
ordering is deterministic so a client's paginated request can be served by
different instances. Redis itself should be deployed with the availability and
persistence appropriate for the installation.

Every mutating packet is authenticated with Ed25519, timestamp and nonce. DISCOVER uses a stateless HMAC cookie before returning peer records to prevent UDP amplification. Every datagram is limited to 1232 bytes and larger result sets are paginated.

See [protocol](docs/protocol.md), [wire format](docs/wire-format.md), [security](docs/security.md), and [architecture](docs/architecture.md). Licensed AGPL-3.0-only.
