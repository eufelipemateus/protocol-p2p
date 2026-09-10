# Agent Guidelines

## Project scope

This file applies to the entire repository. P6DP (Peer IPv6 Discovery Protocol)
is a binary P2P service discovery protocol over UDP/IPv6, written in Go.
The server maintains temporary endpoint registrations; traffic between peers
flows directly. Do not introduce data transport, proxying, relaying, VPN,
STUN/TURN, or federation as an incidental part of another change.

Before changing behavior, read `README.md`, `docs/architecture.md`,
`docs/protocol.md`, `docs/wire-format.md`, and `docs/security.md`.
`docs/federation.md` describes a future extension that is not implemented yet.

## Repository structure

- `cmd/p6dpd`: discovery server entry point.
- `cmd/p6dpctl`: CLI for identity management and protocol operations.
- `client`: Go client for the protocol.
- `protocol`: messages, binary encoding, and decoding.
- `pkg/types`: shared endpoint and registration types.
- `internal/server`: datagram processing and server operations.
- `internal/registry`: storage interface; `memory` and `redis` implement it.
- `internal/identity`, `internal/validation`, `internal/config`: identity,
  validation, and configuration through environment variables.
- `internal/discovery`: reachability-related code; inspect the implementation
  before assuming endpoint probing is available.
- `docs` and `examples`: specifications, architecture, and usage examples.

## Protocol invariants

- Accept only native IPv6; reject IPv4 and IPv4-mapped IPv6 addresses.
- Use the observed UDP source address as the peer's authoritative address.
- Maintain the 1232-byte datagram limit and response pagination.
- Preserve the P6DP v1 format: big-endian integers, header, and TLV fields.
  Validate lengths, boundaries, and duplicates before accessing values.
- Preserve Ed25519 authentication for mutations, the PeerID-to-key binding,
  timestamp validation, and nonce-based replay protection.
- Require a valid HMAC cookie before returning records in DISCOVER.
- Maintain rate, TTL, registration, worker, and queue limits; avoid spawning
  unbounded goroutines per packet.
- Keep memory and Redis behavior equivalent, use atomic operations where
  required, and maintain deterministic ordering before pagination.

Changes to the binary format or signed bytes must update the specification
and relevant tests, with compatibility implications explicitly documented.

## Development and validation

Use Go 1.25, as specified in `go.mod`, the Dockerfile, and CI. Format modified
Go files with `gofmt`. Follow existing package conventions and avoid unnecessary
new dependencies. Preserve local changes unrelated to the task.

Run these commands from the repository root:

```sh
make build  # builds bin/p6dpd and bin/p6dpctl
make test   # go test ./...
make race   # go test -race ./...
make vet    # go vet ./...
```

The Makefile uses local Go when available; otherwise, it runs Go in Docker.
The race detector requires CGO support and a C compiler.
For code changes, run the relevant checks above; for image or packaging
changes, also validate with `docker build .`.
Documentation-only changes do not require running the Go test suite.

The Redis integration test is skipped unless `TEST_REDIS_URL` is set.
With local Go and a dedicated test Redis instance available, run:

```sh
TEST_REDIS_URL=redis://localhost:6379/0 go test ./...
```

The Makefile's Docker fallback does not forward this variable automatically.
The UDP/IPv6 test may also be skipped when IPv6 is unavailable.
When finishing, report checks performed, failures, and skipped tests;
do not present skipped tests as validated coverage.
Add regression tests for behavior fixes, especially those involving parsing,
authentication, pagination, concurrency, and storage backends.

## Running and configuring the server

`docker compose up --build` starts the server with in-memory storage.
The shared backend is optional:

```sh
docker compose --profile redis up redis discovery-redis
```

See `internal/config/config.go` for environment variable names and defaults.
`LISTEN_ADDR` defaults to `[::]:11`; the port is configurable.
Both Compose discovery services use the same port, so run only one of them
at a time on that address.

Replicas in the same pool must share `REDIS_URL`, `REDIS_PREFIX`, and
`COOKIE_SECRET`. The secret must be the unpadded base64url encoding of at least
32 bytes; the default ephemeral secret is suitable for a single instance only.
The secret included in Compose is for development only. Do not commit peer
private keys, credentials, or production secrets.

## CI, publishing, and documentation

`.github/workflows/ci.yml` runs tests with Redis, the race detector, `go vet`,
builds for both binaries, and a Docker build.
`.github/workflows/deploy.yml` publishes a `linux/amd64` image to the Magalu
Container Registry on pushes to `main`, tags matching `v*`, and manual runs.
Credentials come from the `REGISTRY_USERNAME` and `REGISTRY_PASSWORD` secrets;
keep these as secret references without adding their values to the repository.

When changing the CLI, configuration, or protocol, update affected examples
and documentation. Existing documentation is in English; preserve that language
when editing it. Preserve the project's AGPL-3.0-only license.
