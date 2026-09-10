# Security

Ed25519 prevents identity spoofing; PeerID binds the public key. Timestamp and atomic nonce reservation limit replay. The observed UDP source supplies IPv6, preventing a valid peer from advertising a third-party address. The server rejects IPv4 and IPv4-mapped addresses.

UDP source spoofing and amplification are addressed by a stateless HMAC cookie bound to source IPv6, transaction ID and current/previous time bucket. No peer list is returned before cookie validation. Datagram size is capped at 1232 bytes.

A fixed worker pool and bounded queue prevent unbounded goroutines. Rate limits aggregate configurable IPv6 prefixes (default `/64`) and mutations also include PeerID. TTL, registration, result and field limits constrain storage and CPU abuse.

P6DP intentionally publishes reachable IPv6 endpoints. It does not provide anonymity, confidentiality, port reachability proof or protection against malicious discovered peers. Use application-level encryption/authentication for direct P2P traffic.
