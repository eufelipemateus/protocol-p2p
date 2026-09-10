# P6DP Version 1

P6DP maps an exact service namespace to temporary peer endpoints. It uses UDP over native IPv6 on configurable port 11 by default. The server observes the datagram source IP; no request field can declare an authoritative address.

Operations are REGISTER (`01`), DISCOVER (`02`), REFRESH (`03`), UNREGISTER (`04`) and PING (`10`). Responses set bit 7. Transaction IDs are random uint32 values echoed by responses. Clients retry a request up to three times with a one-second timeout and jitter.

Identity is Ed25519. On wire, PeerID is the raw 32-byte SHA-256 digest of the raw 32-byte public key. Mutations carry a timestamp within ±120 seconds, a random 16–64 byte nonce and a 64-byte signature. Nonces are unique per PeerID for five minutes.

The signed byte string is: ASCII `P6DP-SIG-V1`, opcode byte, transaction ID uint32, PeerID[32], then service as uint16 length+bytes, port uint16, transport uint8, version as uint16 length+bytes, each capability sorted bytewise as uint16 length+bytes, TTL uint32, timestamp uint64, and nonce as uint16 length+bytes. Integers are big endian. UNREGISTER uses port and TTL zero.

Service names are case-sensitive ASCII, 3–128 bytes, contain `/`, and comprise 1–63 byte nonempty segments using letters, digits, `.`, `-`, and `_`. Transports are TCP=1, UDP=2, QUIC=3. TTL zero means the configured default; nonzero TTL must be within configured bounds.

DISCOVER is public but rate limited per IPv6 prefix. Its first response is code `RETRY_WITH_COOKIE` with a stateless 16-byte HMAC cookie bound to client IPv6, transaction ID and a short time bucket. The client repeats the same transaction with COOKIE. Responses contain nested PEER_RECORD TLVs. MORE and CURSOR request subsequent pages without exceeding 1232 bytes. There is no service enumeration operation.

Response codes: 0 success; 1 malformed; 2 unsupported version; 3 unknown opcode; 4 invalid signature; 5 invalid PeerID; 6 invalid service; 7 invalid port; 8 invalid TTL; 9 expired timestamp; 10 replay; 11 not found; 12 rate limited; 13 IPv6 required; 14 too many registrations; 15 packet too large; 16 server error; 17 retry with cookie.
