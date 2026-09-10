# Future federation (not implemented)

A future protocol can give each discovery server an Ed25519 identity and exchange signed registration envelopes containing origin server, hop path, creation time, remaining TTL and registration digest. Servers would use explicit trust policy, cap propagation TTL/hops, reject their own identity in the path, and deduplicate by PeerID + service + transport while preserving the authoritative origin.

Federation is deliberately absent from v1. No current endpoint, background task or hidden compatibility layer propagates registrations.
