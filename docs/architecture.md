# Architecture

`p6dpd` opens an explicit `udp6` socket and feeds bounded 1232-byte datagrams into a fixed worker pool. Workers validate header/TLV boundaries, authenticate mutations, enforce rate and registration limits, access the backend-neutral registry, and encode one bounded response.

Memory storage uses `sync.RWMutex`. Redis shares registrations, replay nonces and rate buckets using atomic Lua operations. Neither backend changes the wire protocol.

Replicated servers must share `COOKIE_SECRET` in addition to `REDIS_URL` and
`REDIS_PREFIX`; otherwise a discovery cookie issued by one instance will not be
accepted by another. Registry discovery results are ordered deterministically
before pagination, allowing subsequent pages to pass through any instance.

The server has no data-plane opcode and cannot proxy peer traffic. Federation, multicast, DNS bootstrap, reachability probes and multiple endpoints remain future extensions.
