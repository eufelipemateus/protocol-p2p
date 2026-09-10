# P6DP v1 wire format

All integers are unsigned network byte order (big endian). Maximum UDP payload is 1232 bytes.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 2 | Magic `50 36` |
| 2 | 1 | Version `01` |
| 3 | 1 | Opcode |
| 4 | 4 | Transaction ID |
| 8 | 2 | Flags (`0001` = MORE) |
| 10 | 2 | Response code |
| 12 | 2 | Payload length N |
| 14 | N | TLV payload |

Each TLV is `type:uint8`, `length:uint16`, then exactly `length` value bytes. Known types: PeerID `01`, public key `02`, service `03`, port `04`, transport `05`, version `06`, repeated capability `07`, TTL `08`, timestamp `09`, nonce `0a`, signature `0b`, IPv6 `10`, expiry `11`, nested peer record `12`, cursor `20`, limit `21`, cookie `22`, error text `30`. Unknown noncritical TLVs below `80` are ignored; `80..ff` are reserved for future critical extensions and v1 senders must not emit them.

Fixed value sizes are PeerID=32, public key=32, port=2, transport=1, TTL=4, timestamp=8, signature=64, IPv6=16, expiry=8, cursor=2, limit=2. IPv6 is always the raw 16-byte address.

Minimal DISCOVER for `chat/v1`, transaction `12345678`, limit 20:

```text
50 36 01 02 12 34 56 78 00 00 00 00 00 0f
03 00 07 63 68 61 74 2f 76 31
21 00 02 00 14
```

The first response echoes `12 34 56 78`, uses opcode `82`, response code `0011`, and contains TLV `22 00 10` followed by the 16-byte cookie. The repeated request appends that TLV. A success response contains service and zero or more `12` PEER_RECORD values; each PEER_RECORD value is itself a TLV sequence, without another 14-byte header.

Decoders must verify the exact payload length, every TLV boundary, fixed lengths, duplicate required singleton fields and nested boundaries before reading values. Bad magic is silently discarded. A known magic with unsupported version may receive code 2.
