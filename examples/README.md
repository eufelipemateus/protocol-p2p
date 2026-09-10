# Example
```sh
p6dpctl keygen --identity ./peer.key
p6dpctl register --server "[2001:db8::100]:11" --identity ./peer.key --service test/echo/v1 --port 9000 --transport tcp
p6dpctl discover --server "[2001:db8::100]:11" --service test/echo/v1
p6dpctl refresh --server "[2001:db8::100]:11" --identity ./peer.key --service test/echo/v1 --transport tcp --ttl 300
p6dpctl unregister --server "[2001:db8::100]:11" --identity ./peer.key --service test/echo/v1 --transport tcp
```
