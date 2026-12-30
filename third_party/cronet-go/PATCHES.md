# sagernet/cronet-go with one function

Base: github.com/sagernet/cronet-go, commit d22f2ea3630e (2026-07-12), without its commands and tests. go.mod requires it as before
(`v0.0.0-20260712143338-d22f2ea3630e`) and replaces it with this directory. The libraries (`cronet-go/all`, `cronet-go/lib/*`) are modules
of their own and stay as they are.

Changes on top of the base:

1. `NaiveClient.DialEarlyIn(ctx, destination, pool)` (naive_client.go): a stream in a connection to the server of its own, named by
   `pool`. The means is the one `insecure_concurrency` uses, a network isolation key. UDP over TCP goes in connections apart from TCP
   (protocol/naive/outbound.go).

2. `NaiveConn.WaitConnected` and `Failed` (naive_conn.go, bidirectional_conn.go): when the stream has its connection, and whether it broke off. One
   stream opens a connection while the others wait (protocol/naive/connection_pool.go): Cronet opens one for each of them otherwise, and
   every opening holds its network thread for a trip to the server. Upstream dials off that thread since c9c1d9dcc (2026-11-26, needs its
   newer libraries).
3. Upstream fixes, all in Go: 90fed339f (the array of headers is zeroed: Go's write barrier took the garbage of malloc for a pointer
   and ended the process, 517 of the 1606 reports «pointer to unallocated span» of the last 60 days on 2026-12-30, 3 of the 4 of 5.8.8),
   172bb4ede (a stream cancelled while it is destroyed), dfe0c787d (padding read as data).

To move to a newer base, copy the module again the same way and re-apply the change if upstream lacks it.
