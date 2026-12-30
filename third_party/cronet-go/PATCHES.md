# sagernet/cronet-go with one function

Base: github.com/sagernet/cronet-go, commit d22f2ea3630e (2026-07-12), without its commands and tests. go.mod requires it as before
(`v0.0.0-20260712143338-d22f2ea3630e`) and replaces it with this directory. The libraries (`cronet-go/all`, `cronet-go/lib/*`) are modules
of their own and stay as they are.

Changes on top of the base:

1. `NaiveClient.DialEarlyIn(ctx, destination, pool)` (naive_client.go): a stream in a connection to the server of its own, named by
   `pool`. The means is the one `insecure_concurrency` uses, a network isolation key. UDP over TCP goes in connections apart from TCP
   (protocol/naive/outbound.go).

To move to a newer base, copy the module again the same way and re-apply the change if upstream lacks it.
