# XTLS/Xray-core with fixes

Base: github.com/xtls/xray-core v1.260327.0 (2026-03-27), without tests, test helpers (`testing/`) and `.github`.
go.mod requires it as `v1.260327.1-vpn4tv.1` and replaces it with this directory, so stack traces of -trimpath
builds name `xray-core@v1.260327.1-vpn4tv.1`.

Changes on top of the base, both in `transport/internet/splithttp/client.go`, both as upstream has them since
(read in its main branch on 2026-12-29, release v26.12.22):

1. `OpenStream` dropped the error of `http.NewRequestWithContext`. A host that is no part of an address (a space, a
   second port, IPv6 without brackets), which other providers' keys carry, gave a nil request and ended the whole
   program. Now the connection fails with that error.
2. `WaitReadCloser` kept the body of the answer in a plain interface field, written by one goroutine and read by
   another: `Read` could see its type without its value and call a method of a nil body. An atomic pointer now.

Tests of the two: `client_vpn4tv_test.go` (run with `-race`, here: `GOFLAGS=-mod=mod go test -race ./transport/internet/splithttp/`).

To move to a newer base, copy the module again the same way and drop what upstream has. A module that depends on this
one does not inherit the replace: it has to repeat it.
