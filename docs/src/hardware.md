# Testing against a controller

The repository contains a smoke test, `test/hardware/smoke_secure.jl`, that checks the
package against a real TwinCAT 3 controller over Secure ADS. It is not part of the
automated test suite, which runs against a mock server.

It connects, reads device information and state, reads a counter and a struct (one by
one and as a sum read), writes the struct back unchanged, checks whether ADS accesses fall
between PLC cycles, runs a timed polling loop with latency statistics, subscribes to the
counter, and forces a reconnect. Every step is reported as PASS or FAIL.

The PLC needs the program `PRG_AdsSmoke` and its struct type from `test/hardware/plc`,
which can be added to any PLC project. The script asks for the connection (address,
NetIds, pre-shared key); pressing Enter keeps the value of an environment variable such as
`BECKHOFF_ADS_HOST`. Run it from the repository root:

```powershell
julia --project=. test/hardware/smoke_secure.jl
```

Details are in `test/hardware/README.md` in the repository. The script never prints the
key, the password or the identity.
