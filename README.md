# BeckhoffADS.jl

Native Julia implementation of the ADS protocol (Automation Device Specification)
for communicating with remote TwinCAT 3 controllers. No binary dependencies;
runs wherever Julia runs.

> **Status:** under development. So far only tested against a mock server,
> **unverified on hardware**.

BeckhoffADS.jl is not a product of Beckhoff Automation GmbH & Co. KG.
"Beckhoff", "TwinCAT" and "ADS" are trademarks or product names of their respective owners.

## Quick example

```julia
using BeckhoffADS, Dates
using BeckhoffADS: isdisconnected, istimeout

# AMS NetId and AMS port of the controller, IP address in `host`
plc = ADSConnection("5.12.82.20.1.1", 851; host = "192.168.0.10",
                    timeout = Second(2), connect_timeout = Second(2))

n = read(plc, "MAIN.nCount")             # type taken from the PLC's symbol information
t = read(plc, "GVL.rTemp", Float32)      # type-stable
write(plc, "MAIN.rSetpoint", 12.5)

# Cyclic polling: all variables in a single round trip per cycle
grp = SymbolGroup(plc, (count = "MAIN.nCount", temp = "GVL.rTemp", name = "GVL.sName"))
while true
    try
        v = read(grp)
        @info "Values" v.count v.temp v.name
    catch e
        if isdisconnected(e)    # disconnected: the next cycle reconnects
            @warn "no connection to the controller" exception = e
        elseif istimeout(e)     # no response within `timeout`
            @warn "timeout"
        else
            rethrow()           # e.g. ADSBulkError: individual variables failed
        end
    end
    sleep(0.5)
end
```

The connection re-establishes itself after network interruptions, controller restarts
and program changes; a cycle that coincides with the disruption throws an error and is
not retried (details in the docstring of `ADSConnection`).
`close(plc)` closes the connection.

The controller must have a **route** configured for this computer: its AMS NetId
(derived from the local IP address as `a.b.c.d.1.1` unless specified, otherwise set
via `local_netid`) and its IP address. Without it, the controller either does not
respond or responds with error 0x7. A firewall on or in front of the controller must
allow TCP port 48898.

Status: the example runs against the test suite's mock server; against a real controller
it is **unverified on hardware**.

## Status and open items

Implemented: protocol, TCP transport, connection with automatic reconnect,
primitive types, STRING/WSTRING, time types, arrays, access by symbol name,
sum commands, `SymbolGroup`.

Still open:

- Reference tests against Beckhoff's C library (client and mock server share
  the same protocol code and author).
- Acceptance testing on hardware against a TwinCAT 3 controller. The affected places
  are marked "unverified on hardware" in the code.
- Symbol and data type upload, structs, UDP routes, notifications.

## Tests

```bash
julia --project -e "using Pkg; Pkg.test()"
```

The tests are written as `@testitem` (TestItemRunner.jl) and can also be run
individually from VS Code.

## License

MIT, see [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
