# ADSClient.jl

Native Julia implementation of the ADS protocol (Automation Device Specification)
for communicating with remote TwinCAT 3 controllers. No binary dependencies;
runs wherever Julia runs.

**Documentation:** <https://jusack.github.io/ADSClient.jl/dev/>

> **Status:** under development. Secure ADS with a pre-shared key, reading and writing by
> symbol name (including structs, enums, aliases and time types), sum commands, the symbol
> and data type tables, and notifications have been tested against TwinCAT 3.1.4026, and
> so has connecting to the user-mode runtime on the same Windows computer over its Unix
> domain socket. Everything else, including plain AMS/TCP, has only been tested against a
> mock server.

ADSClient.jl is not a product of Beckhoff Automation GmbH & Co. KG.
"Beckhoff", "TwinCAT" and "ADS" are trademarks or product names of their respective owners.

## Quick example

```julia
using ADSClient, Dates
using ADSClient: isdisconnected, istimeout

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

The connection re-establishes itself after network interruptions and controller
restarts. When it notices a new PLC program, it closes itself and throws
`ADSError(0x711)`; open a new connection to continue.

Plain AMS/TCP (port 48898, as in this example) needs a route on the controller for this
computer. Secure ADS (below) does not.

## Structs, enums and aliases

STRUCTs, function blocks, aliases, ENUMs and arrays of these are described by the
controller's own data type information; no layout has to be given:

```julia
st = read(plc, "MAIN.stAxis")    # (bEnable = true, rPos = 12.5f0, stLimits = (rMin = 0.0f0, rMax = 100.0f0), eMode = 2)
write(plc, "MAIN.stAxis", merge(st, (bEnable = false,)))
```

A struct is a `NamedTuple`, an enum the integer value of its base type, an alias its base
type. Writing replaces the whole struct; to change one member, write it by its own name
(`"MAIN.stAxis.bEnable"`).

## Notifications

Instead of polling, the controller can send values itself: on change or cyclically.

```julia
# Callback: runs in its own task for every sample
sub = subscribe(plc, "MAIN.nCount"; cycle_time = Millisecond(50)) do value, timestamp
    @info "MAIN.nCount" value timestamp
end

# Without callback: iterate over (value, timestamp)
temps = subscribe(plc, "GVL.rTemp", Float32; mode = :cyclic, cycle_time = Second(1))
for (t, ts) in temps
    t > 80 && break
end

# Several variables in one request
subs = subscribe(plc, ["GVL.nState", "GVL.nError"])

close(sub)       # close(plc) closes all subscriptions of the connection
```

Subscriptions are registered again after a reconnect. On a program download TwinCAT
drops all notifications without an error; `watch_program = true` makes the connection
notice this within about a second and end the subscriptions.

## Secure ADS (pre-shared key)

Controllers that only accept Secure ADS (TLS 1.2 on TCP port 8016) can be reached with a
pre-shared key configured in the controller's TLS settings:

```julia
psk = PSK(ENV["PSK_IDENTITY"], ENV["PSK_PASSWORD"])
plc = ADSConnection("5.12.82.20.1.1", 851; host = "192.168.0.10", psk)
```

Everything else works as without TLS. Each connection needs a unique local AMS NetId;
by default it gets a random one.

## TwinCAT runtime on this computer

The TwinCAT user-mode runtime accepts clients on its own computer only on the Unix domain
socket of its AMS router; the target is the NetId of the local runtime:

```julia
plc = ADSConnection("10.1.2.3.1.1", 851;
                    socket = raw"C:\ProgramData\Beckhoff\TwinCAT\3.1\Ams\tcsyssrv.ams.sock")
```

## Open items

- Hardware tests beyond the parts listed as tested above.
- Certificate-based Secure ADS.
- UDP-based device discovery and route creation.
- Pointers and references as struct members; enum values by name; the 64-bit time types
  (LDATE, LDT, LTOD).

## Tests

```bash
julia --project -e "using Pkg; Pkg.test()"
```

The tests run against a mock server; a smoke test against a real controller is in
[`test/hardware`](test/hardware/README.md).

## Agent Use

Large parts of the code, tests and documentation were written with an AI coding agent
(Claude Code, Opus 5.5) under the maintainer's direction. The behavior is checked by the test
suite and by the hardware tests listed above, not by line-by-line review alone. Like any
software in this state, review it before using it to control machines.

## License

Protocol details follow the MIT-licensed projects
[Beckhoff/ADS](https://github.com/Beckhoff/ADS),
[ads-client](https://github.com/jisotalo/ads-client),
[beckhoff-secure-ads](https://github.com/kevinherron/beckhoff-secure-ads) and
[libads-client](https://github.com/jensmaen/libads-client); what was taken from each is
listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

MIT, see [LICENSE](LICENSE).
