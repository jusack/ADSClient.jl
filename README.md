# BeckhoffADS.jl

Native Julia implementation of the ADS protocol (Automation Device Specification)
for communicating with remote TwinCAT 3 controllers. No binary dependencies;
runs wherever Julia runs.

**Documentation:** <https://jusack.github.io/BeckhoffADS.jl/dev/>

> **Status:** under development. Secure ADS with a pre-shared key, reading by symbol
> name, sum commands, reading and writing structs, enums, aliases and time types, the
> symbol and data type tables, and notifications have been tested against TwinCAT 3.1.4026; everything else has only been
> tested against a mock server and is **unverified on hardware**.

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

The connection re-establishes itself after network interruptions and controller
restarts; a cycle that coincides with the disruption throws an error and is not retried
(details in the docstring of `ADSConnection`). Changing the PLC program while connected
is not supported: when the connection notices a new program, it closes itself and throws
`ADSError(0x711)`, which the loop above rethrows; open a new connection to continue.
`close(plc)` closes the connection.

Without Secure ADS (plain AMS/TCP on port 48898, as in this example), the controller must
have a **route** configured for this computer: its AMS NetId (derived from the local IP
address as `a.b.c.d.1.1` unless specified, otherwise set via `local_netid`) and its IP
address. Without it, the controller either does not respond or responds with error 0x7.
A firewall on or in front of the controller must allow TCP port 48898.

Status: plain AMS/TCP has only been tested against the test suite's mock server and is
**unverified on hardware**; the same calls over Secure ADS (see below) have been tested
against TwinCAT 3.1.4026.

## Structs, enums and aliases

Variables whose type is a STRUCT, function block, alias, ENUM or an array of these are
described by the controller's own data type information; no layout has to be given:

```julia
st = read(plc, "MAIN.stAxis")    # (bEnable = true, rPos = 12.5f0, stLimits = (rMin = 0.0f0, rMax = 100.0f0), eMode = 2)
write(plc, "MAIN.stAxis", merge(st, (bEnable = false,)))
datatypeinfo(plc, "ST_Axis")     # the controller's description of the type
```

- A struct is a `NamedTuple` with the member names as keys; nested structs are nested
  `NamedTuple`s, arrays of structs are arrays of `NamedTuple`s. Member offsets come from
  the controller, so padding and `pack_mode` need no attention.
- An enum is read as the integer value of its base type (`Int16` for the default INT), an
  alias as its base type.
- Writing replaces the whole struct and requires exactly its members (a missing or surplus
  field is an `ArgumentError` naming it); to change one member, write `"MAIN.stAxis.bEnable"`
  directly. Padding is written as zero. UNIONs, and structs with bytes their members do not
  describe (as in some function blocks), can be read but not written as a whole.
- Bulk reads and writes and `SymbolGroup` handle structs like any other variable.
- BIT members are `Bool`; several BIT members can share a byte. A BIT member read by its
  own name (`"MAIN.stFlags.bA"`) is a `Bool` as well.
- Members that are pointers, references or interfaces, or whose type the controller does
  not describe, are an `ArgumentError` naming the member; `read(plc, name, Vector{UInt8})`
  still returns the raw bytes. A variable whose own type the controller does not describe
  (or a pointer) is read as raw bytes. Static members (VAR_STAT) and properties are not
  part of the value; a property with `{attribute 'monitoring' := 'call'}` can be read by its
  own name.
- The type information is fetched once per type and cached in the connection; the cache is
  discarded on reconnect.

Status: tested against TwinCAT 3.1.4026 over Secure ADS: reading and writing structs
with elementary, STRING, WSTRING, time and ARRAY members, nested structs, arrays of
structs, multi-dimensional arrays, enums (INT and UDINT base, negative values), aliases
(also of aliases), members of function blocks, and BIT members (within a struct and by
their own name).

## Notifications

Instead of polling, the controller can send values itself: on change or cyclically.

```julia
using BeckhoffADS, Dates

# Callback: runs in its own task for every sample
sub = subscribe(plc, "MAIN.nCount"; cycle_time = Millisecond(50)) do value, timestamp
    @info "MAIN.nCount" value timestamp
end

# Without callback: iterate over (value, timestamp)
temps = subscribe(plc, "GVL.rTemp", Float32; mode = :cyclic, cycle_time = Second(1))
for (t, ts) in temps
    t > 80 && break
end

close(temps)
close(sub)       # close(plc) closes all subscriptions of the connection

# Several variables in one request (sum command)
subs = subscribe(plc, ["GVL.nState", "GVL.nError"]; cycle_time = Millisecond(100))
```

Values are decoded like `read(plc, name)`; `subscribe(plc, group, offset, n)` delivers raw
bytes. Timestamps are the controller's sample time in UTC (`DateTime`, millisecond
resolution; `timestamp = UInt64` gives the raw FILETIME). Each subscription buffers up to
`buffer` samples; if its consumer falls behind, further samples are dropped, counted
(`BeckhoffADS.dropped_samples(sub)`) and reported in the log. After a reconnect,
subscriptions are registered again automatically; a subscription that can no longer be
registered ends with an error that is logged and thrown when iterating. A changed PLC
program closes the connection, and every subscription ends with that error, once the
connection notices it. On a download TwinCAT drops all notifications, so subscriptions
fall silent without an error, and a notification on a variable that an online change
deleted keeps delivering its last value. Pass `watch_program = true` to one subscription
to have the connection check every second the symbol version (a download ends all
subscriptions) and the symbol information of every subscription by name (a deleted,
moved or retyped variable ends its subscription). Without it, only the next access
through a cached handle notices a download. Details in the docstring of `subscribe`.

Status: on-change and cyclic delivery, registration again after a reconnect, and the
silent end of all notifications on a download have been tested against TwinCAT 3.1.4026
over Secure ADS, and `watch_program` ended the subscriptions within a second after a download.
An online change that adds a variable leaves connection, handles and subscriptions intact.
After an online change that deleted a subscribed variable, `watch_program` ended its
subscription with 0x710 without delivering a stale value. The sum commands for adding and
deleting notifications (several variables, registering again, `close(plc)`) have been
tested as well.

## Secure ADS (pre-shared key)

Controllers that only accept Secure ADS (TLS 1.2 on TCP port 8016) can be reached with a
pre-shared key (PSK) configured in the controller's TLS settings:

```julia
psk = PSK(ENV["PSK_IDENTITY"], ENV["PSK_PASSWORD"])   # key = SHA-256(uppercase(identity) * password)
plc = ADSConnection("5.12.82.20.1.1", 851; host = "192.168.0.10", psk)
```

With `psk`, the TCP port defaults to 8016; everything else (access, bulk reads,
reconnect) works as without TLS. `PSK(identity, key::Vector{UInt8})` takes a raw key.
`show` never prints the key or the password; keep them out of source code.
`tls_hostname` sets the name sent to the controller (default: the computer name). TLS is
provided by OpenSSL through OpenSSL_jll.

With a pre-shared key the controller needs no route for this computer, and the local
AMS NetId (`local_netid`) can be any NetId. By default every connection gets the local IP
address plus two random bytes (never `.1.1`), kept across its reconnects. A NetId given
explicitly must be unique: if TwinCAT (e.g. XAE) on the same computer has the same NetId,
usually the local IP address plus `.1.1`, it can no longer connect to the controller until
the controller's TwinCAT runtime is restarted; of two connections with the same NetId,
the older one receives no more responses.

Status: tested against TwinCAT 3.1.4026 (connect, device info, state, reading by
symbol name, sum commands, writing a struct by symbol name, notifications, reconnect). That
controller negotiates PSK-AES256-CBC-SHA384 or PSK-AES128-CBC-SHA256 and rejects the
SHA-1 suites. Beckhoff does not document the exchange after the TLS handshake; it follows
two open-source implementations (see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)).
TwinCAT is reported to reject PSK connections that arrive in quick succession, so with
`psk` the default `reconnect_delay` is 5 s instead of 1 s. Certificate-based Secure ADS
(self-signed or own CA) is not implemented.

## Status and open items

Implemented: protocol, TCP transport, Secure ADS with a pre-shared key, connection with
automatic reconnect, primitive types, STRING/WSTRING, time types, arrays, structs, function
blocks, enums, aliases and BIT members from the controller's data type information, access
by symbol name, sum commands, `SymbolGroup`, device notifications (`subscribe`, also for
several variables in one request), the symbol and data type tables (`symbols`,
`datatypes`).

Still open:

- Reference tests against Beckhoff's C library (client and mock server share
  the same protocol code and author).
- Acceptance testing on hardware against a TwinCAT 3 controller beyond the parts
  listed as tested above. The affected places are marked "unverified on hardware" in the
  code.
- UDP routes.
- Pointers and references as struct members; enum values by name; the 64-bit time types
  (LDATE, LDT, LTOD).

## Tests

```bash
julia --project -e "using Pkg; Pkg.test()"
```

The tests are written as `@testitem` (TestItemRunner.jl) and can also be run
individually from VS Code. They run against a mock server; a smoke test against a real
controller is in [`test/hardware`](test/hardware/README.md).

The documentation is built with Documenter.jl and DocumenterVitepress.jl:

```bash
julia --project=docs -e "using Pkg; Pkg.instantiate()"
julia --project=docs docs/make.jl
```

## License

MIT, see [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
