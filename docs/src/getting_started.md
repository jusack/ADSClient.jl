# Getting started

## Installation

The package is not registered. Install it from its repository:

```julia
using Pkg
Pkg.add(url = "https://github.com/jusack/BeckhoffADS.jl")
```

It requires Julia 1.10 or later. TLS for Secure ADS is provided by OpenSSL through
OpenSSL_jll, which Pkg installs automatically.

## What you need to know about the controller

- **AMS NetId** of the controller, e.g. `5.12.82.20.1.1` (shown in TwinCAT XAE).
- **AMS port** of the PLC runtime: `851` for the first PLC of TwinCAT 3.
- **Host**: the IP address or host name of the controller.
- For **Secure ADS**: the PSK identity and password (or the 32-byte key) configured in
  the controller's TLS settings.
- For **plain AMS/TCP** (port 48898): a route on the controller for this computer.

## Connecting with Secure ADS

```julia
using BeckhoffADS

psk = PSK(ENV["PSK_IDENTITY"], ENV["PSK_PASSWORD"])
plc = ADSConnection("5.12.82.20.1.1", 851; host = "192.168.0.10", psk,
                    local_netid = "192.168.0.20.1.2")
```

With a pre-shared key the controller needs no route, and `local_netid` can be any AMS
NetId. It must differ from the NetId of a TwinCAT installation (e.g. XAE) on the same
computer; see [Connections](connections.md) for why.

## Connecting with plain AMS/TCP

```julia
plc = ADSConnection("5.12.82.20.1.1", 851; host = "192.168.0.10")
```

The controller must have a route for this computer (its AMS NetId and IP address), and a
firewall in front of the controller must allow TCP port 48898.

## Reading and writing

```julia
n = read(plc, "MAIN.nCount")             # type taken from the PLC's symbol information
t = read(plc, "GVL.rTemp", Float32)      # type-stable
write(plc, "MAIN.rSetpoint", 12.5)

st = read(plc, "MAIN.stAxis")            # a STRUCT reads as a NamedTuple
```

## Cyclic polling

```julia
using BeckhoffADS: isdisconnected, istimeout

grp = SymbolGroup(plc, (count = "MAIN.nCount", temp = "GVL.rTemp"))
while true
    try
        v = read(grp)                    # one round trip for all variables
        @info "Values" v.count v.temp
    catch e
        if isdisconnected(e)             # the next cycle reconnects
            @warn "no connection to the controller" exception = e
        elseif istimeout(e)
            @warn "timeout"
        else
            rethrow()
        end
    end
    sleep(0.5)
end
```

The connection re-establishes itself after network interruptions and controller restarts.
A changed PLC program closes the connection with `ADSError(0x711)`, which the loop above
rethrows (see [Program changes](@ref)).

## Notifications

```julia
using Dates

sub = subscribe(plc, "MAIN.nCount"; cycle_time = Millisecond(50)) do value, timestamp
    @info "MAIN.nCount" value timestamp
end
close(sub)
```

## Closing

```julia
close(plc)
```

`close` deletes all notifications and releases the symbol handles on the controller.
`ADSConnection(f, args...; kwargs...)` closes the connection when `f` returns:

```julia
ADSConnection("5.12.82.20.1.1", 851; host = "192.168.0.10", psk) do plc
    read(plc, "MAIN.nCount")
end
```
