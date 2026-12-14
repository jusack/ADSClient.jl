# Connections

```@meta
CurrentModule = ADSClient
DocTestSetup = :(using ADSClient)
```

An [`ADSConnection`](@ref) addresses one ADS device: the AMS NetId of the controller and
an AMS port (`851` for the first TwinCAT 3 PLC, see [`Ports`](@ref)). The first
connection is established in the constructor; if it fails, the constructor throws.

```jldoctest
julia> netid"5.12.82.20.1.1"
netid"5.12.82.20.1.1"

julia> AmsAddr(netid"5.12.82.20.1.1", 851)
AmsAddr("5.12.82.20.1.1", 851)
```

## Secure ADS (pre-shared key)

Controllers that only accept Secure ADS (TLS 1.2 on TCP port 8016) are reached with a
pre-shared key configured in the controller's TLS settings:

```julia
psk = PSK(ENV["PSK_IDENTITY"], ENV["PSK_PASSWORD"])   # key = SHA-256(uppercase(identity) * password)
plc = ADSConnection("5.12.82.20.1.1", 851; host = "192.168.0.10", psk)
```

[`PSK`](@ref)`(identity, key::Vector{UInt8})` takes a raw 32-byte key instead. `show`
never prints the key or the password:

```jldoctest
julia> PSK("MyIdentity", "secret")
PSK("MyIdentity", <32-byte key hidden>)
```

With `psk`, the TCP port defaults to 8016; everything else works as without TLS.
`tls_hostname` sets the host name sent to the controller (default: the computer name).

**Local AMS NetId.** With a pre-shared key the controller needs no route for this
computer, and `local_netid` can be any NetId. By default every connection gets the local
IP address plus two random bytes (never `.1.1`), kept across its reconnects, so that
connections from several processes do not collide. A NetId given explicitly must be
unique: if TwinCAT (e.g. XAE) on the same computer has the same NetId, usually the local
IP address plus `.1.1`, it can no longer connect to the controller until the controller's
TwinCAT runtime is restarted; of two connections with the same NetId, the older one
receives no more responses (TwinCAT 3.1.4026).

Tested against TwinCAT 3.1.4026, which negotiates PSK-AES256-CBC-SHA384 or
PSK-AES128-CBC-SHA256 and rejects the SHA-1 suites. Certificate-based Secure ADS is not
implemented.

## Plain AMS/TCP

Without `psk` the connection uses plain AMS/TCP on port 48898. The controller must have a
route configured for this computer: its AMS NetId (derived from the local IP address as
`a.b.c.d.1.1` unless `local_netid` is given) and its IP address. Without it, the
controller either does not respond or responds with error 0x7. Plain AMS/TCP has only
been tested against the mock server of the test suite.

## TwinCAT runtime on this computer

A TwinCAT runtime on the same computer is reached through its local AMS router. The
router does not need a route, but every client registers an AMS port first; the router
assigns the address (its own NetId and a free port), and closing the connection releases
the port. The target is the NetId of the runtime, as XAE shows it for the local system.

The TwinCAT user-mode runtime (tested with 3.1.4026 on Windows) accepts local clients only
on its Unix domain socket. Pass its path as `socket` instead of `host`; the connection
then uses [`UnixSocketTransport`](@ref):

```julia
plc = ADSConnection("10.1.2.3.1.1", 851;
                    socket = raw"C:\ProgramData\Beckhoff\TwinCAT\3.1\Ams\tcsyssrv.ams.sock")
```

A router that accepts local clients over TCP is reached with `host = "127.0.0.1"`;
[`ADSConnection`](@ref) and [`TCPTransport`](@ref) register the port by themselves for a
loopback host on port 48898 (`register_port = nothing`); pass `register_port = true` or
`false` to decide otherwise. The user-mode runtime closes such connections, and the
constructor throws `ADSError(0x748)`.

## Timeouts

`timeout` (default 5 s) applies to every request, `connect_timeout` (default 5 s) to each
connection attempt. Both accept seconds or a `Dates.FixedPeriod`. [`timeout!`](@ref)
changes the request timeout of an open connection.

## Reconnect

With `reconnect = true` (the default), a lost connection is re-established on the next
access:

- A request that was in flight when the connection dropped is never repeated; it throws
  an error for which [`isdisconnected`](@ref) is `true`. The next call reconnects.
- After a failed attempt, further attempts wait at least `reconnect_delay` (default 1 s,
  5 s with `psk`, because TwinCAT is reported to reject PSK connections that arrive in
  quick succession). Until then, calls fail immediately.
- After `reconnect_after_timeouts` consecutive timeouts (default 3) the connection is
  considered dead and the next call reconnects.
- Symbol handles of the old connection are discarded and fetched again.
- While subscriptions are open, the connection reconnects by itself.

[`isconnected`](@ref), [`reconnects`](@ref) and [`reconnect!`](@ref) help with
diagnostics. The full rules are in the docstring of [`ADSConnection`](@ref).

## Program changes

Changing the PLC program (online change, download) while connected is not supported.
When the connection notices a new program, it closes itself and the call throws an
`ADSError(0x711)`. Every later access and every open subscription ends with the same
error. It is not an [`isdisconnected`](@ref) error, so polling loops that retry on
connection errors stop: open a new connection to continue.

The connection notices a change when an access through a cached symbol handle fails, when
the symbol version read after connecting or reconnecting differs from the first one, and,
while subscriptions by symbol name are open, through a notification on the symbol version.
Accesses by IndexGroup/IndexOffset do not check for program changes.

## Closing

`close(plc)` deletes all notifications, releases the symbol handles with a short timeout
and closes the connection. It is idempotent. Afterwards every access throws
`ADSError(0x748)`.
