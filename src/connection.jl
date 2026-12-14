# ADSConnection: connection to an ADS device (NetId + AMS port) over a transport.

"""
    ADSConnection(netid, port = Ports.PLC_TC3; host, socket, tcp_port, timeout = Second(5),
                  string_encoding = :windows1252, local_netid = nothing,
                  local_port = rand(30000:32767), connect_timeout = Second(5), debug = false,
                  reconnect = true, reconnect_delay, reconnect_after_timeouts = 3,
                  psk = nothing, tls_hostname = nothing, register_port = nothing)
    ADSConnection(transport::AbstractTransport, target::AmsAddr; timeout = Second(5),
                  string_encoding = :windows1252, transport_factory = nothing,
                  reconnect = transport_factory !== nothing, reconnect_delay = Second(1),
                  reconnect_after_timeouts = 3)
    ADSConnection(f, args...; kwargs...)

Connection to the ADS device `netid` (`AmsNetId` or string) with AMS port `port`.
`host` is the target machine (name or IP), `tcp_port` its TCP port
(default `ADS_TCP_PORT` = 48898, with `psk` `SECURE_ADS_TCP_PORT` = 8016).
`timeout` applies to every request (seconds as `Real` or `Dates.FixedPeriod`), see
[`timeout!`](@ref). `string_encoding` (`:windows1252` or `:utf8`) is the
string encoding of STRING variables and symbol names; it must match the setting of the
PLC. `local_netid`, `local_port`, `connect_timeout`, `debug` and `register_port` are passed to
[`TCPTransport`](@ref); with `host = "127.0.0.1"` the connection registers an AMS port at the
local AMS router, as clients on the computer of a TwinCAT runtime must. The first connection
is established in the constructor; if that fails, the constructor throws (see
[`isdisconnected`](@ref)).

# TwinCAT runtime on this computer

Instead of `host`, `socket` is the path of the Unix domain socket of the local AMS router;
the connection then uses [`UnixSocketTransport`](@ref) (with `local_netid`,
`connect_timeout` and `debug`), registers an AMS port and keeps the NetId of the router
across reconnects. The TwinCAT user-mode runtime accepts local clients only this way; on
Windows its socket is `C:\\ProgramData\\Beckhoff\\TwinCAT\\3.1\\Ams\\tcsyssrv.ams.sock`.
`netid` is the NetId of the local runtime. `tcp_port`, `psk`, `tls_hostname` and
`register_port` are not allowed with `socket`.

# Secure ADS

With `psk = PSK(identity, password)` (see [`PSK`](@ref)) the connection uses Secure ADS
with a pre-shared key over [`TLSTransport`](@ref) instead of plain AMS/TCP; `tls_hostname`
is passed to it and is only allowed together with `psk`.
Reconnecting works the same way. TwinCAT is reported to reject PSK connections that
arrive in quick succession, so `reconnect_delay` defaults to 5 s with `psk`
(`SECURE_ADS_RECONNECT_DELAY`) instead of 1 s. With `psk`, `local_netid` can be any
NetId; by default every connection gets the local IPv4 address plus two random bytes,
kept across its reconnects, so that connections from several processes and TwinCAT on
this computer do not collide (see [`TLSTransport`](@ref)).
Tested against TwinCAT 3.1.4026 for connecting, reading, writing and reconnecting.

The connection caches symbol information and handles for access by name
(see [`symbolinfo`](@ref), [`ADSSymbol`](@ref)); `close` releases the handles.

# Program changes

A new PLC program (download) while connected is not supported. On TwinCAT 3.1.4026 a
download increments the symbol version, invalidates all handles (0x711) and drops all
notifications; an online change that adds a variable keeps the symbol version, the
handles and the notifications, and the connection continues unaffected.
When the connection notices that the program has changed, it closes itself (without
releasing the handles, which belong to the old program) and the call throws an
`ADSError(0x711)`. Every later access and every open subscription ends with the same
error, which is not an `isdisconnected` error: open a new connection to continue. The
connection notices a change when

- an access through a cached handle fails with 0x711, 0x710 or 0x70C;
- the symbol version (`ADSIGRP_SYM_VERSION`), read on the first access by name or the
  first subscription by name after connecting and after every reconnect, differs from
  the version read first;
- while a subscription with `watch_program = true` is open (see [`subscribe`](@ref)),
  the symbol version, read every second, differs from the version read first or cannot
  be read (TwinCAT answers 0x710 while a download is in progress).

Without such a subscription nothing else notices a download: open subscriptions receive
no further samples and report no error until the connection notices the change in one of
the ways above. Accesses by IndexGroup/IndexOffset do not check for program changes.
A restart of the TwinCAT runtime (activating the configuration) also incremented the
symbol version on TwinCAT 3.1.4026 and is treated like a download.

An online change that deletes a variable keeps the connection open: an access through
the cached handle of that variable fails with 0x703 on TwinCAT 3.1.4026, which this
package reports as `ADSError(0x710)` and which drops the cached entry; the other variables
stay usable. For subscriptions on such a variable see [`subscribe`](@ref), "Lifetime".

# Reconnect (`reconnect = true`)

All accesses (`state`, `deviceinfo`, `setstate!`, raw access, access by name,
bulk access, [`SymbolGroup`](@ref)) go through the same path and behave as follows:

- If the TCP connection is already known to be disconnected before sending, it first
  reconnects and then sends the request normally. If the reconnect fails, the call
  throws an error with `isdisconnected(e) == true`.
- A connection that the peer closes is noticed right away, also while no request is
  running (see [`TCPTransport`](@ref)). A connection that breaks without the peer
  closing it (cable pulled) is noticed by the next request, which then fails like a
  request in flight (timeout, see `reconnect_after_timeouts`).
- A request that was **in flight** when the connection dropped is **never** repeated
  (a write could otherwise be executed twice). It throws the connection error
  (`isdisconnected`); only the next call reconnects. This applies uniformly to pure
  reads and `SymbolGroup` as well: one cycle fails, the next one works again.
- `reconnect_delay` (seconds or `Dates.FixedPeriod`, ≥ 0; default 1 s, with `psk` 5 s)
  is the minimum interval after a failed connection attempt. Before it has elapsed, a call throws an `isdisconnected`
  error immediately and without network access. This way a call takes at most about
  `connect_timeout` in the failure case (or `timeout` for the request itself).
- After `reconnect_after_timeouts` consecutive timeouts (0x745) without a single
  response in between, the connection is considered dead (half-open): the transport is
  closed and the next call reconnects. `0` or `nothing` disables this.
- After every reconnect, all cached handles and symbol information are discarded without
  releasing them (they belong to the old connection); `ADSSymbol` and `SymbolGroup`
  fetch them again transparently on the next access. A handle of the old connection is
  never used on the new one. The local NetId and AMS port stay the same (a NetId derived
  from the local IP is fixed on the first connect).
- At most one connection attempt runs at a time; other tasks wait for it.
  `close` aborts a running attempt; afterwards it never reconnects.

Diagnostics: [`isconnected`](@ref), [`reconnects`](@ref); [`reconnect!`](@ref) forces a
reconnect. With `reconnect = false` a disconnected connection stays disconnected (every
access then throws `ADSError(0x748)`); `reconnect!` is still possible.

The second form uses an existing transport; the connection takes ownership of it and
closes it with `close`. Reconnecting is only possible here with `transport_factory`,
a function without arguments that returns a new, connected transport. If it cannot
connect, it throws an `ADSError`, `Base.IOError` or `Sockets.DNSError`, which the call
reports as an `isdisconnected` error; any other exception is passed on unchanged. It is
responsible for using the same local address, and a running call to it cannot be aborted
by `close`.
The `do` block form is guaranteed to close the connection.

```julia
ADSConnection("5.12.82.20.1.1", Ports.PLC_TC3; host = "192.168.0.10") do plc
    state(plc)
end
```
"""
mutable struct ADSConnection
    transport::AbstractTransport   # current transport (possibly already closed)
    const target::AmsAddr
    const lock::ReentrantLock      # protects the mutable fields
    const cond::Threads.Condition  # bound to `lock`; signals the end of a connection attempt
    timeout::Float64               # seconds
    closed::Bool
    const string_encoding::Symbol
    # Symbol cache: normalized name -> info, type description, possibly handle. Every entry
    # with a handle belongs to the current connection (`conngen`).
    const symcache::Dict{String,_SymEntry}
    # Data type information: normalized type name -> entry; emptied whenever `symgen`
    # is incremented.
    const dtcache::Dict{String,DataTypeInfo}
    # Incremented on every reconnect and on close.
    symgen::Int
    # PLC symbol version (ADSIGRP_SYM_VERSION) read first by this connection (-1: not yet),
    # and the connection number on which it was last confirmed (0: none).
    symversion::Int
    symvergen::Int
    # The error that closed the connection when the PLC program changed, or `nothing`.
    closereason::Union{Nothing,ADSError}
    # Reconnect
    const factory::Union{Nothing,Function}   # (cancel::Union{Nothing,_ConnectCancel}) -> Transport
    const auto_reconnect::Bool
    const reconnect_delay::Float64           # seconds, ≥ 0
    const reconnect_after_timeouts::Int      # 0 = off
    conngen::Int                   # number of the current transport (increases on every reconnect)
    connecting::Bool               # a connection attempt is running
    cancel::Union{Nothing,_ConnectCancel}    # cancellation of the running attempt
    last_failure::Float64          # time() of the last failed attempt
    last_error::Any                # its error (or nothing)
    timeouts::Int                  # consecutive 0x745 on the current transport
    reconnects::Int                # successful reconnects
    const notifications::Any       # `_Notifications`: subscriptions (notifications.jl)

    # Only inner constructor (suppresses the default constructors, which would otherwise be
    # ambiguous with the do-block method). `_factory` is internal (form with `host`).
    function ADSConnection(transport::AbstractTransport, target::AmsAddr;
                           timeout::Union{Real,Dates.FixedPeriod} = Second(5),
                           string_encoding::Symbol = :windows1252,
                           transport_factory::Union{Nothing,Function} = nothing,
                           reconnect::Bool = transport_factory !== nothing,
                           reconnect_delay::Union{Real,Dates.FixedPeriod} = Second(1),
                           reconnect_after_timeouts::Union{Nothing,Integer} = 3,
                           _factory::Union{Nothing,Function} = nothing)
        factory = _factory !== nothing ? _factory :
                  transport_factory === nothing ? nothing : (_ -> transport_factory())
        reconnect && factory === nothing && throw(ArgumentError(
            "reconnect = true requires `transport_factory` (or the form with `host`)"))
        lk = ReentrantLock()
        plc = new(transport, target, lk, Threads.Condition(lk), _seconds(timeout), false,
                  _check_encoding(string_encoding), Dict{String,_SymEntry}(),
                  Dict{String,DataTypeInfo}(), 0, -1, 0, nothing,
                  factory, reconnect, _seconds0(reconnect_delay),
                  _check_after_timeouts(reconnect_after_timeouts),
                  1, false, nothing, -Inf, nothing, 0, 0, _Notifications())
        _install_sink!(plc, transport, 1)
        return plc
    end
end

# Duration in seconds, 0 allowed.
_seconds0(x::Real) = x == 0 ? 0.0 : _seconds(x)
_seconds0(p::Dates.FixedPeriod) = Dates.value(convert(Nanosecond, p)) == 0 ? 0.0 : _seconds(p)

function _check_after_timeouts(n)
    n === nothing && return 0
    n >= 0 || throw(ArgumentError("reconnect_after_timeouts must be ≥ 0: $n"))
    return Int(n)
end

function ADSConnection(netid::Union{AmsNetId,AbstractString}, port::Integer = Ports.PLC_TC3;
                       host::Union{Nothing,AbstractString,IPAddr} = nothing,
                       socket::Union{Nothing,AbstractString} = nothing,
                       tcp_port::Union{Nothing,Integer} = nothing,
                       timeout::Union{Real,Dates.FixedPeriod} = Second(5),
                       string_encoding::Symbol = :windows1252,
                       local_netid::Union{Nothing,AmsNetId,AbstractString} = nothing,
                       local_port::Integer = rand(30000:32767),
                       connect_timeout::Union{Real,Dates.FixedPeriod} = Second(5),
                       debug::Bool = false,
                       reconnect::Bool = true,
                       reconnect_delay::Union{Nothing,Real,Dates.FixedPeriod} = nothing,
                       reconnect_after_timeouts::Union{Nothing,Integer} = 3,
                       psk::Union{Nothing,PSK} = nothing,
                       tls_hostname::Union{Nothing,AbstractString} = nothing,
                       register_port::Union{Nothing,Bool} = nothing)
    target = AmsAddr(netid isa AmsNetId ? netid : AmsNetId(netid), port)
    (host === nothing) == (socket === nothing) &&
        throw(ArgumentError("pass exactly one of `host` and `socket`"))
    if socket !== nothing
        for (name, v) in ((:tcp_port, tcp_port), (:psk, psk), (:tls_hostname, tls_hostname),
                          (:register_port, register_port))
            v === nothing || throw(ArgumentError("`$name` is not allowed with `socket`"))
        end
    end
    psk === nothing && tls_hostname !== nothing &&
        throw(ArgumentError("tls_hostname requires `psk` (Secure ADS)"))
    psk !== nothing && register_port === true &&
        throw(ArgumentError("register_port is only for AMS/TCP without `psk`"))
    port_tcp = tcp_port !== nothing ? tcp_port : psk === nothing ? ADS_TCP_PORT : SECURE_ADS_TCP_PORT
    secs = _seconds(timeout)        # check before connecting
    _check_encoding(string_encoding)
    delay = _seconds0(reconnect_delay !== nothing ? reconnect_delay :
                      psk === nothing ? Second(1) : SECURE_ADS_RECONNECT_DELAY)
    after = _check_after_timeouts(reconnect_after_timeouts)
    # Local address stays the same across all reconnects: a derived NetId is fixed on the
    # first connect. Accessing `nid` is safe because at most one connection attempt runs
    # at a time.
    nid = Ref{Union{Nothing,AmsNetId,AbstractString}}(local_netid)
    factory = function (cancel)
        t = if socket !== nothing
            UnixSocketTransport(socket; local_netid = nid[], connect_timeout, debug,
                                _cancel = cancel)
        elseif psk === nothing
            TCPTransport(host, port_tcp; local_netid = nid[], local_port, connect_timeout,
                         debug, register_port, _cancel = cancel)
        else
            TLSTransport(host, port_tcp; psk, local_netid = nid[], local_port, connect_timeout,
                         debug, tls_hostname, _cancel = cancel)
        end
        nid[] = local_address(t).netid
        return t
    end
    t = factory(nothing)
    return ADSConnection(t, target; timeout = secs, string_encoding, reconnect,
                         reconnect_delay = delay, reconnect_after_timeouts = after,
                         _factory = factory)
end

function ADSConnection(f::Function, args...; kwargs...)
    plc = ADSConnection(args...; kwargs...)
    try
        return f(plc)
    finally
        close(plc)
    end
end

"""
    close(plc::ADSConnection)

Closes the connection and its transport. Idempotent and callable from any task.
Beforehand, all subscriptions are closed (see [`subscribe`](@ref)), their notifications
deleted and all cached symbol handles released with a short timeout (no network
access if already disconnected). If the device rejects the release or does not answer,
`close` logs a warning and closes the connection anyway. A running connection attempt is
aborted; `close` returns only once it has finished. Afterwards it never reconnects, and
all accesses throw `ADSError(0x748)` (`ADSError(0x711)` if a program change closed the
connection, see [`ADSConnection`](@ref)).
"""
function Base.close(plc::ADSConnection)
    handles, wasclosed, secs, t, gen, cancel = lock(plc.lock) do
        h = UInt32[e.handle for e in values(plc.symcache) if e.hashandle && e.conngen == plc.conngen]
        empty!(plc.symcache)
        empty!(plc.dtcache)
        plc.symgen += 1
        w = plc.closed
        plc.closed = true
        h, w, plc.timeout, plc.transport, plc.conngen, plc.cancel
    end
    cancel === nothing || _cancel!(cancel)
    try
        wasclosed || _close_subscriptions!(plc, t, gen, min(secs, CLOSE_RELEASE_TIMEOUT))
        if !wasclosed && !isempty(handles) && isopen(t)
            try
                _release_handles(plc, handles; timeout = min(secs, CLOSE_RELEASE_TIMEOUT),
                                 check_closed = false, conngen = gen)
            catch e
                e isa ADSError || rethrow()
                # Not thrown: `close` often runs in a `finally` or at the end of a `do`
                # block, where it would replace the error that is already on its way.
                @warn "ADSClient: releasing $(length(handles)) symbol handles on close failed" exception = e
            end
        end
    finally
        close(t)
        # A running connection attempt discards its transport itself (see _connect!).
        lock(plc.lock) do
            while plc.connecting
                wait(plc.cond)
            end
        end
    end
    return nothing
end

"""
    isopen(plc::ADSConnection) -> Bool

`true` as long as the connection has not been closed with `close` and is usable:
with `reconnect = true` also while the TCP connection is currently disconnected (the
next access reconnects), otherwise only while the transport is open. Whether the TCP
connection is currently up is reported by [`isconnected`](@ref).
"""
function Base.isopen(plc::ADSConnection)
    closed, auto, t = @lock plc.lock (plc.closed, plc.auto_reconnect, plc.transport)
    return !closed && (auto || isopen(t))
end

"""
    isconnected(plc::ADSConnection) -> Bool

`true` if the connection is not closed and its transport is currently open.
"""
function isconnected(plc::ADSConnection)
    closed, t = @lock plc.lock (plc.closed, plc.transport)
    return !closed && isopen(t)
end

"""
    reconnects(plc::ADSConnection) -> Int

Number of successful reconnects of the TCP connection since opening (diagnostics).
"""
reconnects(plc::ADSConnection) = @lock plc.lock plc.reconnects

"""
    reconnect!(plc::ADSConnection) -> plc

Reconnects the TCP connection immediately, even with `reconnect = false` and regardless
of `reconnect_delay`: the previous transport is closed (requests running there end with
`ADSError(0x748)`), handles are discarded without releasing them. If another attempt is
currently running, its result is awaited and adopted on success. If the reconnect fails,
`reconnect!` throws an error with `isdisconnected(e) == true`. Without a way to
reconnect (transport without `transport_factory`): `ArgumentError`.
"""
function reconnect!(plc::ADSConnection)
    _acquire!(plc, "reconnect! $(plc.target)"; force = true)
    return plc
end

"""
    timeout(plc) -> Dates.Millisecond

Timeout for every single request of this connection.
"""
timeout(plc::ADSConnection) = Millisecond(round(Int, (@lock plc.lock plc.timeout) * 1000))

"""
    timeout!(plc, t) -> plc

Sets the per-request timeout: `t` in seconds (`Real`) or as a `Dates.FixedPeriod`
(e.g. `Second(2)`, `Millisecond(500)`); must be > 0.
"""
function timeout!(plc::ADSConnection, t::Union{Real,Dates.FixedPeriod})
    s = _seconds(t)
    @lock plc.lock plc.timeout = s
    return plc
end

function Base.show(io::IO, plc::ADSConnection)
    closed, auto, t = @lock plc.lock (plc.closed, plc.auto_reconnect, plc.transport)
    st = closed ? "closed" : isopen(t) ? "open" : auto ? "open, disconnected" : "closed"
    print(io, "ADSConnection(", plc.target, ", ", st, ')')
end

# ---------------------------------------------------------------------------
# Central request path and reconnect
# ---------------------------------------------------------------------------

_closed_conn_error(context) = ADSError(_CONN_LOST, _ctx(context, "connection closed"))

# Code of the error that reports a program change (ADSERR_DEVICE_SYMBOLVERSIONINVALID).
const _PROGRAM_CHANGED = UInt32(0x0711)

# Error for an access to a closed connection (call under plc.lock): the program change
# error if a program change closed it, otherwise `_closed_conn_error`.
function _closed_error(plc::ADSConnection, context)
    r = plc.closereason
    r === nothing && return _closed_conn_error(context)
    return ADSError(r.code, _ctx(context, r.context))
end

# The PLC program has changed: symbol handles, symbol information and memory locations of
# this connection may no longer be valid. Closes the connection (without releasing the
# handles, which belong to the old program) and returns the error, which also ends all
# subscriptions and every later access. The error is not an `isdisconnected` error.
function _program_changed!(plc::ADSConnection, context::AbstractString, detail::AbstractString)
    msg = "the PLC program has changed ($detail); the connection was closed, open a new one"
    err = ADSError(_PROGRAM_CHANGED, _ctx(context, msg))
    isfirst = lock(plc.lock) do
        plc.closed && return false
        plc.closereason = err
        empty!(plc.symcache)
        return true
    end
    if isfirst
        @error "ADSClient: the PLC program of $(plc.target) has changed ($detail); connection closed"
        close(plc)
        return err
    end
    return lock(() -> _closed_error(plc, context), plc.lock)
end

# Reads the PLC's symbol version on connection `gen` (once per connection, or every time
# with `always = true`) and compares it with the version seen first; a different version
# means that the PLC program has changed (also while the connection was lost) and closes
# the connection.
function _check_symversion!(plc::ADSConnection, gen::Int, context::AbstractString;
                            always::Bool = false)
    !always && (@lock plc.lock plc.symvergen) == gen && return nothing
    v = Int(first(_read_raw(plc, ADSIGRP_SYM_VERSION, 0, 1, context; conngen = gen)))
    old = lock(plc.lock) do
        o = plc.symversion
        if o < 0 || o == v
            plc.symversion = v
            gen == plc.conngen && (plc.symvergen = gen)
        end
        o
    end
    old >= 0 && old != v && throw(_program_changed!(plc, context, "symbol version $old -> $v"))
    return nothing
end

# Error of a failed connection attempt as an `isdisconnected` error.
function _as_disconnected(err, context)
    if err isa ADSError && isdisconnected(err)
        return ADSError(err.code, _ctx(context, err.context))
    end
    return ADSError(_NOT_CONNECTED, _ctx(context, "connection attempt failed: " *
                                                  sprint(showerror, err)))
end

# Error when the last connection attempt was less than `reconnect_delay` ago
# (call under plc.lock). Same code as the last attempt (e.g. 0x274D).
function _blocked_error(plc::ADSConnection, context, since::Float64)
    e = plc.last_error
    code = e isa ADSError && isdisconnected(e) ? e.code : _CONN_LOST
    why = e isa ADSError ? string(" (", e.context, ")") : ""
    rest = round(plc.reconnect_delay - since; digits = 2)
    return ADSError(code, _ctx(context, string("not connected; last connection attempt failed ",
                                               round(since; digits = 2), " s ago", why,
                                               "; next attempt in ", rest, " s at the earliest")))
end

# Returns `(transport, timeout, conngen)` for a request and reconnects if needed.
# - `conngen !== nothing`: request bound to the connection with this number (it uses
#   handles); if a reconnect has happened in the meantime, an `isdisconnected` error
#   follows immediately, and no reconnect is made.
# - `check_closed = false` only for `close` (releasing the handles).
# - `force = true`: force a reconnect (`reconnect!`).
# Network access and connecting never run under plc.lock; lock order is always
# plc.lock -> transport lock (via `isopen(t)`), never the reverse.
function _acquire!(plc::ADSConnection, context::AbstractString;
                   check_closed::Bool = true, conngen::Union{Nothing,Int} = nothing,
                   force::Bool = false)
    local old::AbstractTransport, cancel::_ConnectCancel
    lock(plc.lock)
    try
        waited = false
        while true
            (check_closed || force) && plc.closed && throw(_closed_error(plc, context))
            t = plc.transport
            if conngen !== nothing
                conngen == plc.conngen || throw(ADSError(_CONN_LOST, _ctx(context,
                    "connection was re-established in the meantime (handle of the old connection)")))
                return t, plc.timeout, plc.conngen
            end
            if !force && (plc.closed || !plc.auto_reconnect || isopen(t))
                return t, plc.timeout, plc.conngen
            end
            plc.factory === nothing && throw(ArgumentError(
                "this connection cannot reconnect (transport without `transport_factory`)"))
            if plc.connecting
                wait(plc.cond)
                waited = true
                continue
            end
            force && waited && isopen(t) && return t, plc.timeout, plc.conngen
            if !force
                since = time() - plc.last_failure
                since < plc.reconnect_delay && throw(_blocked_error(plc, context, since))
            end
            plc.connecting = true
            cancel = _ConnectCancel()
            plc.cancel = cancel
            old = t
            break
        end
    finally
        unlock(plc.lock)
    end
    newt = _connect!(plc, old, cancel, context)
    return @lock plc.lock (newt, plc.timeout, plc.conngen)
end

# Performs a connection attempt (plc.connecting is set). On success the new transport is
# installed, the symbol cache is discarded without releasing, the data type cache is
# emptied and `symgen` is incremented.
# If the connection has been closed in the meantime, the new transport is closed again
# immediately, before `connecting` is reset (which `close` waits for).
function _connect!(plc::ADSConnection, old::AbstractTransport, cancel::_ConnectCancel,
                   context::AbstractString)
    newt = nothing
    err = nothing
    try
        close(old)
        try
            newt = plc.factory(cancel)::AbstractTransport
        catch e
            # Only these mean "could not connect"; anything else is a defect in the factory
            # and must not look like a connection that a later call could re-establish.
            e isa Union{ADSError,Base.IOError,Sockets.DNSError} || rethrow()
            err = e
        end
        if newt !== nothing
            installed = lock(plc.lock) do
                plc.closed && return false
                plc.transport = newt
                plc.conngen += 1
                plc.reconnects += 1
                plc.timeouts = 0
                plc.last_failure = -Inf
                plc.last_error = nothing
                empty!(plc.symcache)
                empty!(plc.dtcache)
                plc.symgen += 1
                _install_sink!(plc, newt, plc.conngen)
                true
            end
            if !installed
                close(newt)
                newt = nothing
                err = _closed_conn_error(context)
            end
        else
            closed = lock(plc.lock) do
                plc.closed || (plc.last_failure = time(); plc.last_error = err)
                plc.closed
            end
            closed && (err = _closed_conn_error(context))
        end
    finally
        lock(plc.lock) do
            plc.connecting = false
            plc.cancel = nothing
            notify(plc.cond)
        end
    end
    newt === nothing && throw(_as_disconnected(err, context))
    notify(_hub(plc).event)     # the subscriptions are registered again on `newt`
    return newt
end

# Closes a transport with a reason (for the error messages of waiting requests).
_abort!(t::AbstractTransport, ::AbstractString) = close(t)
function _abort!(t::_StreamTransport, reason::AbstractString)
    _shutdown!(t, reason)
    close(t)
end

# Response received (including an error response): reset the timeout counter.
function _note_response!(plc::ADSConnection, t::AbstractTransport)
    lock(plc.lock) do
        plc.transport === t && (plc.timeouts = 0)
    end
    return nothing
end

# Timeout (0x745): close the transport after `reconnect_after_timeouts` in a row.
function _note_timeout!(plc::ADSConnection, t::AbstractTransport)
    n = plc.reconnect_after_timeouts
    (n > 0 && plc.auto_reconnect) || return nothing
    doclose = lock(plc.lock) do
        plc.transport === t || return false
        plc.timeouts += 1
        plc.timeouts >= n || return false
        plc.timeouts = 0
        true
    end
    doclose && _abort!(t, "$n consecutive timeouts without a response (connection half-open?)")
    return nothing
end

# One request over the transport, with the connection's timeout and context for errors.
# `timeout = nothing`: timeout of the connection. `conngen`, `check_closed`: see `_acquire!`.
# Never repeated: a request aborted in flight throws the connection error.
function _request(plc::ADSConnection, cmd::UInt16, payload::AbstractVector{UInt8},
                  context::AbstractString; timeout::Union{Nothing,Float64} = nothing,
                  check_closed::Bool = true, conngen::Union{Nothing,Int} = nothing)
    t, secs, _ = _acquire!(plc, context; check_closed, conngen)
    timeout === nothing || (secs = timeout)
    try
        r = request(t, plc.target, cmd, payload; timeout = secs, context)
        _note_response!(plc, t)
        return r
    catch e
        if e isa ADSError
            if e.code == 0x0745
                _note_timeout!(plc, t)
            elseif !isdisconnected(e)
                _note_response!(plc, t)
            end
        end
        rethrow()
    end
end

# Ensures that a transport is up (reconnects if needed); returns the number of the
# current connection. Call before every read of the symbol cache, so that a pending
# reconnect clears the cache before it is read.
_ensure_connected(plc::ADSConnection, context::AbstractString) = _acquire!(plc, context)[3]

"""
    state(plc) -> (ads::AdsState, device::UInt16)

Reads the ADS state and device state, e.g. `(ads = ADSSTATE_RUN, device = 0x0000)`.
"""
function state(plc::ADSConnection)
    ctx = "state $(plc.target)"
    resp = _request(plc, CMD_READ_STATE, encode_read_state_request(), ctx)
    result, ads, dev = decode_read_state_response(resp)
    check(result, ctx)
    return (; ads, device = dev)
end

"""
    deviceinfo(plc) -> DeviceInfo

Reads the device name and version (ReadDeviceInfo).
"""
function deviceinfo(plc::ADSConnection)
    ctx = "deviceinfo $(plc.target)"
    resp = _request(plc, CMD_READ_DEVICE_INFO, encode_read_device_info_request(), ctx)
    result, info = decode_read_device_info_response(resp)
    check(result, ctx)
    return info::DeviceInfo
end

"""
    setstate!(plc, ads::Union{AdsState,Integer}; device = 0, data = UInt8[]) -> plc

Sets the ADS and device state (WriteControl), e.g. `setstate!(plc, ADSSTATE_STOP)`.
"""
function setstate!(plc::ADSConnection, ads::Union{AdsState,Integer}; device::Integer = 0,
                   data::AbstractVector{UInt8} = UInt8[])
    ctx = "setstate! $(plc.target) $(ads isa AdsState ? ads : Int(ads))"
    resp = _request(plc, CMD_WRITE_CONTROL, encode_write_control_request(ads, device, data), ctx)
    check(decode_write_control_response(resp), ctx)
    return plc
end
