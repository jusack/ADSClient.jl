# Device notifications: `subscribe`, `Subscription` and the per-connection state that routes
# notification samples to subscriptions, registers them again after a reconnect and, on
# request, closes the connection when the PLC's symbol version changes.
#
# Sources (descriptions in our own words, no code copied):
# - Request, response and sample layouts, transmission modes: AdsDef.h of Beckhoff/ADS
#   (MIT, commit 24e598a), see protocol.jl and constants.jl. Handing samples from the
#   receiving task to a separate delivery stage through a handle table follows its
#   NotificationDispatcher.
# - Addressing a symbol through the IndexGroup/IndexOffset of its symbol information and
#   registering subscriptions again after a reconnect: jisotalo/ads-client (MIT, commit
#   31b8404). The symbol version is polled rather than watched with a notification:
#   TwinCAT 3.1.4026 drops such a notification on a download like all others.
#
# Data flow: the transport's reader task decodes each DeviceNotification (command 8), looks
# up the subscription of every sample by its notification handle and appends the raw
# sample to that subscription's bounded buffer without blocking; a full buffer drops the
# sample and counts it. Values are decoded and callbacks run outside the reader task: in
# one task per subscription with a callback, or in the task that iterates a subscription
# without one. While subscriptions are open, a supervisor task per connection reconnects a
# lost connection and registers the subscriptions again.
#
# Locks: `hub.reglock` serializes all registration work (it is held across network round
# trips); `hub.lock` protects the routing state and may be taken while holding `reglock`;
# `sub.lock` protects a subscription's buffer and counters and may be taken while holding
# `hub.lock`, never the other way round. None of them is held while taking `plc.lock`
# except `reglock`.

"Default capacity (samples) of a subscription's buffer, see [`subscribe`](@ref)."
const SUBSCRIPTION_BUFFER = 1000

# Interval (s) at which the supervisor checks the connection and pending registrations.
const _SUPERVISOR_INTERVAL = 0.25
# Interval (s) at which the supervisor reads the symbol version while a subscription with
# `watch_program = true` is open.
const _WATCH_INTERVAL = 1.0
# Minimum interval (s) between two log messages about dropped samples or callback errors of
# one subscription.
const _LOG_INTERVAL = 10.0
# Upper limit for samples kept while their registration response is still being processed.
const _STASH_MAX = 10_000

# Per-connection notification state (`plc.notifications`).
mutable struct _Notifications
    const lock::ReentrantLock
    const reglock::ReentrantLock
    const event::Base.Event                 # wakes the supervisor
    const subs::Vector{Any}                 # open subscriptions
    const active::Dict{UInt32,Any}          # notification handle -> subscription, on connection `gen`
    gen::Int                                # connection number of the handles in `active`
    # Registrations whose Add response has been sent but not yet processed, and the samples
    # that arrived for handles not (yet) in `active` meanwhile: (gen, handle, FILETIME, data).
    # The reader task can see the first sample of a new notification before the requesting
    # task has stored its handle.
    inflight::Int
    const stash::Vector{Tuple{Int,UInt32,UInt64,Vector{UInt8}}}
    unknown::Int                            # samples for unknown handles or from another source
    lastpoll::Float64                       # time() of the last symbol version poll
    supervisor::Union{Nothing,Task}
    suspended::Bool                         # connection loss has been logged
    closed::Bool                            # the connection has been closed
end

_Notifications() = _Notifications(ReentrantLock(), ReentrantLock(), Base.Event(true), Any[],
                                  Dict{UInt32,Any}(), 0, 0,
                                  Tuple{Int,UInt32,UInt64,Vector{UInt8}}[], 0,
                                  -Inf, nothing, false, false)

_hub(plc::ADSConnection) = plc.notifications::_Notifications

# Decodes one sample like the corresponding read decodes its response.
struct _SampleDecoder{P<:PLCType}
    pt::P
    n::Int
    encoding::Symbol
    desc::String
end

function (d::_SampleDecoder)(data::Vector{UInt8})
    length(data) == d.n || throw(ProtocolError(
        "notification sample for $(d.desc): expected $(d.n) bytes, got $(length(data))"))
    return decode(d.pt, data; encoding = d.encoding)
end

"""
    Subscription{T,TS}

A device notification registered with [`subscribe`](@ref): every sample yields a value of
type `T` and a timestamp of type `TS` (`DateTime` or `UInt64`).

A subscription without callback is iterated (`for (value, timestamp) in sub`) or read
with `take!`; `isready(sub)` tells whether a sample is buffered. Iteration ends after
`close(sub)` once the buffered samples have been taken. If the subscription has ended
with an error (see [`subscription_error`](@ref)), iterating and `take!` throw that error
once the buffer is empty.

Diagnostics: `isopen`, [`isregistered`](@ref), [`received_samples`](@ref),
[`dropped_samples`](@ref), [`callback_errors`](@ref), [`subscription_error`](@ref).
"""
mutable struct Subscription{T,TS}
    const plc::ADSConnection
    const desc::String                      # symbol name or "0xGGGG:0xOOOO"
    const bysymbol::Bool
    const watch::Bool                       # `watch_program` keyword of `subscribe`
    const resolve::Any                      # (plc, gen, info) -> (group, offset, nbytes, decoder, info)
    const mode::UInt32
    const cycletime::UInt32                 # 100 ns
    const maxdelay::UInt32                  # 100 ns
    const capacity::Int
    const callback::Any                     # function (value, timestamp) or `nothing`
    const lock::ReentrantLock               # protects the fields below except `handle`, `gen`
    const cond::Threads.Condition           # bound to `lock`; signals new samples and close
    const buf::Vector{Tuple{UInt64,Vector{UInt8},Any}}   # (FILETIME, data, decoder)
    decoder::Any                            # decoder of the current registration
    reginfo::Any                            # SymbolInfo of the current registration (by name), else nothing
    open::Bool
    error::Any
    received::Int
    dropped::Int
    dropped_logged::Int
    last_drop_log::Float64
    callback_errors::Int
    callback_logged::Int
    last_callback_log::Float64
    task::Union{Nothing,Task}
    # Under hub.lock: notification handle and the connection number it belongs to (0: none).
    handle::UInt32
    gen::Int
end

function Subscription{T,TS}(plc::ADSConnection, desc::AbstractString, bysymbol::Bool,
                            watch::Bool, resolve, mode::UInt32, cycletime::UInt32,
                            maxdelay::UInt32, capacity::Int, callback) where {T,TS}
    lk = ReentrantLock()
    return Subscription{T,TS}(plc, String(desc), bysymbol, watch, resolve, mode, cycletime, maxdelay,
                              capacity, callback, lk, Threads.Condition(lk),
                              Tuple{UInt64,Vector{UInt8},Any}[], nothing, nothing, true, nothing,
                              0, 0, 0, -Inf, 0, 0, -Inf, nothing, UInt32(0), 0)
end

# ---------------------------------------------------------------------------
# Public functions
# ---------------------------------------------------------------------------

"""
    subscribe(f, plc, name::AbstractString; mode = :onchange, cycle_time = Millisecond(100),
              max_delay = 0, buffer = SUBSCRIPTION_BUFFER, timestamp = DateTime,
              watch_program = false) -> Subscription
    subscribe(f, plc, name::AbstractString, T::Type; kwargs...) -> Subscription{T}
    subscribe(f, plc, group::Integer, offset::Integer, n::Integer; kwargs...) -> Subscription{Vector{UInt8}}
    subscribe(f, plc, group::Integer, offset::Integer, T::Type; kwargs...) -> Subscription{T}
    subscribe(f, plc, group::Integer, offset::Integer, pt::PLCType; kwargs...)
    subscribe(plc, args...; kwargs...) -> Subscription
    subscribe(plc, names::AbstractVector{<:AbstractString}; kwargs...) -> Vector{Subscription}
    subscribe(plc, callbacks::AbstractVector{<:Pair{<:AbstractString}}; kwargs...) -> Vector{Subscription}

Registers a device notification (AddDeviceNotification) and calls `f(value, timestamp)`
for every sample the device sends. Without `f`, the samples are buffered in the returned
[`Subscription`](@ref), which is iterated: `for (value, timestamp) in sub ... end`.

The forms correspond to [`read`](@ref): by symbol name the value is decoded with the type
from the symbol information exactly as `read(plc, name)` does (with `T` type-stable, as
`read(plc, name, T)`); types that `read` cannot decode raise the same error here. The
notification covers the memory location from the symbol information (IndexGroup and
IndexOffset), not a symbol handle. By IndexGroup/IndexOffset, `n` bytes are delivered raw,
or decoded as a [`PLCFixed`](@ref) type `T` or a type description `pt`.

# Keywords

- `mode`: `:onchange` (`ADSTRANS_SERVERONCHA`): the device checks the value every
  `cycle_time` and sends it when it has changed; `:cyclic` (`ADSTRANS_SERVERCYCLE`): the
  device sends the value every `cycle_time`.
- `cycle_time`, `max_delay`: seconds (`Real`) or `Dates.FixedPeriod`, ≥ 0, sent in units
  of 100 ns (rounded; at most about 429 s). With `max_delay > 0` the device may collect
  samples for up to `max_delay` and send them together.
- `buffer`: capacity of the subscription's buffer in samples (≥ 1).
- `timestamp`: `DateTime` (UTC, millisecond resolution; finer parts of the device
  timestamp are truncated) or `UInt64` (the raw FILETIME: 100 ns steps since 1601-01-01
  UTC, see [`filetime_to_datetime`](@ref)).
- `watch_program`: `true` makes the connection check the PLC program every second while
  this subscription is open: it reads the symbol version (a download ends all
  subscriptions) and the symbol information of every subscription by name (an online
  change that deletes, moves or retypes such a variable ends that subscription). See
  "Lifetime". One such subscription covers the whole connection.

The device's timestamp is the time at which it took the sample. The device sends the
current value right after registering in both modes.

# Several variables

With a vector of symbol names, or of `name => f` pairs (`f` a callback or `nothing`),
`subscribe` fetches the symbol information in one sum command and registers all
notifications in one sum command (`ADSIGRP_SUMUP_ADDDEVNOTE`, at most 500 per command;
more are split). The keywords apply to every entry; the values are decoded as by
`read(plc, name)`. If an entry fails, all entries are closed and an
[`ADSBulkError`](@ref) lists the failed names (a type the client cannot decode as
`ADSError(0x706)`). A vector must be 1-based.

Registering several subscriptions again after a reconnect and deleting their
notifications in `close(plc)` also use sum commands (`ADSIGRP_SUMUP_DELDEVNOTE` for
deleting).

# Delivery

Callbacks never run in the task that reads the socket: every subscription with a callback
has its own task, so a slow callback delays neither responses nor other subscriptions.
The samples of one subscription are delivered in order. If the buffer is full (the
callback or the iterating task cannot keep up), further samples are dropped without
blocking: [`dropped_samples`](@ref) counts them and a warning is logged at most every
10 s per subscription.

An exception thrown by `f` is logged with backtrace and counted
([`callback_errors`](@ref)); the subscription continues with the next sample. To limit
the log volume, after the first error at most one message per 10 s is logged per
subscription, stating the number of further errors.

A sample that cannot be decoded (wrong length or invalid content) ends the subscription
with that error (see below).

# Lifetime

`close(sub)` deletes the notification on the device (DeleteDeviceNotification) and ends
delivery; `close(plc)` closes all subscriptions of the connection. Both are idempotent.

After the connection has been replaced (automatic reconnect, [`reconnect!`](@ref)), all
open subscriptions are registered again on the new connection; by symbol name, the symbol
information is fetched again first. While subscriptions are open, the connection
reconnects by itself (with `reconnect = true`, honoring `reconnect_delay`) when it is
lost, also if no other call is made; samples during the interruption are lost. Losing and
restoring the connection is logged.

A changed PLC program closes the connection once the connection notices it (see
[`ADSConnection`](@ref), "Program changes"), and every subscription ends with that error.
A program change while disconnected is noticed when a subscription by symbol name is
registered again. On a download while connected, TwinCAT drops all notifications: the
subscriptions receive no further samples and report no error until the connection
notices the change, which it does within about a second only while a subscription with
`watch_program = true` is open, and otherwise on the next access through a cached handle.

An online change keeps the symbol version and the connection. A notification on a
variable that the online change deleted keeps delivering the last value from the old
address, without an error. While a subscription with `watch_program = true` is open, a
subscription by name whose variable no longer exists ends within about a second with
`ADSError(0x710)`, and one whose variable has a different address, size or type with
`ADSError(0x711)`; the connection and the other subscriptions continue.

If registering again fails with an error other than a connection error or timeout, the
subscription ends: the error is logged, [`subscription_error`](@ref) returns it,
`isopen(sub)` is `false`, and iterating throws it. Connection errors and timeouts are
retried.

The first registration happens in `subscribe` itself, which throws its errors.

TwinCAT limits the number of notifications per connection and recommends using them
sparingly; the limit depends on the TwinCAT version (see Beckhoff Infosys). This package
enforces no limit; a registration beyond the device's limit fails with its error.
Tested against TwinCAT 3.1.4026 over Secure ADS: on-change and cyclic delivery, the
initial sample, registration again after a reconnect, noticing a symbol version that
changed before `subscribe`, and the silent end of all notifications on a download.
`watch_program` noticed a download within a second; an online change that adds a variable
leaves the subscriptions intact; after an online change that deleted a subscribed variable,
its subscription ended with 0x710 without delivering a stale value. The sum commands
registered ten notifications, registered them again after a reconnect and deleted them in
`close(plc)`. Unverified on hardware: a moved or retyped variable.
"""
function subscribe end

subscribe(f, plc::ADSConnection, name::AbstractString; kw...) =
    _subscribe(plc, f, String(name), true, _symbol_resolver(String(name), nothing), Any; kw...)

subscribe(f, plc::ADSConnection, name::AbstractString, ::Type{T}; kw...) where {T} =
    _subscribe(plc, f, String(name), true, _symbol_resolver(String(name), T), T; kw...)

function subscribe(f, plc::ADSConnection, group::Integer, offset::Integer, n::Integer; kw...)
    n > 0 || throw(ArgumentError("notification length must be > 0: $n"))
    return _subscribe_raw(plc, f, group, offset, PLCRaw(n); kw...)
end

subscribe(f, plc::ADSConnection, group::Integer, offset::Integer, ::Type{T}; kw...) where {T<:PLCFixed} =
    _subscribe_raw(plc, f, group, offset, plctype(T); kw...)

subscribe(f, plc::ADSConnection, group::Integer, offset::Integer, pt::PLCType; kw...) =
    _subscribe_raw(plc, f, group, offset, pt; kw...)

subscribe(plc::ADSConnection, names::AbstractVector{<:AbstractString}; kw...) =
    _subscribe_many(plc, Pair{String,Any}[String(n) => nothing for n in names]; kw...)

subscribe(plc::ADSConnection, callbacks::AbstractVector{<:Pair{<:AbstractString}}; kw...) =
    _subscribe_many(plc, Pair{String,Any}[String(n) => f for (n, f) in callbacks]; kw...)

subscribe(plc::ADSConnection, name::AbstractString; kw...) = subscribe(nothing, plc, name; kw...)
subscribe(plc::ADSConnection, name::AbstractString, ::Type{T}; kw...) where {T} =
    subscribe(nothing, plc, name, T; kw...)
subscribe(plc::ADSConnection, group::Integer, offset::Integer, n::Integer; kw...) =
    subscribe(nothing, plc, group, offset, n; kw...)
subscribe(plc::ADSConnection, group::Integer, offset::Integer, ::Type{T}; kw...) where {T<:PLCFixed} =
    subscribe(nothing, plc, group, offset, T; kw...)
subscribe(plc::ADSConnection, group::Integer, offset::Integer, pt::PLCType; kw...) =
    subscribe(nothing, plc, group, offset, pt; kw...)

"""
    close(sub::Subscription)

Deletes the notification on the device and ends delivery: a callback is not called again
(a running call finishes), iteration ends once the buffered samples have been taken.
Idempotent. If the device rejects the deletion or does not answer, a warning is logged
and the subscription is closed anyway; without a connection, nothing is sent (the
device has dropped the notification with the connection).
"""
function Base.close(sub::Subscription)
    _mark_closed!(sub, nothing) || return nothing
    hub = _hub(sub.plc)
    h, gen = _unmap!(hub, sub)
    notify(hub.event)
    gen == 0 && return nothing
    try
        _delete_notification(sub.plc, h, gen, "close subscription $(sub.desc)")
    catch e
        e isa ADSError || rethrow()
        # Not thrown: `close` often runs in a `finally`, where it would replace the error
        # that is already on its way.
        @warn "BeckhoffADS: deleting the notification of $(sub.desc) failed" exception = e
    end
    return nothing
end

"""
    isopen(sub::Subscription) -> Bool

`true` until the subscription is closed or has ended with an error.
"""
Base.isopen(sub::Subscription) = @lock sub.lock sub.open

"""
    isregistered(sub::Subscription) -> Bool

`true` if the subscription is open and registered on the current connection (`false`
while disconnected or while it is being registered again).
"""
function isregistered(sub::Subscription)
    hub = _hub(sub.plc)
    gen = @lock sub.plc.lock (isopen(sub.plc.transport) ? sub.plc.conngen : -1)
    return isopen(sub) && @lock(hub.lock, sub.gen) == gen
end

"""
    received_samples(sub::Subscription) -> Int

Number of samples put into the buffer of `sub` (excluding dropped ones).
"""
received_samples(sub::Subscription) = @lock sub.lock sub.received

"""
    dropped_samples(sub::Subscription) -> Int

Number of samples dropped because the buffer of `sub` was full.
"""
dropped_samples(sub::Subscription) = @lock sub.lock sub.dropped

"""
    callback_errors(sub::Subscription) -> Int

Number of exceptions thrown by the callback of `sub`.
"""
callback_errors(sub::Subscription) = @lock sub.lock sub.callback_errors

"""
    subscription_error(sub::Subscription) -> Union{Nothing,Exception}

The error that ended the subscription, or `nothing` (open or closed with `close`).
"""
subscription_error(sub::Subscription) = @lock sub.lock sub.error

"""
    unknown_notifications(plc::ADSConnection) -> Int

Number of notification samples that matched no subscription (for example samples that
were already on their way when the subscription was closed).
"""
unknown_notifications(plc::ADSConnection) = (h = _hub(plc); @lock h.lock h.unknown)

function Base.show(io::IO, sub::Subscription{T}) where {T}
    st = !isopen(sub) ? (subscription_error(sub) === nothing ? "closed" : "failed") :
         isregistered(sub) ? "registered" : "not registered"
    print(io, "Subscription{", T, "}(", repr(sub.desc), " @ ", sub.plc.target, ", ",
          sub.mode == ADSTRANS_SERVERCYCLE ? "cyclic" : "on change", ", ", st, ')')
end

Base.eltype(::Type{Subscription{T,TS}}) where {T,TS} = Tuple{T,TS}
Base.IteratorSize(::Type{<:Subscription}) = Base.SizeUnknown()

Base.isready(sub::Subscription) = @lock sub.lock !isempty(sub.buf)

function Base.take!(sub::Subscription)
    r = _next_sample(sub)
    if r === nothing
        err = subscription_error(sub)
        throw(err === nothing ? InvalidStateException("subscription is closed", :closed) : err)
    end
    return r
end

Base.iterate(sub::Subscription, _ = nothing) = (r = _next_sample(sub); r === nothing ? r : (r, nothing))

# Next sample of a subscription without callback, `nothing` after `close`; throws the error
# of a failed subscription once the buffer is empty.
function _next_sample(sub::Subscription{T,TS}) where {T,TS}
    sub.callback === nothing ||
        throw(ArgumentError("subscription $(sub.desc) delivers its samples to its callback"))
    item = _take_item!(sub, false)
    if item === nothing
        err = subscription_error(sub)
        err === nothing || throw(err)
        return nothing
    end
    return _decode_item(sub, item)
end

# ---------------------------------------------------------------------------
# Subscribing
# ---------------------------------------------------------------------------

function _transmode(mode::Symbol)
    mode === :onchange && return ADSTRANS_SERVERONCHA
    mode === :cyclic && return ADSTRANS_SERVERCYCLE
    throw(ArgumentError("mode must be :onchange or :cyclic, got $(repr(mode))"))
end

# Duration in units of 100 ns as sent in AddDeviceNotification.
function _units100ns(x::Union{Real,Dates.FixedPeriod}, what::AbstractString)
    s = x isa Dates.FixedPeriod ? Dates.value(convert(Nanosecond, x)) / 1e9 : Float64(x)
    (isfinite(s) && s >= 0) || throw(ArgumentError("$what must be finite and ≥ 0: $x"))
    u = round(s * 1e7)
    u <= typemax(UInt32) ||
        throw(ArgumentError("$what too long: $x (at most $(typemax(UInt32) / 1e7) s)"))
    return UInt32(u)
end

_supports_notifications(t) = applicable(set_notification_sink!, t, nothing)

# `info`: the symbol information fetched for this registration.
function _symbol_resolver(name::String, T)
    return function (plc::ADSConnection, gen::Int, info::SymbolInfo)
        e = _SymEntry(info, _symbol_ptype(plc, info, gen), nothing, gen)
        pt = T === nothing ? _ptype(e) : _ptype_for(T, e)
        n = plc_sizeof(pt)
        return info.group, info.offset, n, _SampleDecoder(pt, n, plc.string_encoding, name), info
    end
end

function _subscribe_raw(plc::ADSConnection, f, group::Integer, offset::Integer, pt::PLCType; kw...)
    g = _u32(group, "IndexGroup")
    o = _u32(offset, "IndexOffset")
    n = plc_sizeof(pt)
    n > 0 || throw(ArgumentError("notification length must be > 0"))
    desc = string("0x", string(g; base = 16, pad = 4), ":0x", string(o; base = 16))
    dec = _SampleDecoder(pt, n, plc.string_encoding, desc)
    return _subscribe(plc, f, desc, false, (_, _, _) -> (g, o, n, dec, nothing), juliatype(pt); kw...)
end

function _subscribe(plc::ADSConnection, f, desc::String, bysymbol::Bool, resolve, ::Type{T};
                    kw...) where {T}
    sub = _new_subscription(plc, f, desc, bysymbol, resolve, T; kw...)
    r = only(_start!(plc, Any[sub], "subscribe $desc"))
    r isa Tuple && throw(r[1])
    return sub
end

function _subscribe_many(plc::ADSConnection, specs::Vector{Pair{String,Any}};
                         timestamp::Type = DateTime, kw...)
    Base.require_one_based_indexing(specs)
    _check_timestamp(timestamp)
    subs = Any[_new_subscription(plc, f, name, true, _symbol_resolver(name, nothing), Any;
                                 timestamp, kw...) for (name, f) in specs]
    res = _start!(plc, subs, "subscribe ($(length(subs)) symbols)")
    errs = Pair{String,ADSError}[]
    for (s, r) in zip(subs, res)
        r isa Tuple || continue
        e = r[1]
        if !(e isa ADSError || _is_decode_error(e))
            foreach(close, subs)
            throw(e)
        end
        push!(errs, s.desc => (e isa ADSError ? e : _entry_data_error("subscribe $(s.desc)", e)))
    end
    if !isempty(errs)
        foreach(close, subs)
        throw(ADSBulkError("subscribe", errs))
    end
    return Subscription{Any,timestamp}[s for s in subs]
end

_check_timestamp(timestamp) = timestamp === DateTime || timestamp === UInt64 ||
    throw(ArgumentError("timestamp must be DateTime or UInt64, got $timestamp"))

function _new_subscription(plc::ADSConnection, f, desc::String, bysymbol::Bool, resolve,
                           ::Type{T}; mode::Symbol = :onchange,
                           cycle_time::Union{Real,Dates.FixedPeriod} = Millisecond(100),
                           max_delay::Union{Real,Dates.FixedPeriod} = 0,
                           buffer::Integer = SUBSCRIPTION_BUFFER,
                           timestamp::Type = DateTime,
                           watch_program::Bool = false) where {T}
    _check_timestamp(timestamp)
    buffer >= 1 || throw(ArgumentError("buffer must be ≥ 1: $buffer"))
    return Subscription{T,timestamp}(plc, desc, bysymbol, watch_program, resolve, _transmode(mode),
                                     _units100ns(cycle_time, "cycle_time"),
                                     _units100ns(max_delay, "max_delay"), Int(buffer), f)
end

# Registers new subscriptions and starts their delivery. Returns the result of
# `_register_batch!` per subscription; a subscription with an error is closed. An error of
# a whole request closes all of them and is thrown.
function _start!(plc::ADSConnection, subs::Vector{Any}, ctx::String)
    gen = _ensure_connected(plc, ctx)
    t = @lock plc.lock plc.transport
    _supports_notifications(t) ||
        throw(ArgumentError("$ctx: transport $(typeof(t)) does not deliver notifications"))
    hub = _hub(plc)
    res = lock(hub.reglock) do
        lock(hub.lock) do
            hub.closed && throw(_closed_conn_error(ctx))
            append!(hub.subs, subs)
            if hub.supervisor === nothing
                hub.supervisor = errormonitor(Threads.@spawn _supervise(plc, hub))
            end
        end
        try
            any(s -> s.bysymbol || s.watch, subs) && _check_symversion!(plc, gen, ctx)
            return _register_batch!(plc, hub, subs, gen)
        catch
            foreach(close, subs)
            rethrow()
        end
    end
    for (s, r) in zip(subs, res)
        r isa Tuple && close(s)
    end
    for s in subs
        isopen(s) && s.callback !== nothing && (s.task = errormonitor(Threads.@spawn _deliver(s)))
    end
    return res
end

# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

# Forgets the handles of an older connection (call under hub.lock).
function _switch_gen!(hub::_Notifications, gen::Int)
    gen > hub.gen || return nothing
    for s in values(hub.active)
        s.gen = 0
    end
    empty!(hub.active)
    hub.gen = gen
    filter!(x -> x[1] >= gen, hub.stash)
    return nothing
end

# Registers notifications on connection `gen`: one AddDeviceNotification for a single item,
# otherwise sum commands (ADSIGRP_SUMUP_ADDDEVNOTE: W = N×AddDeviceNotification request,
# R = N×(result, handle), IndexOffset = N). `items` are `(payload, ctx, install)`;
# `install(handle)` runs under hub.lock once the handle is known and returns whether the
# handle is in use. Unused handles are deleted again. Returns per item `true` (installed),
# `false` (unused) or the device's `ADSError`; errors of a whole request are thrown.
function _add_many!(plc::ADSConnection, hub::_Notifications, gen::Int, items::Vector{Any},
                    ctx::AbstractString)
    n = length(items)
    out = Vector{Any}(undef, n)
    @lock hub.lock hub.inflight += 1
    try
        for rg in _chunks(fill(40, n), fill(8, n), SUM_MAX_ENTRIES, SUM_MAX_BYTES)
            m = length(rg)
            res = if n == 1
                payload, c, _ = items[1]
                [decode_add_notification_response(_request(plc, CMD_ADD_NOTIFICATION, payload,
                                                           c; conngen = gen))]
            else
                c = _sumctx(ctx, rg, n)
                resp = _readwrite_raw(plc, ADSIGRP_SUMUP_ADDDEVNOTE, m, 8m,
                                      reduce(vcat, (items[k][1] for k in rg)), c; conngen = gen)
                length(resp) == 8m || throw(ProtocolError(
                    "$c: sum add notification response has $(length(resp)) instead of $(8m) bytes"))
                r = _Reader(resp, "sum add notification response")
                [(_read(r, UInt32, "result"), _read(r, UInt32, "handle")) for _ in rg]
            end
            unused = UInt32[]
            lock(hub.lock) do
                _switch_gen!(hub, gen)
                for (j, k) in enumerate(rg)
                    result, handle = res[j]
                    if result != 0
                        out[k] = ADSError(result, items[k][2])
                        continue
                    end
                    out[k] = gen == hub.gen && items[k][3](handle)
                    out[k] || push!(unused, handle)
                end
                # Samples that arrived before their handle was stored, in their original order.
                i = 1
                while i <= length(hub.stash)
                    g, h, ft, data = hub.stash[i]
                    if g == gen == hub.gen && haskey(hub.active, h)
                        deleteat!(hub.stash, i)
                        _route!(hub, gen, h, ft, data)
                    else
                        i += 1
                    end
                end
            end
            isempty(unused) && continue
            try
                for r in _delete_notifications(plc, unused, gen, ctx)
                    check(r, ctx)
                end
            catch e
                e isa ADSError || rethrow()
                @warn "BeckhoffADS: deleting an unused notification failed" exception = e
            end
        end
        return out
    finally
        lock(hub.lock) do
            hub.inflight -= 1
            if hub.inflight == 0
                hub.unknown += length(hub.stash)
                empty!(hub.stash)
            end
        end
    end
end

# Symbol information for registering `subs` on connection `gen` (one request for one
# subscription by name, otherwise one sum command): per subscription a `SymbolInfo`, an
# `ADSError` of this entry, or `nothing` (not by name).
function _reg_infos(plc::ADSConnection, subs::Vector{Any}, gen::Int)
    infos = Vector{Any}(nothing, length(subs))
    idx = Int[i for i in eachindex(subs) if subs[i].bysymbol]
    if length(idx) == 1
        infos[only(idx)], _ = _fetch_one(plc, subs[only(idx)].desc, true, false; conngen = gen)
    elseif length(idx) > 1
        n = length(idx)
        got, _ = _fetch_many(plc, String[subs[i].desc for i in idx], fill(true, n),
                             fill(false, n); conngen = gen)
        infos[idx] = got
    end
    return infos
end

# Registers the open subscriptions of `subs` that are not registered on connection `gen`.
# Returns per subscription `true` (registered), `false` (closed) or `(error, backtrace)`
# for an error of this subscription. Errors of a whole request are thrown.
function _register_batch!(plc::ADSConnection, hub::_Notifications, subs::Vector{Any}, gen::Int)
    out = Vector{Any}(undef, length(subs))
    todo = Int[]
    for i in eachindex(subs)
        s = subs[i]
        out[i] = @lock(hub.lock, s.gen) == gen ? true : isopen(s) ? nothing : false
        out[i] === nothing && push!(todo, i)
    end
    isempty(todo) && return out
    infos = _reg_infos(plc, subs[todo], gen)
    items = Any[]
    idx = Int[]
    for (k, i) in enumerate(todo)
        sub = subs[i]
        r = try
            infos[k] isa Exception && throw(infos[k])
            sub.resolve(plc, gen, infos[k])
        catch e
            _transient(e) && rethrow()
            out[i] = (e, catch_backtrace())
            continue
        end
        group, offset, n, dec, info = r
        payload = encode_add_notification_request(group, offset, n, sub.mode, sub.maxdelay,
                                                  sub.cycletime)
        install = function (handle)
            ok = lock(sub.lock) do
                sub.open && (sub.decoder = dec; sub.reginfo = info; true)
            end
            ok || return false
            hub.active[handle] = sub
            sub.handle = handle
            sub.gen = gen
            return true
        end
        push!(items, (payload, "subscribe $(sub.desc)", install))
        push!(idx, i)
    end
    isempty(items) && return out
    res = _add_many!(plc, hub, gen, items, "subscribe ($(length(items)) notifications)")
    for (k, i) in enumerate(idx)
        out[i] = res[k] isa ADSError ? (res[k], nothing) : res[k]
    end
    return out
end

# DeleteDeviceNotification on connection `gen`. A connection error means that the device
# has dropped the notification with the connection and is not an error here.
function _delete_notification(plc::ADSConnection, handle::UInt32, gen::Int,
                              ctx::AbstractString; kw...)
    check(only(_delete_notifications(plc, [handle], gen, ctx; kw...)), ctx)
    return nothing
end

# Deletes notifications on connection `gen`: one DeleteDeviceNotification for a single
# handle, otherwise sum commands (ADSIGRP_SUMUP_DELDEVNOTE: W = N×handle, R = N×result,
# IndexOffset = N). Returns the result per handle; after a connection error the handles
# not yet deleted count as deleted (the device drops notifications with the connection).
function _delete_notifications(plc::ADSConnection, handles::Vector{UInt32}, gen::Int,
                               ctx::AbstractString; kw...)
    n = length(handles)
    out = zeros(UInt32, n)
    try
        for rg in _chunks(fill(4, n), fill(4, n), SUM_MAX_ENTRIES, SUM_MAX_BYTES)
            m = length(rg)
            if n == 1
                resp = _request(plc, CMD_DELETE_NOTIFICATION,
                                encode_delete_notification_request(only(handles)), ctx;
                                conngen = gen, kw...)
                out[1] = decode_delete_notification_response(resp)
                continue
            end
            c = _sumctx(ctx, rg, n)
            io = IOBuffer(sizehint = 4m)
            for k in rg
                _put!(io, handles[k])
            end
            resp = _readwrite_raw(plc, ADSIGRP_SUMUP_DELDEVNOTE, m, 4m, take!(io), c;
                                  conngen = gen, kw...)
            length(resp) == 4m || throw(ProtocolError(
                "$c: sum delete notification response has $(length(resp)) instead of $(4m) bytes"))
            r = _Reader(resp, "sum delete notification response")
            for k in rg
                out[k] = _read(r, UInt32, "result")
            end
        end
    catch e
        (e isa ADSError && isdisconnected(e)) || rethrow()
    end
    return out
end

# Marks `sub` closed (with `err` if it failed); `false` if it already was.
function _mark_closed!(sub::Subscription, err)
    lock(sub.lock) do
        sub.open || return false
        sub.open = false
        sub.error = err
        sub.callback === nothing || empty!(sub.buf)
        notify(sub.cond)
        return true
    end
end

# Removes `sub` from the routing state; returns its handle and connection number (0 if it
# was not registered on the current connection).
function _unmap!(hub::_Notifications, sub::Subscription)
    lock(hub.lock) do
        filter!(s -> s !== sub, hub.subs)
        h, g = sub.handle, sub.gen
        g != 0 && g == hub.gen && get(hub.active, h, nothing) === sub && delete!(hub.active, h)
        sub.gen = 0
        return h, (g == hub.gen ? g : 0)
    end
end

# Ends `sub` with `err`: logs it, removes it and deletes its notification on the device.
function _fail!(sub::Subscription, err, bt = nothing)
    _mark_closed!(sub, err) || return nothing
    @error "BeckhoffADS: subscription $(sub.desc) ended with an error" exception =
        bt === nothing ? err : (err, bt)
    hub = _hub(sub.plc)
    h, gen = _unmap!(hub, sub)
    notify(hub.event)
    gen == 0 && return nothing
    try
        _delete_notification(sub.plc, h, gen, "subscription $(sub.desc)")
    catch e
        e isa ADSError || rethrow()
        @warn "BeckhoffADS: deleting the notification of $(sub.desc) failed" exception = e
    end
    return nothing
end

_transient(e) = e isa ADSError && (isdisconnected(e) || istimeout(e))

# ---------------------------------------------------------------------------
# Receiving (reader task)
# ---------------------------------------------------------------------------

# Installs the notification receiver on a transport of connection number `gen`.
function _install_sink!(plc::ADSConnection, t::AbstractTransport, gen::Int)
    _supports_notifications(t) || return nothing
    hub = _hub(plc)
    set_notification_sink!(t, (h, payload) -> _on_notification(plc, hub, gen, h, payload))
    return nothing
end

function _on_notification(plc::ADSConnection, hub::_Notifications, gen::Int, h::AmsHeader,
                          payload::Vector{UInt8})
    if h.source != plc.target
        @lock hub.lock hub.unknown += 1
        return nothing
    end
    stamps = decode_notification_stream(payload)
    lock(hub.lock) do
        for st in stamps, s in st.samples
            _route!(hub, gen, s.handle, st.timestamp, s.data)
        end
    end
    return nothing
end

# Hands one sample to its subscription (call under hub.lock).
function _route!(hub::_Notifications, gen::Int, handle::UInt32, ft::UInt64, data::Vector{UInt8})
    if gen == hub.gen
        sub = get(hub.active, handle, nothing)
        if sub !== nothing
            _push!(sub, ft, data)
            return nothing
        end
    end
    if gen >= hub.gen && hub.inflight > 0 && length(hub.stash) < _STASH_MAX
        push!(hub.stash, (gen, handle, ft, data))
    else
        hub.unknown += 1
    end
    return nothing
end

function _push!(sub::Subscription, ft::UInt64, data::Vector{UInt8})
    lock(sub.lock) do
        sub.open || return nothing
        if length(sub.buf) < sub.capacity
            push!(sub.buf, (ft, data, sub.decoder))
            sub.received += 1
            notify(sub.cond)
            return nothing
        end
        sub.dropped += 1
        now = time()
        if now - sub.last_drop_log >= _LOG_INTERVAL
            n = sub.dropped - sub.dropped_logged
            total = sub.dropped
            sub.dropped_logged = total
            sub.last_drop_log = now
            desc = sub.desc
            # Logged from another task: the reader task must not wait for the log output.
            Threads.@spawn @warn "BeckhoffADS: subscription $desc: buffer full, dropped $n samples ($total in total)"
        end
        return nothing
    end
end

# ---------------------------------------------------------------------------
# Delivery
# ---------------------------------------------------------------------------

# Next buffered sample; `nothing` once the subscription is closed (immediately with
# `discard`, otherwise once the buffer is empty).
function _take_item!(sub::Subscription, discard::Bool)
    lock(sub.lock) do
        while isempty(sub.buf) && sub.open
            wait(sub.cond)
        end
        (!sub.open && (discard || isempty(sub.buf))) && return nothing
        return popfirst!(sub.buf)
    end
end

_stamp(::Type{DateTime}, ft::UInt64) = filetime_to_datetime(ft)
_stamp(::Type{UInt64}, ft::UInt64) = ft

function _decode_item(sub::Subscription{T,TS}, item) where {T,TS}
    ft, data, dec = item
    v = try
        dec(data)::T
    catch e
        _fail!(sub, e, catch_backtrace())
        rethrow()
    end
    return (v, _stamp(TS, ft))
end

# Task of a subscription with callback.
function _deliver(sub::Subscription{T,TS}) where {T,TS}
    f = sub.callback
    while true
        item = _take_item!(sub, true)
        item === nothing && break
        v = try
            _decode_item(sub, item)
        catch
            break           # `_decode_item` has ended the subscription with this error
        end
        try
            # invokelatest: the callback may be newer than this task.
            Base.invokelatest(f, v[1], v[2])
        catch e
            _callback_error!(sub, e, catch_backtrace())
        end
    end
    return nothing
end

function _callback_error!(sub::Subscription, e, bt)
    log, n = lock(sub.lock) do
        sub.callback_errors += 1
        now = time()
        now - sub.last_callback_log >= _LOG_INTERVAL || return false, 0
        n = sub.callback_errors - sub.callback_logged - 1
        sub.callback_logged = sub.callback_errors
        sub.last_callback_log = now
        return true, n
    end
    log || return nothing
    more = n > 0 ? " ($n further errors since the last message)" : ""
    @error "BeckhoffADS: callback of subscription $(sub.desc) threw an exception$more; " *
           "the subscription continues" exception = (e, bt)
    return nothing
end

# ---------------------------------------------------------------------------
# Supervisor
# ---------------------------------------------------------------------------

function _supervise(plc::ADSConnection, hub::_Notifications)
    timer = Timer(_ -> notify(hub.event), _SUPERVISOR_INTERVAL; interval = _SUPERVISOR_INTERVAL)
    try
        while true
            lock(hub.reglock) do
                _maintain!(plc, hub)
            end
            stop = lock(hub.lock) do
                isempty(hub.subs) || hub.closed || return false
                hub.supervisor = nothing
                return true
            end
            stop && break
            wait(hub.event)
        end
    catch e
        # A defect here would leave all subscriptions without samples: end them visibly.
        @error "BeckhoffADS: subscription supervisor failed; closing all subscriptions" exception = (e, catch_backtrace())
        subs = lock(hub.lock) do
            hub.supervisor = nothing
            copy(hub.subs)
        end
        for s in subs
            _fail!(s, e)
        end
    finally
        close(timer)
    end
    return nothing
end

# One round of the supervisor (under hub.reglock): reconnect if needed, handle a symbol
# version change, register what is not registered on the current connection.
function _maintain!(plc::ADSConnection, hub::_Notifications)
    subs, closed = @lock hub.lock (copy(hub.subs), hub.closed)
    closed && return nothing
    if !isconnected(plc)
        isempty(subs) && return nothing
        if !hub.suspended
            hub.suspended = true
            @warn "BeckhoffADS: connection to $(plc.target) lost; $(length(subs)) subscription(s) " *
                  "receive no samples until it is re-established"
        end
        (@lock plc.lock plc.auto_reconnect) || return nothing
        try
            _acquire!(plc, "subscriptions: reconnect $(plc.target)")
        catch e
            _transient(e) && return nothing
            rethrow()
        end
    end
    gen = @lock plc.lock plc.conngen
    try
        _maintain_gen!(plc, hub, subs, gen)
    catch e
        # The connection was lost or replaced meanwhile: the next round continues.
        _transient(e) && return nothing
        rethrow()
    end
    return nothing
end

# Reads the symbol version on connection `gen`; `false` if the PLC program has changed
# and the connection is closed. A device error counts as a program change: TwinCAT
# 3.1.4026 answers 0x710 while a download is in progress.
function _poll_symversion!(plc::ADSConnection, gen::Int)
    ctx = "subscriptions: watch the PLC program"
    try
        _check_symversion!(plc, gen, ctx; always = true)
    catch e
        _transient(e) && rethrow()
        isopen(plc) || return false
        e isa ADSError || rethrow()
        _program_changed!(plc, ctx, string("reading the symbol version failed with 0x",
                                           string(e.code; base = 16, pad = 4)))
        return false
    end
    return true
end

# Fetches the current symbol information of the open subscriptions by name in one sum
# command (bypassing the cache) and ends each subscription whose variable no longer exists
# or has a different address, size or type than at its registration. An online change
# keeps the symbol version, and a notification on a deleted variable keeps delivering the
# last value from its old address (TwinCAT 3.1.4026).
function _check_symbols!(plc::ADSConnection, subs::Vector{Any}, gen::Int)
    syms = Any[]
    olds = SymbolInfo[]
    for s in subs
        s.bysymbol || continue
        old = @lock s.lock (s.open ? s.reginfo : nothing)
        old === nothing && continue
        push!(syms, s)
        push!(olds, old)
    end
    isempty(syms) && return nothing
    n = length(syms)
    infos, _ = _fetch_many(plc, String[s.desc for s in syms], fill(true, n), fill(false, n);
                           conngen = gen)
    for (s, old, new) in zip(syms, olds, infos)
        ctx = "subscription $(s.desc)"
        if new isa ADSError
            err = new.code == 0x0710 ?
                ADSError(0x0710, "$ctx: the variable no longer exists in the PLC program") :
                ADSError(new.code, "$ctx: checking the variable: $(new.context)")
            _fail!(s, err)
        elseif (new.group, new.offset, new.size, uppercase(new.typename)) !=
               (old.group, old.offset, old.size, uppercase(old.typename))
            _fail!(s, ADSError(0x0711, string(ctx, ": the variable has changed in the PLC ",
                "program (", old.typename, " at 0x", string(old.group; base = 16), ":0x",
                string(old.offset; base = 16), ", ", Int(old.size), " bytes -> ", new.typename,
                " at 0x", string(new.group; base = 16), ":0x", string(new.offset; base = 16),
                ", ", Int(new.size), " bytes); subscribe again")))
        end
    end
    return nothing
end

function _maintain_gen!(plc::ADSConnection, hub::_Notifications, subs::Vector{Any}, gen::Int)
    @lock hub.lock _switch_gen!(hub, gen)
    # Symbol version: every _WATCH_INTERVAL while a subscription asks for `watch_program`,
    # otherwise once per connection for subscriptions by name (a program change while
    # disconnected). A change closes the connection, which ends all subscriptions. With
    # `watch_program`, the subscribed variables are checked as well (online change).
    if any(s -> s.watch, subs) && time() - hub.lastpoll >= _WATCH_INTERVAL
        hub.lastpoll = time()
        _poll_symversion!(plc, gen) || return nothing
        _check_symbols!(plc, subs, gen)
    elseif any(s -> s.bysymbol || s.watch, subs)
        try
            _check_symversion!(plc, gen, "subscriptions")
        catch e
            _transient(e) && rethrow()
            isopen(plc) || return nothing           # program change: connection closed
            for s in subs
                (s.bysymbol || s.watch) && _fail!(s, e)
            end
        end
    end
    res = try
        _register_batch!(plc, hub, subs, gen)
    catch e
        _transient(e) && rethrow()
        # The device rejected a whole request: the subscriptions it covered end.
        bt = catch_backtrace()
        for s in subs
            @lock(hub.lock, s.gen) == gen || _fail!(s, e, bt)
        end
        return nothing
    end
    for (s, r) in zip(subs, res)
        r isa Tuple && _fail!(s, r...)
    end
    if hub.suspended && !isempty(subs)
        hub.suspended = false
        @info "BeckhoffADS: connection to $(plc.target) re-established; subscriptions registered again"
    end
    return nothing
end

# ---------------------------------------------------------------------------
# Closing the connection
# ---------------------------------------------------------------------------

# Closes all subscriptions of `plc` (called by `close(plc)`); deletes their notifications on
# transport `t` with connection number `gen` with the short timeout `secs`.
function _close_subscriptions!(plc::ADSConnection, t::AbstractTransport, gen::Int, secs::Float64)
    hub = _hub(plc)
    subs, handles = lock(hub.lock) do
        hub.closed = true
        s = copy(hub.subs)
        empty!(hub.subs)
        hs = UInt32[]
        hub.gen == gen && append!(hs, keys(hub.active))
        for x in values(hub.active)
            x.gen = 0
        end
        empty!(hub.active)
        s, hs
    end
    reason = @lock plc.lock plc.closereason
    for s in subs
        _mark_closed!(s, reason)
    end
    notify(hub.event)
    (isopen(t) && !isempty(handles)) || return nothing
    # Not thrown, as for the symbol handles.
    try
        res = _delete_notifications(plc, handles, gen, "close: delete notifications";
                                    timeout = secs, check_closed = false)
        bad = filter(!iszero, res)
        isempty(bad) || @warn "BeckhoffADS: the device rejected deleting $(length(bad)) of " *
                              "$(length(handles)) notifications on close" exception =
                              ADSError(first(bad), "close: delete notifications")
    catch e
        e isa ADSError || rethrow()
        @warn "BeckhoffADS: deleting $(length(handles)) notifications on close failed" exception = e
    end
    return nothing
end
