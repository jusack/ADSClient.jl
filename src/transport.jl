# Transport layer: abstract interface, the request/receive machinery shared by the
# stream-based transports, and the AMS/TCP transport (`TCPTransport`). The Secure ADS
# transport (`TLSTransport`, secureads.jl) uses the same machinery with a different framing.
#
# Receiving (read header, check length, take exactly the announced length, match
# response -> waiting request via the invoke id, never hand out invoke id 0, discard unknown
# invoke ids, check the command id) based on AmsConnection.cpp from Beckhoff/ADS,
# © 2015 Beckhoff Automation GmbH & Co. KG, MIT.
#
# Differences from there: a frame with inconsistent lengths is a protocol error here that
# closes the connection (Beckhoff skips it); waiting requests are not tracked in slots per
# port but in a dict invoke id -> request; responses whose target address is not our own
# AMS address are discarded (Beckhoff checks only the target port); the socket is read by
# the task of a waiting request instead of by a dedicated thread.
# Unverified on hardware: that TwinCAT always sets the target to exactly the source address
# of the request.

"""
    AbstractTransport

Interface for the path to an ADS device. A transport implements
[`request`](@ref), `Base.close`, `Base.isopen` and [`local_address`](@ref).
"""
abstract type AbstractTransport end

"""
    request(t::AbstractTransport, target::AmsAddr, cmd::Integer, payload; timeout, context = "") -> Vector{UInt8}

Sends a request with command `cmd` and payload `payload` to `target` and waits at most
`timeout` (seconds as `Real` or `Dates.FixedPeriod`) for the response.
Returns the payload of the response. Blocks only the calling task.

Errors (`ADSError`): 0x745 on timeout, the error code from the AMS header of the
response, 0x754 for a response with the wrong command id, and the connection codes
from [`isdisconnected`](@ref). `context` is included in the error message.
"""
function request end

"""
    local_address(t::AbstractTransport) -> AmsAddr

Own AMS address (NetId and port) that the transport uses as the source.
"""
function local_address end

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# Duration in seconds (Float64); must be finite and > 0.
function _seconds(x::Real)
    s = Float64(x)
    (isfinite(s) && s > 0) || throw(ArgumentError("duration must be finite and > 0: $x"))
    return s
end
_seconds(p::Dates.FixedPeriod) = _seconds(Dates.value(convert(Nanosecond, p)) / 1e9)

const _CONN_LOST = UInt32(0x0748)     # ADSERR_CLIENT_PORTNOTOPEN
const _NOT_CONNECTED = UInt32(0x000D) # ERR_PORTNOTCONNECTED
const _WSA_TIMEDOUT = UInt32(0x274C)
const _WSA_REFUSED = UInt32(0x274D)
const _WSA_HOSTUNREACH = UInt32(0x2751)

_ctx(context::AbstractString, msg::AbstractString) =
    isempty(context) ? String(msg) : string(context, ": ", msg)

function _hexdump(bytes::AbstractVector{UInt8}; max::Int = 64)
    n = length(bytes)
    s = bytes2hex(view(bytes, firstindex(bytes):firstindex(bytes)+min(n, max)-1))
    return n > max ? string(s, "… (", n, " bytes)") : s
end

# Cancels a running connection attempt from outside (`close(plc)` during a reconnect).
# `_cancel!` closes the socket that is currently connecting; an attempt started afterwards
# fails immediately.
mutable struct _ConnectCancel
    const lock::ReentrantLock
    canceled::Bool
    sock::Union{Nothing,TCPSocket}
end

_ConnectCancel() = _ConnectCancel(ReentrantLock(), false, nothing)

function _cancel!(c::_ConnectCancel)
    s = lock(c.lock) do
        c.canceled = true
        s = c.sock
        c.sock = nothing
        s
    end
    if s !== nothing
        try
            close(s)
        catch e
            e isa Base.IOError || rethrow()
        end
    end
    return nothing
end

_canceled_error(where) = ADSError(_NOT_CONNECTED, _ctx(where, "connection attempt canceled"))

# Makes `sock` the socket that `_cancel!` closes. `false` (and `sock` untouched) if the
# attempt has already been canceled.
function _track!(c::Union{Nothing,_ConnectCancel}, sock::TCPSocket)
    c === nothing && return true
    return lock(c.lock) do
        c.canceled && return false
        c.sock = sock
        true
    end
end

# Stops tracking the socket; returns whether the attempt has been canceled.
function _untrack!(c::Union{Nothing,_ConnectCancel})
    c === nothing && return false
    return lock(c.lock) do
        c.sock = nothing
        c.canceled
    end
end

# ---------------------------------------------------------------------------
# Machinery shared by the stream transports
# ---------------------------------------------------------------------------

# A transport over one TCP socket that carries AMS packets. Subtypes have the fields
# `sock`, `host`, `tcp_port`, `local_addr`, `max_frame_size`, `debug`, `lock`, `pending`,
# `rxbuf`, `next_invoke`, `open`, `closereason`, `dropped`, `notification_sink`, `reading`
# and `idlecheck` (see the field comments of `TCPTransport`) and implement
# - `_send_frame(t, frame)`: send a frame built by `encode_frame` (with AMS/TCP header);
# - `_take_input!(t, bytes)`: append the bytes read from the socket to `t.rxbuf` as
#   plaintext AMS stream data;
# - `_frame_extent(t, buf)`: `nothing` while `buf` does not yet hold the length
#   information of the next frame, otherwise `(skip, n)`: the frame occupies `buf[1:n]`
#   and its AMS packet starts after `skip` bytes;
# - `_input_ended(t)`: `true` once the peer has ended the stream at the protocol level;
# - `_release_wire!(t)`: free resources after the socket has been closed.
# The socket is the only object tasks wait on (`_wait_readable`); `_take_input!` must not
# leave received data buffered elsewhere.
abstract type _StreamTransport <: AbstractTransport end

# A waiting request. Exactly ONE party puts exactly ONE result into `ch`: whoever removes
# the entry from `t.pending` under `t.lock` (the task reading the socket, the timer or
# connection teardown). Hence there is no race between response and timer. Before its
# result, a request can receive `_Lead` once (see `_release_reading!`); with room for two
# items `put!` never blocks.
struct _Pending
    cmd::UInt16
    ch::Channel{Any}
end

struct _Timeout end

# Tells a waiting request that it now holds the right to read from the socket.
struct _Lead end

# Thrown into the tasks waiting for socket data so that they look at their state again.
struct _Wake <: Exception end

# After its timeout a request repeats its wake-up at this interval (seconds) until it has
# returned.
const _WAKE_INTERVAL = 0.05

# While no request is waiting, the socket is read for `_IDLE_CHECK_WINDOW` seconds every
# `_IDLE_CHECK_INTERVAL` seconds.
const _IDLE_CHECK_INTERVAL = 1.0
const _IDLE_CHECK_WINDOW = 0.01

"""
    TCPTransport(host, tcp_port = ADS_TCP_PORT; local_netid = nothing, local_port = rand(30000:32767),
                 connect_timeout = 5, max_frame_size = MAX_FRAME_SIZE, debug = false)

AMS/TCP connection to an ADS device (or its router) at `host:tcp_port`.

- `local_netid = nothing`: own NetId derived from the local IPv4 address of the socket
  (`a.b.c.d.1.1`). It must match the route on the controller.
- `connect_timeout`: seconds (`Real`) or `Dates.FixedPeriod`; on expiry
  `ADSError(0x274C)`, on a refused connection `ADSError(0x274D)`.
- `max_frame_size`: upper limit for the length of received packets.
- `debug = true`: log sent and received frames as hex via `@info`.

Responses are matched to waiting requests via the invoke id; several requests from
different tasks and threads may be outstanding at the same time. A request writes its
frame from its own task. If no other request is reading from the socket at that moment,
it also reads itself until its response has arrived and hands responses to other requests
over to their tasks. On disconnect or protocol error the transport is closed and all
waiting requests end immediately with `ADSError(0x748)` (see [`isdisconnected`](@ref)).
The number of discarded responses (unknown or late invoke id, foreign target address) is
in `t.dropped`. If sending a request hangs longer than its timeout (the peer no longer
accepts data), the transport is closed.

While no request is waiting, the socket is only read briefly about once per second.
A connection that the peer closes in that state is therefore noticed up to a second
later, or by the next request, which then fails with the connection error. The same
delay applies to frames that arrive outside of requests (notifications, late responses).
"""
mutable struct TCPTransport <: _StreamTransport
    const sock::TCPSocket
    const host::String
    const tcp_port::Int
    const local_addr::AmsAddr
    const max_frame_size::Int
    const debug::Bool
    const lock::ReentrantLock       # protects all mutable fields below except `rxbuf`
    const pending::Dict{UInt32,_Pending}
    # Received bytes that do not yet form a complete frame. Only the task holding the right
    # to read (`reading`) touches it.
    const rxbuf::Vector{UInt8}
    next_invoke::UInt32
    open::Bool
    closereason::String
    dropped::Int
    notification_sink::Any          # `nothing` or function (header, payload) -> Any
    reading::Bool                   # a task holds the right to read from the socket
    idlecheck::Union{Timer,Nothing} # runs `_idle_check`
end

function TCPTransport(host::Union{AbstractString,IPAddr}, tcp_port::Integer = ADS_TCP_PORT;
                      local_netid::Union{Nothing,AmsNetId,AbstractString} = nothing,
                      local_port::Integer = rand(30000:32767),
                      connect_timeout::Union{Real,Dates.FixedPeriod} = 5,
                      max_frame_size::Integer = MAX_FRAME_SIZE,
                      debug::Bool = false,
                      _cancel::Union{Nothing,_ConnectCancel} = nothing)
    0 < tcp_port <= 65535 || throw(ArgumentError("TCP port outside 1–65535: $tcp_port"))
    AMS_HEADER_SIZE <= max_frame_size <= MAX_FRAME_SIZE ||
        throw(ArgumentError("max_frame_size must be between $AMS_HEADER_SIZE and $MAX_FRAME_SIZE"))
    lport = _port16(local_port)
    ctimeout = _seconds(connect_timeout)
    hoststr = string(host)
    sock = _connect_with_timeout(host, Int(tcp_port), ctimeout, _cancel)
    local netid::AmsNetId
    try
        Sockets.nagle(sock, false)
        netid = _local_netid(sock, local_netid)
    catch
        close(sock)
        rethrow()
    end
    t = TCPTransport(sock, hoststr, Int(tcp_port), AmsAddr(netid, lport), Int(max_frame_size),
                     debug, ReentrantLock(), Dict{UInt32,_Pending}(), UInt8[],
                     UInt32(0), true, "", 0, nothing, false, nothing)
    t.idlecheck = Timer(_ -> _idle_check(t), _IDLE_CHECK_INTERVAL; interval = _IDLE_CHECK_INTERVAL)
    return t
end

# Local NetId: given, or derived from the socket's local IPv4 address.
function _local_netid(sock::TCPSocket, local_netid)
    local_netid isa AmsNetId && return local_netid
    local_netid === nothing || return AmsNetId(local_netid)
    ip, _ = getsockname(sock)
    ip isa IPv4 || throw(ArgumentError(
        "local address $ip is not an IPv4 address; please pass `local_netid`"))
    return AmsNetId(ip)
end

# Name resolution with a timeout. IP addresses given as text are parsed without DNS.
# Otherwise `getaddrinfo` runs in its own task; on expiry that task is left behind until the
# system answers (it holds no socket and no lock).
function _resolve_host(host::AbstractString, secs::Float64, where)
    ip = try
        parse(IPAddr, host)
    catch e
        e isa ArgumentError || rethrow()    # not an IP address: a host name
        nothing
    end
    ip === nothing || return ip
    task = Threads.@spawn getaddrinfo(String(host))
    if timedwait(() -> istaskdone(task), secs; pollint = 0.005) !== :ok
        throw(ADSError(_WSA_TIMEDOUT, _ctx(where, "name resolution took longer than $(secs) s")))
    end
    try
        return fetch(task)
    catch e
        inner = e isa TaskFailedException ? e.task.exception : e
        throw(ADSError(_connect_error_code(inner), _ctx(where, sprint(showerror, inner))))
    end
end

# Connecting with a timeout. `Sockets` has no connect timeout: on expiry a timer closes the
# socket, which aborts the running connection attempt (ECANCELED). Neither a task nor a
# socket is left behind. The name is resolved first and then connected via the IP: on
# Windows, `connect(sock, ::String, port)` with a timer running at the same time reports
# only "stream is closed or unusable" instead of ECONNREFUSED.
# Name resolution and connecting share the timeout `secs`.
function _connect_with_timeout(host, port::Int, secs::Float64,
                               cancel::Union{Nothing,_ConnectCancel} = nothing)
    where = "connect $(host):$(port)"
    t0 = time()
    ip = host isa IPAddr ? host : _resolve_host(host, secs, where)
    rest = max(secs - (time() - t0), 0.001)
    sock = TCPSocket()
    if !_track!(cancel, sock)
        close(sock)
        throw(_canceled_error(where))
    end
    timedout = Threads.Atomic{Bool}(false)
    timer = Timer(rest) do _
        timedout[] = true
        close(sock)
    end
    r = try
        connect(sock, ip, port)
        nothing
    catch e
        e
    finally
        close(timer)
    end
    if _untrack!(cancel)
        close(sock)
        throw(_canceled_error(where))
    end
    if timedout[]
        close(sock)
        throw(ADSError(_WSA_TIMEDOUT, _ctx(where, "no connection within $(secs) s")))
    end
    if r !== nothing
        close(sock)
        r isa Exception || throw(r)
        throw(ADSError(_connect_error_code(r), _ctx(where, sprint(showerror, r))))
    end
    return sock
end

function _connect_error_code(e)
    if e isa Base.IOError
        e.code == Base.UV_ECONNREFUSED && return _WSA_REFUSED
        e.code == Base.UV_ETIMEDOUT && return _WSA_TIMEDOUT
        (e.code == Base.UV_EHOSTUNREACH || e.code == Base.UV_ENETUNREACH) && return _WSA_HOSTUNREACH
    elseif e isa Sockets.DNSError
        return _WSA_HOSTUNREACH
    end
    return _NOT_CONNECTED
end

local_address(t::_StreamTransport) = t.local_addr

Base.isopen(t::_StreamTransport) = @lock t.lock t.open

"""
    set_notification_sink!(t::Union{TCPTransport,TLSTransport}, f)

Registers `f(header::AmsHeader, payload::Vector{UInt8})` for incoming
DeviceNotifications (command 8); `nothing` removes the receiver. `f` runs in the task
that is reading from the socket at that moment (the task of a waiting request or of the
periodic check while idle) and must return quickly (e.g. only put into a `Channel`).
Without a receiver, notifications are discarded.
"""
function set_notification_sink!(t::_StreamTransport, f)
    @lock t.lock t.notification_sink = f
    return t
end

function Base.show(io::IO, t::TCPTransport)
    print(io, "TCPTransport(", t.host, ':', t.tcp_port, ", local ", t.local_addr, ", ",
          isopen(t) ? "open" : "closed", ')')
end

# Next free invoke id (call under t.lock): wraps from 0xFFFFFFFF to 1, 0 is never handed
# out, ids in use are skipped.
function _next_invoke!(t::_StreamTransport)
    while true
        id = t.next_invoke == typemax(UInt32) ? UInt32(1) : t.next_invoke + UInt32(1)
        t.next_invoke = id
        haskey(t.pending, id) || return id
    end
end

# Removes request `id` from the waiting list; returns the entry or `nothing`.
_take_pending!(t::_StreamTransport, id::UInt32) = @lock t.lock pop!(t.pending, id, nothing)

_closed_error(t::_StreamTransport, context) =
    ADSError(_CONN_LOST, _ctx(context, "connection to $(t.host):$(t.tcp_port) " *
                                       "not open ($(t.closereason))"))

function request(t::_StreamTransport, target::AmsAddr, cmd::Integer, payload::AbstractVector{UInt8};
                 timeout::Union{Real,Dates.FixedPeriod} = 5, context::AbstractString = "")
    secs = _seconds(timeout)
    cmd16 = _u16(cmd, "command")
    ch = Channel{Any}(2)
    id = lock(t.lock) do
        t.open || throw(_closed_error(t, context))
        id = _next_invoke!(t)
        t.pending[id] = _Pending(cmd16, ch)
        id
    end
    local frame::Vector{UInt8}
    try
        frame = encode_frame(target, t.local_addr, cmd16, AMS_REQUEST, id, payload)
    catch
        _take_pending!(t, id)
        rethrow()
    end
    t.debug && @info "ADS send" host = t.host invokeid = id cmd = Int(cmd16) frame = _hexdump(frame)
    sent = Threads.Atomic{Bool}(false)
    # Repeats after expiry: a wake-up that arrives just before the task starts waiting for
    # socket data has no effect, the next one does.
    timer = Timer(secs; interval = _WAKE_INTERVAL) do _
        p = _take_pending!(t, id)
        p === nothing || put!(p.ch, _Timeout())
        # Sending still hangs (send buffer full, peer is not reading): the connection is
        # unusable. Closing aborts the blocked `write`.
        sent[] || _shutdown!(t, "sending hung for longer than $(secs) s")
        _wake_readers!(t)
    end
    try
        try
            # The whole frame goes to libuv in one `write` call (for TLSTransport under the
            # TLS session lock), so frames of concurrent requests go out one after the
            # other in the order of the calls.
            _send_frame(t, frame)
            sent[] = true
        catch e
            e isa Base.IOError || rethrow()
            # `_shutdown!` ends this request with the connection error.
            _shutdown!(t, "sending failed: " * sprint(showerror, e))
        end
        r = _await!(t, ch)
        if r isa _Timeout
            throw(ADSError(0x0745, _ctx(context, "no response after $(secs) s")))
        elseif r isa ADSError
            throw(isempty(context) ? r : ADSError(r.code, _ctx(context, r.context)))
        end
        h, data = r::Tuple{AmsHeader,Vector{UInt8}}
        h.errorcode == 0 || throw(ADSError(h.errorcode, context))
        return data
    finally
        close(timer)
        _take_pending!(t, id)
        # The right to read was passed to this request, but it ends without having read.
        isready(ch) && fetch(ch) isa _Lead && _release_reading!(t)
    end
end

# Waits for the result of a request. If no other task is reading from the socket, the
# calling task reads itself until its result is there, so that the response reaches the
# request without a hand-off between tasks. Such a hand-off can take tens of milliseconds
# on Windows when Julia runs more threads than there are cores available to it. Otherwise
# the task that is reading delivers the result, or passes on the right to read.
function _await!(t::_StreamTransport, ch::Channel{Any})
    if !_take_reading!(t)
        r = take!(ch)
        r isa _Lead || return r
    end
    try
        while !isready(ch)
            _wait_readable(t.sock) && _drain!(t)
        end
    catch e
        e isa Union{EOFError,ProtocolError,Base.IOError} || rethrow()
        _shutdown!(t, _read_failure(e))
    finally
        _release_reading!(t, ch)
    end
    return take!(ch)
end

# The right to read from the socket and to use `t.rxbuf`; held by at most one task.
# Not granted once the transport is closed.
_take_reading!(t::_StreamTransport) =
    @lock t.lock ((t.reading || !t.open) ? false : (t.reading = true))

# Gives up the right to read. If requests are still waiting, one of them continues to
# read: it receives `_Lead` and `t.reading` stays set. An entry in `t.pending` has no
# result yet, so `_Lead` always precedes the result in its channel. `own` is the channel
# of the request that is giving up the right.
function _release_reading!(t::_StreamTransport, own::Union{Nothing,Channel{Any}} = nothing)
    lock(t.lock) do
        for p in values(t.pending)
            p.ch === own && continue
            put!(p.ch, _Lead())
            return nothing
        end
        t.reading = false
    end
    return nothing
end

# Runs periodically while the transport is open. If no request is reading, it reads for
# `_IDLE_CHECK_WINDOW`: this notices a connection that the peer closed while idle and
# takes in frames that arrive outside of requests (notifications, late responses). No task
# waits on the socket permanently: on Windows, a second task that every response wakes
# delays the requesting task by tens of milliseconds when Julia runs more threads than
# there are cores available to it.
function _idle_check(t::_StreamTransport)
    _take_reading!(t) || return nothing
    wake = Timer(_ -> _wake_readers!(t), _IDLE_CHECK_WINDOW; interval = _WAKE_INTERVAL)
    try
        _wait_readable(t.sock) && _drain!(t)
    catch e
        if !(e isa Union{EOFError,ProtocolError,Base.IOError}) && isopen(t)
            @error "BeckhoffADS: unexpected error while reading" exception = (e, catch_backtrace())
        end
        _shutdown!(t, _read_failure(e))
    finally
        close(wake)
        _release_reading!(t)
    end
    return nothing
end

# Blocks until the socket has data that can be taken without blocking (`true`) or until
# the task is woken by `_wake_readers!` (`false`). Consumes nothing, so being woken leaves
# the byte stream intact. `EOFError` once the connection is closed.
function _wait_readable(sock::TCPSocket)
    try
        eof(sock) && throw(EOFError())
    catch e
        e isa _Wake || rethrow()
        return false
    end
    return true
end

# Wakes all tasks waiting in `_wait_readable`. `sock.cond` is the condition on which
# `Base` parks tasks that wait for stream data; it is not public API (checked against
# Julia 1.10 and 1.13). `close(sock)` waits on the same condition, hence no wake-up once
# the transport is closed.
function _wake_readers!(t::_StreamTransport)
    isopen(t) || return nothing
    c = t.sock.cond
    lock(c)
    try
        notify(c, _Wake(); all = true, error = true)
    finally
        unlock(c)
    end
    return nothing
end

# Takes the bytes the socket has buffered and dispatches every complete frame. The caller
# holds the right to read.
function _drain!(t::_StreamTransport)
    bytesavailable(t.sock) > 0 || return nothing
    _take_input!(t, readavailable(t.sock))
    buf = t.rxbuf
    while true
        ext = _frame_extent(t, buf)
        ext === nothing && break
        skip, n = ext
        length(buf) >= n || break
        frame = buf[1:n]
        deleteat!(buf, 1:n)
        t.debug && @info "ADS receive" host = t.host frame = _hexdump(frame)
        h, payload = decode_ams_packet(view(frame, skip+1:n))
        _dispatch!(t, h, payload)
    end
    _input_ended(t) && throw(EOFError())
    return nothing
end

# TCPTransport framing: every AMS packet is preceded by the 6-byte AMS/TCP header.
_send_frame(t::TCPTransport, frame::Vector{UInt8}) = write(t.sock, frame)
_take_input!(t::TCPTransport, bytes::Vector{UInt8}) = append!(t.rxbuf, bytes)
function _frame_extent(t::TCPTransport, buf::Vector{UInt8})
    length(buf) >= AMS_TCP_HEADER_SIZE || return nothing
    len = decode_tcp_header(view(buf, 1:AMS_TCP_HEADER_SIZE); max_frame_size = t.max_frame_size)
    return AMS_TCP_HEADER_SIZE, AMS_TCP_HEADER_SIZE + Int(len)
end
_input_ended(::TCPTransport) = false
_release_wire!(::TCPTransport) = nothing

function _read_failure(e)
    e isa EOFError && return "connection closed by peer"
    e isa ProtocolError && return "protocol error: " * e.msg
    e isa Base.IOError && return "I/O error: " * sprint(showerror, e)
    return "internal error while reading: " * sprint(showerror, e)
end

# Closes the transport (idempotent) and immediately ends all waiting requests.
function _shutdown!(t::_StreamTransport, reason::AbstractString)
    waiting = lock(t.lock) do
        t.open || return _Pending[]
        t.open = false
        t.closereason = String(reason)
        w = collect(values(t.pending))
        empty!(t.pending)
        w
    end
    timer = t.idlecheck
    timer === nothing || close(timer)
    try
        close(t.sock)
    catch e
        # `_Wake`: a wake-up that was already under way, see `_wake_readers!`.
        e isa Union{Base.IOError,_Wake} || rethrow()
    end
    _release_wire!(t)
    for p in waiting
        put!(p.ch, ADSError(_CONN_LOST, "connection to $(t.host):$(t.tcp_port) ended: $reason"))
    end
    return nothing
end

"""
    close(t::Union{TCPTransport,TLSTransport})

Closes the connection. Idempotent and callable from any task/thread; requests still
waiting end with `ADSError(0x748)`.
"""
function Base.close(t::_StreamTransport)
    _shutdown!(t, "transport closed")
    return nothing
end

function _dispatch!(t::_StreamTransport, h::AmsHeader, payload::Vector{UInt8})
    if h.command == CMD_NOTIFICATION
        sink = @lock t.lock t.notification_sink
        if sink === nothing
            @lock t.lock t.dropped += 1
        else
            try
                # invokelatest: the receiver may be newer than the task running this.
                Base.invokelatest(sink, h, payload)
            catch e
                @error "BeckhoffADS: error in notification receiver" exception = (e, catch_backtrace())
            end
        end
        return nothing
    end
    if (h.stateflags & 0x0001) == 0
        # Not a response (e.g. a request from the device to us): not served.
        @lock t.lock t.dropped += 1
        return nothing
    end
    if h.target != t.local_addr
        # Response to a foreign AMS address: not for us.
        @lock t.lock t.dropped += 1
        return nothing
    end
    p = lock(t.lock) do
        p = pop!(t.pending, h.invokeid, nothing)
        p === nothing && (t.dropped += 1)
        p
    end
    p === nothing && return nothing
    if p.cmd != h.command
        put!(p.ch, ADSError(0x0754, "response with command $(h.command) to request with command $(p.cmd)"))
    else
        put!(p.ch, (h, payload))
    end
    return nothing
end
