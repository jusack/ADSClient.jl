# Transport layer: abstract interface and AMS/TCP transport (`TCPTransport`).
#
# Receive loop (read header, check length, read exactly the announced length, match
# response -> waiting request via the invoke id, never hand out invoke id 0, discard unknown
# invoke ids, check the command id) based on AmsConnection.cpp from Beckhoff/ADS,
# © 2015 Beckhoff Automation GmbH & Co. KG, MIT.
#
# Differences from there: a frame with inconsistent lengths is a protocol error here that
# closes the connection (Beckhoff skips it); waiting requests are not tracked in slots per
# port but in a dict invoke id -> request; responses whose target address is not our own
# AMS address are discarded (Beckhoff checks only the target port). Unverified on hardware:
# that TwinCAT always sets the target to exactly the source address of the request.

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
        catch
        end
    end
    return nothing
end

_canceled_error(where) = ADSError(_NOT_CONNECTED, _ctx(where, "connection attempt canceled"))

# ---------------------------------------------------------------------------
# TCPTransport
# ---------------------------------------------------------------------------

# A waiting request. Exactly ONE party puts exactly ONE result into `ch`: whoever removes
# the entry from `t.pending` under `t.lock` (reader task, timer or connection teardown).
# Hence `put!` never blocks and there is no race between response and timer.
struct _Pending
    cmd::UInt16
    ch::Channel{Any}
end

struct _Timeout end

# A frame to send; the writer task sets `sent` as soon as it has been written.
const _Outgoing = Tuple{Vector{UInt8},Threads.Atomic{Bool}}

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

A reader task matches responses to waiting requests via the invoke id; several requests
from different tasks and threads may be outstanding at the same time. Sending goes
through a queue and a dedicated writer task, in the order of the requests (no task can
permanently overtake another when sending). On disconnect or protocol error the
transport is closed and all waiting requests end immediately with `ADSError(0x748)` (see
[`isdisconnected`](@ref)). The number of discarded responses (unknown or late invoke id,
foreign target address) is in `t.dropped`. If sending a request hangs longer than its
timeout (the peer no longer accepts data), the transport is closed.
"""
mutable struct TCPTransport <: AbstractTransport
    const sock::TCPSocket
    const host::String
    const tcp_port::Int
    const local_addr::AmsAddr
    const max_frame_size::Int
    const debug::Bool
    const lock::ReentrantLock       # protects all mutable fields below
    # Frames for the writer task. A lock around the (blocking) `write` would not be fair
    # under Julia 1.10: tasks in a tight loop overtake a waiting task there again and again
    # until its timeout expires. The queue is FIFO.
    const sendq::Channel{_Outgoing}
    const pending::Dict{UInt32,_Pending}
    next_invoke::UInt32
    open::Bool
    closereason::String
    dropped::Int
    notification_sink::Any          # `nothing` or function (header, payload) -> Any
    reader::Union{Task,Nothing}
    writer::Union{Task,Nothing}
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
        netid = if local_netid === nothing
            ip, _ = getsockname(sock)
            ip isa IPv4 || throw(ArgumentError(
                "local address $ip is not an IPv4 address; please pass `local_netid`"))
            AmsNetId(ip)
        else
            local_netid isa AmsNetId ? local_netid : AmsNetId(local_netid)
        end
    catch
        close(sock)
        rethrow()
    end
    t = TCPTransport(sock, hoststr, Int(tcp_port), AmsAddr(netid, lport), Int(max_frame_size),
                     debug, ReentrantLock(), Channel{_Outgoing}(Inf), Dict{UInt32,_Pending}(),
                     UInt32(0), true, "", 0, nothing, nothing, nothing)
    t.reader = Threads.@spawn _reader_loop(t)
    t.writer = Threads.@spawn _writer_loop(t)
    return t
end

# Name resolution with a timeout. IP addresses given as text are parsed without DNS.
# Otherwise `getaddrinfo` runs in its own task; on expiry that task is left behind until the
# system answers (it holds no socket and no lock).
function _resolve_host(host::AbstractString, secs::Float64, where)
    ip = try
        parse(IPAddr, host)
    catch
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
    if cancel !== nothing
        ok = lock(cancel.lock) do
            cancel.canceled && return false
            cancel.sock = sock
            true
        end
        if !ok
            close(sock)
            throw(_canceled_error(where))
        end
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
    wascanceled = cancel !== nothing && lock(cancel.lock) do
        cancel.sock = nothing
        cancel.canceled
    end
    if wascanceled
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

local_address(t::TCPTransport) = t.local_addr

Base.isopen(t::TCPTransport) = @lock t.lock t.open

"""
    set_notification_sink!(t::TCPTransport, f)

Registers `f(header::AmsHeader, payload::Vector{UInt8})` for incoming
DeviceNotifications (command 8); `nothing` removes the receiver. `f` runs in the
reader task and must return quickly (e.g. only put into a `Channel`). Without a
receiver, notifications are discarded.
"""
function set_notification_sink!(t::TCPTransport, f)
    @lock t.lock t.notification_sink = f
    return t
end

function Base.show(io::IO, t::TCPTransport)
    print(io, "TCPTransport(", t.host, ':', t.tcp_port, ", local ", t.local_addr, ", ",
          isopen(t) ? "open" : "closed", ')')
end

# Next free invoke id (call under t.lock): wraps from 0xFFFFFFFF to 1, 0 is never handed
# out, ids in use are skipped.
function _next_invoke!(t::TCPTransport)
    while true
        id = t.next_invoke == typemax(UInt32) ? UInt32(1) : t.next_invoke + UInt32(1)
        t.next_invoke = id
        haskey(t.pending, id) || return id
    end
end

# Removes request `id` from the waiting list; returns the entry or `nothing`.
_take_pending!(t::TCPTransport, id::UInt32) = @lock t.lock pop!(t.pending, id, nothing)

_closed_error(t::TCPTransport, context) =
    ADSError(_CONN_LOST, _ctx(context, "connection to $(t.host):$(t.tcp_port) " *
                                       "not open ($(t.closereason))"))

function request(t::TCPTransport, target::AmsAddr, cmd::Integer, payload::AbstractVector{UInt8};
                 timeout::Union{Real,Dates.FixedPeriod} = 5, context::AbstractString = "")
    secs = _seconds(timeout)
    cmd16 = _u16(cmd, "command")
    ch = Channel{Any}(1)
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
    timer = Timer(secs) do _
        p = _take_pending!(t, id)
        p === nothing || put!(p.ch, _Timeout())
        # Sending still hangs (send buffer full, peer is not reading): the connection is
        # unusable. Closing aborts the blocked `write`.
        sent[] || _shutdown!(t, "sending hung for longer than $(secs) s")
    end
    try
        try
            put!(t.sendq, (frame, sent))
        catch e
            # Queue closed: the transport has been torn down in the meantime; `_shutdown!`
            # has already finished the request with the connection error.
            e isa InvalidStateException || rethrow()
        end
        r = take!(ch)
        if r isa _Timeout
            throw(ADSError(0x0745, _ctx(context, "no response after $(secs) s")))
        elseif r isa ADSError
            throw(isempty(context) ? r : ADSError(r.code, _ctx(context, r.context)))
        elseif r isa Exception
            throw(r)
        end
        h, data = r::Tuple{AmsHeader,Vector{UInt8}}
        h.errorcode == 0 || throw(ADSError(h.errorcode, context))
        return data
    finally
        close(timer)
    end
end

# Writer task: sends the frames from the queue in order. A write error ends the transport
# (all waiting requests end with the connection error).
function _writer_loop(t::TCPTransport)
    try
        for (frame, sent) in t.sendq
            write(t.sock, frame)
            sent[] = true
        end
    catch e
        _shutdown!(t, "sending failed: " * sprint(showerror, e))
    end
    return nothing
end

# Closes the transport (idempotent) and immediately ends all waiting requests.
function _shutdown!(t::TCPTransport, reason::AbstractString)
    waiting = lock(t.lock) do
        t.open || return _Pending[]
        t.open = false
        t.closereason = String(reason)
        w = collect(values(t.pending))
        empty!(t.pending)
        w
    end
    close(t.sendq)
    try
        close(t.sock)
    catch
    end
    for p in waiting
        put!(p.ch, ADSError(_CONN_LOST, "connection to $(t.host):$(t.tcp_port) ended: $reason"))
    end
    return nothing
end

"""
    close(t::TCPTransport)

Closes the connection. Idempotent and callable from any task/thread; requests still
waiting end with `ADSError(0x748)`. Waits for the reader and writer tasks to finish
(unless called from one of them).
"""
function Base.close(t::TCPTransport)
    _shutdown!(t, "transport closed")
    for task in (t.reader, t.writer)
        if task !== nothing && task !== current_task()
            wait(task)
        end
    end
    return nothing
end

function _reader_loop(t::TCPTransport)
    reason = "disconnected"
    try
        hdr = Vector{UInt8}(undef, AMS_TCP_HEADER_SIZE)
        while true
            read!(t.sock, hdr)
            len = decode_tcp_header(hdr; max_frame_size = t.max_frame_size)
            body = Vector{UInt8}(undef, len)
            read!(t.sock, body)
            t.debug && @info "ADS receive" host = t.host frame = _hexdump(vcat(hdr, body))
            h, payload = decode_ams_packet(body)
            _dispatch!(t, h, payload)
        end
    catch e
        reason = if e isa EOFError
            "connection closed by peer"
        elseif e isa ProtocolError
            "protocol error: " * e.msg
        elseif e isa Base.IOError
            "I/O error: " * sprint(showerror, e)
        else
            "internal error in reader task: " * sprint(showerror, e)
        end
        if !(e isa EOFError || e isa ProtocolError || e isa Base.IOError) && isopen(t)
            @error "BeckhoffADS: unexpected error in reader task" exception = (e, catch_backtrace())
        end
    finally
        _shutdown!(t, reason)
    end
    return nothing
end

function _dispatch!(t::TCPTransport, h::AmsHeader, payload::Vector{UInt8})
    if h.command == CMD_NOTIFICATION
        sink = @lock t.lock t.notification_sink
        if sink === nothing
            @lock t.lock t.dropped += 1
        else
            try
                # invokelatest: the receiver may be defined after the reader task started.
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
