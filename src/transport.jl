# Transport layer: abstract interface, the request/receive machinery shared by the
# stream-based transports, and the AMS/TCP transport (`TCPTransport`). The Secure ADS
# transport (`TLSTransport`, secureads.jl) uses the same machinery with a different framing;
# the transport to the local AMS router over its Unix domain socket (`UnixSocketTransport`,
# unixsocket.jl) uses it with the AMS/TCP framing.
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
# a dedicated task per connection instead of a thread.
# TwinCAT 3.1.4026 (over Secure ADS) sets the target of a response to exactly the source
# address of the request.

"""
    AbstractTransport

Interface for the path to an ADS device. A transport implements
[`request`](@ref), `Base.close`, `Base.isopen` and [`local_address`](@ref); for
notifications ([`subscribe`](@ref)) also [`set_notification_sink!`](@ref).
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
    sock::Union{Nothing,IO}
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
function _track!(c::Union{Nothing,_ConnectCancel}, sock::IO)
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

# A transport over one stream socket that carries AMS packets. Subtypes have the fields
# `sock`, `local_addr`, `max_frame_size`, `debug`, `lock`, `pending`, `rxbuf`,
# `next_invoke`, `open`, `closereason`, `dropped`, `notification_sink` and `reader` (see
# the field comments of `TCPTransport`) and implement
# - `_peer(t)`: the peer as text for messages; by default `host:tcp_port` from the fields
#   `host` and `tcp_port`;
# - `_send_frame(t, frame)`: send a frame built by `encode_frame` (with AMS/TCP header);
# - `_take_input!(t, bytes)`: append the bytes read from the socket to `t.rxbuf` as
#   plaintext AMS stream data;
# - `_frame_extent(t, buf)`: `nothing` while `buf` does not yet hold the length
#   information of the next frame, otherwise `(skip, n)`: the frame occupies `buf[1:n]`
#   and its AMS packet starts after `skip` bytes;
# - `_input_ended(t)`: `true` once the peer has ended the stream at the protocol level;
# - `_release_wire!(t)`: free resources after the socket has been closed.
# Only the reader task (`_read_loop`) reads the socket and touches `rxbuf`. It waits on the
# socket alone, so `_take_input!` must not leave received data buffered elsewhere.
#
# A task that waits for data on a `TCPSocket` must never be interrupted from outside, for
# example by throwing an exception into it through the stream's condition: the stream code
# in Base does not support that, and the whole process can hang. The reader therefore
# stops only when data arrives or the socket is closed, and requests never wait on the
# socket.
abstract type _StreamTransport <: AbstractTransport end

# A waiting request. Exactly ONE party puts exactly ONE result into `ch`: whoever removes
# the entry from `t.pending` under `t.lock` (the reader task, the timer or connection
# teardown). Hence there is no race between response and timer, and with room for one item
# `put!` never blocks.
struct _Pending
    cmd::UInt16
    ch::Channel{Any}
end

struct _Timeout end

"""
    TCPTransport(host, tcp_port = ADS_TCP_PORT; local_netid = nothing, local_port = rand(30000:32767),
                 connect_timeout = 5, max_frame_size = MAX_FRAME_SIZE, debug = false,
                 register_port = nothing)

AMS/TCP connection to an ADS device (or its router) at `host:tcp_port`.

- `local_netid = nothing`: own NetId derived from the local IPv4 address of the socket
  (`a.b.c.d.1.1`). It must match the route on the controller.
- `register_port`: register an AMS port at the local AMS router (`true`), as an ADS client
  on the computer of the router must; the router assigns the own address, which then
  replaces `local_netid` and `local_port`, and closing releases the port. `nothing`
  (default): register if `host` is a loopback address and `tcp_port == ADS_TCP_PORT`.
  A router that does not accept local clients over TCP closes the connection, and the
  constructor throws `ADSError(0x748)`. The TwinCAT user-mode runtime (3.1.4026) does so;
  connect to it with [`UnixSocketTransport`](@ref).
- `connect_timeout`: seconds (`Real`) or `Dates.FixedPeriod`; on expiry
  `ADSError(0x274C)`, on a refused connection `ADSError(0x274D)`.
- `max_frame_size`: upper limit for the length of received packets.
- `debug = true`: log sent and received frames as hex via `@info`.

Responses are matched to waiting requests via the invoke id; several requests from
different tasks and threads may be outstanding at the same time. A request writes its
frame from its own task and waits for its response; one task per transport reads the
socket and hands responses and notifications on as they arrive. On disconnect or
protocol error the transport is closed and all waiting requests end immediately with
`ADSError(0x748)` (see [`isdisconnected`](@ref)); a connection that the peer closes is
noticed right away, also while no request is waiting. The number of discarded responses
(unknown or late invoke id, foreign target address) is in `t.dropped`. If sending a
request hangs longer than its timeout (the peer no longer accepts data), the transport is
closed.
"""
mutable struct TCPTransport <: _StreamTransport
    const sock::TCPSocket
    const host::String
    const tcp_port::Int
    const local_addr::AmsAddr
    const registered::Bool          # AMS port registered at the local AMS router
    const max_frame_size::Int
    const debug::Bool
    const lock::ReentrantLock       # protects all mutable fields below except `rxbuf`
    const pending::Dict{UInt32,_Pending}
    # Received bytes that do not yet form a complete frame. Only the reader task touches it.
    const rxbuf::Vector{UInt8}
    next_invoke::UInt32
    open::Bool
    closereason::String
    dropped::Int
    notification_sink::Any          # `nothing` or function (header, payload) -> Any
    reader::Union{Task,Nothing}     # runs `_read_loop`
end

function TCPTransport(host::Union{AbstractString,IPAddr}, tcp_port::Integer = ADS_TCP_PORT;
                      local_netid::Union{Nothing,AmsNetId,AbstractString} = nothing,
                      local_port::Integer = rand(30000:32767),
                      connect_timeout::Union{Real,Dates.FixedPeriod} = 5,
                      max_frame_size::Integer = MAX_FRAME_SIZE,
                      debug::Bool = false,
                      register_port::Union{Nothing,Bool} = nothing,
                      _cancel::Union{Nothing,_ConnectCancel} = nothing)
    0 < tcp_port <= 65535 || throw(ArgumentError("TCP port outside 1–65535: $tcp_port"))
    AMS_HEADER_SIZE <= max_frame_size <= MAX_FRAME_SIZE ||
        throw(ArgumentError("max_frame_size must be between $AMS_HEADER_SIZE and $MAX_FRAME_SIZE"))
    lport = _port16(local_port)
    ctimeout = _seconds(connect_timeout)
    hoststr = string(host)
    sock = _connect_with_timeout(host, Int(tcp_port), ctimeout, _cancel)
    local addr::AmsAddr
    register = false
    try
        Sockets.nagle(sock, false)
        register = something(register_port, _is_loopback(sock) && tcp_port == ADS_TCP_PORT)
        addr = if register
            _register_port(sock, local_netid, ctimeout, "connect $(hoststr):$(tcp_port)",
                           _TCP_REGISTER_HINT)
        else
            AmsAddr(_local_netid(sock, local_netid), lport)
        end
    catch
        close(sock)
        rethrow()
    end
    t = TCPTransport(sock, hoststr, Int(tcp_port), addr, register, Int(max_frame_size),
                     debug, ReentrantLock(), Dict{UInt32,_Pending}(), UInt8[],
                     UInt32(0), true, "", 0, nothing, nothing)
    _start_reader!(t)
    return t
end

function _is_loopback(sock::TCPSocket)
    ip, _ = getpeername(sock)
    return ip isa IPv4 ? (ip.host >> 24) == 127 : ip == ip"::1"
end

const _TCP_REGISTER_HINT = "; a TwinCAT user-mode runtime accepts local clients only on its " *
    "Unix domain socket (`ADSConnection(...; socket)`, `UnixSocketTransport`)"

# Registers an AMS port at the local AMS router and returns the address it assigned. A given
# `local_netid` must be the NetId of the router (a reconnect passes the one assigned before).
# `hint` is appended to the error if the router closes the connection.
function _register_port(sock::IO, local_netid, secs::Float64, where, hint::AbstractString = "")
    write(sock, encode_port_connect(0))
    task = Threads.@spawn read(sock, AMS_TCP_HEADER_SIZE + 8)
    if timedwait(() -> istaskdone(task), secs; pollint = 0.005) !== :ok
        close(sock)     # ends the read
        throw(ADSError(_WSA_TIMEDOUT, _ctx(where, "the local AMS router assigned no AMS port within $(secs) s")))
    end
    bytes = try
        fetch(task)
    catch
        UInt8[]
    end
    length(bytes) == AMS_TCP_HEADER_SIZE + 8 || throw(ADSError(_CONN_LOST, _ctx(where,
        "the local AMS router closed the connection instead of assigning an AMS port" * hint)))
    addr = decode_port_connect_response(bytes)
    if local_netid !== nothing
        given = local_netid isa AmsNetId ? local_netid : AmsNetId(local_netid)
        given == addr.netid || throw(ArgumentError(
            "local_netid $given differs from the NetId $(addr.netid) of the local AMS router"))
    end
    return addr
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
DeviceNotifications (command 8); `nothing` removes the receiver. `f` runs in the
transport's reader task and must return quickly (e.g. only put into a `Channel`): no
response is delivered while it runs.
Without a receiver, notifications are discarded. An [`ADSConnection`](@ref) installs its
own receiver on each of its transports (see [`subscribe`](@ref)).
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

_peer(t::_StreamTransport) = string(t.host, ':', t.tcp_port)

_closed_error(t::_StreamTransport, context) =
    ADSError(_CONN_LOST, _ctx(context, "connection to $(_peer(t)) not open ($(t.closereason))"))

function request(t::_StreamTransport, target::AmsAddr, cmd::Integer, payload::AbstractVector{UInt8};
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
    t.debug && @info "ADS send" peer = _peer(t) invokeid = id cmd = Int(cmd16) frame = _hexdump(frame)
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
        r = take!(ch)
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
    end
end

# Starts the reader task of a newly constructed transport.
function _start_reader!(t::_StreamTransport)
    t.reader = Threads.@spawn _read_loop(t)
    return t
end

# Reads the socket until the transport is closed: waits for data (or the end of the
# connection), then dispatches every complete frame. A broken connection or frame closes
# the transport, which ends all waiting requests.
function _read_loop(t::_StreamTransport)
    try
        while isopen(t)
            eof(t.sock) && throw(EOFError())
            _drain!(t)
        end
    catch e
        if !(e isa Union{EOFError,ProtocolError,Base.IOError}) && isopen(t)
            @error "ADSClient: unexpected error while reading" exception = (e, catch_backtrace())
        end
        _shutdown!(t, _read_failure(e))
    end
    return nothing
end

# Takes the bytes the socket has buffered and dispatches every complete frame. Called by
# the reader task only.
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
        t.debug && @info "ADS receive" peer = _peer(t) frame = _hexdump(frame)
        skip == n && continue    # no AMS packet
        h, payload = decode_ams_packet(view(frame, skip+1:n))
        _dispatch!(t, h, payload)
    end
    _input_ended(t) && throw(EOFError())
    return nothing
end

# TCPTransport framing: every AMS packet is preceded by the 6-byte AMS/TCP header. A note of
# the local AMS router about its state has no AMS packet; it is skipped as a whole.
_send_frame(t::TCPTransport, frame::Vector{UInt8}) = write(t.sock, frame)
_take_input!(t::TCPTransport, bytes::Vector{UInt8}) = append!(t.rxbuf, bytes)
_frame_extent(t::TCPTransport, buf::Vector{UInt8}) = _ams_tcp_extent(buf, t.registered, t.max_frame_size)
function _ams_tcp_extent(buf::Vector{UInt8}, registered::Bool, max_frame_size::Int)
    length(buf) >= AMS_TCP_HEADER_SIZE || return nothing
    if registered && UInt16(buf[1]) | UInt16(buf[2]) << 8 == AMS_TCP_ROUTER_NOTE
        n = AMS_TCP_HEADER_SIZE + Int(ltoh(reinterpret(UInt32, buf[3:6])[1]))
        return n, n
    end
    len = decode_tcp_header(view(buf, 1:AMS_TCP_HEADER_SIZE); max_frame_size)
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
    try
        close(t.sock)
    catch e
        e isa Base.IOError || rethrow()
    end
    _release_wire!(t)
    for p in waiting
        put!(p.ch, ADSError(_CONN_LOST, "connection to $(_peer(t)) ended: $reason"))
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

Base.close(t::TCPTransport) = _close_registered(t, t.registered)

# Closes a transport with AMS/TCP framing; a registered AMS port is released first.
function _close_registered(t::_StreamTransport, registered::Bool)
    if registered && isopen(t)
        try
            write(t.sock, encode_port_close(t.local_addr.port))
        catch e
            e isa Base.IOError || rethrow()
        end
    end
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
                @error "ADSClient: error in notification receiver" exception = (e, catch_backtrace())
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
