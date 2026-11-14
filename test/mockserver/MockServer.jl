# ADS test device over AMS/TCP for the tests (not part of the package).
#
# Uses the encoding functions from BeckhoffADS (protocol.jl), always listens on
# 127.0.0.1 on a port assigned by the operating system and serves several clients
# at the same time. Fault injection for robustness tests via fields and functions.

module MockServer

using Sockets
using BeckhoffADS
using BeckhoffADS: AmsHeader, DeviceInfo, ProtocolError, encode_frame, decode_tcp_header,
                   decode_ams_packet, AMS_TCP_HEADER_SIZE, AMS_RESPONSE,
                   CMD_READ_DEVICE_INFO, CMD_READ, CMD_WRITE, CMD_READ_STATE,
                   CMD_WRITE_CONTROL, CMD_ADD_NOTIFICATION, CMD_DELETE_NOTIFICATION,
                   CMD_READ_WRITE,
                   decode_read_device_info_request, encode_read_device_info_response,
                   decode_read_request, encode_read_response,
                   decode_write_request, encode_write_response,
                   decode_read_state_request, encode_read_state_response,
                   decode_write_control_request, encode_write_control_response,
                   decode_add_notification_request, encode_add_notification_response,
                   decode_delete_notification_request, encode_delete_notification_response,
                   decode_readwrite_request, encode_readwrite_response,
                   ADSIGRP_M_RW, ADSIGRP_M_SIZE, ADSIGRP_SYM_HNDBYNAME, ADSIGRP_SYM_VALBYHND,
                   ADSIGRP_SYM_RELEASEHND, ADSIGRP_SYM_INFOBYNAMEEX, ADSIGRP_SYM_VERSION,
                   ADSIGRP_SUMUP_READ, ADSIGRP_SUMUP_WRITE, ADSIGRP_SUMUP_READWRITE,
                   SymbolInfo, encode_symbol_entry

# ADS return codes (numbers from src/errors.jl)
const ERR_TARGETPORTNOTFOUND = 0x0006
const ERR_TARGETMACHINENOTFOUND = 0x0007
const ERR_UNKNOWNCMDID = 0x0008
const ADSERR_DEVICE_SRVNOTSUPP = 0x0701
const ADSERR_DEVICE_INVALIDGRP = 0x0702
const ADSERR_DEVICE_INVALIDOFFSET = 0x0703
const ADSERR_DEVICE_INVALIDSIZE = 0x0705
const ADSERR_DEVICE_INVALIDPARM = 0x070B
const ADSERR_DEVICE_SYMBOLNOTFOUND = 0x0710
const ADSERR_DEVICE_SYMBOLVERSIONINVALID = 0x0711

"IndexGroup under which the mock server stores the data of its symbols (arbitrary choice)."
const SYMBOL_AREA = UInt32(0x4040)

# All sum command groups; rejected as sub-commands (no nesting).
const SUM_GROUPS = UInt32(0xF080):UInt32(0xF086)

"Upper limit for incoming packets at the mock server."
const SERVER_MAX_FRAME = 1024 * 1024

"""
Named variable in the mock server's symbol table. The data is also available under
`SYMBOL_AREA` starting at `offset` (readable and writable via Read/Write).
"""
mutable struct MockSymbol
    name::String
    typename::String
    data::Vector{UInt8}
    offset::UInt32
    datatype::UInt32
    flags::UInt32
    comment::String
end

"""
    Server

Running mock server. Mutable fields for fault injection:

- `delay::Float64`: response delay in seconds (0 = immediate)
- `drop_responses::Bool`: do not send responses at all
- `fragment::Int`: send responses in pieces of this size (0 = off), with
  `fragment_pause` seconds between the pieces (0: only `yield()`)
- `max_sum_entries::Int`: a sum command with more sub-commands is rejected (0x70B)
- `readwrite_hook`: `nothing` or `f(group, offset, result, data) -> (result, data)`;
  modifies every ReadWrite response (e.g. broken sum responses)
- `info_extra::Vector{UInt8}`: extra bytes at the end of every `AdsSymbolEntry`
- `accept_close::Bool`: close new connections immediately after accepting them
- broken responses: see [`inject!`](@ref); "black hole" (accepts, never responds):
  `drop_responses = true`

Counters and capture: `request_count`, `accept_count`, `frames` (the last
`max_frames` received raw frames, including the AMS/TCP header).
"""
mutable struct Server
    netid::AmsNetId
    port::UInt16
    devicename::String
    version::VersionNumber
    listener::Sockets.TCPServer
    tcp_port::Int
    lock::ReentrantLock
    adsstate::AdsState
    devstate::UInt16
    memory::Vector{UInt8}
    symbols::Dict{String,MockSymbol}
    handles::Dict{UInt32,MockSymbol}
    stale_handles::Set{UInt32}
    next_handle::UInt32
    next_symoffset::UInt32
    symversion::UInt8
    clients::Vector{TCPSocket}
    tasks::Vector{Task}
    accept_task::Union{Task,Nothing}
    running::Bool
    closed::Bool
    # Fault injection
    delay::Float64
    drop_responses::Bool
    fragment::Int
    fragment_pause::Float64
    max_sum_entries::Int
    readwrite_hook::Any
    info_extra::Vector{UInt8}
    accept_close::Bool
    fault::Symbol
    fault_n::Int
    fault_arg::Any
    held::Union{Nothing,Tuple{TCPSocket,Vector{UInt8}}}
    # Observation
    accept_count::Int
    request_count::Int
    frames::Vector{Vector{UInt8}}
    max_frames::Int
end

"First assigned symbol handle (minus 1); `restart!` starts counting from here again."
const FIRST_HANDLE = UInt32(0x10000000)

"""
    MockServer.start(; netid = netid"5.1.2.3.1.1", port = 851, devicename = "MockPLC",
                     version = v"3.1.4024", memsize = 65536, tcp_port = 0) -> Server

Starts the server on 127.0.0.1; with `tcp_port = 0` on a free port
(`server.tcp_port`).
"""
function start(; netid::AmsNetId = netid"5.1.2.3.1.1", port::Integer = 851,
               devicename::AbstractString = "MockPLC", version::VersionNumber = v"3.1.4024",
               memsize::Integer = 65536, tcp_port::Integer = 0)
    listener = listen(ip"127.0.0.1", tcp_port)
    _, lport = getsockname(listener)
    s = Server(netid, UInt16(port), String(devicename), version, listener, Int(lport),
               ReentrantLock(), ADSSTATE_RUN, 0x0000, zeros(UInt8, memsize),
               Dict{String,MockSymbol}(), Dict{UInt32,MockSymbol}(), Set{UInt32}(),
               FIRST_HANDLE, UInt32(0x1000), 0x01,
               TCPSocket[], Task[], nothing, true, false,
               0.0, false, 0, 0.001, 500, nothing, UInt8[], false, :none, 0, nothing, nothing,
               0, 0, Vector{UInt8}[], 100)
    s.accept_task = Threads.@spawn _accept_loop(s, listener)
    return s
end

"""
    stop!(server)

Stops the server like a computer that has been switched off: closes the listener (the port
is free immediately, connection attempts are refused), disconnects all clients and waits
for all tasks to finish. Symbols and memory are kept. Idempotent.
"""
function stop!(s::Server)
    tasks = lock(s.lock) do
        s.running || return Task[]
        s.running = false
        t = copy(s.tasks)
        empty!(s.tasks)
        s.accept_task === nothing || push!(t, s.accept_task)
        s.accept_task = nothing
        s.held = nothing
        t
    end
    try
        close(s.listener)
    catch
    end
    disconnect_clients!(s)
    for t in tasks
        try
            wait(t)
        catch
        end
    end
    return nothing
end

"""
    restart!(server; reset_handles = true)

Simulates a restart of the controller on the same TCP port: [`stop!`](@ref) (unless
already stopped), then listen again. With `reset_handles`, all handles are forgotten and
handle numbers start over (so an old number can point to a different symbol). Symbols,
values and the symbol version are kept.
"""
function restart!(s::Server; reset_handles::Bool = true)
    s.closed && throw(ArgumentError("server is closed"))
    stop!(s)
    if reset_handles
        lock(s.lock) do
            empty!(s.handles)
            empty!(s.stale_handles)
            s.next_handle = FIRST_HANDLE
        end
    end
    listener = listen(ip"127.0.0.1", s.tcp_port)
    lock(s.lock) do
        s.listener = listener
        s.running = true
        s.accept_task = Threads.@spawn _accept_loop(s, listener)
    end
    return s
end

"""
    inject!(server, fault::Symbol; n = 1, arg = 0)

Corrupts the next `n` responses (`n = -1`: all; `fault = :none` switches off):

- `:cut`: send only the first `arg` bytes, then close the connection
- `:glue`: hold back the response and send it together with the next response on the
  same connection in a single `write`
- `:duplicate`: send the response twice
- `:tcp_length`: set the length field in the AMS/TCP header to `arg` (`arg` a number or a
  function old value -> new value)
- `:ams_length`: the same for the length field in the AMS header
- `:reserved`: reserved bytes in the AMS/TCP header ≠ 0
- `:invoke`: shift the invoke id by `arg` (`arg = 0`: by 1000)
- `:target`: response to a foreign target address (NetId modified)
"""
function inject!(s::Server, fault::Symbol; n::Integer = 1, arg = 0)
    fault in (:none, :cut, :glue, :duplicate, :tcp_length, :ams_length, :reserved, :invoke,
              :target) || throw(ArgumentError("unknown fault $fault"))
    lock(s.lock) do
        s.fault = fault
        s.fault_n = fault === :none ? 0 : n
        s.fault_arg = arg
    end
    return s
end

function Base.show(io::IO, s::Server)
    print(io, "MockServer.Server(127.0.0.1:", s.tcp_port, ", ", AmsAddr(s.netid, s.port),
          s.closed ? ", closed" : "", ')')
end

"""
    close(server)

Shuts the server down permanently: the listener (port free immediately), all client
connections and their tasks. Idempotent.
"""
function Base.close(s::Server)
    @lock s.lock s.closed = true
    stop!(s)
    return nothing
end

"""
    disconnect_clients!(server)

Disconnects all clients abruptly; the server keeps accepting new connections.
"""
function disconnect_clients!(s::Server)
    socks = lock(s.lock) do
        c = copy(s.clients)
        empty!(s.clients)
        c
    end
    for c in socks
        try
            close(c)
        catch
        end
    end
    return nothing
end

"""
    send_raw!(server, bytes)

Sends `bytes` unchanged to all connected clients.
"""
function send_raw!(s::Server, bytes::AbstractVector{UInt8})
    socks = @lock s.lock copy(s.clients)
    for c in socks
        try
            write(c, bytes)
        catch
        end
    end
    return nothing
end

"""
    add_symbol!(server, name, typename, size; value = zeros(UInt8, size), comment = "",
                datatype = 0, flags = 0)

Adds a named variable (the name is case-insensitive) or replaces it (new memory
location; existing handles keep pointing to the old one).
"""
function add_symbol!(s::Server, name::AbstractString, typename::AbstractString, size::Integer;
                     value::AbstractVector{UInt8} = zeros(UInt8, size),
                     comment::AbstractString = "", datatype::Integer = 0, flags::Integer = 0)
    length(value) == size || throw(ArgumentError("value has $(length(value)) bytes instead of $size"))
    lock(s.lock) do
        off = s.next_symoffset
        step = max(Int(size), 1)
        s.next_symoffset += UInt32(step + (8 - step % 8) % 8)
        s.symbols[lowercase(name)] = MockSymbol(String(name), String(typename),
                                                Vector{UInt8}(value), off, UInt32(datatype),
                                                UInt32(flags), String(comment))
    end
    return nothing
end

"""
    add_typed_symbol!(server, name, typename, value; encoding = :windows1252, comment = "")

Convenience variant: size and bytes come from the package's codec (`typename` must be a
type that the codec knows).
"""
function add_typed_symbol!(s::Server, name::AbstractString, typename::AbstractString, value;
                           encoding::Symbol = :windows1252, comment::AbstractString = "")
    pt = BeckhoffADS._parse_plctype(typename)
    pt === nothing && throw(ArgumentError("the codec does not know the type $typename"))
    bytes = BeckhoffADS.encode(pt, value; encoding)
    return add_symbol!(s, name, typename, length(bytes); value = bytes, comment)
end

"""
    set_symbol_value!(server, name, bytes)

Sets the memory content of a variable (raw bytes; the length must match).
"""
function set_symbol_value!(s::Server, name::AbstractString, bytes::AbstractVector{UInt8})
    lock(s.lock) do
        sym = s.symbols[lowercase(name)]
        length(bytes) == length(sym.data) || throw(ArgumentError("wrong length"))
        copyto!(sym.data, bytes)
    end
    return nothing
end

"""
    set_value!(server, name, value; encoding = :windows1252)

Sets the value of a variable via the package's codec.
"""
function set_value!(s::Server, name::AbstractString, value; encoding::Symbol = :windows1252)
    tn = @lock s.lock s.symbols[lowercase(name)].typename
    return set_symbol_value!(s, name,
                             BeckhoffADS.encode(BeckhoffADS._parse_plctype(tn), value; encoding))
end

"""
    get_value(server, name; encoding = :windows1252)

Value of a variable via the package's codec.
"""
function get_value(s::Server, name::AbstractString; encoding::Symbol = :windows1252)
    tn, data = lock(s.lock) do
        sym = s.symbols[lowercase(name)]
        sym.typename, copy(sym.data)
    end
    return BeckhoffADS.decode(BeckhoffADS._parse_plctype(tn), data; encoding)
end

"""
    remove_symbol!(server, name)

Removes a variable from the symbol table (existing handles stay valid until
`bump_symbol_version!` invalidates them).
"""
function remove_symbol!(s::Server, name::AbstractString)
    @lock s.lock delete!(s.symbols, lowercase(name))
    return nothing
end

"""
    bump_symbol_version!(server)

Simulates a newly loaded PLC program: the symbol version increases, all existing handles
become invalid (accesses to them return 0x711), new handles work.
"""
function bump_symbol_version!(s::Server)
    lock(s.lock) do
        union!(s.stale_handles, keys(s.handles))
        empty!(s.handles)
        s.symversion += 0x01
    end
    return nothing
end

"""
    symbol_value(server, name) -> Vector{UInt8}

Current memory content of a variable (copy).
"""
symbol_value(s::Server, name::AbstractString) = @lock s.lock copy(s.symbols[lowercase(name)].data)

"Number of currently assigned symbol handles."
handle_count(s::Server) = @lock s.lock length(s.handles)

"Number of currently connected clients (disconnected ones are removed when their task ends)."
client_count(s::Server) = @lock s.lock length(s.clients)

"Copy of the most recently received raw frames."
received_frames(s::Server) = @lock s.lock copy(s.frames)

# ---------------------------------------------------------------------------
# Network
# ---------------------------------------------------------------------------

function _accept_loop(s::Server, listener::Sockets.TCPServer)
    while true
        sock = try
            accept(listener)
        catch
            break
        end
        Sockets.nagle(sock, false)
        ok = lock(s.lock) do
            (s.running && s.listener === listener) || return false
            s.accept_count += 1
            s.accept_close && return false
            push!(s.clients, sock)
            filter!(!istaskdone, s.tasks)
            push!(s.tasks, Threads.@spawn _client_loop(s, sock))
            true
        end
        ok || close(sock)
    end
    return nothing
end

function _client_loop(s::Server, sock::TCPSocket)
    wlock = ReentrantLock()
    try
        hdr = Vector{UInt8}(undef, AMS_TCP_HEADER_SIZE)
        while true
            read!(sock, hdr)
            len = decode_tcp_header(hdr; max_frame_size = SERVER_MAX_FRAME)
            body = Vector{UInt8}(undef, len)
            read!(sock, body)
            h, payload = decode_ams_packet(body)
            delay, drop = lock(s.lock) do
                s.request_count += 1
                push!(s.frames, vcat(hdr, body))
                length(s.frames) > s.max_frames && popfirst!(s.frames)
                s.delay, s.drop_responses
            end
            resp = _respond(s, h, payload)
            drop && continue
            if delay > 0
                # Delayed response in its own task so that further requests do not wait.
                t = Threads.@spawn begin
                    sleep(delay)
                    _send(s, sock, wlock, resp)
                end
                @lock s.lock (filter!(!istaskdone, s.tasks); push!(s.tasks, t))
            else
                _send(s, sock, wlock, resp)
            end
        end
    catch e
        # EOF, broken frame (ProtocolError) or closed socket: close the connection, the
        # server keeps running.
        if !(e isa EOFError || e isa ProtocolError || e isa Base.IOError)
            @error "MockServer: error in the client task" exception = (e, catch_backtrace())
        end
    finally
        try
            close(sock)
        catch
        end
        @lock s.lock filter!(c -> c !== sock, s.clients)
    end
    return nothing
end

# Next fault (under s.lock): `(fault, arg)`.
function _take_fault!(s::Server)
    s.fault_n == 0 && return :none, nothing
    s.fault_n > 0 && (s.fault_n -= 1)
    f, a = s.fault, s.fault_arg
    s.fault_n == 0 && (s.fault = :none)
    return f, a
end

function _patch_u32!(frame::Vector{UInt8}, pos::Int, arg)
    old = _from_u32le(view(frame, pos:pos+3))
    v = arg isa Function ? Base.invokelatest(arg, old) : arg   # the function is usually newer than the task
    frame[pos:pos+3] = _u32le(UInt32(v))
    return frame
end

function _send(s::Server, sock::TCPSocket, wlock::ReentrantLock, frame::Vector{UInt8})
    frag, pause, fault, arg, held = lock(s.lock) do
        f, a = _take_fault!(s)
        h = nothing
        if f !== :glue && s.held !== nothing && s.held[1] === sock
            h = s.held[2]
            s.held = nothing
        end
        f === :glue && (s.held = (sock, frame))
        (s.fragment, s.fragment_pause, f, a, h)
    end
    fault === :glue && return nothing
    frame = copy(frame)
    if fault === :tcp_length
        _patch_u32!(frame, 3, arg)
    elseif fault === :ams_length
        _patch_u32!(frame, 6 + 21, arg)
    elseif fault === :reserved
        frame[1] = 0x01
    elseif fault === :invoke
        _patch_u32!(frame, 6 + 29, x -> x + UInt32(arg == 0 ? 1000 : arg))
    elseif fault === :target
        frame[7] ⊻= 0xff
    end
    held === nothing || (frame = vcat(held, frame))
    try
        lock(wlock) do
            if fault === :cut
                write(sock, frame[1:min(Int(arg), length(frame))])
                close(sock)
            elseif frag > 0
                for i in 1:frag:length(frame)
                    write(sock, frame[i:min(i + frag - 1, length(frame))])
                    i + frag <= length(frame) && (pause > 0 ? sleep(pause) : yield())
                end
            else
                write(sock, frame)
                fault === :duplicate && write(sock, frame)
            end
        end
    catch
        # Client gone: nothing to do.
    end
    return nothing
end

# Builds the response frame for a request.
function _respond(s::Server, h::AmsHeader, payload::Vector{UInt8})
    amserr = UInt32(0)
    out = UInt8[]
    if h.target.netid != s.netid
        amserr = ERR_TARGETMACHINENOTFOUND
    elseif h.target.port != s.port
        amserr = ERR_TARGETPORTNOTFOUND
    else
        amserr, out = _dispatch(s, h.command, payload)
    end
    return encode_frame(h.source, h.target, h.command, AMS_RESPONSE, h.invokeid, out;
                        errorcode = amserr)
end

# Returns (AMS error code, response payload).
function _dispatch(s::Server, cmd::UInt16, payload::Vector{UInt8})
    try
        if cmd == CMD_READ_DEVICE_INFO
            decode_read_device_info_request(payload)
            return 0x0, encode_read_device_info_response(0, DeviceInfo(s.devicename, s.version))
        elseif cmd == CMD_READ
            g, o, n = decode_read_request(payload)
            res, data = handle_read(s, g, o, n)
            return 0x0, encode_read_response(res, data)
        elseif cmd == CMD_WRITE
            g, o, data = decode_write_request(payload)
            return 0x0, encode_write_response(handle_write(s, g, o, data))
        elseif cmd == CMD_READ_STATE
            decode_read_state_request(payload)
            ads, dev = @lock s.lock (s.adsstate, s.devstate)
            return 0x0, encode_read_state_response(0, ads, dev)
        elseif cmd == CMD_WRITE_CONTROL
            ads, dev, _ = decode_write_control_request(payload)
            @lock s.lock begin
                s.adsstate = ads
                s.devstate = dev
            end
            return 0x0, encode_write_control_response(0)
        elseif cmd == CMD_ADD_NOTIFICATION
            decode_add_notification_request(payload)
            return 0x0, encode_add_notification_response(ADSERR_DEVICE_SRVNOTSUPP, 0)
        elseif cmd == CMD_DELETE_NOTIFICATION
            decode_delete_notification_request(payload)
            return 0x0, encode_delete_notification_response(ADSERR_DEVICE_SRVNOTSUPP)
        elseif cmd == CMD_READ_WRITE
            g, o, n, data = decode_readwrite_request(payload)
            res, out = handle_readwrite(s, g, o, n, data)
            hook = @lock s.lock s.readwrite_hook
            # invokelatest: the hook is usually newer than the client task.
            hook === nothing || ((res, out) = Base.invokelatest(hook, g, o, res, out))
            return 0x0, encode_readwrite_response(res, out)
        else
            return UInt32(ERR_UNKNOWNCMDID), UInt8[]
        end
    catch e
        e isa ProtocolError || rethrow()
        # Payload does not match the command: response with only the result "wrong size".
        return 0x0, encode_write_response(ADSERR_DEVICE_INVALIDSIZE)
    end
end

# ---------------------------------------------------------------------------
# Services per IndexGroup. Each function returns (result, data) or the result; the sum
# commands call them for each sub-command.
# ---------------------------------------------------------------------------

_u32le(x::Integer) = [UInt8((x >> (8i)) & 0xff) for i in 0:3]
_from_u32le(b) = UInt32(b[1]) | UInt32(b[2]) << 8 | UInt32(b[3]) << 16 | UInt32(b[4]) << 24

# Checks a range in the %M memory; returns 0 or an error code.
function _mem_check(s::Server, offset::UInt32, len::Integer)
    offset >= length(s.memory) && return UInt32(ADSERR_DEVICE_INVALIDOFFSET)
    Int(offset) + Int(len) > length(s.memory) && return UInt32(ADSERR_DEVICE_INVALIDSIZE)
    return UInt32(0)
end

"""
    handle_read(server, group, offset, len) -> (result::UInt32, data::Vector{UInt8})

Read service of the mock server for an IndexGroup.
"""
function handle_read(s::Server, group::UInt32, offset::UInt32, len::UInt32)
    lock(s.lock) do
        if group == ADSIGRP_M_RW
            r = _mem_check(s, offset, len)
            r == 0 || return r, UInt8[]
            return UInt32(0), s.memory[Int(offset)+1:Int(offset)+Int(len)]
        elseif group == ADSIGRP_M_SIZE
            len == 4 || return UInt32(ADSERR_DEVICE_INVALIDSIZE), UInt8[]
            return UInt32(0), _u32le(length(s.memory))
        elseif group == ADSIGRP_SYM_VALBYHND
            offset in s.stale_handles && return UInt32(ADSERR_DEVICE_SYMBOLVERSIONINVALID), UInt8[]
            sym = get(s.handles, offset, nothing)
            sym === nothing && return UInt32(ADSERR_DEVICE_SYMBOLNOTFOUND), UInt8[]
            len <= length(sym.data) || return UInt32(ADSERR_DEVICE_INVALIDSIZE), UInt8[]
            return UInt32(0), sym.data[1:len]
        elseif group == SYMBOL_AREA
            sym, start = _area_symbol(s, offset, len)
            sym === nothing && return UInt32(ADSERR_DEVICE_INVALIDOFFSET), UInt8[]
            return UInt32(0), sym.data[start:start+Int(len)-1]
        elseif group == ADSIGRP_SYM_VERSION
            len >= 1 || return UInt32(ADSERR_DEVICE_INVALIDSIZE), UInt8[]
            return UInt32(0), UInt8[s.symversion]
        else
            return UInt32(ADSERR_DEVICE_INVALIDGRP), UInt8[]
        end
    end
end

"""
    handle_write(server, group, offset, data) -> result::UInt32

Write service of the mock server for an IndexGroup.
"""
function handle_write(s::Server, group::UInt32, offset::UInt32, data::Vector{UInt8})
    lock(s.lock) do
        if group == ADSIGRP_M_RW
            r = _mem_check(s, offset, length(data))
            r == 0 || return r
            copyto!(s.memory, Int(offset) + 1, data, 1, length(data))
            return UInt32(0)
        elseif group == ADSIGRP_SYM_VALBYHND
            offset in s.stale_handles && return UInt32(ADSERR_DEVICE_SYMBOLVERSIONINVALID)
            sym = get(s.handles, offset, nothing)
            sym === nothing && return UInt32(ADSERR_DEVICE_SYMBOLNOTFOUND)
            length(data) <= length(sym.data) || return UInt32(ADSERR_DEVICE_INVALIDSIZE)
            copyto!(sym.data, 1, data, 1, length(data))
            return UInt32(0)
        elseif group == SYMBOL_AREA
            sym, start = _area_symbol(s, offset, length(data))
            sym === nothing && return UInt32(ADSERR_DEVICE_INVALIDOFFSET)
            copyto!(sym.data, start, data, 1, length(data))
            return UInt32(0)
        elseif group == ADSIGRP_SYM_RELEASEHND
            length(data) == 4 || return UInt32(ADSERR_DEVICE_INVALIDSIZE)
            h = _from_u32le(data)
            h in s.stale_handles && return UInt32(ADSERR_DEVICE_SYMBOLVERSIONINVALID)
            haskey(s.handles, h) || return UInt32(ADSERR_DEVICE_SYMBOLNOTFOUND)
            delete!(s.handles, h)
            return UInt32(0)
        else
            return UInt32(ADSERR_DEVICE_INVALIDGRP)
        end
    end
end

"""
    handle_readwrite(server, group, offset, readlen, data) -> (result::UInt32, data::Vector{UInt8})

ReadWrite service of the mock server for an IndexGroup.
"""
function handle_readwrite(s::Server, group::UInt32, offset::UInt32, readlen::UInt32,
                          data::Vector{UInt8})
    lock(s.lock) do
        if group == ADSIGRP_SYM_HNDBYNAME
            sym = get(s.symbols, _name_from(data), nothing)
            sym === nothing && return UInt32(ADSERR_DEVICE_SYMBOLNOTFOUND), UInt8[]
            readlen >= 4 || return UInt32(ADSERR_DEVICE_INVALIDSIZE), UInt8[]
            s.next_handle += UInt32(1)
            s.handles[s.next_handle] = sym
            return UInt32(0), _u32le(s.next_handle)
        elseif group == ADSIGRP_SYM_INFOBYNAMEEX
            sym = get(s.symbols, _name_from(data), nothing)
            sym === nothing && return UInt32(ADSERR_DEVICE_SYMBOLNOTFOUND), UInt8[]
            entry = encode_symbol_entry(SymbolInfo(sym.name, sym.typename, length(sym.data),
                                                   SYMBOL_AREA, sym.offset, sym.datatype,
                                                   sym.flags, sym.comment); extra = s.info_extra)
            readlen >= length(entry) || return UInt32(ADSERR_DEVICE_INVALIDSIZE), UInt8[]
            return UInt32(0), entry
        elseif group == ADSIGRP_SUMUP_READ
            return _sum_read(s, offset, readlen, data)
        elseif group == ADSIGRP_SUMUP_WRITE
            return _sum_write(s, offset, readlen, data)
        elseif group == ADSIGRP_SUMUP_READWRITE
            return _sum_readwrite(s, offset, readlen, data)
        else
            return UInt32(ADSERR_DEVICE_INVALIDGRP), UInt8[]
        end
    end
end

# Symbol whose data under SYMBOL_AREA contains the range [offset, offset+len);
# returns (symbol, 1-based start index into its data) or (nothing, 0).
function _area_symbol(s::Server, offset::UInt32, len::Integer)
    for sym in values(s.symbols)
        if sym.offset <= offset && Int(offset) + Int(len) <= Int(sym.offset) + length(sym.data)
            return sym, Int(offset - sym.offset) + 1
        end
    end
    return nothing, 0
end

# Symbol name from the write data (trailing null bytes allowed), normalized.
function _name_from(data::Vector{UInt8})
    n = length(data)
    while n > 0 && data[n] == 0x00
        n -= 1
    end
    return lowercase(String(data[1:n]))
end

# ---------------------------------------------------------------------------
# Sum commands. Separate decoding (independent of the client code); every sub-command
# goes through handle_read/handle_write/handle_readwrite. Invalid layouts: error for the
# whole command. Nested sum commands: result 0x701 for that sub-command.
# With 0xF080, failed entries get null bytes in the requested length.
# ---------------------------------------------------------------------------

_u32at(d::Vector{UInt8}, pos::Int) = _from_u32le(view(d, pos:pos+3))

_sum_count_ok(s::Server, n::UInt32) = 1 <= n <= s.max_sum_entries

function _sum_read(s::Server, n::UInt32, readlen::UInt32, data::Vector{UInt8})
    _sum_count_ok(s, n) || return UInt32(ADSERR_DEVICE_INVALIDPARM), UInt8[]
    length(data) == 12 * Int(n) || return UInt32(ADSERR_DEVICE_INVALIDSIZE), UInt8[]
    entries = [(_u32at(data, 12i + 1), _u32at(data, 12i + 5), _u32at(data, 12i + 9))
               for i in 0:Int(n)-1]
    need = 4 * Int(n) + sum(Int(e[3]) for e in entries)
    readlen >= need || return UInt32(ADSERR_DEVICE_INVALIDSIZE), UInt8[]
    results = UInt8[]
    payload = UInt8[]
    for (g, o, len) in entries
        r, d = g in SUM_GROUPS ? (UInt32(ADSERR_DEVICE_SRVNOTSUPP), UInt8[]) :
                                 handle_read(s, g, o, len)
        (r == 0 && length(d) != len) && (r = UInt32(ADSERR_DEVICE_INVALIDSIZE))
        append!(results, _u32le(r))
        append!(payload, r == 0 ? d : zeros(UInt8, len))
    end
    return UInt32(0), vcat(results, payload)
end

function _sum_write(s::Server, n::UInt32, readlen::UInt32, data::Vector{UInt8})
    _sum_count_ok(s, n) || return UInt32(ADSERR_DEVICE_INVALIDPARM), UInt8[]
    length(data) >= 12 * Int(n) || return UInt32(ADSERR_DEVICE_INVALIDSIZE), UInt8[]
    entries = [(_u32at(data, 12i + 1), _u32at(data, 12i + 5), _u32at(data, 12i + 9))
               for i in 0:Int(n)-1]
    length(data) == 12 * Int(n) + sum(Int(e[3]) for e in entries) ||
        return UInt32(ADSERR_DEVICE_INVALIDSIZE), UInt8[]
    readlen >= 4 * Int(n) || return UInt32(ADSERR_DEVICE_INVALIDSIZE), UInt8[]
    pos = 12 * Int(n) + 1
    results = UInt8[]
    for (g, o, len) in entries
        d = data[pos:pos+Int(len)-1]
        pos += Int(len)
        r = g in SUM_GROUPS ? UInt32(ADSERR_DEVICE_SRVNOTSUPP) : handle_write(s, g, o, d)
        append!(results, _u32le(r))
    end
    return UInt32(0), results
end

function _sum_readwrite(s::Server, n::UInt32, readlen::UInt32, data::Vector{UInt8})
    _sum_count_ok(s, n) || return UInt32(ADSERR_DEVICE_INVALIDPARM), UInt8[]
    length(data) >= 16 * Int(n) || return UInt32(ADSERR_DEVICE_INVALIDSIZE), UInt8[]
    entries = [(_u32at(data, 16i + 1), _u32at(data, 16i + 5), _u32at(data, 16i + 9),
                _u32at(data, 16i + 13)) for i in 0:Int(n)-1]
    length(data) == 16 * Int(n) + sum(Int(e[4]) for e in entries) ||
        return UInt32(ADSERR_DEVICE_INVALIDSIZE), UInt8[]
    readlen >= 8 * Int(n) + sum(Int(e[3]) for e in entries) ||
        return UInt32(ADSERR_DEVICE_INVALIDSIZE), UInt8[]
    pos = 16 * Int(n) + 1
    heads = UInt8[]
    payload = UInt8[]
    for (g, o, rl, wl) in entries
        d = data[pos:pos+Int(wl)-1]
        pos += Int(wl)
        r, out = g in SUM_GROUPS ? (UInt32(ADSERR_DEVICE_SRVNOTSUPP), UInt8[]) :
                                   handle_readwrite(s, g, o, rl, d)
        (r == 0 && length(out) > rl) && (r = UInt32(ADSERR_DEVICE_INVALIDSIZE))
        r == 0 || (out = UInt8[])
        append!(heads, _u32le(r))
        append!(heads, _u32le(length(out)))
        append!(payload, out)
    end
    return UInt32(0), vcat(heads, payload)
end


end # module MockServer
