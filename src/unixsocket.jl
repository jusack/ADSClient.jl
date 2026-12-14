# Connection to the local AMS router over its Unix domain socket. The router speaks the
# AMS/TCP framing there; a client registers an AMS port first, as over TCP.
#
# libuv has no Unix domain sockets on Windows (its pipes are named pipes), so Windows uses
# Winsock directly: a non-blocking socket, with `FDWatcher` waiting until it is readable or
# writable. Elsewhere `Sockets.connect(path)` provides the socket.

"""
    UnixSocketTransport(path; local_netid = nothing, connect_timeout = 5,
                        max_frame_size = MAX_FRAME_SIZE, debug = false)

Connection to the local AMS router over its Unix domain socket at `path`. The TwinCAT
user-mode runtime accepts ADS clients on its own computer only this way; on Windows its
socket is `C:\\ProgramData\\Beckhoff\\TwinCAT\\3.1\\Ams\\tcsyssrv.ams.sock`.

The transport registers an AMS port at the router, which assigns the own address
(NetId of the router and a free port); closing releases the port. A given `local_netid`
must be the NetId of the router. `connect_timeout` limits the wait for the registration;
`max_frame_size` and `debug` are as for [`TCPTransport`](@ref), and so is the behavior
on disconnect and with several outstanding requests.

If `path` is missing or nothing listens on it, the constructor throws an `ADSError`; if
the router closes the connection instead of assigning a port, `ADSError(0x748)`.
"""
mutable struct UnixSocketTransport <: _StreamTransport
    const sock::IO
    const path::String
    const local_addr::AmsAddr
    const max_frame_size::Int
    const debug::Bool
    const lock::ReentrantLock
    const pending::Dict{UInt32,_Pending}
    const rxbuf::Vector{UInt8}
    next_invoke::UInt32
    open::Bool
    closereason::String
    dropped::Int
    notification_sink::Any
    reader::Union{Task,Nothing}
end

function UnixSocketTransport(path::AbstractString;
                             local_netid::Union{Nothing,AmsNetId,AbstractString} = nothing,
                             connect_timeout::Union{Real,Dates.FixedPeriod} = 5,
                             max_frame_size::Integer = MAX_FRAME_SIZE,
                             debug::Bool = false,
                             _cancel::Union{Nothing,_ConnectCancel} = nothing)
    AMS_HEADER_SIZE <= max_frame_size <= MAX_FRAME_SIZE ||
        throw(ArgumentError("max_frame_size must be between $AMS_HEADER_SIZE and $MAX_FRAME_SIZE"))
    ctimeout = _seconds(connect_timeout)
    p = String(path)
    where = "connect $p"
    sock = _unix_connect(p, where)
    if !_track!(_cancel, sock)
        close(sock)
        throw(_canceled_error(where))
    end
    addr = try
        _register_port(sock, local_netid, ctimeout, where)
    catch
        close(sock)
        _untrack!(_cancel) && throw(_canceled_error(where))
        rethrow()
    end
    if _untrack!(_cancel)
        close(sock)
        throw(_canceled_error(where))
    end
    t = UnixSocketTransport(sock, p, addr, Int(max_frame_size), debug, ReentrantLock(),
                            Dict{UInt32,_Pending}(), UInt8[], UInt32(0), true, "", 0,
                            nothing, nothing)
    _start_reader!(t)
    return t
end

_peer(t::UnixSocketTransport) = t.path

function Base.show(io::IO, t::UnixSocketTransport)
    print(io, "UnixSocketTransport(", t.path, ", local ", t.local_addr, ", ",
          isopen(t) ? "open" : "closed", ')')
end

_send_frame(t::UnixSocketTransport, frame::Vector{UInt8}) = write(t.sock, frame)
_take_input!(t::UnixSocketTransport, bytes::Vector{UInt8}) = append!(t.rxbuf, bytes)
_frame_extent(t::UnixSocketTransport, buf::Vector{UInt8}) = _ams_tcp_extent(buf, true, t.max_frame_size)
_input_ended(::UnixSocketTransport) = false
_release_wire!(::UnixSocketTransport) = nothing
Base.close(t::UnixSocketTransport) = _close_registered(t, true)

@static if Sys.iswindows()

const _WS2 = "ws2_32"
const _AF_UNIX = Cint(1)
const _SOCK_STREAM = Cint(1)
const _INVALID_SOCKET = typemax(UInt)
const _FIONBIO = reinterpret(Clong, 0x8004667e)
const _WSAEWOULDBLOCK = Cint(10035)
const _UNIX_PATH_MAX = 108          # sun_path of sockaddr_un

_wsa_error() = ccall((:WSAGetLastError, _WS2), stdcall, Cint, ())

# A connected non-blocking Winsock socket. One task reads (`eof`, `bytesavailable`,
# `readavailable`, `read`); any task may write; `close` from any task wakes the waiting
# reader and writers. `iolock` serializes the socket calls with `closesocket`, so no call
# uses a handle that has already been closed.
mutable struct _WinUnixSocket <: IO
    const handle::UInt
    const rwatch::FileWatching.FDWatcher
    const wwatch::FileWatching.FDWatcher
    const iolock::ReentrantLock
    const wlock::ReentrantLock      # one frame at a time
    const rbuf::Vector{UInt8}       # received, not yet taken
    const chunk::Vector{UInt8}
    @atomic open::Bool
end

function _WinUnixSocket(handle::UInt)
    mode = Ref{Culong}(1)
    if ccall((:ioctlsocket, _WS2), stdcall, Cint, (UInt, Clong, Ref{Culong}), handle, _FIONBIO, mode) != 0
        err = _wsa_error()
        ccall((:closesocket, _WS2), stdcall, Cint, (UInt,), handle)
        throw(Base.IOError("ioctlsocket failed (WSA error $err)", -Int(err)))
    end
    raw = Base.WindowsRawSocket(Ptr{Cvoid}(handle))
    return _WinUnixSocket(handle, FileWatching.FDWatcher(raw, true, false),
                          FileWatching.FDWatcher(raw, false, true), ReentrantLock(),
                          ReentrantLock(), UInt8[], Vector{UInt8}(undef, 65536), true)
end

function _unix_connect(path::String, where)
    bytes = codeunits(path)
    length(bytes) < _UNIX_PATH_MAX || throw(ArgumentError(
        "socket path longer than $(_UNIX_PATH_MAX - 1) bytes: $path"))
    h = ccall((:socket, _WS2), stdcall, UInt, (Cint, Cint, Cint), _AF_UNIX, _SOCK_STREAM, 0)
    h == _INVALID_SOCKET && throw(ADSError(UInt32(_wsa_error()), _ctx(where, "socket() failed")))
    addr = zeros(UInt8, 2 + _UNIX_PATH_MAX)
    addr[1] = UInt8(_AF_UNIX)
    copyto!(addr, 3, bytes, 1, length(bytes))
    if ccall((:connect, _WS2), stdcall, Cint, (UInt, Ptr{UInt8}, Cint), h, addr, length(addr)) != 0
        err = _wsa_error()
        ccall((:closesocket, _WS2), stdcall, Cint, (UInt,), h)
        throw(ADSError(UInt32(err), _ctx(where, "connect failed (WSA error $err)" *
                                               (_socket_file_exists(path) ? "" : "; the socket file does not exist"))))
    end
    return _WinUnixSocket(h)
end

# libuv cannot `stat` a Unix domain socket file on Windows (EACCES); only a missing file
# gives ENOENT.
function _socket_file_exists(path)
    try
        return ispath(path)
    catch e
        e isa Base.IOError || rethrow()
        return true
    end
end

Base.isopen(s::_WinUnixSocket) = @atomic s.open

function Base.close(s::_WinUnixSocket)
    (@atomicswap s.open = false) || return nothing
    close(s.rwatch)
    close(s.wwatch)
    @lock s.iolock ccall((:closesocket, _WS2), stdcall, Cint, (UInt,), s.handle)
    return nothing
end

# Waits on `w` until the socket is ready or closed; `false` once it is closed.
function _await(s::_WinUnixSocket, w::FileWatching.FDWatcher)
    isopen(s) || return false
    try
        wait(w)
    catch e
        isopen(s) && rethrow()
    end
    return isopen(s)
end

# Receives into `rbuf`; `false` at the end of the stream or once the socket is closed.
function _fill!(s::_WinUnixSocket)
    while true
        k, err = lock(s.iolock) do
            isopen(s) || return (0, Cint(0))
            k = ccall((:recv, _WS2), stdcall, Cint, (UInt, Ptr{UInt8}, Cint, Cint),
                      s.handle, s.chunk, length(s.chunk), 0)
            k, k < 0 ? _wsa_error() : Cint(0)
        end
        if k > 0
            append!(s.rbuf, view(s.chunk, 1:k))
            return true
        end
        k == 0 && return false
        err == _WSAEWOULDBLOCK || throw(Base.IOError("recv failed (WSA error $err)", -Int(err)))
        _await(s, s.rwatch) || return false
    end
end

Base.eof(s::_WinUnixSocket) = isempty(s.rbuf) && !_fill!(s)
Base.bytesavailable(s::_WinUnixSocket) = length(s.rbuf)

function Base.readavailable(s::_WinUnixSocket)
    b = copy(s.rbuf)
    empty!(s.rbuf)
    return b
end

function Base.read(s::_WinUnixSocket, n::Integer)
    while length(s.rbuf) < n && _fill!(s)
    end
    k = min(Int(n), length(s.rbuf))
    b = s.rbuf[1:k]
    deleteat!(s.rbuf, 1:k)
    return b
end

function Base.unsafe_write(s::_WinUnixSocket, p::Ptr{UInt8}, n::UInt)
    @lock s.wlock begin
        done = UInt(0)
        while done < n
            k, err = lock(s.iolock) do
                isopen(s) || throw(Base.IOError("socket closed", 0))
                k = ccall((:send, _WS2), stdcall, Cint, (UInt, Ptr{UInt8}, Cint, Cint),
                          s.handle, p + done, Cint(min(n - done, typemax(Cint))), 0)
                k, k < 0 ? _wsa_error() : Cint(0)
            end
            if k >= 0
                done += UInt(k)
            elseif err == _WSAEWOULDBLOCK
                _await(s, s.wwatch) || throw(Base.IOError("socket closed", 0))
            else
                throw(Base.IOError("send failed (WSA error $err)", -Int(err)))
            end
        end
    end
    return Int(n)
end

else

function _unix_connect(path::String, where)
    try
        return Sockets.connect(path)
    catch e
        e isa Base.IOError || rethrow()
        throw(ADSError(_NOT_CONNECTED, _ctx(where, sprint(showerror, e))))
    end
end

end
