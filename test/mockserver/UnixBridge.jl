# Unix domain socket in front of a mock server: every connection to the socket is forwarded
# to the server over TCP, in both directions. When either side ends, the bridge closes both.
module UnixBridge

using Sockets
import FileWatching
using ADSClient

mutable struct Bridge
    const path::String
    const listener::Any
    const conns::Vector{Any}
    const lock::ReentrantLock
    @atomic open::Bool
    task::Union{Task,Nothing}
end

@static if Sys.iswindows()
    const WS2 = "ws2_32"

    function _listen(path)
        h = ccall((:socket, WS2), stdcall, UInt, (Cint, Cint, Cint), 1, 1, 0)
        addr = zeros(UInt8, 110)
        addr[1] = 1
        copyto!(addr, 3, codeunits(path), 1, ncodeunits(path))
        ccall((:bind, WS2), stdcall, Cint, (UInt, Ptr{UInt8}, Cint), h, addr, 110) == 0 ||
            error("bind failed: ", ccall((:WSAGetLastError, WS2), stdcall, Cint, ()))
        ccall((:listen, WS2), stdcall, Cint, (UInt, Cint), h, 8) == 0 || error("listen failed")
        ccall((:ioctlsocket, WS2), stdcall, Cint, (UInt, Clong, Ref{Culong}), h,
              reinterpret(Clong, 0x8004667e), Ref{Culong}(1))
        return (h, FileWatching.FDWatcher(Base.WindowsRawSocket(Ptr{Cvoid}(h)), true, false))
    end

    # Next accepted connection, or `nothing` once the bridge is closed.
    function _accept(b::Bridge)
        h, w = b.listener
        while @atomic b.open
            c = ccall((:accept, WS2), stdcall, UInt, (UInt, Ptr{Cvoid}, Ptr{Cvoid}), h, C_NULL, C_NULL)
            c == typemax(UInt) || return ADSClient._WinUnixSocket(c)
            try
                wait(w)
            catch
            end
        end
        return nothing
    end

    function _close_listener(b::Bridge)
        h, w = b.listener
        close(w)
        ccall((:closesocket, WS2), stdcall, Cint, (UInt,), h)
        # `rm` fails: libuv cannot `stat` a Unix domain socket file on Windows
        Base.Filesystem.unlink(b.path)
    end
else
    _listen(path) = Sockets.listen(path)

    function _accept(b::Bridge)
        try
            return accept(b.listener)
        catch
            (@atomic b.open) && rethrow()
            return nothing
        end
    end

    # Closing the `PipeServer` also removes the socket file
    _close_listener(b::Bridge) = close(b.listener)
end

function _pump(from, to, both)
    try
        while !eof(from)
            write(to, readavailable(from))
        end
    catch
    end
    foreach(close, both)
end

"""
    start(server) -> Bridge

Listens on a new socket path (`b.path`) and forwards each connection to `server`.
"""
function start(server)
    path = tempname() * ".sock"
    b = Bridge(path, _listen(path), Any[], ReentrantLock(), true, nothing)
    b.task = Threads.@spawn while true
        u = _accept(b)
        u === nothing && break
        tcp = connect(ip"127.0.0.1", server.tcp_port)
        @lock b.lock append!(b.conns, (u, tcp))
        Threads.@spawn _pump(u, tcp, (u, tcp))
        Threads.@spawn _pump(tcp, u, (u, tcp))
    end
    return b
end

function Base.close(b::Bridge)
    (@atomicswap b.open = false) || return nothing
    _close_listener(b)
    foreach(close, @lock b.lock copy(b.conns))
    b.task === nothing || wait(b.task)
    return nothing
end

end
