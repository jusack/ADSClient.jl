# ADS-Testgerät über AMS/TCP für die Tests (nicht Teil des Pakets).
#
# Benutzt die Kodierfunktionen aus BeckhoffADS (protocol.jl), lauscht immer auf
# 127.0.0.1 mit einem vom Betriebssystem vergebenen Port und bedient mehrere Clients
# gleichzeitig. Fehlerinjektion für Robustheitstests über Felder und Funktionen.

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
                   ADSIGRP_SYM_RELEASEHND

# ADS-Rückgabecodes (Nummern aus src/errors.jl)
const ERR_TARGETPORTNOTFOUND = 0x0006
const ERR_TARGETMACHINENOTFOUND = 0x0007
const ERR_UNKNOWNCMDID = 0x0008
const ADSERR_DEVICE_SRVNOTSUPP = 0x0701
const ADSERR_DEVICE_INVALIDGRP = 0x0702
const ADSERR_DEVICE_INVALIDOFFSET = 0x0703
const ADSERR_DEVICE_INVALIDSIZE = 0x0705
const ADSERR_DEVICE_SYMBOLNOTFOUND = 0x0710

"Obergrenze für eingehende Pakete am Mockserver."
const SERVER_MAX_FRAME = 1024 * 1024

"Benannte Variable in der Symboltabelle des Mockservers."
mutable struct MockSymbol
    name::String
    typename::String
    data::Vector{UInt8}
end

"""
    Server

Laufender Mockserver. Veränderbare Felder zur Fehlerinjektion:

- `delay::Float64`: Antwortverzögerung in Sekunden (0 = sofort)
- `drop_responses::Bool`: Antworten gar nicht senden
- `fragment::Int`: Antworten in Stücken dieser Größe senden (0 = aus), mit
  `fragment_pause` Sekunden Pause zwischen den Stücken

Zähler und Mitschnitt: `request_count`, `frames` (die letzten `max_frames` empfangenen
rohen Frames, einschließlich AMS/TCP-Kopf).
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
    next_handle::UInt32
    clients::Vector{TCPSocket}
    tasks::Vector{Task}
    accept_task::Union{Task,Nothing}
    closed::Bool
    # Fehlerinjektion
    delay::Float64
    drop_responses::Bool
    fragment::Int
    fragment_pause::Float64
    # Beobachtung
    request_count::Int
    frames::Vector{Vector{UInt8}}
    max_frames::Int
end

"""
    MockServer.start(; netid = netid"5.1.2.3.1.1", port = 851, devicename = "MockPLC",
                     version = v"3.1.4024", memsize = 65536) -> Server

Startet den Server auf 127.0.0.1 mit einem freien Port (`server.tcp_port`).
"""
function start(; netid::AmsNetId = netid"5.1.2.3.1.1", port::Integer = 851,
               devicename::AbstractString = "MockPLC", version::VersionNumber = v"3.1.4024",
               memsize::Integer = 65536)
    listener = listen(ip"127.0.0.1", 0)
    _, tcp_port = getsockname(listener)
    s = Server(netid, UInt16(port), String(devicename), version, listener, Int(tcp_port),
               ReentrantLock(), ADSSTATE_RUN, 0x0000, zeros(UInt8, memsize),
               Dict{String,MockSymbol}(), Dict{UInt32,MockSymbol}(), UInt32(0x10000000),
               TCPSocket[], Task[], nothing, false,
               0.0, false, 0, 0.001, 0, Vector{UInt8}[], 100)
    s.accept_task = Threads.@spawn _accept_loop(s)
    return s
end

function Base.show(io::IO, s::Server)
    print(io, "MockServer.Server(127.0.0.1:", s.tcp_port, ", ", AmsAddr(s.netid, s.port),
          s.closed ? ", closed" : "", ')')
end

"""
    close(server)

Beendet den Server: Listener, alle Client-Verbindungen und deren Tasks.
"""
function Base.close(s::Server)
    tasks = lock(s.lock) do
        s.closed && return Task[]
        s.closed = true
        t = copy(s.tasks)
        s.accept_task === nothing || push!(t, s.accept_task)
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
    disconnect_clients!(server)

Trennt alle Client-Verbindungen hart; der Server nimmt weiter neue Verbindungen an.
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

Schickt `bytes` unverändert an alle verbundenen Clients.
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
    add_symbol!(server, name, typename, size; value = zeros(UInt8, size))

Legt eine benannte Variable an (Name ohne Beachtung der Groß-/Kleinschreibung).
"""
function add_symbol!(s::Server, name::AbstractString, typename::AbstractString, size::Integer;
                     value::AbstractVector{UInt8} = zeros(UInt8, size))
    length(value) == size || throw(ArgumentError("value hat $(length(value)) statt $size Byte"))
    @lock s.lock s.symbols[lowercase(name)] = MockSymbol(String(name), String(typename),
                                                         Vector{UInt8}(value))
    return nothing
end

"""
    symbol_value(server, name) -> Vector{UInt8}

Aktueller Speicherinhalt einer Variablen (Kopie).
"""
symbol_value(s::Server, name::AbstractString) = @lock s.lock copy(s.symbols[lowercase(name)].data)

"Anzahl aktuell vergebener Symbol-Handles."
handle_count(s::Server) = @lock s.lock length(s.handles)

"Anzahl aktuell verbundener Clients."
client_count(s::Server) = @lock s.lock length(s.clients)

"Kopie der zuletzt empfangenen rohen Frames."
received_frames(s::Server) = @lock s.lock copy(s.frames)

# ---------------------------------------------------------------------------
# Netzwerk
# ---------------------------------------------------------------------------

function _accept_loop(s::Server)
    while true
        sock = try
            accept(s.listener)
        catch
            break
        end
        Sockets.nagle(sock, false)
        ok = lock(s.lock) do
            s.closed && return false
            push!(s.clients, sock)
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
                # Verzögerte Antwort in eigener Task, damit weitere Anfragen nicht warten.
                t = Threads.@spawn begin
                    sleep(delay)
                    _send(s, sock, wlock, resp)
                end
                @lock s.lock push!(s.tasks, t)
            else
                _send(s, sock, wlock, resp)
            end
        end
    catch e
        # EOF, kaputter Frame (ProtocolError) oder geschlossener Socket: Verbindung
        # schließen, Server läuft weiter.
        if !(e isa EOFError || e isa ProtocolError || e isa Base.IOError)
            @error "MockServer: Fehler in der Client-Task" exception = (e, catch_backtrace())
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

function _send(s::Server, sock::TCPSocket, wlock::ReentrantLock, frame::Vector{UInt8})
    frag, pause = @lock s.lock (s.fragment, s.fragment_pause)
    try
        lock(wlock) do
            if frag > 0
                for i in 1:frag:length(frame)
                    write(sock, view(frame, i:min(i + frag - 1, length(frame))))
                    i + frag <= length(frame) && sleep(pause)
                end
            else
                write(sock, frame)
            end
        end
    catch
        # Client weg: nichts zu tun.
    end
    return nothing
end

# Baut den Antwort-Frame zu einer Anfrage.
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

# Liefert (AMS-Fehlercode, Antwort-Nutzdaten).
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
            return 0x0, encode_readwrite_response(res, out)
        else
            return UInt32(ERR_UNKNOWNCMDID), UInt8[]
        end
    catch e
        e isa ProtocolError || rethrow()
        # Nutzdaten passen nicht zum Kommando: Antwort nur mit Ergebnis "falsche Größe".
        return 0x0, encode_write_response(ADSERR_DEVICE_INVALIDSIZE)
    end
end

# ---------------------------------------------------------------------------
# Dienste je IndexGroup. Jede Funktion liefert (Ergebnis, Daten) bzw. das Ergebnis und
# kann von späteren Sum-Kommandos direkt wiederverwendet werden.
# ---------------------------------------------------------------------------

_u32le(x::Integer) = [UInt8((x >> (8i)) & 0xff) for i in 0:3]
_from_u32le(b) = UInt32(b[1]) | UInt32(b[2]) << 8 | UInt32(b[3]) << 16 | UInt32(b[4]) << 24

# Prüft einen Bereich im %M-Speicher; liefert 0 oder einen Fehlercode.
function _mem_check(s::Server, offset::UInt32, len::Integer)
    offset >= length(s.memory) && return UInt32(ADSERR_DEVICE_INVALIDOFFSET)
    Int(offset) + Int(len) > length(s.memory) && return UInt32(ADSERR_DEVICE_INVALIDSIZE)
    return UInt32(0)
end

"""
    handle_read(server, group, offset, len) -> (result::UInt32, data::Vector{UInt8})

Lesedienst des Mockservers für eine IndexGroup.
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
            sym = get(s.handles, offset, nothing)
            sym === nothing && return UInt32(ADSERR_DEVICE_SYMBOLNOTFOUND), UInt8[]
            len <= length(sym.data) || return UInt32(ADSERR_DEVICE_INVALIDSIZE), UInt8[]
            return UInt32(0), sym.data[1:len]
        else
            return UInt32(ADSERR_DEVICE_INVALIDGRP), UInt8[]
        end
    end
end

"""
    handle_write(server, group, offset, data) -> result::UInt32

Schreibdienst des Mockservers für eine IndexGroup.
"""
function handle_write(s::Server, group::UInt32, offset::UInt32, data::Vector{UInt8})
    lock(s.lock) do
        if group == ADSIGRP_M_RW
            r = _mem_check(s, offset, length(data))
            r == 0 || return r
            copyto!(s.memory, Int(offset) + 1, data, 1, length(data))
            return UInt32(0)
        elseif group == ADSIGRP_SYM_VALBYHND
            sym = get(s.handles, offset, nothing)
            sym === nothing && return UInt32(ADSERR_DEVICE_SYMBOLNOTFOUND)
            length(data) <= length(sym.data) || return UInt32(ADSERR_DEVICE_INVALIDSIZE)
            copyto!(sym.data, 1, data, 1, length(data))
            return UInt32(0)
        elseif group == ADSIGRP_SYM_RELEASEHND
            length(data) == 4 || return UInt32(ADSERR_DEVICE_INVALIDSIZE)
            h = _from_u32le(data)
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

ReadWrite-Dienst des Mockservers für eine IndexGroup.
"""
function handle_readwrite(s::Server, group::UInt32, offset::UInt32, readlen::UInt32,
                          data::Vector{UInt8})
    lock(s.lock) do
        if group == ADSIGRP_SYM_HNDBYNAME
            n = length(data)
            while n > 0 && data[n] == 0x00
                n -= 1
            end
            name = lowercase(String(data[1:n]))
            sym = get(s.symbols, name, nothing)
            sym === nothing && return UInt32(ADSERR_DEVICE_SYMBOLNOTFOUND), UInt8[]
            readlen >= 4 || return UInt32(ADSERR_DEVICE_INVALIDSIZE), UInt8[]
            s.next_handle += UInt32(1)
            s.handles[s.next_handle] = sym
            return UInt32(0), _u32le(s.next_handle)
        else
            return UInt32(ADSERR_DEVICE_INVALIDGRP), UInt8[]
        end
    end
end

end # module MockServer
