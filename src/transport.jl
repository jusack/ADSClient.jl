# Transportschicht: abstrakte Schnittstelle und AMS/TCP-Transport (`TCPTransport`).
#
# Empfangsschleife (Kopf lesen, Länge prüfen, genau die angegebene Länge lesen, Zuordnung
# Antwort -> wartende Anfrage über die Invoke-Id, Invoke-Id 0 nie vergeben, unbekannte
# Invoke-Ids verwerfen, Kommando-Id prüfen) nach AmsConnection.cpp aus Beckhoff/ADS,
# © 2015 Beckhoff Automation GmbH & Co. KG, MIT.
#
# Abweichungen von dort: Ein Frame mit unstimmigen Längen ist hier ein Protokollfehler, der
# die Verbindung schließt (Beckhoff überliest ihn); wartende Anfragen werden nicht über
# Slots je Port, sondern über ein Dict Invoke-Id -> Anfrage geführt.

"""
    AbstractTransport

Schnittstelle für den Weg zu einem ADS-Gerät. Ein Transport implementiert
[`request`](@ref), `Base.close`, `Base.isopen` und [`local_address`](@ref).
"""
abstract type AbstractTransport end

"""
    request(t::AbstractTransport, target::AmsAddr, cmd::Integer, payload; timeout, context = "") -> Vector{UInt8}

Sendet eine Anfrage mit Kommando `cmd` und Nutzdaten `payload` an `target` und wartet
höchstens `timeout` (Sekunden als `Real` oder `Dates.FixedPeriod`) auf die Antwort.
Gibt die Nutzdaten der Antwort zurück. Blockiert nur die aufrufende Task.

Fehler (`ADSError`): 0x745 bei Zeitüberschreitung, der Fehlercode aus dem AMS-Kopf der
Antwort, 0x754 bei einer Antwort mit falscher Kommando-Id, sowie die Verbindungs-Codes
aus [`isdisconnected`](@ref). `context` wird in die Fehlermeldung übernommen.
"""
function request end

"""
    local_address(t::AbstractTransport) -> AmsAddr

Eigene AMS-Adresse (NetId und Port), die der Transport als Absender einträgt.
"""
function local_address end

# ---------------------------------------------------------------------------
# Hilfsfunktionen
# ---------------------------------------------------------------------------

# Zeitangabe in Sekunden (Float64); muss endlich und > 0 sein.
function _seconds(x::Real)
    s = Float64(x)
    (isfinite(s) && s > 0) || throw(ArgumentError("Zeitangabe muss endlich und > 0 sein: $x"))
    return s
end
_seconds(p::Dates.FixedPeriod) = _seconds(Dates.value(convert(Nanosecond, p)) / 1e9)

const _CONN_LOST = UInt32(0x0748)     # ADSERR_CLIENT_PORTNOTOPEN
const _TCP_SEND = UInt32(0x001A)      # ERR_TCPSEND
const _NOT_CONNECTED = UInt32(0x000D) # ERR_PORTNOTCONNECTED
const _WSA_TIMEDOUT = UInt32(0x274C)
const _WSA_REFUSED = UInt32(0x274D)
const _WSA_HOSTUNREACH = UInt32(0x2751)

_ctx(context::AbstractString, msg::AbstractString) =
    isempty(context) ? String(msg) : string(context, ": ", msg)

function _hexdump(bytes::AbstractVector{UInt8}; max::Int = 64)
    n = length(bytes)
    s = bytes2hex(view(bytes, firstindex(bytes):firstindex(bytes)+min(n, max)-1))
    return n > max ? string(s, "… (", n, " Byte)") : s
end

# ---------------------------------------------------------------------------
# TCPTransport
# ---------------------------------------------------------------------------

# Eine wartende Anfrage. In `ch` legt genau EIN Beteiligter genau EIN Ergebnis: wer den
# Eintrag unter `t.lock` aus `t.pending` entfernt (Lese-Task, Timer oder Abbau der
# Verbindung). Deshalb blockiert `put!` nie und es gibt keinen Wettlauf Antwort/Timer.
struct _Pending
    cmd::UInt16
    ch::Channel{Any}
end

struct _Timeout end

"""
    TCPTransport(host, tcp_port = ADS_TCP_PORT; local_netid = nothing, local_port = rand(30000:32767),
                 connect_timeout = 5, max_frame_size = MAX_FRAME_SIZE, debug = false)

AMS/TCP-Verbindung zu einem ADS-Gerät (bzw. dessen Router) unter `host:tcp_port`.

- `local_netid = nothing`: eigene NetId aus der lokalen IPv4-Adresse des Sockets
  (`a.b.c.d.1.1`). Sie muss zur Route auf der Steuerung passen.
- `connect_timeout`: Sekunden (`Real`) oder `Dates.FixedPeriod`; bei Ablauf
  `ADSError(0x274C)`, bei abgelehnter Verbindung `ADSError(0x274D)`.
- `max_frame_size`: Obergrenze für die Länge empfangener Pakete.
- `debug = true`: gesendete und empfangene Frames als Hex per `@info` ausgeben.

Eine Lese-Task ordnet Antworten über die Invoke-Id den wartenden Anfragen zu; mehrere
Anfragen aus verschiedenen Tasks und Threads dürfen gleichzeitig offen sein. Bei
Verbindungsabbruch oder Protokollfehler wird der Transport geschlossen und alle
wartenden Anfragen enden sofort mit `ADSError(0x748)` (siehe [`isdisconnected`](@ref)).
Die Anzahl verworfener Antworten (unbekannte oder verspätete Invoke-Id) steht in
`t.dropped`.
"""
mutable struct TCPTransport <: AbstractTransport
    const sock::TCPSocket
    const host::String
    const tcp_port::Int
    const local_addr::AmsAddr
    const max_frame_size::Int
    const debug::Bool
    const lock::ReentrantLock       # schützt alle veränderlichen Felder unten
    const sendlock::ReentrantLock   # Pakete mehrerer Tasks dürfen nicht ineinanderlaufen
    const pending::Dict{UInt32,_Pending}
    next_invoke::UInt32
    open::Bool
    closereason::String
    dropped::Int
    notification_sink::Any          # `nothing` oder Funktion (header, payload) -> Any
    reader::Union{Task,Nothing}
end

function TCPTransport(host::Union{AbstractString,IPAddr}, tcp_port::Integer = ADS_TCP_PORT;
                      local_netid::Union{Nothing,AmsNetId,AbstractString} = nothing,
                      local_port::Integer = rand(30000:32767),
                      connect_timeout::Union{Real,Dates.FixedPeriod} = 5,
                      max_frame_size::Integer = MAX_FRAME_SIZE,
                      debug::Bool = false)
    0 < tcp_port <= 65535 || throw(ArgumentError("TCP-Port außerhalb 1–65535: $tcp_port"))
    AMS_HEADER_SIZE <= max_frame_size <= MAX_FRAME_SIZE ||
        throw(ArgumentError("max_frame_size muss zwischen $AMS_HEADER_SIZE und $MAX_FRAME_SIZE liegen"))
    lport = _port16(local_port)
    ctimeout = _seconds(connect_timeout)
    hoststr = string(host)
    sock = _connect_with_timeout(host, Int(tcp_port), ctimeout)
    local netid::AmsNetId
    try
        Sockets.nagle(sock, false)
        netid = if local_netid === nothing
            ip, _ = getsockname(sock)
            ip isa IPv4 || throw(ArgumentError(
                "Lokale Adresse $ip ist keine IPv4-Adresse; bitte `local_netid` angeben"))
            AmsNetId(ip)
        else
            local_netid isa AmsNetId ? local_netid : AmsNetId(local_netid)
        end
    catch
        close(sock)
        rethrow()
    end
    t = TCPTransport(sock, hoststr, Int(tcp_port), AmsAddr(netid, lport), Int(max_frame_size),
                     debug, ReentrantLock(), ReentrantLock(), Dict{UInt32,_Pending}(),
                     UInt32(0), true, "", 0, nothing, nothing)
    t.reader = Threads.@spawn _reader_loop(t)
    return t
end

# Verbindungsaufbau mit Zeitgrenze. `Sockets` kennt keinen Verbindungs-Timeout: ein
# Timer schließt bei Ablauf den Socket, was den laufenden Verbindungsversuch abbricht
# (ECANCELED). Es bleibt weder Task noch Socket zurück. Der Name wird vorher aufgelöst
# und dann mit der IP verbunden: `connect(sock, ::String, port)` meldete unter Windows bei
# gleichzeitig laufendem Timer statt ECONNREFUSED nur "stream is closed or unusable".
# Die Namensauflösung selbst hat keine Zeitgrenze.
function _connect_with_timeout(host, port::Int, secs::Float64)
    where = "connect $(host):$(port)"
    ip = if host isa IPAddr
        host
    else
        try
            getaddrinfo(String(host))
        catch e
            throw(ADSError(_connect_error_code(e), _ctx(where, sprint(showerror, e))))
        end
    end
    sock = TCPSocket()
    timedout = Threads.Atomic{Bool}(false)
    timer = Timer(secs) do _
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
    if timedout[]
        close(sock)
        throw(ADSError(_WSA_TIMEDOUT, _ctx(where, "keine Verbindung innerhalb von $(secs) s")))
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

Registriert `f(header::AmsHeader, payload::Vector{UInt8})` für eingehende
DeviceNotifications (Kommando 8); `nothing` entfernt den Empfänger. `f` läuft in der
Lese-Task und muss schnell zurückkehren (z. B. nur in einen `Channel` legen). Ohne
Empfänger werden Notifications verworfen.
"""
function set_notification_sink!(t::TCPTransport, f)
    @lock t.lock t.notification_sink = f
    return t
end

function Base.show(io::IO, t::TCPTransport)
    print(io, "TCPTransport(", t.host, ':', t.tcp_port, ", local ", t.local_addr, ", ",
          isopen(t) ? "open" : "closed", ')')
end

# Nächste freie Invoke-Id (unter t.lock aufrufen): Überlauf von 0xFFFFFFFF auf 1,
# 0 wird nie vergeben, belegte Ids werden übersprungen.
function _next_invoke!(t::TCPTransport)
    while true
        id = t.next_invoke == typemax(UInt32) ? UInt32(1) : t.next_invoke + UInt32(1)
        t.next_invoke = id
        haskey(t.pending, id) || return id
    end
end

# Entfernt die Anfrage `id` aus der Warteliste; liefert den Eintrag oder `nothing`.
_take_pending!(t::TCPTransport, id::UInt32) = @lock t.lock pop!(t.pending, id, nothing)

_closed_error(t::TCPTransport, context) =
    ADSError(_CONN_LOST, _ctx(context, "Verbindung zu $(t.host):$(t.tcp_port) " *
                                       "nicht offen ($(t.closereason))"))

function request(t::TCPTransport, target::AmsAddr, cmd::Integer, payload::AbstractVector{UInt8};
                 timeout::Union{Real,Dates.FixedPeriod} = 5, context::AbstractString = "")
    secs = _seconds(timeout)
    cmd16 = _u16(cmd, "Kommando")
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
    t.debug && @info "ADS senden" host = t.host invokeid = id cmd = Int(cmd16) frame = _hexdump(frame)
    timer = Timer(secs) do _
        p = _take_pending!(t, id)
        p === nothing || put!(p.ch, _Timeout())
    end
    try
        try
            @lock t.sendlock write(t.sock, frame)
        catch e
            # Senden fehlgeschlagen: Verbindung ist unbrauchbar.
            _shutdown!(t, "Senden fehlgeschlagen: " * sprint(showerror, e))
            p = _take_pending!(t, id)
            p === nothing || put!(p.ch, ADSError(_TCP_SEND, "Senden fehlgeschlagen"))
        end
        r = take!(ch)
        if r isa _Timeout
            throw(ADSError(0x0745, _ctx(context, "keine Antwort nach $(secs) s")))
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

# Schließt den Transport (idempotent) und beendet alle wartenden Anfragen sofort.
function _shutdown!(t::TCPTransport, reason::AbstractString)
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
    catch
    end
    for p in waiting
        put!(p.ch, ADSError(_CONN_LOST, "Verbindung zu $(t.host):$(t.tcp_port) beendet: $reason"))
    end
    return nothing
end

"""
    close(t::TCPTransport)

Schließt die Verbindung. Idempotent und aus jeder Task/jedem Thread aufrufbar; noch
wartende Anfragen enden mit `ADSError(0x748)`. Wartet auf das Ende der Lese-Task
(außer beim Aufruf aus der Lese-Task selbst).
"""
function Base.close(t::TCPTransport)
    _shutdown!(t, "Transport geschlossen")
    r = t.reader
    if r !== nothing && r !== current_task()
        wait(r)
    end
    return nothing
end

function _reader_loop(t::TCPTransport)
    reason = "Verbindung getrennt"
    try
        hdr = Vector{UInt8}(undef, AMS_TCP_HEADER_SIZE)
        while true
            read!(t.sock, hdr)
            len = decode_tcp_header(hdr; max_frame_size = t.max_frame_size)
            body = Vector{UInt8}(undef, len)
            read!(t.sock, body)
            t.debug && @info "ADS empfangen" host = t.host frame = _hexdump(vcat(hdr, body))
            h, payload = decode_ams_packet(body)
            _dispatch!(t, h, payload)
        end
    catch e
        reason = if e isa EOFError
            "Verbindung von der Gegenseite geschlossen"
        elseif e isa ProtocolError
            "Protokollfehler: " * e.msg
        elseif e isa Base.IOError
            "E/A-Fehler: " * sprint(showerror, e)
        else
            "interner Fehler in der Lese-Task: " * sprint(showerror, e)
        end
        if !(e isa EOFError || e isa ProtocolError || e isa Base.IOError) && isopen(t)
            @error "BeckhoffADS: unerwarteter Fehler in der Lese-Task" exception = (e, catch_backtrace())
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
                # invokelatest: die Lese-Task ist älter als ein später definierter Empfänger.
                Base.invokelatest(sink, h, payload)
            catch e
                @error "BeckhoffADS: Fehler im Notification-Empfänger" exception = (e, catch_backtrace())
            end
        end
        return nothing
    end
    if (h.stateflags & 0x0001) == 0
        # Keine Antwort (z. B. eine Anfrage des Geräts an uns): wird nicht bedient.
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
        put!(p.ch, ADSError(0x0754, "Antwort mit Kommando $(h.command) auf Anfrage mit Kommando $(p.cmd)"))
    else
        put!(p.ch, (h, payload))
    end
    return nothing
end
