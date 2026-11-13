# ADSConnection: Verbindung zu einem ADS-Gerät (NetId + AMS-Port) über einen Transport.

"""
    ADSConnection(netid, port = Ports.PLC_TC3; host, tcp_port = ADS_TCP_PORT, timeout = Second(5),
                  string_encoding = :windows1252, local_netid = nothing,
                  local_port = rand(30000:32767), connect_timeout = Second(5), debug = false,
                  reconnect = true, reconnect_delay = Second(1), reconnect_after_timeouts = 3)
    ADSConnection(transport::AbstractTransport, target::AmsAddr; timeout = Second(5),
                  string_encoding = :windows1252, transport_factory = nothing,
                  reconnect = transport_factory !== nothing, reconnect_delay = Second(1),
                  reconnect_after_timeouts = 3)
    ADSConnection(f, args...; kwargs...)

Verbindung zum ADS-Gerät `netid` (`AmsNetId` oder String) mit AMS-Port `port`.
`host` (Pflicht) ist der Zielrechner (Name oder IP), `tcp_port` dessen AMS/TCP-Port.
`timeout` gilt für jede Anfrage (Sekunden als `Real` oder `Dates.FixedPeriod`), siehe
[`timeout!`](@ref). `string_encoding` (`:windows1252` oder `:utf8`) ist die
Zeichenkodierung von STRING-Variablen und Symbolnamen; sie muss zur Einstellung der SPS
passen. `local_netid`, `local_port`, `connect_timeout` und `debug` gehen an
[`TCPTransport`](@ref). Der erste Verbindungsaufbau geschieht im Konstruktor; scheitert
er, wirft der Konstruktor (siehe [`isdisconnected`](@ref)).

Die Verbindung merkt sich Symbolinformationen und Handles für den Zugriff über Namen
(siehe [`symbolinfo`](@ref), [`ADSSymbol`](@ref)); `close` gibt die Handles frei.

# Wiederverbinden (`reconnect = true`)

Alle Zugriffe (`state`, `deviceinfo`, `setstate!`, Rohzugriff, Zugriff über Namen,
Sammelzugriffe, [`SymbolGroup`](@ref)) laufen über denselben Weg und verhalten sich so:

- Ist die TCP-Verbindung vor dem Senden bereits als getrennt erkannt, wird zuerst neu
  verbunden und die Anfrage dann normal gesendet. Scheitert der Neuaufbau, wirft der
  Aufruf einen Fehler mit `isdisconnected(e) == true`.
- Eine Anfrage, die beim Abbruch **unterwegs** war, wird **nie** wiederholt (ein
  Schreibzugriff könnte sonst doppelt ausgeführt werden). Sie wirft den Verbindungsfehler
  (`isdisconnected`); erst der nächste Aufruf verbindet neu. Das gilt einheitlich auch für
  reine Lesezugriffe und `SymbolGroup`: ein Zyklus schlägt fehl, der nächste funktioniert
  wieder.
- `reconnect_delay` (Sekunden oder `Dates.FixedPeriod`, ≥ 0) ist der Mindestabstand zu
  einem fehlgeschlagenen Verbindungsversuch. Davor wirft ein Aufruf sofort und ohne
  Netzwerkzugriff einen `isdisconnected`-Fehler. Ein Aufruf dauert so im Fehlerfall
  höchstens etwa `connect_timeout` (bzw. `timeout` für die Anfrage selbst).
- Nach `reconnect_after_timeouts` aufeinanderfolgenden Zeitüberschreitungen (0x745) ohne
  eine einzige Antwort dazwischen gilt die Verbindung als tot (halboffen): Der Transport
  wird geschlossen, der nächste Aufruf verbindet neu. `0` oder `nothing` schaltet das ab.
- Nach jedem Neuaufbau werden alle gecachten Handles und Symbolinformationen ohne
  Freigabe verworfen (sie gehören zur alten Verbindung); `ADSSymbol` und `SymbolGroup`
  holen sie beim nächsten Zugriff transparent neu. Ein Handle der alten Verbindung wird
  nie auf der neuen benutzt. Lokale NetId und AMS-Port bleiben gleich (eine aus der
  lokalen IP abgeleitete NetId wird beim ersten Aufbau festgelegt).
- Es läuft höchstens ein Verbindungsversuch gleichzeitig; andere Tasks warten darauf.
  `close` bricht einen laufenden Versuch ab; danach wird nie wieder verbunden.

Diagnose: [`isconnected`](@ref), [`reconnects`](@ref); [`reconnect!`](@ref) erzwingt einen
Neuaufbau. Mit `reconnect = false` bleibt eine getrennte Verbindung getrennt (jeder
Zugriff wirft dann `ADSError(0x748)`); `reconnect!` ist trotzdem möglich.

Die zweite Form nutzt einen vorhandenen Transport; die Verbindung übernimmt ihn und
schließt ihn mit `close`. Wiederverbinden ist hier nur mit `transport_factory` möglich,
einer Funktion ohne Argumente, die einen neuen, verbundenen Transport liefert (und bei
Misserfolg wirft); sie ist dafür verantwortlich, dieselbe lokale Adresse zu verwenden,
und ein laufender Aufruf von ihr lässt sich durch `close` nicht abbrechen.
Die `do`-Block-Form schließt die Verbindung garantiert.

```julia
ADSConnection("5.12.82.20.1.1", Ports.PLC_TC3; host = "192.168.0.10") do plc
    state(plc)
end
```
"""
mutable struct ADSConnection
    transport::AbstractTransport   # aktueller Transport (ggf. schon geschlossen)
    const target::AmsAddr
    const lock::ReentrantLock      # schützt die veränderlichen Felder
    const cond::Threads.Condition  # an `lock` gebunden; meldet das Ende eines Verbindungsversuchs
    timeout::Float64               # Sekunden
    closed::Bool
    const string_encoding::Symbol
    # Symbol-Cache: normalisierter Name -> Info, Typbeschreibung, ggf. Handle. Jeder Eintrag
    # mit Handle gehört zur aktuellen Verbindung (`conngen`).
    const symcache::Dict{String,_SymEntry}
    # Wird bei jedem erkannten Programmwechsel (0x711), jedem Neuaufbau und bei close erhöht.
    symgen::Int
    # Wiederverbinden
    const factory::Union{Nothing,Function}   # (cancel::Union{Nothing,_ConnectCancel}) -> Transport
    const auto_reconnect::Bool
    const reconnect_delay::Float64           # Sekunden, ≥ 0
    const reconnect_after_timeouts::Int      # 0 = aus
    conngen::Int                   # Nummer des aktuellen Transports (steigt bei jedem Neuaufbau)
    connecting::Bool               # ein Verbindungsversuch läuft
    cancel::Union{Nothing,_ConnectCancel}    # Abbruch des laufenden Versuchs
    last_failure::Float64          # time() des letzten fehlgeschlagenen Versuchs
    last_error::Any                # dessen Fehler (oder nothing)
    timeouts::Int                  # aufeinanderfolgende 0x745 auf dem aktuellen Transport
    reconnects::Int                # erfolgreiche Neuaufbauten

    # Einziger innerer Konstruktor (unterdrückt die Standardkonstruktoren, die sonst mit
    # der do-Block-Methode mehrdeutig wären). `_factory` ist intern (Form mit `host`).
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
            "reconnect = true braucht `transport_factory` (oder die Form mit `host`)"))
        lk = ReentrantLock()
        return new(transport, target, lk, Threads.Condition(lk), _seconds(timeout), false,
                   _check_encoding(string_encoding), Dict{String,_SymEntry}(), 0,
                   factory, reconnect, _seconds0(reconnect_delay),
                   _check_after_timeouts(reconnect_after_timeouts),
                   1, false, nothing, -Inf, nothing, 0, 0)
    end
end

# Zeitangabe in Sekunden, 0 erlaubt.
_seconds0(x::Real) = x == 0 ? 0.0 : _seconds(x)
_seconds0(p::Dates.FixedPeriod) = Dates.value(convert(Nanosecond, p)) == 0 ? 0.0 : _seconds(p)

function _check_after_timeouts(n)
    n === nothing && return 0
    n >= 0 || throw(ArgumentError("reconnect_after_timeouts muss ≥ 0 sein: $n"))
    return Int(n)
end

function ADSConnection(netid::Union{AmsNetId,AbstractString}, port::Integer = Ports.PLC_TC3;
                       host::Union{AbstractString,IPAddr},
                       tcp_port::Integer = ADS_TCP_PORT,
                       timeout::Union{Real,Dates.FixedPeriod} = Second(5),
                       string_encoding::Symbol = :windows1252,
                       local_netid::Union{Nothing,AmsNetId,AbstractString} = nothing,
                       local_port::Integer = rand(30000:32767),
                       connect_timeout::Union{Real,Dates.FixedPeriod} = Second(5),
                       debug::Bool = false,
                       reconnect::Bool = true,
                       reconnect_delay::Union{Real,Dates.FixedPeriod} = Second(1),
                       reconnect_after_timeouts::Union{Nothing,Integer} = 3)
    target = AmsAddr(netid isa AmsNetId ? netid : AmsNetId(netid), port)
    secs = _seconds(timeout)        # vor dem Verbindungsaufbau prüfen
    _check_encoding(string_encoding)
    delay = _seconds0(reconnect_delay)
    after = _check_after_timeouts(reconnect_after_timeouts)
    # Lokale Adresse über alle Neuaufbauten gleich: eine abgeleitete NetId wird beim ersten
    # Aufbau festgehalten. Der Zugriff auf `nid` ist sicher, weil höchstens ein
    # Verbindungsversuch gleichzeitig läuft.
    nid = Ref{Union{Nothing,AmsNetId,AbstractString}}(local_netid)
    factory = function (cancel)
        t = TCPTransport(host, tcp_port; local_netid = nid[], local_port, connect_timeout,
                         debug, _cancel = cancel)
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

Schließt die Verbindung und ihren Transport. Idempotent und aus jeder Task aufrufbar.
Vorher werden alle gecachten Symbol-Handles freigegeben (best effort mit kurzer
Zeitgrenze, Fehler werden verschluckt; bei schon getrennter Verbindung ohne
Netzwerkzugriff). Ein laufender Verbindungsversuch wird abgebrochen; `close` kehrt erst
zurück, wenn er beendet ist. Danach wird nie wieder verbunden, alle Zugriffe werfen
`ADSError(0x748)`.
"""
function Base.close(plc::ADSConnection)
    handles, wasclosed, secs, t, gen, cancel = lock(plc.lock) do
        h = UInt32[e.handle for e in values(plc.symcache) if e.hashandle && e.conngen == plc.conngen]
        empty!(plc.symcache)
        plc.symgen += 1
        w = plc.closed
        plc.closed = true
        h, w, plc.timeout, plc.transport, plc.conngen, plc.cancel
    end
    cancel === nothing || _cancel!(cancel)
    if !wasclosed && !isempty(handles) && isopen(t)
        _release_handles(plc, handles; timeout = min(secs, CLOSE_RELEASE_TIMEOUT),
                         check_closed = false, conngen = gen)
    end
    close(t)
    # Ein laufender Verbindungsversuch verwirft seinen Transport selbst (siehe _connect!).
    lock(plc.lock) do
        while plc.connecting
            wait(plc.cond)
        end
    end
    return nothing
end

"""
    isopen(plc::ADSConnection) -> Bool

`true`, solange die Verbindung nicht mit `close` geschlossen wurde und benutzbar ist:
mit `reconnect = true` auch dann, wenn die TCP-Verbindung gerade getrennt ist (der
nächste Zugriff verbindet neu), sonst nur, solange der Transport offen ist. Ob die
TCP-Verbindung gerade steht, sagt [`isconnected`](@ref).
"""
function Base.isopen(plc::ADSConnection)
    closed, auto, t = @lock plc.lock (plc.closed, plc.auto_reconnect, plc.transport)
    return !closed && (auto || isopen(t))
end

"""
    isconnected(plc::ADSConnection) -> Bool

`true`, wenn die Verbindung nicht geschlossen ist und ihr Transport gerade offen ist.
"""
function isconnected(plc::ADSConnection)
    closed, t = @lock plc.lock (plc.closed, plc.transport)
    return !closed && isopen(t)
end

"""
    reconnects(plc::ADSConnection) -> Int

Anzahl der erfolgreichen Neuaufbauten der TCP-Verbindung seit dem Öffnen (Diagnose).
"""
reconnects(plc::ADSConnection) = @lock plc.lock plc.reconnects

"""
    reconnect!(plc::ADSConnection) -> plc

Baut die TCP-Verbindung sofort neu auf, auch mit `reconnect = false` und ohne Rücksicht
auf `reconnect_delay`: Der bisherige Transport wird geschlossen (dort laufende Anfragen
enden mit `ADSError(0x748)`), Handles werden ohne Freigabe verworfen. Läuft gerade ein
anderer Versuch, wird dessen Ergebnis abgewartet und bei Erfolg übernommen. Scheitert
der Aufbau, wirft `reconnect!` einen Fehler mit `isdisconnected(e) == true`. Ohne
Möglichkeit zum Neuaufbau (Transport ohne `transport_factory`): `ArgumentError`.
"""
function reconnect!(plc::ADSConnection)
    _acquire!(plc, "reconnect! $(plc.target)"; force = true)
    return plc
end

"""
    timeout(plc) -> Dates.Millisecond

Zeitgrenze für jede einzelne Anfrage dieser Verbindung.
"""
timeout(plc::ADSConnection) = Millisecond(round(Int, (@lock plc.lock plc.timeout) * 1000))

"""
    timeout!(plc, t) -> plc

Setzt die Zeitgrenze je Anfrage: `t` in Sekunden (`Real`) oder als `Dates.FixedPeriod`
(z. B. `Second(2)`, `Millisecond(500)`); muss > 0 sein.
"""
function timeout!(plc::ADSConnection, t::Union{Real,Dates.FixedPeriod})
    s = _seconds(t)
    @lock plc.lock plc.timeout = s
    return plc
end

function Base.show(io::IO, plc::ADSConnection)
    closed, auto, t = @lock plc.lock (plc.closed, plc.auto_reconnect, plc.transport)
    st = closed ? "closed" : isopen(t) ? "open" : auto ? "open, getrennt" : "closed"
    print(io, "ADSConnection(", plc.target, ", ", st, ')')
end

# ---------------------------------------------------------------------------
# Zentraler Anfrageweg und Wiederverbinden
# ---------------------------------------------------------------------------

_closed_conn_error(context) = ADSError(_CONN_LOST, _ctx(context, "Verbindung geschlossen"))

# Fehler eines gescheiterten Verbindungsaufbaus als `isdisconnected`-Fehler.
function _as_disconnected(err, context)
    if err isa ADSError && isdisconnected(err)
        return ADSError(err.code, _ctx(context, err.context))
    end
    return ADSError(_NOT_CONNECTED, _ctx(context, "Verbindungsaufbau fehlgeschlagen: " *
                                                  sprint(showerror, err)))
end

# Fehler, wenn der letzte Verbindungsversuch weniger als `reconnect_delay` zurückliegt
# (unter plc.lock aufrufen). Code wie beim letzten Versuch (z. B. 0x274D).
function _blocked_error(plc::ADSConnection, context, since::Float64)
    e = plc.last_error
    code = e isa ADSError && isdisconnected(e) ? e.code : _CONN_LOST
    why = e isa ADSError ? string(" (", e.context, ")") : ""
    rest = round(plc.reconnect_delay - since; digits = 2)
    return ADSError(code, _ctx(context, string("nicht verbunden; letzter Verbindungsversuch vor ",
                                               round(since; digits = 2), " s fehlgeschlagen", why,
                                               "; nächster Versuch frühestens in ", rest, " s")))
end

# Liefert `(transport, timeout, conngen)` für eine Anfrage und verbindet bei Bedarf neu.
# - `conngen !== nothing`: Anfrage an die Verbindung mit dieser Nummer gebunden (sie
#   benutzt Handles); ist inzwischen neu verbunden worden, folgt sofort ein
#   `isdisconnected`-Fehler, es wird nicht neu verbunden.
# - `check_closed = false` nur für `close` (Freigabe der Handles).
# - `force = true`: Neuaufbau erzwingen (`reconnect!`).
# Netzwerk und Verbindungsaufbau laufen nie unter plc.lock; Sperrreihenfolge immer
# plc.lock -> Transport-Lock (über `isopen(t)`), nie umgekehrt.
function _acquire!(plc::ADSConnection, context::AbstractString;
                   check_closed::Bool = true, conngen::Union{Nothing,Int} = nothing,
                   force::Bool = false)
    local old::AbstractTransport, cancel::_ConnectCancel
    lock(plc.lock)
    try
        waited = false
        while true
            (check_closed || force) && plc.closed && throw(_closed_conn_error(context))
            t = plc.transport
            if conngen !== nothing
                conngen == plc.conngen || throw(ADSError(_CONN_LOST, _ctx(context,
                    "Verbindung wurde inzwischen neu aufgebaut (Handle der alten Verbindung)")))
                return t, plc.timeout, plc.conngen
            end
            if !force && (plc.closed || !plc.auto_reconnect || isopen(t))
                return t, plc.timeout, plc.conngen
            end
            plc.factory === nothing && throw(ArgumentError(
                "Diese Verbindung kann nicht neu aufbauen (Transport ohne `transport_factory`)"))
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

# Führt einen Verbindungsversuch aus (plc.connecting ist gesetzt). Bei Erfolg wird der
# neue Transport eingesetzt, der Symbol-Cache ohne Freigabe verworfen und `symgen`
# erhöht. Wurde die Verbindung inzwischen geschlossen, wird der neue Transport sofort
# wieder geschlossen, bevor `connecting` zurückgesetzt wird (darauf wartet `close`).
function _connect!(plc::ADSConnection, old::AbstractTransport, cancel::_ConnectCancel,
                   context::AbstractString)
    newt = nothing
    err = nothing
    try
        close(old)
        try
            newt = plc.factory(cancel)::AbstractTransport
        catch e
            e isa InterruptException && rethrow()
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
                plc.symgen += 1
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
    return newt
end

# Schließt einen Transport mit Begründung (für die Fehlermeldungen wartender Anfragen).
_abort!(t::AbstractTransport, ::AbstractString) = close(t)
function _abort!(t::TCPTransport, reason::AbstractString)
    _shutdown!(t, reason)
    close(t)
end

# Antwort erhalten (auch eine Fehlerantwort): Zähler der Zeitüberschreitungen zurücksetzen.
function _note_response!(plc::ADSConnection, t::AbstractTransport)
    lock(plc.lock) do
        plc.transport === t && (plc.timeouts = 0)
    end
    return nothing
end

# Zeitüberschreitung (0x745): nach `reconnect_after_timeouts` in Folge Transport schließen.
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
    doclose && _abort!(t, "$n Zeitüberschreitungen in Folge ohne Antwort (Verbindung halboffen?)")
    return nothing
end

# Eine Anfrage über den Transport, mit Zeitgrenze der Verbindung und Kontext für Fehler.
# `timeout = nothing`: Zeitgrenze der Verbindung. `conngen`, `check_closed`: siehe `_acquire!`.
# Wird nie wiederholt: eine unterwegs abgebrochene Anfrage wirft den Verbindungsfehler.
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

# Stellt sicher, dass ein Transport steht (verbindet ggf. neu); liefert die Nummer der
# aktuellen Verbindung. Vor jedem Lesen des Symbol-Caches aufrufen, damit ein fälliger
# Neuaufbau den Cache leert, bevor daraus gelesen wird.
_ensure_connected(plc::ADSConnection, context::AbstractString) = _acquire!(plc, context)[3]

"""
    state(plc) -> (ads::AdsState, device::UInt16)

Liest ADS-Zustand und Gerätezustand, z. B. `(ads = ADSSTATE_RUN, device = 0x0000)`.
"""
function state(plc::ADSConnection)
    ctx = "state $(plc.target)"
    resp = _request(plc, CMD_READ_STATE, encode_read_state_request(), ctx)
    result, ads, dev = decode_read_state_response(resp)
    check(result, ctx)
    return (ads = ads, device = dev)
end

"""
    deviceinfo(plc) -> DeviceInfo

Liest Gerätename und Version (ReadDeviceInfo).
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

Setzt ADS- und Gerätezustand (WriteControl), z. B. `setstate!(plc, ADSSTATE_STOP)`.
"""
function setstate!(plc::ADSConnection, ads::Union{AdsState,Integer}; device::Integer = 0,
                   data::AbstractVector{UInt8} = UInt8[])
    ctx = "setstate! $(plc.target) $(ads isa AdsState ? ads : Int(ads))"
    resp = _request(plc, CMD_WRITE_CONTROL, encode_write_control_request(ads, device, data), ctx)
    check(decode_write_control_response(resp), ctx)
    return plc
end
