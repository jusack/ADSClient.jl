# ADSConnection: Verbindung zu einem ADS-Gerät (NetId + AMS-Port) über einen Transport.

"""
    ADSConnection(netid, port = Ports.PLC_TC3; host, tcp_port = ADS_TCP_PORT, timeout = Second(5),
                  string_encoding = :windows1252, local_netid = nothing,
                  local_port = rand(30000:32767), connect_timeout = Second(5), debug = false)
    ADSConnection(transport::AbstractTransport, target::AmsAddr; timeout = Second(5),
                  string_encoding = :windows1252)
    ADSConnection(f, args...; kwargs...)

Verbindung zum ADS-Gerät `netid` (`AmsNetId` oder String) mit AMS-Port `port`.
`host` (Pflicht) ist der Zielrechner (Name oder IP), `tcp_port` dessen AMS/TCP-Port.
`timeout` gilt für jede Anfrage (Sekunden als `Real` oder `Dates.FixedPeriod`), siehe
[`timeout!`](@ref). `string_encoding` (`:windows1252` oder `:utf8`) ist die
Zeichenkodierung von STRING-Variablen und Symbolnamen; sie muss zur Einstellung der SPS
passen. Die übrigen Schlüsselwörter gehen an [`TCPTransport`](@ref).

Die Verbindung merkt sich Symbolinformationen und Handles für den Zugriff über Namen
(siehe [`symbolinfo`](@ref), [`ADSSymbol`](@ref)); `close` gibt die Handles frei.

Die zweite Form nutzt einen vorhandenen Transport; die Verbindung übernimmt ihn und
schließt ihn mit `close`. Die `do`-Block-Form schließt die Verbindung garantiert.

```julia
ADSConnection("5.12.82.20.1.1", Ports.PLC_TC3; host = "192.168.0.10") do plc
    state(plc)
end
```
"""
mutable struct ADSConnection
    const transport::AbstractTransport
    const target::AmsAddr
    const lock::ReentrantLock      # schützt die veränderlichen Felder
    timeout::Float64               # Sekunden
    closed::Bool
    const string_encoding::Symbol
    # Symbol-Cache: normalisierter Name -> Info, Typbeschreibung, ggf. Handle.
    const symcache::Dict{String,_SymEntry}
    # Wird bei jedem erkannten Programmwechsel (0x711) und bei close erhöht.
    symgen::Int

    # Einziger innerer Konstruktor (unterdrückt die Standardkonstruktoren, die sonst mit
    # der do-Block-Methode mehrdeutig wären).
    function ADSConnection(transport::AbstractTransport, target::AmsAddr;
                           timeout::Union{Real,Dates.FixedPeriod} = Second(5),
                           string_encoding::Symbol = :windows1252)
        return new(transport, target, ReentrantLock(), _seconds(timeout), false,
                   _check_encoding(string_encoding), Dict{String,_SymEntry}(), 0)
    end
end

function ADSConnection(netid::Union{AmsNetId,AbstractString}, port::Integer = Ports.PLC_TC3;
                       host::Union{AbstractString,IPAddr},
                       tcp_port::Integer = ADS_TCP_PORT,
                       timeout::Union{Real,Dates.FixedPeriod} = Second(5),
                       string_encoding::Symbol = :windows1252,
                       local_netid::Union{Nothing,AmsNetId,AbstractString} = nothing,
                       local_port::Integer = rand(30000:32767),
                       connect_timeout::Union{Real,Dates.FixedPeriod} = Second(5),
                       debug::Bool = false)
    target = AmsAddr(netid isa AmsNetId ? netid : AmsNetId(netid), port)
    secs = _seconds(timeout)        # vor dem Verbindungsaufbau prüfen
    _check_encoding(string_encoding)
    t = TCPTransport(host, tcp_port; local_netid, local_port, connect_timeout, debug)
    return ADSConnection(t, target; timeout = secs, string_encoding)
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

Schließt die Verbindung und ihren Transport. Idempotent. Vorher werden alle gecachten
Symbol-Handles freigegeben (best effort mit kurzer Zeitgrenze, Fehler werden
verschluckt; bei schon getrennter Verbindung ohne Netzwerkzugriff).
"""
function Base.close(plc::ADSConnection)
    handles, wasclosed, secs = lock(plc.lock) do
        h = UInt32[e.handle for e in values(plc.symcache) if e.hashandle]
        empty!(plc.symcache)
        plc.symgen += 1
        w = plc.closed
        plc.closed = true
        h, w, plc.timeout
    end
    if !wasclosed && !isempty(handles) && isopen(plc.transport)
        _release_handles(plc, handles; timeout = min(secs, CLOSE_RELEASE_TIMEOUT),
                         check_closed = false)
    end
    close(plc.transport)
    return nothing
end

"""
    isopen(plc::ADSConnection) -> Bool

`true`, solange die Verbindung nicht geschlossen und der Transport offen ist.
"""
Base.isopen(plc::ADSConnection) = !(@lock plc.lock plc.closed) && isopen(plc.transport)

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
    print(io, "ADSConnection(", plc.target, ", ", isopen(plc) ? "open" : "closed", ')')
end

# Eine Anfrage über den Transport, mit Zeitgrenze der Verbindung und Kontext für Fehler.
# `timeout = nothing`: Zeitgrenze der Verbindung. `check_closed = false` nur für `close`.
function _request(plc::ADSConnection, cmd::UInt16, payload::AbstractVector{UInt8},
                  context::AbstractString; timeout::Union{Nothing,Float64} = nothing,
                  check_closed::Bool = true)
    secs = lock(plc.lock) do
        check_closed && plc.closed &&
            throw(ADSError(_CONN_LOST, _ctx(context, "Verbindung geschlossen")))
        timeout === nothing ? plc.timeout : timeout
    end
    return request(plc.transport, plc.target, cmd, payload; timeout = secs, context)
end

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
