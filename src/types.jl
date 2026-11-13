# Grundtypen: AMS-Adressen, ADS-Zustand, feste Ports, Geräteinformation.
#
# Konstanten nach AdsDef.h aus Beckhoff/ADS, © 2015 Beckhoff Automation GmbH & Co. KG, MIT
# (ADSSTATE_*, AMSPORT_*). Weitere Portnummern sind Schnittstellen-Fakten aus der
# Port-Tabelle in Beckhoff Infosys („ADS device identification").

# ---------------------------------------------------------------------------
# AmsNetId
# ---------------------------------------------------------------------------

"""
    AmsNetId(s::AbstractString)
    AmsNetId(ip::IPv4)
    AmsNetId(b1, b2, b3, b4, b5, b6)

AMS-NetId eines ADS-Geräts: sechs Bytes, üblich geschrieben als `"192.168.0.2.1.1"`.
Aus einer IPv4-Adresse wird `a.b.c.d.1.1` abgeleitet. Siehe auch [`@netid_str`](@ref).
"""
struct AmsNetId
    b::NTuple{6,UInt8}
end

function _netid_byte(x::Integer)
    0 <= x <= 255 || throw(ArgumentError("AmsNetId-Byte außerhalb 0–255: $x"))
    return UInt8(x)
end

AmsNetId(b1::Integer, b2::Integer, b3::Integer, b4::Integer, b5::Integer, b6::Integer) =
    AmsNetId(map(_netid_byte, (b1, b2, b3, b4, b5, b6)))

function AmsNetId(ip::IPv4)
    h = ip.host
    return AmsNetId(UInt8((h >> 24) & 0xff), UInt8((h >> 16) & 0xff),
                    UInt8((h >> 8) & 0xff), UInt8(h & 0xff), 0x01, 0x01)
end

AmsNetId(s::AbstractString) = parse(AmsNetId, s)

# Liefert die NetId oder eine Fehlermeldung (String); gemeinsamer Kern von parse/tryparse.
function _parse_netid(s::AbstractString)
    parts = split(s, '.')
    length(parts) == 6 ||
        return "AmsNetId braucht genau 6 durch Punkte getrennte Zahlen: $(repr(s))"
    bytes = zeros(UInt8, 6)
    for (i, p) in enumerate(parts)
        if isempty(p) || length(p) > 3 || !all(c -> '0' <= c <= '9', p)
            return "ungültiger Teil $(repr(String(p))) in AmsNetId $(repr(s))"
        end
        v = parse(Int, p)
        v <= 255 || return "Teil $v in AmsNetId $(repr(s)) ist größer als 255"
        bytes[i] = UInt8(v)
    end
    return AmsNetId(Tuple(bytes)::NTuple{6,UInt8})
end

"""
    parse(AmsNetId, s)

Liest eine NetId der Form `"a.b.c.d.e.f"`; wirft `ArgumentError` bei ungültiger Eingabe.
"""
function Base.parse(::Type{AmsNetId}, s::AbstractString)
    r = _parse_netid(s)
    r isa AmsNetId || throw(ArgumentError(r))
    return r
end

"""
    tryparse(AmsNetId, s)

Wie `parse(AmsNetId, s)`, liefert aber `nothing` statt eines Fehlers.
"""
function Base.tryparse(::Type{AmsNetId}, s::AbstractString)
    r = _parse_netid(s)
    return r isa AmsNetId ? r : nothing
end

Base.print(io::IO, id::AmsNetId) = join(io, id.b, '.')
Base.show(io::IO, id::AmsNetId) = print(io, "netid\"", id, '"')

"""
    netid"192.168.0.2.1.1"

Erzeugt eine [`AmsNetId`](@ref); die Prüfung geschieht schon beim Einlesen des Codes.
"""
macro netid_str(s)
    return AmsNetId(s)
end

# ---------------------------------------------------------------------------
# AmsAddr
# ---------------------------------------------------------------------------

"""
    AmsAddr(netid, port)

Vollständige AMS-Adresse: NetId plus AMS-Port, z. B. `AmsAddr("5.12.82.20.1.1", 851)`.
"""
struct AmsAddr
    netid::AmsNetId
    port::UInt16
end

function _port16(p::Integer)
    0 <= p <= typemax(UInt16) || throw(ArgumentError("AMS-Port außerhalb 0–65535: $p"))
    return UInt16(p)
end

AmsAddr(netid::AmsNetId, port::Integer) = AmsAddr(netid, _port16(port))
AmsAddr(netid::AbstractString, port::Integer) = AmsAddr(AmsNetId(netid), _port16(port))

Base.print(io::IO, a::AmsAddr) = print(io, a.netid, ':', Int(a.port))
Base.show(io::IO, a::AmsAddr) = print(io, "AmsAddr(\"", a.netid, "\", ", Int(a.port), ')')

# ---------------------------------------------------------------------------
# AdsState
# ---------------------------------------------------------------------------

"""
    AdsState(value)

ADS-Zustand eines Geräts (z. B. [`ADSSTATE_RUN`](@ref)). Leichter Enum-Ersatz:
unbekannte Werte vom Gerät sind erlaubt und werden als Zahl angezeigt.
"""
struct AdsState
    value::UInt16
end

const _ADSSTATE_NAMES = (
    "INVALID", "IDLE", "RESET", "INIT", "START", "RUN", "STOP", "SAVECFG", "LOADCFG",
    "POWERFAILURE", "POWERGOOD", "ERROR", "SHUTDOWN", "SUSPEND", "RESUME", "CONFIG",
    "RECONFIG", "STOPPING", "INCOMPATIBLE", "EXCEPTION",
)

"Zustand 0: ungültig."
const ADSSTATE_INVALID = AdsState(0)
"Zustand 1: Leerlauf."
const ADSSTATE_IDLE = AdsState(1)
"Zustand 2: Zurücksetzen."
const ADSSTATE_RESET = AdsState(2)
"Zustand 3: Initialisierung."
const ADSSTATE_INIT = AdsState(3)
"Zustand 4: Start."
const ADSSTATE_START = AdsState(4)
"Zustand 5: läuft."
const ADSSTATE_RUN = AdsState(5)
"Zustand 6: gestoppt."
const ADSSTATE_STOP = AdsState(6)
"Zustand 7: Konfiguration speichern."
const ADSSTATE_SAVECFG = AdsState(7)
"Zustand 8: Konfiguration laden."
const ADSSTATE_LOADCFG = AdsState(8)
"Zustand 9: Stromausfall."
const ADSSTATE_POWERFAILURE = AdsState(9)
"Zustand 10: Stromversorgung wieder in Ordnung."
const ADSSTATE_POWERGOOD = AdsState(10)
"Zustand 11: Fehler."
const ADSSTATE_ERROR = AdsState(11)
"Zustand 12: Herunterfahren."
const ADSSTATE_SHUTDOWN = AdsState(12)
"Zustand 13: angehalten (Suspend)."
const ADSSTATE_SUSPEND = AdsState(13)
"Zustand 14: Fortsetzen (Resume)."
const ADSSTATE_RESUME = AdsState(14)
"Zustand 15: Konfigurationsmodus."
const ADSSTATE_CONFIG = AdsState(15)
"Zustand 16: Neukonfiguration."
const ADSSTATE_RECONFIG = AdsState(16)
"Zustand 17: wird gestoppt."
const ADSSTATE_STOPPING = AdsState(17)
"Zustand 18: inkompatibel."
const ADSSTATE_INCOMPATIBLE = AdsState(18)
"Zustand 19: Ausnahme."
const ADSSTATE_EXCEPTION = AdsState(19)

Base.UInt16(s::AdsState) = s.value

function Base.show(io::IO, s::AdsState)
    if s.value < length(_ADSSTATE_NAMES)
        print(io, "ADSSTATE_", _ADSSTATE_NAMES[s.value+1])
    else
        print(io, "AdsState(0x", string(s.value; base = 16, pad = 4), ')')
    end
end

# ---------------------------------------------------------------------------
# Feste AMS-Ports
# ---------------------------------------------------------------------------

"""
    Ports

Feste AMS-Portnummern für TwinCAT 3 (`UInt16`), z. B. `Ports.PLC_TC3 == 851`.
Ports der TwinCAT-2-SPS (801–831) sind bewusst nicht enthalten.
"""
module Ports

"AMS-Router."
const ROUTER = UInt16(1)
"Lizenzserver."
const LICENSE_SERVER = UInt16(30)
"Logger (`AMSPORT_LOGGER`)."
const LOGGER = UInt16(100)
"Event-Logger."
const EVENT_LOGGER = UInt16(110)
"Echtzeitkern, Ring 0 (`AMSPORT_R0_RTIME`)."
const R0_RTIME = UInt16(200)
"Trace, Ring 0 (`AMSPORT_R0_TRACE`)."
const R0_TRACE = UInt16(290)
"I/O, Ring 0 (`AMSPORT_R0_IO`)."
const R0_IO = UInt16(300)
"Alte SPS-Schnittstelle, Ring 0 (`AMSPORT_R0_SPS`)."
const R0_SPS = UInt16(400)
"NC, Ring 0 (`AMSPORT_R0_NC`)."
const NC = UInt16(500)
"ISG, Ring 0 (`AMSPORT_R0_ISG`)."
const ISG = UInt16(550)
"CNC, Ring 0 (`AMSPORT_R0_PCS`)."
const CNC = UInt16(600)
"TC3-SPS, Ring 0."
const R0_PLC_TC3 = UInt16(850)
"Erste TC3-SPS-Laufzeit (`AMSPORT_R0_PLC_TC3`)."
const PLC_TC3 = UInt16(851)
"Zweite TC3-SPS-Laufzeit."
const PLC_TC3_2 = UInt16(852)
"Dritte TC3-SPS-Laufzeit."
const PLC_TC3_3 = UInt16(853)
"Vierte TC3-SPS-Laufzeit."
const PLC_TC3_4 = UInt16(854)
"Kurvenscheiben-Steuerung (Cam controller)."
const CAM_CONTROLLER = UInt16(900)
"Systemdienst (u. a. Zustand von TwinCAT, Dateizugriff)."
const SYSTEM_SERVICE = UInt16(10000)
"Scope-Server."
const SCOPE_SERVER = UInt16(14000)

end # module Ports

# ---------------------------------------------------------------------------
# DeviceInfo
# ---------------------------------------------------------------------------

"""
    DeviceInfo(name, version)

Antwort auf ReadDeviceInfo: Gerätename und Version (Major.Minor.Build).
"""
struct DeviceInfo
    name::String
    version::VersionNumber
end
