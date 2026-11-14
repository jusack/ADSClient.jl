# Basic types: AMS addresses, ADS state, fixed ports, device information.
#
# Constants after AdsDef.h from Beckhoff/ADS, © 2015 Beckhoff Automation GmbH & Co. KG, MIT
# (ADSSTATE_*, AMSPORT_*). Further port numbers are interface facts from the port table
# in Beckhoff Infosys ("ADS device identification").

# ---------------------------------------------------------------------------
# AmsNetId
# ---------------------------------------------------------------------------

"""
    AmsNetId(s::AbstractString)
    AmsNetId(ip::IPv4)
    AmsNetId(b1, b2, b3, b4, b5, b6)

AMS NetId of an ADS device: six bytes, usually written as `"192.168.0.2.1.1"`.
An IPv4 address yields `a.b.c.d.1.1`. See also [`@netid_str`](@ref).
"""
struct AmsNetId
    b::NTuple{6,UInt8}
end

function _netid_byte(x::Integer)
    0 <= x <= 255 || throw(ArgumentError("AmsNetId byte outside 0–255: $x"))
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

# Returns the NetId or an error message (String); shared core of parse/tryparse.
function _parse_netid(s::AbstractString)
    parts = split(s, '.')
    length(parts) == 6 ||
        return "AmsNetId needs exactly 6 dot-separated numbers: $(repr(s))"
    bytes = zeros(UInt8, 6)
    for (i, p) in enumerate(parts)
        if isempty(p) || length(p) > 3 || !all(c -> '0' <= c <= '9', p)
            return "invalid part $(repr(String(p))) in AmsNetId $(repr(s))"
        end
        v = parse(Int, p)
        v <= 255 || return "part $v in AmsNetId $(repr(s)) is greater than 255"
        bytes[i] = UInt8(v)
    end
    return AmsNetId(Tuple(bytes)::NTuple{6,UInt8})
end

"""
    parse(AmsNetId, s)

Parses a NetId of the form `"a.b.c.d.e.f"`; throws `ArgumentError` on invalid input.
"""
function Base.parse(::Type{AmsNetId}, s::AbstractString)
    r = _parse_netid(s)
    r isa AmsNetId || throw(ArgumentError(r))
    return r
end

"""
    tryparse(AmsNetId, s)

Like `parse(AmsNetId, s)`, but returns `nothing` instead of throwing an error.
"""
function Base.tryparse(::Type{AmsNetId}, s::AbstractString)
    r = _parse_netid(s)
    return r isa AmsNetId ? r : nothing
end

Base.print(io::IO, id::AmsNetId) = join(io, id.b, '.')
Base.show(io::IO, id::AmsNetId) = print(io, "netid\"", id, '"')

"""
    netid"192.168.0.2.1.1"

Creates an [`AmsNetId`](@ref); validation already happens when the code is parsed.
"""
macro netid_str(s)
    return AmsNetId(s)
end

# ---------------------------------------------------------------------------
# AmsAddr
# ---------------------------------------------------------------------------

"""
    AmsAddr(netid, port)

Complete AMS address: NetId plus AMS port, e.g. `AmsAddr("5.12.82.20.1.1", 851)`.
"""
struct AmsAddr
    netid::AmsNetId
    port::UInt16
end

function _port16(p::Integer)
    0 <= p <= typemax(UInt16) || throw(ArgumentError("AMS port outside 0–65535: $p"))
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

ADS state of a device (e.g. [`ADSSTATE_RUN`](@ref)). Lightweight enum replacement:
unknown values from the device are allowed and are shown as a number.
"""
struct AdsState
    value::UInt16
end

const _ADSSTATE_NAMES = (
    "INVALID", "IDLE", "RESET", "INIT", "START", "RUN", "STOP", "SAVECFG", "LOADCFG",
    "POWERFAILURE", "POWERGOOD", "ERROR", "SHUTDOWN", "SUSPEND", "RESUME", "CONFIG",
    "RECONFIG", "STOPPING", "INCOMPATIBLE", "EXCEPTION",
)

"State 0: invalid."
const ADSSTATE_INVALID = AdsState(0)
"State 1: idle."
const ADSSTATE_IDLE = AdsState(1)
"State 2: reset."
const ADSSTATE_RESET = AdsState(2)
"State 3: initialization."
const ADSSTATE_INIT = AdsState(3)
"State 4: start."
const ADSSTATE_START = AdsState(4)
"State 5: running."
const ADSSTATE_RUN = AdsState(5)
"State 6: stopped."
const ADSSTATE_STOP = AdsState(6)
"State 7: save configuration."
const ADSSTATE_SAVECFG = AdsState(7)
"State 8: load configuration."
const ADSSTATE_LOADCFG = AdsState(8)
"State 9: power failure."
const ADSSTATE_POWERFAILURE = AdsState(9)
"State 10: power supply restored."
const ADSSTATE_POWERGOOD = AdsState(10)
"State 11: error."
const ADSSTATE_ERROR = AdsState(11)
"State 12: shutting down."
const ADSSTATE_SHUTDOWN = AdsState(12)
"State 13: suspended."
const ADSSTATE_SUSPEND = AdsState(13)
"State 14: resuming."
const ADSSTATE_RESUME = AdsState(14)
"State 15: configuration mode."
const ADSSTATE_CONFIG = AdsState(15)
"State 16: reconfiguration."
const ADSSTATE_RECONFIG = AdsState(16)
"State 17: stopping."
const ADSSTATE_STOPPING = AdsState(17)
"State 18: incompatible."
const ADSSTATE_INCOMPATIBLE = AdsState(18)
"State 19: exception."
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
# Fixed AMS ports
# ---------------------------------------------------------------------------

"""
    Ports

Fixed AMS port numbers for TwinCAT 3 (`UInt16`), e.g. `Ports.PLC_TC3 == 851`.
Ports of the TwinCAT 2 PLC (801–831) are deliberately not included.
"""
module Ports

"AMS router."
const ROUTER = UInt16(1)
"License server."
const LICENSE_SERVER = UInt16(30)
"Logger (`AMSPORT_LOGGER`)."
const LOGGER = UInt16(100)
"Event logger."
const EVENT_LOGGER = UInt16(110)
"Real-time kernel, ring 0 (`AMSPORT_R0_RTIME`)."
const R0_RTIME = UInt16(200)
"Trace, ring 0 (`AMSPORT_R0_TRACE`)."
const R0_TRACE = UInt16(290)
"I/O, ring 0 (`AMSPORT_R0_IO`)."
const R0_IO = UInt16(300)
"Legacy PLC interface, ring 0 (`AMSPORT_R0_SPS`)."
const R0_SPS = UInt16(400)
"NC, ring 0 (`AMSPORT_R0_NC`)."
const NC = UInt16(500)
"ISG, ring 0 (`AMSPORT_R0_ISG`)."
const ISG = UInt16(550)
"CNC, ring 0 (`AMSPORT_R0_PCS`)."
const CNC = UInt16(600)
"TC3 PLC, ring 0."
const R0_PLC_TC3 = UInt16(850)
"First TC3 PLC runtime (`AMSPORT_R0_PLC_TC3`)."
const PLC_TC3 = UInt16(851)
"Second TC3 PLC runtime."
const PLC_TC3_2 = UInt16(852)
"Third TC3 PLC runtime."
const PLC_TC3_3 = UInt16(853)
"Fourth TC3 PLC runtime."
const PLC_TC3_4 = UInt16(854)
"Cam controller."
const CAM_CONTROLLER = UInt16(900)
"System service (TwinCAT state, file access, among others)."
const SYSTEM_SERVICE = UInt16(10000)
"Scope server."
const SCOPE_SERVER = UInt16(14000)

end # module Ports

# ---------------------------------------------------------------------------
# DeviceInfo
# ---------------------------------------------------------------------------

"""
    DeviceInfo(name, version)

Response to ReadDeviceInfo: device name and version (Major.Minor.Build).
"""
struct DeviceInfo
    name::String
    version::VersionNumber
end
