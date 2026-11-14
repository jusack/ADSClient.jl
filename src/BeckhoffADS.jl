"""
    BeckhoffADS

Native Julia implementation of the ADS protocol (Automation Device Specification)
for TwinCAT 3 controllers. Not a Beckhoff product.
"""
module BeckhoffADS

using Dates
using Sockets

export ADSError, AmsNetId, AmsAddr, @netid_str, Ports, AdsState
export ADSSTATE_INVALID, ADSSTATE_IDLE, ADSSTATE_RESET, ADSSTATE_INIT, ADSSTATE_START,
       ADSSTATE_RUN, ADSSTATE_STOP, ADSSTATE_SAVECFG, ADSSTATE_LOADCFG,
       ADSSTATE_POWERFAILURE, ADSSTATE_POWERGOOD, ADSSTATE_ERROR, ADSSTATE_SHUTDOWN,
       ADSSTATE_SUSPEND, ADSSTATE_RESUME, ADSSTATE_CONFIG, ADSSTATE_RECONFIG,
       ADSSTATE_STOPPING, ADSSTATE_INCOMPATIBLE, ADSSTATE_EXCEPTION
export ADSConnection, state, deviceinfo, setstate!, reconnect!, isconnected
export ADSSymbol, symbol, symbolinfo, SymbolGroup

@static if VERSION >= v"1.11"
    eval(Meta.parse("public DeviceInfo, ProtocolError, check, error_name, error_description, " *
                    "error_code, istimeout, isnotfound, isdisconnected, filetime_to_datetime, " *
                    "datetime_to_filetime, readwrite, timeout, timeout!, TCPTransport, " *
                    "AbstractTransport, request, local_address, set_notification_sink!, " *
                    "PLCPrimitive, PLCTimeType, PLCFixed, PLCType, PLCPrim, PLCString, PLCTime, " *
                    "PLCArray, PLCRaw, plc_sizeof, decode, encode, juliatype, plctype, " *
                    "parse_plctype, SymbolInfo, parse_symbol_entry, sum_read, sum_write, " *
                    "sum_readwrite, SumResult, ADSBulkError, SUM_MAX_ENTRIES, SUM_MAX_BYTES, reconnects"))
end

include("types.jl")
include("constants.jl")
include("errors.jl")
include("protocol.jl")
include("codec.jl")
include("symbolinfo.jl")
include("transport.jl")
include("connection.jl")
include("io.jl")
include("symbols.jl")
include("bulk.jl")

end # module
