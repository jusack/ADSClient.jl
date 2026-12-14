"""
    ADSClient

Native Julia implementation of the ADS protocol (Automation Device Specification)
for TwinCAT 3 controllers. Not a Beckhoff product.
"""
module ADSClient

using Dates
using Sockets
import FileWatching
using SHA: sha256
using OpenSSL_jll: libssl, libcrypto

export ADSError, AmsNetId, AmsAddr, @netid_str, Ports, AdsState
export ADSSTATE_INVALID, ADSSTATE_IDLE, ADSSTATE_RESET, ADSSTATE_INIT, ADSSTATE_START,
       ADSSTATE_RUN, ADSSTATE_STOP, ADSSTATE_SAVECFG, ADSSTATE_LOADCFG,
       ADSSTATE_POWERFAILURE, ADSSTATE_POWERGOOD, ADSSTATE_ERROR, ADSSTATE_SHUTDOWN,
       ADSSTATE_SUSPEND, ADSSTATE_RESUME, ADSSTATE_CONFIG, ADSSTATE_RECONFIG,
       ADSSTATE_STOPPING, ADSSTATE_INCOMPATIBLE, ADSSTATE_EXCEPTION
export ADSConnection, state, deviceinfo, setstate!, reconnect!, isconnected, PSK
export ADSSymbol, symbol, symbolinfo, SymbolGroup, datatypeinfo, symbols, datatypes
export subscribe, Subscription

@static if VERSION >= v"1.11"
    eval(Meta.parse("public DeviceInfo, ProtocolError, check, error_name, error_description, " *
                    "error_code, istimeout, isnotfound, isdisconnected, filetime_to_datetime, " *
                    "datetime_to_filetime, readwrite, timeout, timeout!, TCPTransport, UnixSocketTransport, " *
                    "AbstractTransport, request, local_address, set_notification_sink!, " *
                    "PLCPrimitive, PLCTimeType, PLCFixed, PLCType, PLCPrim, PLCString, PLCTime, " *
                    "PLCArray, PLCStruct, PLCBit, PLCRaw, plc_sizeof, decode, encode, juliatype, plctype, " *
                    "parse_plctype, SymbolInfo, parse_symbol_entry, DataTypeInfo, parse_datatype_entry, " *
                    "sum_read, sum_write, " *
                    "sum_readwrite, SumResult, ADSBulkError, SUM_MAX_ENTRIES, SUM_MAX_BYTES, reconnects, " *
                    "TLSTransport, SECURE_ADS_TCP_PORT, SECURE_ADS_PSK_CIPHERS, SECURE_ADS_RECONNECT_DELAY, " *
                    "isregistered, received_samples, dropped_samples, callback_errors, " *
                    "subscription_error, unknown_notifications, SUBSCRIPTION_BUFFER"))
end

include("types.jl")
include("constants.jl")
include("errors.jl")
include("protocol.jl")
include("codec.jl")
include("symbolinfo.jl")
include("datatypeinfo.jl")
include("transport.jl")
include("unixsocket.jl")
include("openssl.jl")
include("secureads.jl")
include("connection.jl")
include("io.jl")
include("symbols.jl")
include("datatypes.jl")
include("upload.jl")
include("bulk.jl")
include("notifications.jl")

end # module
