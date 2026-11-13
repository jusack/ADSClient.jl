"""
    BeckhoffADS

Native Julia-Implementierung des ADS-Protokolls (Automation Device Specification)
für TwinCAT-3-Steuerungen. Kein Beckhoff-Produkt.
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

@static if VERSION >= v"1.11"
    eval(Meta.parse("public DeviceInfo, ProtocolError, check, error_name, error_description, " *
                    "error_code, istimeout, isnotfound, filetime_to_datetime, datetime_to_filetime"))
end

include("types.jl")
include("constants.jl")
include("errors.jl")
include("protocol.jl")

end # module
