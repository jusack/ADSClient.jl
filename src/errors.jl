# Error types and table of ADS return codes.
#
# Numbers and identifiers are interface facts from the table of ADS return codes
# in Beckhoff Infosys (https://infosys.beckhoff.com/content/1033/tc3_ads_intro/374277003.html)
# and, for the additional names in `ERROR_ALIASES`, after AdsDef.h from Beckhoff/ADS,
# © 2015 Beckhoff Automation GmbH & Co. KG, MIT. The descriptions are original short texts.

"""
    ADSError(code, context = "")

ADS error reported by the device, the router or the client. `code` is the ADS return code,
`context` briefly describes the call (e.g. `"read MAIN.nCount"`).
"""
struct ADSError <: Exception
    code::UInt32
    context::String
end

ADSError(code::Integer) = ADSError(code, "")

"""
    ProtocolError(msg)

Invalid or unexpected data from the network (wrong lengths, truncated packets, etc.).
"""
struct ProtocolError <: Exception
    msg::String
end

Base.showerror(io::IO, e::ProtocolError) = print(io, "ProtocolError: ", e.msg)

"""
    ERRORS

Table `code => (name, description)` of all known ADS return codes.
"""
const ERRORS = Dict{UInt32,Tuple{String,String}}(
    # --- global (0x0…) ---
    0x0000 => ("ERR_NOERROR", "no error"),
    0x0001 => ("ERR_INTERNAL", "internal error"),
    0x0002 => ("ERR_NORTIME", "real-time not available"),
    0x0003 => ("ERR_ALLOCLOCKEDMEM", "could not reserve locked memory"),
    0x0004 => ("ERR_INSERTMAILBOX", "message does not fit into the mailbox"),
    0x0005 => ("ERR_WRONGRECEIVEHMSG", "unexpected message received"),
    0x0006 => ("ERR_TARGETPORTNOTFOUND", "target AMS port not found"),
    0x0007 => ("ERR_TARGETMACHINENOTFOUND", "target machine not found"),
    0x0008 => ("ERR_UNKNOWNCMDID", "unknown command id"),
    0x0009 => ("ERR_BADTASKID", "invalid task id"),
    0x000A => ("ERR_NOIO", "no I/O available"),
    0x000B => ("ERR_UNKNOWNAMSCMD", "unknown AMS command"),
    0x000C => ("ERR_WIN32ERROR", "error in the Win32 subsystem"),
    0x000D => ("ERR_PORTNOTCONNECTED", "port not connected"),
    0x000E => ("ERR_INVALIDAMSLENGTH", "invalid AMS length"),
    0x000F => ("ERR_INVALIDAMSNETID", "invalid AMS NetId"),
    0x0010 => ("ERR_LOWINSTLEVEL", "installation level too low"),
    0x0011 => ("ERR_NODEBUGINTAVAILABLE", "debugging not available"),
    0x0012 => ("ERR_PORTDISABLED", "port disabled"),
    0x0013 => ("ERR_PORTALREADYCONNECTED", "port already connected"),
    0x0014 => ("ERR_AMSSYNC_W32ERROR", "AMS sync: Win32 error"),
    0x0015 => ("ERR_AMSSYNC_TIMEOUT", "AMS sync: timeout"),
    0x0016 => ("ERR_AMSSYNC_AMSERROR", "AMS sync: AMS error"),
    0x0017 => ("ERR_AMSSYNC_NOINDEXINMAP", "AMS sync: no mapping for the invoke id"),
    0x0018 => ("ERR_INVALIDAMSPORT", "invalid AMS port"),
    0x0019 => ("ERR_NOMEMORY", "out of memory"),
    0x001A => ("ERR_TCPSEND", "TCP send failed"),
    0x001B => ("ERR_HOSTUNREACHABLE", "host unreachable"),
    0x001C => ("ERR_INVALIDAMSFRAGMENT", "invalid AMS fragment"),
    0x001D => ("ERR_TLSSEND", "TLS send failed"),
    0x001E => ("ERR_ACCESSDENIED", "access denied"),
    # --- Router (0x500…) ---
    0x0500 => ("ROUTERERR_NOLOCKEDMEMORY", "router: no locked memory available"),
    0x0501 => ("ROUTERERR_RESIZEMEMORY", "router: could not resize memory"),
    0x0502 => ("ROUTERERR_MAILBOXFULL", "router: mailbox full"),
    0x0503 => ("ROUTERERR_DEBUGBOXFULL", "router: debug mailbox full"),
    0x0504 => ("ROUTERERR_UNKNOWNPORTTYPE", "router: unknown port type"),
    0x0505 => ("ROUTERERR_NOTINITIALIZED", "router not initialized"),
    0x0506 => ("ROUTERERR_PORTALREADYINUSE", "router: port number already taken"),
    0x0507 => ("ROUTERERR_NOTREGISTERED", "router: port not registered"),
    0x0508 => ("ROUTERERR_NOMOREQUEUES", "router: maximum number of ports reached"),
    0x0509 => ("ROUTERERR_INVALIDPORT", "router: invalid port"),
    0x050A => ("ROUTERERR_NOTACTIVATED", "router not active"),
    0x050B => ("ROUTERERR_FRAGMENTBOXFULL", "router: fragment mailbox full"),
    0x050C => ("ROUTERERR_FRAGMENTTIMEOUT", "router: fragment timeout"),
    0x050D => ("ROUTERERR_TOBEREMOVED", "router: port is being removed"),
    # --- general ADS errors, device (0x700…) ---
    0x0700 => ("ADSERR_DEVICE_ERROR", "general device error"),
    0x0701 => ("ADSERR_DEVICE_SRVNOTSUPP", "service not supported by the server"),
    0x0702 => ("ADSERR_DEVICE_INVALIDGRP", "invalid IndexGroup"),
    0x0703 => ("ADSERR_DEVICE_INVALIDOFFSET", "invalid IndexOffset"),
    0x0704 => ("ADSERR_DEVICE_INVALIDACCESS", "read or write not permitted"),
    0x0705 => ("ADSERR_DEVICE_INVALIDSIZE", "wrong data size"),
    0x0706 => ("ADSERR_DEVICE_INVALIDDATA", "invalid data"),
    0x0707 => ("ADSERR_DEVICE_NOTREADY", "device not ready"),
    0x0708 => ("ADSERR_DEVICE_BUSY", "device busy"),
    0x0709 => ("ADSERR_DEVICE_INVALIDCONTEXT", "invalid context"),
    0x070A => ("ADSERR_DEVICE_NOMEMORY", "device: out of memory"),
    0x070B => ("ADSERR_DEVICE_INVALIDPARM", "invalid parameters"),
    0x070C => ("ADSERR_DEVICE_NOTFOUND", "not found"),
    0x070D => ("ADSERR_DEVICE_SYNTAX", "syntax error"),
    0x070E => ("ADSERR_DEVICE_INCOMPATIBLE", "objects do not match"),
    0x070F => ("ADSERR_DEVICE_EXISTS", "object already exists"),
    0x0710 => ("ADSERR_DEVICE_SYMBOLNOTFOUND", "symbol not found"),
    0x0711 => ("ADSERR_DEVICE_SYMBOLVERSIONINVALID", "symbol version invalid"),
    0x0712 => ("ADSERR_DEVICE_INVALIDSTATE", "device in wrong state"),
    0x0713 => ("ADSERR_DEVICE_TRANSMODENOTSUPP", "transmission mode not supported"),
    0x0714 => ("ADSERR_DEVICE_NOTIFYHNDINVALID", "notification handle invalid"),
    0x0715 => ("ADSERR_DEVICE_CLIENTUNKNOWN", "notification client not registered"),
    0x0716 => ("ADSERR_DEVICE_NOMOREHDLS", "no more handles available"),
    0x0717 => ("ADSERR_DEVICE_INVALIDWATCHSIZE", "watch size too large"),
    0x0718 => ("ADSERR_DEVICE_NOTINIT", "device not initialized"),
    0x0719 => ("ADSERR_DEVICE_TIMEOUT", "timeout in the device"),
    0x071A => ("ADSERR_DEVICE_NOINTERFACE", "interface query failed"),
    0x071B => ("ADSERR_DEVICE_INVALIDINTERFACE", "wrong interface requested"),
    0x071C => ("ADSERR_DEVICE_INVALIDCLSID", "invalid class id"),
    0x071D => ("ADSERR_DEVICE_INVALIDOBJID", "invalid object id"),
    0x071E => ("ADSERR_DEVICE_PENDING", "request still pending"),
    0x071F => ("ADSERR_DEVICE_ABORTED", "request aborted"),
    0x0720 => ("ADSERR_DEVICE_WARNING", "warning"),
    0x0721 => ("ADSERR_DEVICE_INVALIDARRAYIDX", "invalid array index"),
    0x0722 => ("ADSERR_DEVICE_SYMBOLNOTACTIVE", "symbol not active"),
    0x0723 => ("ADSERR_DEVICE_ACCESSDENIED", "access denied"),
    0x0724 => ("ADSERR_DEVICE_LICENSENOTFOUND", "license missing"),
    0x0725 => ("ADSERR_DEVICE_LICENSEEXPIRED", "license expired"),
    0x0726 => ("ADSERR_DEVICE_LICENSEEXCEEDED", "license exceeded"),
    0x0727 => ("ADSERR_DEVICE_LICENSEINVALID", "license invalid"),
    0x0728 => ("ADSERR_DEVICE_LICENSESYSTEMID", "license does not match the system id"),
    0x0729 => ("ADSERR_DEVICE_LICENSENOTIMELIMIT", "license without time limit"),
    0x072A => ("ADSERR_DEVICE_LICENSEFUTUREISSUE", "license issue date is in the future"),
    0x072B => ("ADSERR_DEVICE_LICENSETIMETOLONG", "license period too long"),
    0x072C => ("ADSERR_DEVICE_EXCEPTION", "exception in device-specific code"),
    0x072D => ("ADSERR_DEVICE_LICENSEDUPLICATED", "license file read twice"),
    0x072E => ("ADSERR_DEVICE_SIGNATUREINVALID", "invalid signature"),
    0x072F => ("ADSERR_DEVICE_CERTIFICATEINVALID", "invalid certificate"),
    0x0730 => ("ADSERR_DEVICE_LICENSEOEMNOTFOUND", "OEM license not found"),
    0x0731 => ("ADSERR_DEVICE_LICENSERESTRICTED", "license restricted"),
    0x0732 => ("ADSERR_DEVICE_LICENSEDEMODENIED", "demo license denied"),
    0x0733 => ("ADSERR_DEVICE_INVALIDFNCID", "invalid function id"),
    0x0734 => ("ADSERR_DEVICE_OUTOFRANGE", "out of the valid range"),
    0x0735 => ("ADSERR_DEVICE_INVALIDALIGNMENT", "invalid alignment"),
    0x0736 => ("ADSERR_DEVICE_LICENSEPLATFORM", "license does not match the platform"),
    0x0737 => ("ADSERR_DEVICE_FORWARD_PL", "forward to passive level"),
    0x0738 => ("ADSERR_DEVICE_FORWARD_DL", "forward to dispatch level"),
    0x0739 => ("ADSERR_DEVICE_FORWARD_RT", "forward to real-time"),
    # --- general ADS errors, client (0x740…) ---
    0x0740 => ("ADSERR_CLIENT_ERROR", "general client error"),
    0x0741 => ("ADSERR_CLIENT_INVALIDPARM", "invalid parameter in call"),
    0x0742 => ("ADSERR_CLIENT_LISTEMPTY", "polling list empty"),
    0x0743 => ("ADSERR_CLIENT_VARUSED", "variable connection already in use"),
    0x0744 => ("ADSERR_CLIENT_DUPLINVOKEID", "invoke id already in use"),
    0x0745 => ("ADSERR_CLIENT_SYNCTIMEOUT", "timeout waiting for the response"),
    0x0746 => ("ADSERR_CLIENT_W32ERROR", "error in the client's Win32 subsystem"),
    0x0747 => ("ADSERR_CLIENT_TIMEOUTINVALID", "invalid timeout value"),
    0x0748 => ("ADSERR_CLIENT_PORTNOTOPEN", "ADS port not open"),
    0x0749 => ("ADSERR_CLIENT_NOAMSADDR", "no AMS address"),
    0x0750 => ("ADSERR_CLIENT_SYNCINTERNAL", "internal error in synchronous request"),
    0x0751 => ("ADSERR_CLIENT_ADDHASH", "hash table overflow"),
    0x0752 => ("ADSERR_CLIENT_REMOVEHASH", "key not in the hash table"),
    0x0753 => ("ADSERR_CLIENT_NOMORESYM", "no more symbols in the cache"),
    0x0754 => ("ADSERR_CLIENT_SYNCRESINVALID", "invalid response received"),
    0x0755 => ("ADSERR_CLIENT_SYNCPORTLOCKED", "synchronous port locked"),
    0x0756 => ("ADSERR_CLIENT_REQUESTCANCELLED", "request canceled"),
    # --- RTime (0x1000…) ---
    0x1000 => ("RTERR_INTERNAL", "internal error in the real-time system"),
    0x1001 => ("RTERR_BADTIMERPERIODS", "invalid timer setting"),
    0x1002 => ("RTERR_INVALIDTASKPTR", "invalid task pointer"),
    0x1003 => ("RTERR_INVALIDSTACKPTR", "invalid stack pointer"),
    0x1004 => ("RTERR_PRIOEXISTS", "task priority already taken"),
    0x1005 => ("RTERR_NOMORETCB", "no free task control blocks"),
    0x1006 => ("RTERR_NOMORESEMAS", "no free semaphores"),
    0x1007 => ("RTERR_NOMOREQUEUES", "no free queues"),
    0x100D => ("RTERR_EXTIRQALREADYDEF", "external interrupt already in use"),
    0x100E => ("RTERR_EXTIRQNOTDEF", "external interrupt not in use"),
    0x100F => ("RTERR_EXTIRQINSTALLFAILED", "could not set up external interrupt"),
    0x1010 => ("RTERR_IRQLNOTLESSOREQUAL", "call at wrong IRQ level"),
    0x1017 => ("RTERR_VMXNOTSUPPORTED", "CPU does not support virtualization (VT-x)"),
    0x1018 => ("RTERR_VMXDISABLED", "virtualization (VT-x) disabled in the BIOS"),
    0x1019 => ("RTERR_VMXCONTROLSMISSING", "required VT-x features missing"),
    0x101A => ("RTERR_VMXENABLEFAILS", "could not enable VT-x"),
    # --- TCP/Winsock ---
    0x274C => ("WSAETIMEDOUT", "TCP: connect timeout"),
    0x274D => ("WSAECONNREFUSED", "TCP: connection refused"),
    0x2751 => ("WSAEHOSTUNREACH", "TCP: host unreachable"),
)

"""
    ERROR_ALIASES

Additional names from AdsDef.h (Beckhoff/ADS) that differ from or are missing in the
Infosys table: `code => [names...]`.
"""
const ERROR_ALIASES = Dict{UInt32,Vector{String}}(
    0x0000 => ["ADSERR_NOERR"],
    0x0006 => ["GLOBALERR_TARGET_PORT"],
    0x0007 => ["GLOBALERR_MISSING_ROUTE"],
    0x0019 => ["GLOBALERR_NO_MEMORY"],
    0x001A => ["GLOBALERR_TCP_SEND"],
)

# Hints at the likely cause of common errors (original texts).
const ERROR_HINTS = Dict{UInt32,String}(
    0x0006 => "The AMS port is not open on the target system: is the PLC runtime running " *
              "(TwinCAT in RUN mode, project loaded) and is the port correct (e.g. 851)?",
    0x0007 => "The target system does not know this client: usually the controller is missing a " *
              "route for this computer's NetId and IP, or the target NetId is wrong.",
    0x0745 => "No response within the timeout: check the network, firewall (TCP 48898), the route " *
              "on the controller and the target NetId.",
    0x0710 => "Check the symbol name, including its prefix (e.g. \"MAIN.x\" or " *
              "\"GVL.x\"); the symbol must exist in the loaded PLC project.",
    0x0711 => "The PLC program has changed (e.g. online change or new download). " *
              "BeckhoffADS closes the connection in this case: open a new connection.",
    0x0748 => "The TCP connection to the target system no longer exists (disconnected or " *
              "closed): establish a new connection.",
    0x0714 => "The notification handle is no longer valid (e.g. after an online change or " *
              "restart): add the notification again.",
)

"""
    error_name(code) -> String

Symbolic name of an ADS return code; `"UNKNOWN"` for unknown codes.
"""
error_name(code::Integer) = _lookup(code, 1, "UNKNOWN")

"""
    error_description(code) -> String

Short English description of an ADS return code; `"unknown error code"` for
unknown codes.
"""
error_description(code::Integer) = _lookup(code, 2, "unknown error code")

function _lookup(code::Integer, idx::Int, default::String)
    0 <= code <= typemax(UInt32) || return default
    entry = get(ERRORS, UInt32(code), nothing)
    return entry === nothing ? default : entry[idx]
end

"""
    error_code(name) -> Union{UInt32,Nothing}

Return code for a symbolic name (including names from `ERROR_ALIASES`), otherwise `nothing`.
"""
function error_code(name::AbstractString)
    for (code, (n, _)) in ERRORS
        n == name && return code
    end
    for (code, names) in ERROR_ALIASES
        name in names && return code
    end
    return nothing
end

function Base.showerror(io::IO, e::ADSError)
    print(io, "ADSError 0x", string(e.code; base = 16, pad = 4), " (", error_name(e.code),
          "): ", error_description(e.code))
    isempty(e.context) || print(io, " [", e.context, "]")
    hint = get(ERROR_HINTS, e.code, nothing)
    hint === nothing || print(io, "\nHint: ", hint)
end

"""
    check(code, context = "")

Throws `ADSError(code, context)` if `code ≠ 0`; otherwise returns `nothing`.
"""
function check(code::Integer, context::AbstractString = "")
    code == 0 && return nothing
    0 <= code <= typemax(UInt32) ||
        throw(ArgumentError("ADS return code outside the UInt32 range: $code"))
    throw(ADSError(UInt32(code), String(context)))
end

const _TIMEOUT_CODES = (0x0015, 0x0719, 0x0745, 0x274C)
const _NOTFOUND_CODES = (0x070C, 0x0710)

"""
    istimeout(e) -> Bool

`true` if `e` is an `ADSError` with a timeout code
(0x15, 0x719, 0x745 or 0x274C).
"""
istimeout(e::ADSError) = e.code in _TIMEOUT_CODES
istimeout(::Any) = false

"""
    isnotfound(e) -> Bool

`true` if `e` is a "not found" `ADSError` (0x70C in general, 0x710 for symbols).
"""
isnotfound(e::ADSError) = e.code in _NOTFOUND_CODES
isnotfound(::Any) = false

# Codes the client uses for a missing or lost TCP connection:
# 0x0D port not connected (connection setup failed for some other reason),
# 0x1A TCP send failed, 0x748 disconnected or transport closed,
# 0x274C/0x274D/0x2751 connection setup: timeout, refused, host unreachable.
const _DISCONNECTED_CODES = (0x000D, 0x001A, 0x0748, 0x274C, 0x274D, 0x2751)

"""
    isdisconnected(e) -> Bool

`true` if `e` is an `ADSError` reporting a missing or lost connection:
0x748 (disconnected or transport closed; this is also how all pending requests end
when the connection drops), 0x1A (send failed), 0x0D (not connected) and the
Winsock connection-setup codes 0x274C, 0x274D and 0x2751.
"""
isdisconnected(e::ADSError) = e.code in _DISCONNECTED_CODES
isdisconnected(::Any) = false
