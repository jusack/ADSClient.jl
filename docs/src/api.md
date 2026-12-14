# API reference

```@meta
CurrentModule = ADSClient
```

Names marked as public but not exported are used with the module prefix, e.g.
`ADSClient.isdisconnected(e)`, or imported explicitly.

```@docs
ADSClient
```

## Connections

```@docs
ADSConnection
PSK
Ports
AmsNetId
@netid_str
Base.parse(::Type{AmsNetId}, ::AbstractString)
Base.tryparse(::Type{AmsNetId}, ::AbstractString)
AmsAddr
Base.close(::ADSConnection)
Base.isopen(::ADSConnection)
isconnected
reconnect!
reconnects
timeout
timeout!
state
setstate!
AdsState
ADSSTATE_INVALID
ADSSTATE_IDLE
ADSSTATE_RESET
ADSSTATE_INIT
ADSSTATE_START
ADSSTATE_RUN
ADSSTATE_STOP
ADSSTATE_SAVECFG
ADSSTATE_LOADCFG
ADSSTATE_POWERFAILURE
ADSSTATE_POWERGOOD
ADSSTATE_ERROR
ADSSTATE_SHUTDOWN
ADSSTATE_SUSPEND
ADSSTATE_RESUME
ADSSTATE_CONFIG
ADSSTATE_RECONFIG
ADSSTATE_STOPPING
ADSSTATE_INCOMPATIBLE
ADSSTATE_EXCEPTION
deviceinfo
DeviceInfo
SECURE_ADS_TCP_PORT
SECURE_ADS_RECONNECT_DELAY
SECURE_ADS_PSK_CIPHERS
```

## Reading and writing

```@docs
Base.read(::ADSConnection, ::AbstractString)
Base.write(::ADSConnection, ::AbstractString, ::Any)
Base.read(::ADSConnection, ::Integer, ::Integer, ::Integer)
Base.read!(::ADSConnection, ::Integer, ::Integer, ::AbstractVector{UInt8})
Base.write(::ADSConnection, ::Integer, ::Integer, ::AbstractVector{UInt8})
readwrite
ADSSymbol
symbol
Base.getindex(::ADSConnection, ::AbstractString)
symbolinfo
SymbolInfo
datatypeinfo
symbols
datatypes
DataTypeInfo
```

## Bulk access

```@docs
Base.read(::ADSConnection, ::AbstractVector{<:AbstractString})
Base.write(::ADSConnection, ::AbstractVector{<:Pair{<:AbstractString}})
SymbolGroup
Base.read(::SymbolGroup{nothing})
Base.read!(::SymbolGroup, ::AbstractVector)
ADSBulkError
sum_read
sum_write
sum_readwrite
SumResult
SUM_MAX_ENTRIES
SUM_MAX_BYTES
```

## Notifications

```@docs
subscribe
Subscription
Base.close(::Subscription)
Base.isopen(::Subscription)
isregistered
received_samples
dropped_samples
callback_errors
subscription_error
unknown_notifications
SUBSCRIPTION_BUFFER
filetime_to_datetime
datetime_to_filetime
```

## Errors

```@docs
ADSError
ProtocolError
isdisconnected
istimeout
isnotfound
check
error_code
error_name
error_description
```

## Types and encoding

```@docs
PLCType
PLCPrim
PLCPrimitive
PLCTime
PLCTimeType
PLCFixed
PLCString
PLCArray
PLCStruct
PLCBit
PLCRaw
parse_plctype
plctype
juliatype
plc_sizeof
encode
decode
parse_symbol_entry
parse_datatype_entry
```

## Transports

```@docs
AbstractTransport
TCPTransport
TLSTransport
UnixSocketTransport
request
local_address
set_notification_sink!
```
