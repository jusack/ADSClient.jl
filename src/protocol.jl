# Encoding and decoding of the AMS/TCP and AMS headers and of the ADS command payloads.
#
# Pure functions without networking; client and mock server use the same code.
# All numbers are little-endian, regardless of the host's byte order.
# Layout after AmsHeader.h from Beckhoff/ADS, © 2015 Beckhoff Automation GmbH & Co. KG, MIT.
#
# Conventions:
# - Request parsers (server side) require exactly the expected length.
# - Response parsers (client side) require at least the expected length; surplus
#   bytes at the end are ignored. A response consisting only of the 4-byte result with
#   an error code ≠ 0 is accepted (result plus empty data).
# - Every length from the network is checked against the available bytes before reading
#   or allocating; a violation raises `ProtocolError`.

"Size of the AMS/TCP header in bytes."
const AMS_TCP_HEADER_SIZE = 6
"Size of the AMS header in bytes."
const AMS_HEADER_SIZE = 32
"Upper limit for the length of an AMS/TCP packet (excluding the 6-byte header): 16 MiB."
const MAX_FRAME_SIZE = 16 * 1024 * 1024
"Length of the name field in the ReadDeviceInfo response."
const DEVICE_NAME_SIZE = 16

const _Bytes = AbstractVector{UInt8}

"""
    AmsHeader(target, source, command, stateflags, length, errorcode, invokeid)

AMS header (32 bytes): target and source address, command id, state flags, payload
length, error code and invoke id.
"""
struct AmsHeader
    target::AmsAddr
    source::AmsAddr
    command::UInt16
    stateflags::UInt16
    length::UInt32
    errorcode::UInt32
    invokeid::UInt32
end

# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------

function _u32(x::Integer, what::AbstractString)
    0 <= x <= typemax(UInt32) || throw(ArgumentError("$what outside the UInt32 range: $x"))
    return UInt32(x)
end

function _u16(x::Integer, what::AbstractString)
    0 <= x <= typemax(UInt16) || throw(ArgumentError("$what outside the UInt16 range: $x"))
    return UInt16(x)
end

_u16(s::AdsState, ::AbstractString) = s.value

_put!(io::IO, x::Union{UInt8,UInt16,UInt32,UInt64}) = write(io, htol(x))

function _datalen(data::_Bytes)
    length(data) <= MAX_FRAME_SIZE ||
        throw(ArgumentError("data block too large: $(length(data)) bytes"))
    return UInt32(length(data))
end

# Read cursor over a byte vector; every read operation checks the remaining bytes.
mutable struct _Reader{V<:_Bytes}
    data::V
    pos::Int          # next position to read (1-based relative to firstindex)
    what::String      # for error messages
end

_Reader(data::_Bytes, what::AbstractString) = _Reader(data, firstindex(data), String(what))

_remaining(r::_Reader) = lastindex(r.data) - r.pos + 1

function _need(r::_Reader, n::Integer, field::AbstractString)
    n <= _remaining(r) || throw(ProtocolError(
        "$(r.what): not enough data for $field (need $n, have $(_remaining(r)) bytes)"))
    return nothing
end

function _read(r::_Reader, ::Type{T}, field::AbstractString) where {T<:Union{UInt8,UInt16,UInt32,UInt64}}
    _need(r, sizeof(T), field)
    v = zero(T)
    for i in 0:sizeof(T)-1
        v |= T(r.data[r.pos+i]) << (8 * i)
    end
    r.pos += sizeof(T)
    return v
end

function _readbytes(r::_Reader, n::Integer, field::AbstractString)
    _need(r, n, field)
    out = Vector{UInt8}(r.data[r.pos:r.pos+n-1])
    r.pos += n
    return out
end

function _skip(r::_Reader, n::Integer, field::AbstractString)
    _need(r, n, field)
    r.pos += n
    return nothing
end

function _expect_end(r::_Reader)
    _remaining(r) == 0 ||
        throw(ProtocolError("$(r.what): $(_remaining(r)) surplus bytes at the end"))
    return nothing
end

function _expect_len(payload::_Bytes, n::Integer, what::AbstractString)
    length(payload) == n || throw(ProtocolError(
        "$what: expected $n bytes, got $(length(payload))"))
    return nothing
end

_read_netid(r::_Reader, field) = AmsNetId(ntuple(_ -> _read(r, UInt8, field), 6))
_read_addr(r::_Reader, field) = AmsAddr(_read_netid(r, field), _read(r, UInt16, field))

function _put_addr!(io::IO, a::AmsAddr)
    write(io, collect(a.netid.b))
    _put!(io, a.port)
end

# Reads the result field of a response. Returns `(result, short)`; `short == true`
# means: the response consists only of an error code ≠ 0, and the rest is legitimately missing.
function _read_result(r::_Reader)
    result = _read(r, UInt32, "result")
    return result, (result != 0 && _remaining(r) == 0)
end

# ---------------------------------------------------------------------------
# Frame: AMS/TCP header and AMS header
# ---------------------------------------------------------------------------

"""
    encode_ams_header(h::AmsHeader) -> Vector{UInt8}

Encodes the 32-byte AMS header exactly as given in `h` (including `h.length`).
"""
function encode_ams_header(h::AmsHeader)
    io = IOBuffer(sizehint = AMS_HEADER_SIZE)
    _put_addr!(io, h.target)
    _put_addr!(io, h.source)
    _put!(io, h.command)
    _put!(io, h.stateflags)
    _put!(io, h.length)
    _put!(io, h.errorcode)
    _put!(io, h.invokeid)
    return take!(io)
end

"""
    encode_frame(target, source, command, stateflags, invokeid, payload; errorcode = 0) -> Vector{UInt8}
    encode_frame(h::AmsHeader, payload) -> Vector{UInt8}

Builds a complete packet: AMS/TCP header + AMS header + payload. The length fields
are set from `payload` (in the second form `h.length` is ignored).
"""
function encode_frame(target::AmsAddr, source::AmsAddr, command::Integer, stateflags::Integer,
                      invokeid::Integer, payload::_Bytes; errorcode::Integer = 0)
    length(payload) <= MAX_FRAME_SIZE - AMS_HEADER_SIZE ||
        throw(ArgumentError("payload too large: $(length(payload)) bytes"))
    n = UInt32(length(payload))
    h = AmsHeader(target, source, _u16(command, "command"), _u16(stateflags, "state flags"),
                  n, _u32(errorcode, "error code"), _u32(invokeid, "invoke id"))
    io = IOBuffer(sizehint = AMS_TCP_HEADER_SIZE + AMS_HEADER_SIZE + length(payload))
    _put!(io, 0x0000)
    _put!(io, UInt32(AMS_HEADER_SIZE) + n)
    write(io, encode_ams_header(h))
    write(io, payload)
    return take!(io)
end

encode_frame(h::AmsHeader, payload::_Bytes) =
    encode_frame(h.target, h.source, h.command, h.stateflags, h.invokeid, payload;
                 errorcode = h.errorcode)

# Commands of the local AMS router in the first two bytes of the AMS/TCP header, which are 0
# for AMS packets. A client on the computer of the router registers an AMS port before it
# sends AMS packets and releases it at the end; the router also sends notes about its state.
const AMS_TCP_PORT_CLOSE = 0x0001
const AMS_TCP_PORT_CONNECT = 0x1000
const AMS_TCP_ROUTER_NOTE = 0x1001

"""
    encode_port_connect(port = 0) -> Vector{UInt8}

Request to the local AMS router for the AMS port `port` (0: any free port).
"""
encode_port_connect(port::Integer = 0) = _router_frame(AMS_TCP_PORT_CONNECT, port)

"""
    encode_port_close(port) -> Vector{UInt8}

Releases the AMS port `port` at the local AMS router.
"""
encode_port_close(port::Integer) = _router_frame(AMS_TCP_PORT_CLOSE, port)

function _router_frame(cmd::UInt16, port::Integer)
    io = IOBuffer(sizehint = AMS_TCP_HEADER_SIZE + 2)
    _put!(io, cmd)
    _put!(io, UInt32(2))
    _put!(io, _u16(port, "AMS port"))
    return take!(io)
end

"""
    decode_port_connect_response(bytes) -> AmsAddr

The AMS address that the local AMS router assigned: the answer to
[`encode_port_connect`](@ref), 14 bytes with AMS/TCP header. `ProtocolError` for anything
else.
"""
function decode_port_connect_response(bytes::_Bytes)
    r = _Reader(bytes, "port registration")
    cmd = _read(r, UInt16, "command")
    cmd == AMS_TCP_PORT_CONNECT || throw(ProtocolError(
        "port registration: answer with command 0x$(string(cmd; base = 16, pad = 4))"))
    len = _read(r, UInt32, "length")
    len == 8 || throw(ProtocolError("port registration: answer with length $len instead of 8"))
    return _read_addr(r, "assigned address")
end

"""
    decode_tcp_header(bytes; max_frame_size = MAX_FRAME_SIZE) -> UInt32

Reads the 6-byte AMS/TCP header at the start of `bytes` and returns the length of the
following AMS packet. Checks that the reserved bytes are 0 and that the length lies between
`AMS_HEADER_SIZE` and `max_frame_size`; otherwise `ProtocolError`.
"""
function decode_tcp_header(bytes::_Bytes; max_frame_size::Integer = MAX_FRAME_SIZE)
    r = _Reader(bytes, "AMS/TCP header")
    reserved = _read(r, UInt16, "reserved bytes")
    reserved == 0 || throw(ProtocolError(
        "AMS/TCP header: reserved bytes are not 0 (0x$(string(reserved; base = 16, pad = 4)))"))
    len = _read(r, UInt32, "length")
    len >= AMS_HEADER_SIZE ||
        throw(ProtocolError("AMS/TCP header: length $len smaller than the AMS header"))
    len <= max_frame_size ||
        throw(ProtocolError("AMS/TCP header: length $len above the limit $max_frame_size"))
    return len
end

"""
    decode_ams_length(bytes; max_frame_size = MAX_FRAME_SIZE) -> Int

Total length (AMS header plus payload) of the AMS packet that starts at the beginning of
`bytes`, taken from the payload length field of its AMS header. `bytes` must contain at
least the 32-byte AMS header. Used where packets travel without the AMS/TCP header
(Secure ADS). `ProtocolError` if the total length exceeds `max_frame_size`.
"""
function decode_ams_length(bytes::_Bytes; max_frame_size::Integer = MAX_FRAME_SIZE)
    r = _Reader(bytes, "AMS header")
    _need(r, AMS_HEADER_SIZE, "AMS header")
    _skip(r, 20, "addresses, command and state flags")
    total = AMS_HEADER_SIZE + Int(_read(r, UInt32, "length"))
    total <= max_frame_size ||
        throw(ProtocolError("AMS header: packet length $total above the limit $max_frame_size"))
    return total
end

"""
    decode_ams_header(bytes; check_length = true) -> AmsHeader

Reads the 32-byte AMS header at the start of `bytes`. With `check_length = true`,
`bytes` must contain exactly the header plus `header.length` bytes of payload; otherwise `ProtocolError`.
"""
function decode_ams_header(bytes::_Bytes; check_length::Bool = true)
    r = _Reader(bytes, "AMS header")
    _need(r, AMS_HEADER_SIZE, "AMS header")
    target = _read_addr(r, "target address")
    source = _read_addr(r, "source address")
    command = _read(r, UInt16, "command")
    flags = _read(r, UInt16, "state flags")
    len = _read(r, UInt32, "length")
    err = _read(r, UInt32, "error code")
    invoke = _read(r, UInt32, "invoke id")
    if check_length && len != _remaining(r)
        throw(ProtocolError("AMS header: length $len does not match $(_remaining(r)) available payload bytes"))
    end
    return AmsHeader(target, source, command, flags, len, err, invoke)
end

"""
    decode_ams_packet(bytes) -> (header::AmsHeader, payload::Vector{UInt8})

Splits an AMS packet (without AMS/TCP header) into header and payload; checks the length.
"""
function decode_ams_packet(bytes::_Bytes)
    h = decode_ams_header(bytes; check_length = true)
    first = firstindex(bytes) + AMS_HEADER_SIZE
    return h, Vector{UInt8}(bytes[first:lastindex(bytes)])
end

"""
    decode_frame(bytes; max_frame_size = MAX_FRAME_SIZE) -> (header::AmsHeader, payload::Vector{UInt8})

Splits a complete packet (AMS/TCP header + AMS header + payload). Both length fields
must match the available bytes exactly.
"""
function decode_frame(bytes::_Bytes; max_frame_size::Integer = MAX_FRAME_SIZE)
    len = decode_tcp_header(bytes; max_frame_size)
    rest = length(bytes) - AMS_TCP_HEADER_SIZE
    len == rest || throw(ProtocolError(
        "AMS/TCP header: length $len does not match $rest available bytes"))
    return decode_ams_packet(view(bytes, firstindex(bytes)+AMS_TCP_HEADER_SIZE:lastindex(bytes)))
end

# ---------------------------------------------------------------------------
# Responses consisting only of the result (Write, WriteControl, DeleteNotification)
# ---------------------------------------------------------------------------

function _encode_result(result::Integer)
    io = IOBuffer(sizehint = 4)
    _put!(io, _u32(result, "result"))
    return take!(io)
end

function _decode_result(payload::_Bytes, what::AbstractString)
    r = _Reader(payload, what)
    return _read(r, UInt32, "result")
end

# ---------------------------------------------------------------------------
# Command 1: ReadDeviceInfo
# ---------------------------------------------------------------------------

"""
    encode_read_device_info_request() -> Vector{UInt8}

Payload of the ReadDeviceInfo request (empty).
"""
encode_read_device_info_request() = UInt8[]

"""
    decode_read_device_info_request(payload) -> nothing

Checks the (empty) payload of a ReadDeviceInfo request.
"""
function decode_read_device_info_request(payload::_Bytes)
    _expect_len(payload, 0, "ReadDeviceInfo request")
    return nothing
end

"""
    encode_read_device_info_response(result, info::DeviceInfo) -> Vector{UInt8}

Response: result (4), version (1+1+2), name (16 bytes, padded with zeros).
The name may have at most 16 Latin-1 characters.
"""
function encode_read_device_info_response(result::Integer, info::DeviceInfo)
    v = info.version
    name = _latin1_bytes(info.name)
    length(name) <= DEVICE_NAME_SIZE ||
        throw(ArgumentError("device name longer than $DEVICE_NAME_SIZE bytes: $(repr(info.name))"))
    io = IOBuffer(sizehint = 24)
    _put!(io, _u32(result, "result"))
    v.major <= 0xff || throw(ArgumentError("major version > 255: $(v.major)"))
    v.minor <= 0xff || throw(ArgumentError("minor version > 255: $(v.minor)"))
    _put!(io, UInt8(v.major))
    _put!(io, UInt8(v.minor))
    _put!(io, _u16(v.patch, "build number"))
    write(io, name)
    write(io, zeros(UInt8, DEVICE_NAME_SIZE - length(name)))
    return take!(io)
end

# Characters of a string as Latin-1 bytes; throws for characters above U+00FF.
function _latin1_bytes(s::AbstractString)
    out = UInt8[]
    for c in s
        UInt32(c) <= 0xff || throw(ArgumentError("character $(repr(c)) not in Latin-1"))
        push!(out, UInt8(UInt32(c)))
    end
    return out
end

"""
    decode_read_device_info_response(payload) -> (result::UInt32, info::Union{DeviceInfo,Nothing})

Reads the ReadDeviceInfo response. The name is read as Latin-1 up to the first null
byte. For a short error response, `info === nothing`.
"""
function decode_read_device_info_response(payload::_Bytes)
    r = _Reader(payload, "ReadDeviceInfo response")
    result, short = _read_result(r)
    short && return result, nothing
    major = _read(r, UInt8, "version")
    minor = _read(r, UInt8, "revision")
    build = _read(r, UInt16, "build")
    raw = _readbytes(r, DEVICE_NAME_SIZE, "device name")
    stop = findfirst(==(0x00), raw)
    namebytes = stop === nothing ? raw : raw[1:stop-1]
    name = String(map(Char, namebytes))
    return result, DeviceInfo(name, VersionNumber(major, minor, build))
end

# ---------------------------------------------------------------------------
# Command 2: Read
# ---------------------------------------------------------------------------

"""
    encode_read_request(group, offset, len) -> Vector{UInt8}

Request: IndexGroup (4), IndexOffset (4), read length (4).
"""
function encode_read_request(group::Integer, offset::Integer, len::Integer)
    io = IOBuffer(sizehint = 12)
    _put!(io, _u32(group, "IndexGroup"))
    _put!(io, _u32(offset, "IndexOffset"))
    _put!(io, _u32(len, "length"))
    return take!(io)
end

"""
    decode_read_request(payload) -> (group::UInt32, offset::UInt32, len::UInt32)

Reads a Read request (exactly 12 bytes).
"""
function decode_read_request(payload::_Bytes)
    _expect_len(payload, 12, "Read request")
    r = _Reader(payload, "Read request")
    return _read(r, UInt32, "IndexGroup"), _read(r, UInt32, "IndexOffset"),
           _read(r, UInt32, "length")
end

"""
    encode_read_response(result, data) -> Vector{UInt8}

Response: result (4), length (4), data.
"""
function encode_read_response(result::Integer, data::_Bytes)
    io = IOBuffer(sizehint = 8 + length(data))
    _put!(io, _u32(result, "result"))
    _put!(io, _datalen(data))
    write(io, data)
    return take!(io)
end

# Shared parser for Read and ReadWrite responses.
function _decode_data_response(payload::_Bytes, what::AbstractString)
    r = _Reader(payload, what)
    result, short = _read_result(r)
    short && return result, UInt8[]
    len = _read(r, UInt32, "length")
    data = _readbytes(r, len, "data")
    return result, data
end

"""
    decode_read_response(payload) -> (result::UInt32, data::Vector{UInt8})

Reads a Read response; the length field is checked before copying.
"""
decode_read_response(payload::_Bytes) = _decode_data_response(payload, "Read response")

# ---------------------------------------------------------------------------
# Command 3: Write
# ---------------------------------------------------------------------------

"""
    encode_write_request(group, offset, data) -> Vector{UInt8}

Request: IndexGroup (4), IndexOffset (4), length (4), data.
"""
function encode_write_request(group::Integer, offset::Integer, data::_Bytes)
    io = IOBuffer(sizehint = 12 + length(data))
    _put!(io, _u32(group, "IndexGroup"))
    _put!(io, _u32(offset, "IndexOffset"))
    _put!(io, _datalen(data))
    write(io, data)
    return take!(io)
end

"""
    decode_write_request(payload) -> (group::UInt32, offset::UInt32, data::Vector{UInt8})

Reads a Write request; the length must match the data exactly.
"""
function decode_write_request(payload::_Bytes)
    r = _Reader(payload, "Write request")
    group = _read(r, UInt32, "IndexGroup")
    offset = _read(r, UInt32, "IndexOffset")
    len = _read(r, UInt32, "length")
    data = _readbytes(r, len, "data")
    _expect_end(r)
    return group, offset, data
end

"""
    encode_write_response(result) -> Vector{UInt8}

Response: only the result (4).
"""
encode_write_response(result::Integer) = _encode_result(result)

"""
    decode_write_response(payload) -> UInt32

Reads the result of a Write response.
"""
decode_write_response(payload::_Bytes) = _decode_result(payload, "Write response")

# ---------------------------------------------------------------------------
# Command 4: ReadState
# ---------------------------------------------------------------------------

"""
    encode_read_state_request() -> Vector{UInt8}

Payload of the ReadState request (empty).
"""
encode_read_state_request() = UInt8[]

"""
    decode_read_state_request(payload) -> nothing

Checks the (empty) payload of a ReadState request.
"""
function decode_read_state_request(payload::_Bytes)
    _expect_len(payload, 0, "ReadState request")
    return nothing
end

"""
    encode_read_state_response(result, adsstate, devstate) -> Vector{UInt8}

Response: result (4), ADS state (2), device state (2).
"""
function encode_read_state_response(result::Integer, adsstate::Union{AdsState,Integer},
                                    devstate::Integer)
    io = IOBuffer(sizehint = 8)
    _put!(io, _u32(result, "result"))
    _put!(io, _u16(adsstate, "ADS state"))
    _put!(io, _u16(devstate, "device state"))
    return take!(io)
end

"""
    decode_read_state_response(payload) -> (result::UInt32, adsstate::AdsState, devstate::UInt16)

Reads a ReadState response. For a short error response, both states are 0.
"""
function decode_read_state_response(payload::_Bytes)
    r = _Reader(payload, "ReadState response")
    result, short = _read_result(r)
    short && return result, ADSSTATE_INVALID, 0x0000
    ads = _read(r, UInt16, "ADS state")
    dev = _read(r, UInt16, "device state")
    return result, AdsState(ads), dev
end

# ---------------------------------------------------------------------------
# Command 5: WriteControl
# ---------------------------------------------------------------------------

"""
    encode_write_control_request(adsstate, devstate, data = UInt8[]) -> Vector{UInt8}

Request: ADS state (2), device state (2), length (4), data.
"""
function encode_write_control_request(adsstate::Union{AdsState,Integer}, devstate::Integer,
                                      data::_Bytes = UInt8[])
    io = IOBuffer(sizehint = 8 + length(data))
    _put!(io, _u16(adsstate, "ADS state"))
    _put!(io, _u16(devstate, "device state"))
    _put!(io, _datalen(data))
    write(io, data)
    return take!(io)
end

"""
    decode_write_control_request(payload) -> (adsstate::AdsState, devstate::UInt16, data::Vector{UInt8})

Reads a WriteControl request; the length must match the data exactly.
"""
function decode_write_control_request(payload::_Bytes)
    r = _Reader(payload, "WriteControl request")
    ads = _read(r, UInt16, "ADS state")
    dev = _read(r, UInt16, "device state")
    len = _read(r, UInt32, "length")
    data = _readbytes(r, len, "data")
    _expect_end(r)
    return AdsState(ads), dev, data
end

"""
    encode_write_control_response(result) -> Vector{UInt8}

Response: only the result (4).
"""
encode_write_control_response(result::Integer) = _encode_result(result)

"""
    decode_write_control_response(payload) -> UInt32

Reads the result of a WriteControl response.
"""
decode_write_control_response(payload::_Bytes) = _decode_result(payload, "WriteControl response")

# ---------------------------------------------------------------------------
# Command 6: AddDeviceNotification
# ---------------------------------------------------------------------------

"""
    encode_add_notification_request(group, offset, len, mode, maxdelay, cycletime) -> Vector{UInt8}

Request: IndexGroup, IndexOffset, length, transmission mode, MaxDelay, CycleTime (4 bytes each;
times in 100 ns), followed by 16 reserved zero bytes. 40 bytes in total.
"""
function encode_add_notification_request(group::Integer, offset::Integer, len::Integer,
                                         mode::Integer, maxdelay::Integer, cycletime::Integer)
    io = IOBuffer(sizehint = 40)
    _put!(io, _u32(group, "IndexGroup"))
    _put!(io, _u32(offset, "IndexOffset"))
    _put!(io, _u32(len, "length"))
    _put!(io, _u32(mode, "transmission mode"))
    _put!(io, _u32(maxdelay, "MaxDelay"))
    _put!(io, _u32(cycletime, "CycleTime"))
    write(io, zeros(UInt8, 16))
    return take!(io)
end

"""
    decode_add_notification_request(payload) -> NamedTuple

Reads an AddDeviceNotification request (exactly 40 bytes) and returns
`(group, offset, len, mode, maxdelay, cycletime)` as `UInt32`. The reserved
16 bytes are not evaluated.
"""
function decode_add_notification_request(payload::_Bytes)
    _expect_len(payload, 40, "AddDeviceNotification request")
    r = _Reader(payload, "AddDeviceNotification request")
    group = _read(r, UInt32, "IndexGroup")
    offset = _read(r, UInt32, "IndexOffset")
    len = _read(r, UInt32, "length")
    mode = _read(r, UInt32, "transmission mode")
    maxdelay = _read(r, UInt32, "MaxDelay")
    cycletime = _read(r, UInt32, "CycleTime")
    return (; group, offset, len, mode, maxdelay, cycletime)
end

"""
    encode_add_notification_response(result, handle) -> Vector{UInt8}

Response: result (4), notification handle (4).
"""
function encode_add_notification_response(result::Integer, handle::Integer)
    io = IOBuffer(sizehint = 8)
    _put!(io, _u32(result, "result"))
    _put!(io, _u32(handle, "handle"))
    return take!(io)
end

"""
    decode_add_notification_response(payload) -> (result::UInt32, handle::UInt32)

Reads an AddDeviceNotification response. For a short error response, the handle is 0.
"""
function decode_add_notification_response(payload::_Bytes)
    r = _Reader(payload, "AddDeviceNotification response")
    result, short = _read_result(r)
    short && return result, UInt32(0)
    return result, _read(r, UInt32, "handle")
end

# ---------------------------------------------------------------------------
# Command 7: DeleteDeviceNotification
# ---------------------------------------------------------------------------

"""
    encode_delete_notification_request(handle) -> Vector{UInt8}

Request: notification handle (4).
"""
function encode_delete_notification_request(handle::Integer)
    io = IOBuffer(sizehint = 4)
    _put!(io, _u32(handle, "handle"))
    return take!(io)
end

"""
    decode_delete_notification_request(payload) -> UInt32

Reads the handle from a DeleteDeviceNotification request (exactly 4 bytes).
"""
function decode_delete_notification_request(payload::_Bytes)
    _expect_len(payload, 4, "DeleteDeviceNotification request")
    return _read(_Reader(payload, "DeleteDeviceNotification request"), UInt32, "handle")
end

"""
    encode_delete_notification_response(result) -> Vector{UInt8}

Response: only the result (4).
"""
encode_delete_notification_response(result::Integer) = _encode_result(result)

"""
    decode_delete_notification_response(payload) -> UInt32

Reads the result of a DeleteDeviceNotification response.
"""
decode_delete_notification_response(payload::_Bytes) =
    _decode_result(payload, "DeleteDeviceNotification response")

# ---------------------------------------------------------------------------
# Command 8: DeviceNotification (data stream from the device)
# ---------------------------------------------------------------------------

"A sample in the notification data stream: handle and raw data."
const NotificationSample = NamedTuple{(:handle, :data),Tuple{UInt32,Vector{UInt8}}}

"A timestamp in the notification data stream: FILETIME and the associated samples."
const NotificationStamp = NamedTuple{(:timestamp, :samples),Tuple{UInt64,Vector{NotificationSample}}}

"""
    encode_notification_stream(stamps) -> Vector{UInt8}

Builds the payload of command 8. `stamps` is a collection of
`(timestamp, samples)`, `samples` a collection of `(handle, data)`; `timestamp` is
a FILETIME (`UInt64`, see [`datetime_to_filetime`](@ref)).
Layout: length (4, counted from the following field), number of timestamps (4); per timestamp
FILETIME (8), number of samples (4); per sample handle (4), size (4), data.
"""
function encode_notification_stream(stamps)
    st = collect(stamps)
    body = IOBuffer()
    _put!(body, _u32(length(st), "number of timestamps"))
    for (ts, samples) in st
        _put!(body, UInt64(ts))
        _put!(body, _u32(length(samples), "number of samples"))
        for (handle, data) in samples
            _put!(body, _u32(handle, "handle"))
            _put!(body, _datalen(data))
            write(body, data)
        end
    end
    b = take!(body)
    length(b) <= MAX_FRAME_SIZE || throw(ArgumentError("notification data stream too large"))
    io = IOBuffer(sizehint = 4 + length(b))
    _put!(io, UInt32(length(b)))
    write(io, b)
    return take!(io)
end

"""
    decode_notification_stream(payload) -> Vector{NotificationStamp}

Splits the payload of command 8 into timestamps and samples. The length field must
match the payload exactly; counts and sizes are checked against the remaining bytes
before reading. Surplus bytes at the end are a `ProtocolError`.
"""
function decode_notification_stream(payload::_Bytes)
    r = _Reader(payload, "notification data stream")
    len = _read(r, UInt32, "length")
    len == _remaining(r) || throw(ProtocolError(
        "notification data stream: length $len does not match $(_remaining(r)) available bytes"))
    nstamps = _read(r, UInt32, "number of timestamps")
    # Every timestamp needs at least 12 bytes: reject nonsensical counts early.
    nstamps <= _remaining(r) ÷ 12 || throw(ProtocolError(
        "notification data stream: $nstamps timestamps do not fit into $(_remaining(r)) bytes"))
    stamps = NotificationStamp[]
    for _ in 1:nstamps
        ts = _read(r, UInt64, "timestamp")
        nsamples = _read(r, UInt32, "number of samples")
        nsamples <= _remaining(r) ÷ 8 || throw(ProtocolError(
            "notification data stream: $nsamples samples do not fit into $(_remaining(r)) bytes"))
        samples = NotificationSample[]
        for _ in 1:nsamples
            handle = _read(r, UInt32, "handle")
            size = _read(r, UInt32, "sample size")
            data = _readbytes(r, size, "sample data")
            push!(samples, (handle = handle, data = data))
        end
        push!(stamps, (timestamp = ts, samples = samples))
    end
    _expect_end(r)
    return stamps
end

# ---------------------------------------------------------------------------
# Command 9: ReadWrite
# ---------------------------------------------------------------------------

"""
    encode_readwrite_request(group, offset, readlen, data) -> Vector{UInt8}

Request: IndexGroup (4), IndexOffset (4), read length (4), write length (4), write data.
"""
function encode_readwrite_request(group::Integer, offset::Integer, readlen::Integer, data::_Bytes)
    io = IOBuffer(sizehint = 16 + length(data))
    _put!(io, _u32(group, "IndexGroup"))
    _put!(io, _u32(offset, "IndexOffset"))
    _put!(io, _u32(readlen, "read length"))
    _put!(io, _datalen(data))
    write(io, data)
    return take!(io)
end

"""
    decode_readwrite_request(payload) -> (group::UInt32, offset::UInt32, readlen::UInt32, data::Vector{UInt8})

Reads a ReadWrite request; the write length must match the data exactly.
"""
function decode_readwrite_request(payload::_Bytes)
    r = _Reader(payload, "ReadWrite request")
    group = _read(r, UInt32, "IndexGroup")
    offset = _read(r, UInt32, "IndexOffset")
    readlen = _read(r, UInt32, "read length")
    writelen = _read(r, UInt32, "write length")
    data = _readbytes(r, writelen, "write data")
    _expect_end(r)
    return group, offset, readlen, data
end

"""
    encode_readwrite_response(result, data) -> Vector{UInt8}

Response: result (4), length (4), data (as for Read).
"""
encode_readwrite_response(result::Integer, data::_Bytes) = encode_read_response(result, data)

"""
    decode_readwrite_response(payload) -> (result::UInt32, data::Vector{UInt8})

Reads a ReadWrite response; the length field is checked before copying.
"""
decode_readwrite_response(payload::_Bytes) = _decode_data_response(payload, "ReadWrite response")

# ---------------------------------------------------------------------------
# FILETIME
# ---------------------------------------------------------------------------

const _FILETIME_EPOCH = DateTime(1601, 1, 1)

"""
    filetime_to_datetime(ft) -> DateTime

Converts a FILETIME (100 ns steps since 1601-01-01 UTC) into a `DateTime` (UTC).
The resolution of `DateTime` is 1 ms; smaller fractions are truncated.
"""
filetime_to_datetime(ft::Integer) =
    _FILETIME_EPOCH + Millisecond(div(_u64(ft), UInt64(10_000)))

"""
    datetime_to_filetime(dt::DateTime) -> UInt64

Converts a `DateTime` (interpreted as UTC) into a FILETIME. Points in time before 1601 are
an `ArgumentError`.
"""
function datetime_to_filetime(dt::DateTime)
    ms = Dates.value(dt - _FILETIME_EPOCH)
    ms >= 0 || throw(ArgumentError("point in time before 1601-01-01 cannot be represented as FILETIME: $dt"))
    return UInt64(ms) * UInt64(10_000)
end

function _u64(x::Integer)
    0 <= x <= typemax(UInt64) || throw(ArgumentError("FILETIME outside the UInt64 range: $x"))
    return UInt64(x)
end
