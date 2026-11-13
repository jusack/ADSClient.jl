# AMS/TCP- und AMS-Kopf sowie die Nutzdaten der ADS-Kommandos kodieren und dekodieren.
#
# Reine Funktionen ohne Netzwerk; Client und Mockserver benutzen denselben Code.
# Alle Zahlen sind Little-Endian, unabhängig von der Byteorder des Rechners.
# Layout nach AmsHeader.h aus Beckhoff/ADS, © 2015 Beckhoff Automation GmbH & Co. KG, MIT.
#
# Konventionen:
# - Request-Parser (Serverseite) verlangen exakt die erwartete Länge.
# - Response-Parser (Clientseite) verlangen mindestens die erwartete Länge; überzählige
#   Bytes am Ende werden ignoriert. Eine Antwort, die nur aus dem 4-Byte-Ergebnis mit
#   Fehlercode ≠ 0 besteht, wird akzeptiert (Ergebnis plus leere Daten).
# - Jede Länge aus dem Netz wird vor dem Lesen oder Allozieren gegen die vorhandenen
#   Bytes geprüft; bei Verstoß `ProtocolError`.

"Größe des AMS/TCP-Kopfs in Byte."
const AMS_TCP_HEADER_SIZE = 6
"Größe des AMS-Kopfs in Byte."
const AMS_HEADER_SIZE = 32
"Obergrenze für die Länge eines AMS/TCP-Pakets (ohne den 6-Byte-Kopf): 16 MiB."
const MAX_FRAME_SIZE = 16 * 1024 * 1024
"Länge des Namensfelds in der ReadDeviceInfo-Antwort."
const DEVICE_NAME_SIZE = 16

const _Bytes = AbstractVector{UInt8}

"""
    AmsHeader(target, source, command, stateflags, length, errorcode, invokeid)

AMS-Kopf (32 Byte): Ziel- und Quelladresse, Kommando-Id, Statusflags, Länge der
Nutzdaten, Fehlercode und Invoke-Id.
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
# Hilfsfunktionen
# ---------------------------------------------------------------------------

function _u32(x::Integer, what::AbstractString)
    0 <= x <= typemax(UInt32) || throw(ArgumentError("$what außerhalb des UInt32-Bereichs: $x"))
    return UInt32(x)
end

function _u16(x::Integer, what::AbstractString)
    0 <= x <= typemax(UInt16) || throw(ArgumentError("$what außerhalb des UInt16-Bereichs: $x"))
    return UInt16(x)
end

_u16(s::AdsState, ::AbstractString) = s.value

_put!(io::IO, x::Union{UInt8,UInt16,UInt32,UInt64}) = write(io, htol(x))

function _datalen(data::_Bytes)
    length(data) <= MAX_FRAME_SIZE ||
        throw(ArgumentError("Datenblock zu groß: $(length(data)) Byte"))
    return UInt32(length(data))
end

# Lesecursor über einen Bytevektor; jede Leseoperation prüft die verbleibenden Bytes.
mutable struct _Reader{V<:_Bytes}
    data::V
    pos::Int          # nächste zu lesende Position (1-basiert relativ zu firstindex)
    what::String      # für Fehlermeldungen
end

_Reader(data::_Bytes, what::AbstractString) = _Reader(data, firstindex(data), String(what))

_remaining(r::_Reader) = lastindex(r.data) - r.pos + 1

function _need(r::_Reader, n::Integer, field::AbstractString)
    n <= _remaining(r) || throw(ProtocolError(
        "$(r.what): zu wenig Daten für $field (benötigt $n, vorhanden $(_remaining(r)) Byte)"))
    return nothing
end

function _read(r::_Reader, ::Type{T}, field::AbstractString) where {T<:Union{UInt8,UInt16,UInt32,UInt64}}
    _need(r, sizeof(T), field)
    v = zero(T)
    @inbounds for i in 0:sizeof(T)-1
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
        throw(ProtocolError("$(r.what): $(_remaining(r)) überzählige Byte am Ende"))
    return nothing
end

function _expect_len(payload::_Bytes, n::Integer, what::AbstractString)
    length(payload) == n || throw(ProtocolError(
        "$what: erwartet $n Byte, erhalten $(length(payload))"))
    return nothing
end

_read_netid(r::_Reader, field) = AmsNetId(ntuple(_ -> _read(r, UInt8, field), 6))
_read_addr(r::_Reader, field) = AmsAddr(_read_netid(r, field), _read(r, UInt16, field))

function _put_addr!(io::IO, a::AmsAddr)
    write(io, collect(a.netid.b))
    _put!(io, a.port)
end

# Liest das Ergebnisfeld einer Antwort. Gibt `(result, short)` zurück; `short == true`
# heißt: die Antwort besteht nur aus einem Fehlercode ≠ 0, der Rest fehlt erlaubterweise.
function _read_result(r::_Reader)
    result = _read(r, UInt32, "Ergebnis")
    return result, (result != 0 && _remaining(r) == 0)
end

# ---------------------------------------------------------------------------
# Rahmen: AMS/TCP-Kopf und AMS-Kopf
# ---------------------------------------------------------------------------

"""
    encode_ams_header(h::AmsHeader) -> Vector{UInt8}

Kodiert den 32-Byte-AMS-Kopf genau so, wie er in `h` steht (einschließlich `h.length`).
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

Baut ein vollständiges Paket: AMS/TCP-Kopf + AMS-Kopf + Nutzdaten. Die Längenfelder
werden aus `payload` gesetzt (bei der zweiten Form wird `h.length` ignoriert).
"""
function encode_frame(target::AmsAddr, source::AmsAddr, command::Integer, stateflags::Integer,
                      invokeid::Integer, payload::_Bytes; errorcode::Integer = 0)
    length(payload) <= MAX_FRAME_SIZE - AMS_HEADER_SIZE ||
        throw(ArgumentError("Nutzdaten zu groß: $(length(payload)) Byte"))
    n = UInt32(length(payload))
    h = AmsHeader(target, source, _u16(command, "Kommando"), _u16(stateflags, "Statusflags"),
                  n, _u32(errorcode, "Fehlercode"), _u32(invokeid, "Invoke-Id"))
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

"""
    decode_tcp_header(bytes; max_frame_size = MAX_FRAME_SIZE) -> UInt32

Liest den 6-Byte-AMS/TCP-Kopf am Anfang von `bytes` und gibt die Länge des folgenden
AMS-Pakets zurück. Prüft, dass die reservierten Bytes 0 sind und die Länge zwischen
`AMS_HEADER_SIZE` und `max_frame_size` liegt; sonst `ProtocolError`.
"""
function decode_tcp_header(bytes::_Bytes; max_frame_size::Integer = MAX_FRAME_SIZE)
    r = _Reader(bytes, "AMS/TCP-Kopf")
    reserved = _read(r, UInt16, "reservierte Bytes")
    reserved == 0 || throw(ProtocolError(
        "AMS/TCP-Kopf: reservierte Bytes sind nicht 0 (0x$(string(reserved; base = 16, pad = 4)))"))
    len = _read(r, UInt32, "Länge")
    len >= AMS_HEADER_SIZE ||
        throw(ProtocolError("AMS/TCP-Kopf: Länge $len kleiner als der AMS-Kopf"))
    len <= max_frame_size ||
        throw(ProtocolError("AMS/TCP-Kopf: Länge $len über der Obergrenze $max_frame_size"))
    return len
end

"""
    decode_ams_header(bytes; check_length = true) -> AmsHeader

Liest den 32-Byte-AMS-Kopf am Anfang von `bytes`. Mit `check_length = true` muss
`bytes` genau Kopf plus `header.length` Byte Nutzdaten enthalten; sonst `ProtocolError`.
"""
function decode_ams_header(bytes::_Bytes; check_length::Bool = true)
    r = _Reader(bytes, "AMS-Kopf")
    _need(r, AMS_HEADER_SIZE, "AMS-Kopf")
    target = _read_addr(r, "Zieladresse")
    source = _read_addr(r, "Quelladresse")
    command = _read(r, UInt16, "Kommando")
    flags = _read(r, UInt16, "Statusflags")
    len = _read(r, UInt32, "Länge")
    err = _read(r, UInt32, "Fehlercode")
    invoke = _read(r, UInt32, "Invoke-Id")
    if check_length && len != _remaining(r)
        throw(ProtocolError("AMS-Kopf: Länge $len passt nicht zu $(_remaining(r)) vorhandenen Byte Nutzdaten"))
    end
    return AmsHeader(target, source, command, flags, len, err, invoke)
end

"""
    decode_ams_packet(bytes) -> (header::AmsHeader, payload::Vector{UInt8})

Zerlegt ein AMS-Paket (ohne AMS/TCP-Kopf) in Kopf und Nutzdaten; prüft die Länge.
"""
function decode_ams_packet(bytes::_Bytes)
    h = decode_ams_header(bytes; check_length = true)
    first = firstindex(bytes) + AMS_HEADER_SIZE
    return h, Vector{UInt8}(bytes[first:lastindex(bytes)])
end

"""
    decode_frame(bytes; max_frame_size = MAX_FRAME_SIZE) -> (header::AmsHeader, payload::Vector{UInt8})

Zerlegt ein vollständiges Paket (AMS/TCP-Kopf + AMS-Kopf + Nutzdaten). Beide
Längenfelder müssen genau zu den vorhandenen Bytes passen.
"""
function decode_frame(bytes::_Bytes; max_frame_size::Integer = MAX_FRAME_SIZE)
    len = decode_tcp_header(bytes; max_frame_size)
    rest = length(bytes) - AMS_TCP_HEADER_SIZE
    len == rest || throw(ProtocolError(
        "AMS/TCP-Kopf: Länge $len passt nicht zu $rest vorhandenen Byte"))
    return decode_ams_packet(view(bytes, firstindex(bytes)+AMS_TCP_HEADER_SIZE:lastindex(bytes)))
end

# ---------------------------------------------------------------------------
# Antworten, die nur aus dem Ergebnis bestehen (Write, WriteControl, DeleteNotification)
# ---------------------------------------------------------------------------

function _encode_result(result::Integer)
    io = IOBuffer(sizehint = 4)
    _put!(io, _u32(result, "Ergebnis"))
    return take!(io)
end

function _decode_result(payload::_Bytes, what::AbstractString)
    r = _Reader(payload, what)
    return _read(r, UInt32, "Ergebnis")
end

# ---------------------------------------------------------------------------
# Kommando 1: ReadDeviceInfo
# ---------------------------------------------------------------------------

"""
    encode_read_device_info_request() -> Vector{UInt8}

Nutzdaten der ReadDeviceInfo-Anfrage (leer).
"""
encode_read_device_info_request() = UInt8[]

"""
    decode_read_device_info_request(payload) -> nothing

Prüft die (leere) Nutzlast einer ReadDeviceInfo-Anfrage.
"""
function decode_read_device_info_request(payload::_Bytes)
    _expect_len(payload, 0, "ReadDeviceInfo-Anfrage")
    return nothing
end

"""
    encode_read_device_info_response(result, info::DeviceInfo) -> Vector{UInt8}

Antwort: Ergebnis (4), Version (1+1+2), Name (16 Byte, mit Nullen aufgefüllt).
Der Name darf höchstens 16 Zeichen aus Latin-1 haben.
"""
function encode_read_device_info_response(result::Integer, info::DeviceInfo)
    v = info.version
    name = _latin1_bytes(info.name)
    length(name) <= DEVICE_NAME_SIZE ||
        throw(ArgumentError("Gerätename länger als $DEVICE_NAME_SIZE Byte: $(repr(info.name))"))
    io = IOBuffer(sizehint = 24)
    _put!(io, _u32(result, "Ergebnis"))
    v.major <= 0xff || throw(ArgumentError("Major-Version > 255: $(v.major)"))
    v.minor <= 0xff || throw(ArgumentError("Minor-Version > 255: $(v.minor)"))
    _put!(io, UInt8(v.major))
    _put!(io, UInt8(v.minor))
    _put!(io, _u16(v.patch, "Build-Nummer"))
    write(io, name)
    write(io, zeros(UInt8, DEVICE_NAME_SIZE - length(name)))
    return take!(io)
end

# Zeichen eines Strings als Latin-1-Bytes; wirft bei Zeichen über U+00FF.
function _latin1_bytes(s::AbstractString)
    out = UInt8[]
    for c in s
        UInt32(c) <= 0xff || throw(ArgumentError("Zeichen $(repr(c)) nicht in Latin-1"))
        push!(out, UInt8(UInt32(c)))
    end
    return out
end

"""
    decode_read_device_info_response(payload) -> (result::UInt32, info::Union{DeviceInfo,Nothing})

Liest die ReadDeviceInfo-Antwort. Der Name wird bis zum ersten Nullbyte als Latin-1
gelesen. Bei einer kurzen Fehlerantwort ist `info === nothing`.
"""
function decode_read_device_info_response(payload::_Bytes)
    r = _Reader(payload, "ReadDeviceInfo-Antwort")
    result, short = _read_result(r)
    short && return result, nothing
    major = _read(r, UInt8, "Version")
    minor = _read(r, UInt8, "Revision")
    build = _read(r, UInt16, "Build")
    raw = _readbytes(r, DEVICE_NAME_SIZE, "Gerätename")
    stop = findfirst(==(0x00), raw)
    namebytes = stop === nothing ? raw : raw[1:stop-1]
    name = String(map(Char, namebytes))
    return result, DeviceInfo(name, VersionNumber(major, minor, build))
end

# ---------------------------------------------------------------------------
# Kommando 2: Read
# ---------------------------------------------------------------------------

"""
    encode_read_request(group, offset, len) -> Vector{UInt8}

Anfrage: IndexGroup (4), IndexOffset (4), Leselänge (4).
"""
function encode_read_request(group::Integer, offset::Integer, len::Integer)
    io = IOBuffer(sizehint = 12)
    _put!(io, _u32(group, "IndexGroup"))
    _put!(io, _u32(offset, "IndexOffset"))
    _put!(io, _u32(len, "Länge"))
    return take!(io)
end

"""
    decode_read_request(payload) -> (group::UInt32, offset::UInt32, len::UInt32)

Liest eine Read-Anfrage (genau 12 Byte).
"""
function decode_read_request(payload::_Bytes)
    _expect_len(payload, 12, "Read-Anfrage")
    r = _Reader(payload, "Read-Anfrage")
    return _read(r, UInt32, "IndexGroup"), _read(r, UInt32, "IndexOffset"),
           _read(r, UInt32, "Länge")
end

"""
    encode_read_response(result, data) -> Vector{UInt8}

Antwort: Ergebnis (4), Länge (4), Daten.
"""
function encode_read_response(result::Integer, data::_Bytes)
    io = IOBuffer(sizehint = 8 + length(data))
    _put!(io, _u32(result, "Ergebnis"))
    _put!(io, _datalen(data))
    write(io, data)
    return take!(io)
end

# Gemeinsamer Parser für Read- und ReadWrite-Antworten.
function _decode_data_response(payload::_Bytes, what::AbstractString)
    r = _Reader(payload, what)
    result, short = _read_result(r)
    short && return result, UInt8[]
    len = _read(r, UInt32, "Länge")
    data = _readbytes(r, len, "Daten")
    return result, data
end

"""
    decode_read_response(payload) -> (result::UInt32, data::Vector{UInt8})

Liest eine Read-Antwort; die Längenangabe wird vor dem Kopieren geprüft.
"""
decode_read_response(payload::_Bytes) = _decode_data_response(payload, "Read-Antwort")

# ---------------------------------------------------------------------------
# Kommando 3: Write
# ---------------------------------------------------------------------------

"""
    encode_write_request(group, offset, data) -> Vector{UInt8}

Anfrage: IndexGroup (4), IndexOffset (4), Länge (4), Daten.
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

Liest eine Write-Anfrage; die Länge muss genau zu den Daten passen.
"""
function decode_write_request(payload::_Bytes)
    r = _Reader(payload, "Write-Anfrage")
    group = _read(r, UInt32, "IndexGroup")
    offset = _read(r, UInt32, "IndexOffset")
    len = _read(r, UInt32, "Länge")
    data = _readbytes(r, len, "Daten")
    _expect_end(r)
    return group, offset, data
end

"""
    encode_write_response(result) -> Vector{UInt8}

Antwort: nur das Ergebnis (4).
"""
encode_write_response(result::Integer) = _encode_result(result)

"""
    decode_write_response(payload) -> UInt32

Liest das Ergebnis einer Write-Antwort.
"""
decode_write_response(payload::_Bytes) = _decode_result(payload, "Write-Antwort")

# ---------------------------------------------------------------------------
# Kommando 4: ReadState
# ---------------------------------------------------------------------------

"""
    encode_read_state_request() -> Vector{UInt8}

Nutzdaten der ReadState-Anfrage (leer).
"""
encode_read_state_request() = UInt8[]

"""
    decode_read_state_request(payload) -> nothing

Prüft die (leere) Nutzlast einer ReadState-Anfrage.
"""
function decode_read_state_request(payload::_Bytes)
    _expect_len(payload, 0, "ReadState-Anfrage")
    return nothing
end

"""
    encode_read_state_response(result, adsstate, devstate) -> Vector{UInt8}

Antwort: Ergebnis (4), ADS-Zustand (2), Gerätezustand (2).
"""
function encode_read_state_response(result::Integer, adsstate::Union{AdsState,Integer},
                                    devstate::Integer)
    io = IOBuffer(sizehint = 8)
    _put!(io, _u32(result, "Ergebnis"))
    _put!(io, _u16(adsstate, "ADS-Zustand"))
    _put!(io, _u16(devstate, "Gerätezustand"))
    return take!(io)
end

"""
    decode_read_state_response(payload) -> (result::UInt32, adsstate::AdsState, devstate::UInt16)

Liest eine ReadState-Antwort. Bei einer kurzen Fehlerantwort sind die Zustände 0.
"""
function decode_read_state_response(payload::_Bytes)
    r = _Reader(payload, "ReadState-Antwort")
    result, short = _read_result(r)
    short && return result, ADSSTATE_INVALID, 0x0000
    ads = _read(r, UInt16, "ADS-Zustand")
    dev = _read(r, UInt16, "Gerätezustand")
    return result, AdsState(ads), dev
end

# ---------------------------------------------------------------------------
# Kommando 5: WriteControl
# ---------------------------------------------------------------------------

"""
    encode_write_control_request(adsstate, devstate, data = UInt8[]) -> Vector{UInt8}

Anfrage: ADS-Zustand (2), Gerätezustand (2), Länge (4), Daten.
"""
function encode_write_control_request(adsstate::Union{AdsState,Integer}, devstate::Integer,
                                      data::_Bytes = UInt8[])
    io = IOBuffer(sizehint = 8 + length(data))
    _put!(io, _u16(adsstate, "ADS-Zustand"))
    _put!(io, _u16(devstate, "Gerätezustand"))
    _put!(io, _datalen(data))
    write(io, data)
    return take!(io)
end

"""
    decode_write_control_request(payload) -> (adsstate::AdsState, devstate::UInt16, data::Vector{UInt8})

Liest eine WriteControl-Anfrage; die Länge muss genau zu den Daten passen.
"""
function decode_write_control_request(payload::_Bytes)
    r = _Reader(payload, "WriteControl-Anfrage")
    ads = _read(r, UInt16, "ADS-Zustand")
    dev = _read(r, UInt16, "Gerätezustand")
    len = _read(r, UInt32, "Länge")
    data = _readbytes(r, len, "Daten")
    _expect_end(r)
    return AdsState(ads), dev, data
end

"""
    encode_write_control_response(result) -> Vector{UInt8}

Antwort: nur das Ergebnis (4).
"""
encode_write_control_response(result::Integer) = _encode_result(result)

"""
    decode_write_control_response(payload) -> UInt32

Liest das Ergebnis einer WriteControl-Antwort.
"""
decode_write_control_response(payload::_Bytes) = _decode_result(payload, "WriteControl-Antwort")

# ---------------------------------------------------------------------------
# Kommando 6: AddDeviceNotification
# ---------------------------------------------------------------------------

"""
    encode_add_notification_request(group, offset, len, mode, maxdelay, cycletime) -> Vector{UInt8}

Anfrage: IndexGroup, IndexOffset, Länge, Transmodus, MaxDelay, CycleTime (je 4 Byte;
Zeiten in 100 ns), danach 16 reservierte Nullbytes. Insgesamt 40 Byte.
"""
function encode_add_notification_request(group::Integer, offset::Integer, len::Integer,
                                         mode::Integer, maxdelay::Integer, cycletime::Integer)
    io = IOBuffer(sizehint = 40)
    _put!(io, _u32(group, "IndexGroup"))
    _put!(io, _u32(offset, "IndexOffset"))
    _put!(io, _u32(len, "Länge"))
    _put!(io, _u32(mode, "Transmodus"))
    _put!(io, _u32(maxdelay, "MaxDelay"))
    _put!(io, _u32(cycletime, "CycleTime"))
    write(io, zeros(UInt8, 16))
    return take!(io)
end

"""
    decode_add_notification_request(payload) -> NamedTuple

Liest eine AddDeviceNotification-Anfrage (genau 40 Byte) und gibt
`(group, offset, len, mode, maxdelay, cycletime)` als `UInt32` zurück. Die reservierten
16 Byte werden nicht ausgewertet.
"""
function decode_add_notification_request(payload::_Bytes)
    _expect_len(payload, 40, "AddDeviceNotification-Anfrage")
    r = _Reader(payload, "AddDeviceNotification-Anfrage")
    group = _read(r, UInt32, "IndexGroup")
    offset = _read(r, UInt32, "IndexOffset")
    len = _read(r, UInt32, "Länge")
    mode = _read(r, UInt32, "Transmodus")
    maxdelay = _read(r, UInt32, "MaxDelay")
    cycletime = _read(r, UInt32, "CycleTime")
    return (; group, offset, len, mode, maxdelay, cycletime)
end

"""
    encode_add_notification_response(result, handle) -> Vector{UInt8}

Antwort: Ergebnis (4), Notification-Handle (4).
"""
function encode_add_notification_response(result::Integer, handle::Integer)
    io = IOBuffer(sizehint = 8)
    _put!(io, _u32(result, "Ergebnis"))
    _put!(io, _u32(handle, "Handle"))
    return take!(io)
end

"""
    decode_add_notification_response(payload) -> (result::UInt32, handle::UInt32)

Liest eine AddDeviceNotification-Antwort. Bei einer kurzen Fehlerantwort ist das Handle 0.
"""
function decode_add_notification_response(payload::_Bytes)
    r = _Reader(payload, "AddDeviceNotification-Antwort")
    result, short = _read_result(r)
    short && return result, UInt32(0)
    return result, _read(r, UInt32, "Handle")
end

# ---------------------------------------------------------------------------
# Kommando 7: DeleteDeviceNotification
# ---------------------------------------------------------------------------

"""
    encode_delete_notification_request(handle) -> Vector{UInt8}

Anfrage: Notification-Handle (4).
"""
function encode_delete_notification_request(handle::Integer)
    io = IOBuffer(sizehint = 4)
    _put!(io, _u32(handle, "Handle"))
    return take!(io)
end

"""
    decode_delete_notification_request(payload) -> UInt32

Liest das Handle aus einer DeleteDeviceNotification-Anfrage (genau 4 Byte).
"""
function decode_delete_notification_request(payload::_Bytes)
    _expect_len(payload, 4, "DeleteDeviceNotification-Anfrage")
    return _read(_Reader(payload, "DeleteDeviceNotification-Anfrage"), UInt32, "Handle")
end

"""
    encode_delete_notification_response(result) -> Vector{UInt8}

Antwort: nur das Ergebnis (4).
"""
encode_delete_notification_response(result::Integer) = _encode_result(result)

"""
    decode_delete_notification_response(payload) -> UInt32

Liest das Ergebnis einer DeleteDeviceNotification-Antwort.
"""
decode_delete_notification_response(payload::_Bytes) =
    _decode_result(payload, "DeleteDeviceNotification-Antwort")

# ---------------------------------------------------------------------------
# Kommando 8: DeviceNotification (Datenstrom vom Gerät)
# ---------------------------------------------------------------------------

"Ein Sample im Notification-Datenstrom: Handle und Rohdaten."
const NotificationSample = NamedTuple{(:handle, :data),Tuple{UInt32,Vector{UInt8}}}

"Ein Zeitstempel im Notification-Datenstrom: FILETIME und die zugehörigen Samples."
const NotificationStamp = NamedTuple{(:timestamp, :samples),Tuple{UInt64,Vector{NotificationSample}}}

"""
    encode_notification_stream(stamps) -> Vector{UInt8}

Baut die Nutzdaten von Kommando 8. `stamps` ist eine Sammlung von
`(timestamp, samples)`, `samples` eine Sammlung von `(handle, data)`; `timestamp` ist
eine FILETIME (`UInt64`, siehe [`datetime_to_filetime`](@ref)).
Layout: Länge (4, zählt ab dem Feld danach), Anzahl Zeitstempel (4); je Zeitstempel
FILETIME (8), Anzahl Samples (4); je Sample Handle (4), Größe (4), Daten.
"""
function encode_notification_stream(stamps)
    st = collect(stamps)
    body = IOBuffer()
    _put!(body, _u32(length(st), "Anzahl Zeitstempel"))
    for (ts, samples) in st
        _put!(body, UInt64(ts))
        _put!(body, _u32(length(samples), "Anzahl Samples"))
        for (handle, data) in samples
            _put!(body, _u32(handle, "Handle"))
            _put!(body, _datalen(data))
            write(body, data)
        end
    end
    b = take!(body)
    length(b) <= MAX_FRAME_SIZE || throw(ArgumentError("Notification-Datenstrom zu groß"))
    io = IOBuffer(sizehint = 4 + length(b))
    _put!(io, UInt32(length(b)))
    write(io, b)
    return take!(io)
end

"""
    decode_notification_stream(payload) -> Vector{NotificationStamp}

Zerlegt die Nutzdaten von Kommando 8 in Zeitstempel und Samples. Das Längenfeld muss
genau zur Nutzlast passen; Anzahlen und Größen werden vor dem Lesen gegen die
verbleibenden Bytes geprüft. Überzählige Bytes am Ende sind ein `ProtocolError`.
"""
function decode_notification_stream(payload::_Bytes)
    r = _Reader(payload, "Notification-Datenstrom")
    len = _read(r, UInt32, "Länge")
    len == _remaining(r) || throw(ProtocolError(
        "Notification-Datenstrom: Länge $len passt nicht zu $(_remaining(r)) vorhandenen Byte"))
    nstamps = _read(r, UInt32, "Anzahl Zeitstempel")
    # Jeder Zeitstempel braucht mindestens 12 Byte: unsinnige Anzahlen früh abweisen.
    nstamps <= _remaining(r) ÷ 12 || throw(ProtocolError(
        "Notification-Datenstrom: $nstamps Zeitstempel passen nicht in $(_remaining(r)) Byte"))
    stamps = NotificationStamp[]
    for _ in 1:nstamps
        ts = _read(r, UInt64, "Zeitstempel")
        nsamples = _read(r, UInt32, "Anzahl Samples")
        nsamples <= _remaining(r) ÷ 8 || throw(ProtocolError(
            "Notification-Datenstrom: $nsamples Samples passen nicht in $(_remaining(r)) Byte"))
        samples = NotificationSample[]
        for _ in 1:nsamples
            handle = _read(r, UInt32, "Handle")
            size = _read(r, UInt32, "Sample-Größe")
            data = _readbytes(r, size, "Sample-Daten")
            push!(samples, (handle = handle, data = data))
        end
        push!(stamps, (timestamp = ts, samples = samples))
    end
    _expect_end(r)
    return stamps
end

# ---------------------------------------------------------------------------
# Kommando 9: ReadWrite
# ---------------------------------------------------------------------------

"""
    encode_readwrite_request(group, offset, readlen, data) -> Vector{UInt8}

Anfrage: IndexGroup (4), IndexOffset (4), Leselänge (4), Schreiblänge (4), Schreibdaten.
"""
function encode_readwrite_request(group::Integer, offset::Integer, readlen::Integer, data::_Bytes)
    io = IOBuffer(sizehint = 16 + length(data))
    _put!(io, _u32(group, "IndexGroup"))
    _put!(io, _u32(offset, "IndexOffset"))
    _put!(io, _u32(readlen, "Leselänge"))
    _put!(io, _datalen(data))
    write(io, data)
    return take!(io)
end

"""
    decode_readwrite_request(payload) -> (group::UInt32, offset::UInt32, readlen::UInt32, data::Vector{UInt8})

Liest eine ReadWrite-Anfrage; die Schreiblänge muss genau zu den Daten passen.
"""
function decode_readwrite_request(payload::_Bytes)
    r = _Reader(payload, "ReadWrite-Anfrage")
    group = _read(r, UInt32, "IndexGroup")
    offset = _read(r, UInt32, "IndexOffset")
    readlen = _read(r, UInt32, "Leselänge")
    writelen = _read(r, UInt32, "Schreiblänge")
    data = _readbytes(r, writelen, "Schreibdaten")
    _expect_end(r)
    return group, offset, readlen, data
end

"""
    encode_readwrite_response(result, data) -> Vector{UInt8}

Antwort: Ergebnis (4), Länge (4), Daten (wie bei Read).
"""
encode_readwrite_response(result::Integer, data::_Bytes) = encode_read_response(result, data)

"""
    decode_readwrite_response(payload) -> (result::UInt32, data::Vector{UInt8})

Liest eine ReadWrite-Antwort; die Längenangabe wird vor dem Kopieren geprüft.
"""
decode_readwrite_response(payload::_Bytes) = _decode_data_response(payload, "ReadWrite-Antwort")

# ---------------------------------------------------------------------------
# FILETIME
# ---------------------------------------------------------------------------

const _FILETIME_EPOCH = DateTime(1601, 1, 1)

"""
    filetime_to_datetime(ft) -> DateTime

Wandelt eine FILETIME (100-ns-Schritte seit 1601-01-01 UTC) in ein `DateTime` (UTC).
Die Auflösung von `DateTime` ist 1 ms; kleinere Anteile werden abgeschnitten.
"""
filetime_to_datetime(ft::Integer) =
    _FILETIME_EPOCH + Millisecond(div(_u64(ft), UInt64(10_000)))

"""
    datetime_to_filetime(dt::DateTime) -> UInt64

Wandelt ein `DateTime` (als UTC aufgefasst) in eine FILETIME. Zeitpunkte vor 1601 sind
ein `ArgumentError`.
"""
function datetime_to_filetime(dt::DateTime)
    ms = Dates.value(dt - _FILETIME_EPOCH)
    ms >= 0 || throw(ArgumentError("Zeitpunkt vor 1601-01-01 lässt sich nicht als FILETIME darstellen: $dt"))
    return UInt64(ms) * UInt64(10_000)
end

function _u64(x::Integer)
    0 <= x <= typemax(UInt64) || throw(ArgumentError("FILETIME außerhalb des UInt64-Bereichs: $x"))
    return UInt64(x)
end
