# Rohzugriff über IndexGroup/IndexOffset: read, read!, write, readwrite.

_ioctx(op::AbstractString, group::Integer, offset::Integer) =
    string(op, " 0x", string(group; base = 16, pad = 4), ":0x", string(offset; base = 16))

# Interne Varianten mit eigenem Fehlerkontext; die Schlüsselwörter gehen an `_request`.
function _read_raw(plc::ADSConnection, group::Integer, offset::Integer, n::Integer,
                   ctx::AbstractString; kw...)
    n >= 0 || throw(ArgumentError("Leselänge negativ: $n"))
    resp = _request(plc, CMD_READ, encode_read_request(group, offset, n), ctx; kw...)
    result, data = decode_read_response(resp)
    check(result, ctx)
    length(data) == n || throw(ADSError(0x0705,
        _ctx(ctx, "erwartet $n Byte, erhalten $(length(data))")))
    return data
end

function _write_raw(plc::ADSConnection, group::Integer, offset::Integer,
                    data::AbstractVector{UInt8}, ctx::AbstractString; kw...)
    resp = _request(plc, CMD_WRITE, encode_write_request(group, offset, data), ctx; kw...)
    check(decode_write_response(resp), ctx)
    return nothing
end

function _readwrite_raw(plc::ADSConnection, group::Integer, offset::Integer, readlen::Integer,
                        data::AbstractVector{UInt8}, ctx::AbstractString; kw...)
    readlen >= 0 || throw(ArgumentError("Leselänge negativ: $readlen"))
    resp = _request(plc, CMD_READ_WRITE, encode_readwrite_request(group, offset, readlen, data),
                    ctx; kw...)
    result, out = decode_readwrite_response(resp)
    check(result, ctx)
    length(out) <= readlen || throw(ADSError(0x0705,
        _ctx(ctx, "höchstens $readlen Byte erwartet, erhalten $(length(out))")))
    return out
end

"""
    read(plc::ADSConnection, group, offset, n::Integer) -> Vector{UInt8}
    read(plc::ADSConnection, group, offset, T::Type) -> T
    read(plc::ADSConnection, group, offset, pt::PLCType) -> juliatype(pt)

Liest `n` Byte ab IndexGroup `group`, IndexOffset `offset`. Liefert das Gerät nicht
genau `n` Byte, folgt `ADSError(0x705)`.

Die zweite Form liest einen Wert mit fester SPS-Entsprechung ([`PLCFixed`](@ref):
`Bool`, `Int8`…`Int64`, `UInt8`…`UInt64`, `Float32`, `Float64` sowie die Zeit-Typen;
Little-Endian, unabhängig vom Rechner). Die dritte liest einen Wert zur Typbeschreibung
`pt` (z. B. `PLCString(80)`); STRING wird mit der Kodierung der Verbindung gelesen.
"""
Base.read(plc::ADSConnection, group::Integer, offset::Integer, n::Integer) =
    _read_raw(plc, group, offset, n, _ioctx("read", group, offset))

function Base.read(plc::ADSConnection, group::Integer, offset::Integer,
                   ::Type{T}) where {T<:PLCFixed}
    return decode(T, read(plc, group, offset, plc_sizeof(T)))
end

function Base.read(plc::ADSConnection, group::Integer, offset::Integer, pt::PLCType)
    return decode(pt, read(plc, group, offset, plc_sizeof(pt)); encoding = plc.string_encoding)
end

"""
    read!(plc::ADSConnection, group, offset, buf::AbstractVector{UInt8}) -> buf

Liest genau `length(buf)` Byte in `buf`.
"""
function Base.read!(plc::ADSConnection, group::Integer, offset::Integer,
                    buf::AbstractVector{UInt8})
    data = read(plc, group, offset, length(buf))
    copyto!(buf, data)
    return buf
end

"""
    write(plc::ADSConnection, group, offset, data::AbstractVector{UInt8}) -> nothing
    write(plc::ADSConnection, group, offset, x) -> nothing

Schreibt Rohdaten bzw. einen Wert mit fester SPS-Entsprechung (siehe `read`) nach
IndexGroup/IndexOffset.
"""
Base.write(plc::ADSConnection, group::Integer, offset::Integer, data::AbstractVector{UInt8}) =
    _write_raw(plc, group, offset, data, _ioctx("write", group, offset))

Base.write(plc::ADSConnection, group::Integer, offset::Integer, x::PLCFixed) =
    write(plc, group, offset, encode(x))

"""
    readwrite(plc::ADSConnection, group, offset, readlen::Integer, data::AbstractVector{UInt8}) -> Vector{UInt8}

Schreibt `data` und liest in einem Aufruf (ReadWrite) höchstens `readlen` Byte zurück.
Die Antwort darf kürzer sein als `readlen`; länger ist ein `ADSError(0x705)`.
"""
readwrite(plc::ADSConnection, group::Integer, offset::Integer, readlen::Integer,
          data::AbstractVector{UInt8}) =
    _readwrite_raw(plc, group, offset, readlen, data, _ioctx("readwrite", group, offset))
