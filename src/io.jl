# Rohzugriff über IndexGroup/IndexOffset: read, read!, write, readwrite.

_ioctx(op::AbstractString, group::Integer, offset::Integer) =
    string(op, " 0x", string(group; base = 16, pad = 4), ":0x", string(offset; base = 16))

"""
    read(plc::ADSConnection, group, offset, n::Integer) -> Vector{UInt8}
    read(plc::ADSConnection, group, offset, T::Type) -> T

Liest `n` Byte ab IndexGroup `group`, IndexOffset `offset`. Liefert das Gerät nicht
genau `n` Byte, folgt `ADSError(0x705)`.

Die zweite Form liest einen Grundtyp (`Bool`, `Int8`…`Int64`, `UInt8`…`UInt64`,
`Float32`, `Float64`; Little-Endian, unabhängig vom Rechner).
"""
function Base.read(plc::ADSConnection, group::Integer, offset::Integer, n::Integer)
    ctx = _ioctx("read", group, offset)
    n >= 0 || throw(ArgumentError("Leselänge negativ: $n"))
    resp = _request(plc, CMD_READ, encode_read_request(group, offset, n), ctx)
    result, data = decode_read_response(resp)
    check(result, ctx)
    length(data) == n || throw(ADSError(0x0705,
        _ctx(ctx, "erwartet $n Byte, erhalten $(length(data))")))
    return data
end

function Base.read(plc::ADSConnection, group::Integer, offset::Integer,
                   ::Type{T}) where {T<:PLCPrimitive}
    return decode(T, read(plc, group, offset, plc_sizeof(T)))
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

Schreibt Rohdaten bzw. einen Grundtyp (siehe `read`) nach IndexGroup/IndexOffset.
"""
function Base.write(plc::ADSConnection, group::Integer, offset::Integer,
                    data::AbstractVector{UInt8})
    ctx = _ioctx("write", group, offset)
    resp = _request(plc, CMD_WRITE, encode_write_request(group, offset, data), ctx)
    check(decode_write_response(resp), ctx)
    return nothing
end

Base.write(plc::ADSConnection, group::Integer, offset::Integer, x::PLCPrimitive) =
    write(plc, group, offset, encode(x))

"""
    readwrite(plc::ADSConnection, group, offset, readlen::Integer, data::AbstractVector{UInt8}) -> Vector{UInt8}

Schreibt `data` und liest in einem Aufruf (ReadWrite) höchstens `readlen` Byte zurück.
Die Antwort darf kürzer sein als `readlen`; länger ist ein `ADSError(0x705)`.
"""
function readwrite(plc::ADSConnection, group::Integer, offset::Integer, readlen::Integer,
                   data::AbstractVector{UInt8})
    ctx = _ioctx("readwrite", group, offset)
    readlen >= 0 || throw(ArgumentError("Leselänge negativ: $readlen"))
    resp = _request(plc, CMD_READ_WRITE, encode_readwrite_request(group, offset, readlen, data), ctx)
    result, out = decode_readwrite_response(resp)
    check(result, ctx)
    length(out) <= readlen || throw(ADSError(0x0705,
        _ctx(ctx, "höchstens $readlen Byte erwartet, erhalten $(length(out))")))
    return out
end
