# Kodierung von SPS-Datentypen <-> Julia.
#
# Diese Phase enthält nur die Grundtypen (BOOL, ganze Zahlen, REAL/LREAL). Strings,
# Arrays, Zeit und Strukturen folgen später als weitere Methoden derselben drei
# Funktionen `plc_sizeof`, `decode` und `encode`.
# Alle Werte sind Little-Endian, unabhängig von der Byteorder des Rechners.

"""
    PLCPrimitive

Julia-Typen, die direkt einem SPS-Grundtyp entsprechen: `Bool` (BOOL), `Int8`…`Int64`,
`UInt8`…`UInt64` (SINT…LINT, USINT/BYTE…ULINT/LWORD), `Float32` (REAL), `Float64` (LREAL).
"""
const PLCPrimitive = Union{Bool,Int8,Int16,Int32,Int64,UInt8,UInt16,UInt32,UInt64,
                           Float32,Float64}

"""
    plc_sizeof(T) -> Int

Größe des SPS-Datentyps zu `T` in Byte (BOOL belegt 1 Byte).
"""
plc_sizeof(::Type{T}) where {T<:PLCPrimitive} = sizeof(T)

_utype(::Type{T}) where {T<:PLCPrimitive} =
    sizeof(T) == 1 ? UInt8 : sizeof(T) == 2 ? UInt16 : sizeof(T) == 4 ? UInt32 : UInt64

function _check_size(::Type{T}, bytes::AbstractVector{UInt8}) where {T}
    n = plc_sizeof(T)
    length(bytes) == n || throw(ArgumentError(
        "decode($T): erwartet $n Byte, erhalten $(length(bytes))"))
    return nothing
end

"""
    decode(T, bytes) -> T

Wandelt die Rohdaten eines SPS-Werts in einen Julia-Wert vom Typ `T`. `bytes` muss genau
`plc_sizeof(T)` Byte lang sein, sonst `ArgumentError`. BOOL: jedes Byte ≠ 0 ist `true`.
"""
function decode(::Type{T}, bytes::AbstractVector{UInt8}) where {T<:PLCPrimitive}
    _check_size(T, bytes)
    U = _utype(T)
    u = zero(U)
    f = firstindex(bytes)
    @inbounds for i in 0:sizeof(U)-1
        u |= U(bytes[f+i]) << (8 * i)
    end
    return _from_unsigned(T, u)
end

_from_unsigned(::Type{Bool}, u::UInt8) = u != 0x00
_from_unsigned(::Type{T}, u::Unsigned) where {T<:PLCPrimitive} = reinterpret(T, u)

"""
    encode(x) -> Vector{UInt8}

Rohdaten (Little-Endian) eines Julia-Werts für die SPS. BOOL wird als 0x00/0x01 kodiert.
"""
function encode(x::PLCPrimitive)
    u = _to_unsigned(x)
    n = sizeof(u)
    out = Vector{UInt8}(undef, n)
    @inbounds for i in 0:n-1
        out[i+1] = (u >> (8 * i)) % UInt8
    end
    return out
end

_to_unsigned(x::Bool) = x ? 0x01 : 0x00
_to_unsigned(x::PLCPrimitive) = reinterpret(_utype(typeof(x)), x)
