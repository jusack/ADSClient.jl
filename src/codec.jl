# Encoding of PLC data types <-> Julia.
#
# Two levels:
# - Julia type level for types that correspond 1:1 to a PLC type: `plc_sizeof(T)`,
#   `decode(T, bytes)`, `encode(x)` (primitive types and the time types from `Dates`).
# - Type descriptions (`PLCType`) for everything that needs a size or an encoding
#   (STRING(n), WSTRING(n), ARRAY …, STRUCT) or is ambiguous: `plc_sizeof(pt)`,
#   `decode(pt, bytes; encoding)`, `encode(pt, x; encoding)`, `juliatype(pt)`.
#   `parse_plctype` creates them from TwinCAT type names.
# All values are little-endian, regardless of the host's byte order.

"""
    PLCPrimitive

Julia types that correspond directly to a PLC primitive type: `Bool` (BOOL), `Int8`…`Int64`,
`UInt8`…`UInt64` (SINT…LINT, USINT/BYTE…ULINT/LWORD), `Float32` (REAL), `Float64` (LREAL).
"""
const PLCPrimitive = Union{Bool,Int8,Int16,Int32,Int64,UInt8,UInt16,UInt32,UInt64,
                           Float32,Float64}

"""
    PLCTimeType

Julia types of the PLC time types: `Dates.Millisecond` (TIME), `Dates.Time` (TOD),
`Dates.Date` (DATE), `Dates.DateTime` (DT), `Dates.Nanosecond` (LTIME).
"""
const PLCTimeType = Union{Millisecond,Time,Date,DateTime,Nanosecond}

"""
    PLCFixed

Julia types with a fixed PLC counterpart: [`PLCPrimitive`](@ref) and [`PLCTimeType`](@ref).
For these, `plc_sizeof(T)`, `decode(T, bytes)` and `encode(x)` work without a type description.
"""
const PLCFixed = Union{PLCPrimitive,PLCTimeType}

"""
    plc_sizeof(T) -> Int
    plc_sizeof(pt::PLCType) -> Int

Size in bytes of the PLC data type for `T` or for the type description `pt` (BOOL occupies 1 byte).
"""
plc_sizeof(::Type{T}) where {T<:PLCPrimitive} = sizeof(T)

_utype(::Type{T}) where {T<:PLCPrimitive} =
    sizeof(T) == 1 ? UInt8 : sizeof(T) == 2 ? UInt16 : sizeof(T) == 4 ? UInt32 : UInt64

function _check_size(what, n::Integer, bytes::AbstractVector{UInt8})
    length(bytes) == n || throw(ArgumentError(
        "decode($what): expected $n bytes, got $(length(bytes))"))
    return nothing
end

_check_size(::Type{T}, bytes::AbstractVector{UInt8}) where {T} = _check_size(T, plc_sizeof(T), bytes)

"""
    decode(T, bytes) -> T
    decode(pt::PLCType, bytes; encoding = :windows1252)

Converts the raw data of a PLC value into a Julia value. `bytes` must be exactly
`plc_sizeof(T)` or `plc_sizeof(pt)` bytes long, otherwise `ArgumentError`.
BOOL: every byte ≠ 0 is `true`. The result of the second form has type `juliatype(pt)`;
`encoding` applies only to STRING (see [`PLCString`](@ref)).
"""
function decode(::Type{T}, bytes::AbstractVector{UInt8}) where {T<:PLCPrimitive}
    _check_size(T, bytes)
    return _from_unsigned(T, _load(_utype(T), bytes, firstindex(bytes)))
end

# Reads an unsigned number (little-endian) starting at index `f`, without a length check.
@inline function _load(::Type{U}, bytes::AbstractVector{UInt8}, f::Int) where {U<:Unsigned}
    u = zero(U)
    for i in 0:sizeof(U)-1
        u |= U(bytes[f+i]) << (8 * i)
    end
    return u
end

# Writes an unsigned number (little-endian) starting at index `f`.
@inline function _store!(buf::AbstractVector{UInt8}, f::Int, u::Unsigned)
    for i in 0:sizeof(u)-1
        buf[f+i] = (u >> (8 * i)) % UInt8
    end
    return buf
end

_from_unsigned(::Type{Bool}, u::UInt8) = u != 0x00
_from_unsigned(::Type{T}, u::Unsigned) where {T<:PLCPrimitive} = reinterpret(T, u)

"""
    encode(x) -> Vector{UInt8}
    encode(pt::PLCType, x; encoding = :windows1252) -> Vector{UInt8}

Raw data (little-endian) of a Julia value for the PLC. BOOL is encoded as 0x00/0x01.
The first form applies to [`PLCFixed`](@ref) values. The second encodes `x` according to the
type description and converts where reasonable: numbers are brought to the PLC type with
`convert` (out of range or not exact: `InexactError`), strings are checked for length and
representable characters (`ArgumentError`), time values for their range (`ArgumentError`).
"""
function encode(x::PLCPrimitive)
    out = Vector{UInt8}(undef, sizeof(x))
    _store!(out, 1, _to_unsigned(x))
    return out
end

_to_unsigned(x::Bool) = x ? 0x01 : 0x00
_to_unsigned(x::PLCPrimitive) = reinterpret(_utype(typeof(x)), x)

# ---------------------------------------------------------------------------
# Type descriptions
# ---------------------------------------------------------------------------

"""
    PLCType

Description of a PLC data type (size, encoding, corresponding Julia type). Subtypes:
[`PLCPrim`](@ref), [`PLCString`](@ref), [`PLCTime`](@ref), [`PLCArray`](@ref),
[`PLCStruct`](@ref), [`PLCBit`](@ref), [`PLCRaw`](@ref). Interface: [`plc_sizeof`](@ref), [`decode`](@ref),
[`encode`](@ref), [`juliatype`](@ref).
"""
abstract type PLCType end

"""
    PLCPrim{T}()
    PLCPrim(T)

PLC primitive type for the Julia type `T <: PLCPrimitive` (e.g. `PLCPrim(Int16)` for INT).
"""
struct PLCPrim{T<:PLCPrimitive} <: PLCType end
PLCPrim(::Type{T}) where {T<:PLCPrimitive} = PLCPrim{T}()

"""
    PLCString(n; wide = false)

`STRING(n)`: at most `n` bytes of text plus a null byte, occupies `n + 1` bytes; encoded as
Windows-1252 (default) or UTF-8, selectable via `encoding = :windows1252 | :utf8` in
`decode`/`encode`.

`wide = true`: `WSTRING(n)`: at most `n` UTF-16 code units plus a null code unit,
occupies `2(n + 1)` bytes, UTF-16LE. Characters outside the BMP need two code units.

Decoding reads up to the first null byte (or the first null code unit) and ignores
the rest. If the null is missing, the whole buffer is used.
"""
struct PLCString <: PLCType
    n::Int
    wide::Bool
    function PLCString(n::Integer, wide::Bool)
        0 <= n <= MAX_FRAME_SIZE || throw(ArgumentError("string length out of range: $n"))
        return new(Int(n), wide)
    end
end
PLCString(n::Integer; wide::Bool = false) = PLCString(n, wide)

"""
    PLCTime{T}()
    PLCTime(T)

PLC time type for the Julia type `T <: PLCTimeType`:

| PLC | Raw data | Julia |
|---|---|---|
| TIME | UInt32, ms | `Dates.Millisecond` |
| TOD / TIME_OF_DAY | UInt32, ms since midnight | `Dates.Time` |
| DATE | UInt32, s since 1970-01-01 (start of day) | `Dates.Date` |
| DT / DATE_AND_TIME | UInt32, s since 1970-01-01 | `Dates.DateTime` |
| LTIME | UInt64, ns | `Dates.Nanosecond` |
"""
struct PLCTime{T<:PLCTimeType} <: PLCType end
PLCTime(::Type{T}) where {T<:PLCTimeType} = PLCTime{T}()

"""
    PLCArray(elem::PLCType, dims; lower = (0, …))
    PLCArray(elem::PLCType, n::Integer; lower = 0)

`ARRAY [lower[1]..lower[1]+dims[1]-1, …] OF elem`. Julia value: `Array{juliatype(elem),N}`
with `size == dims`, 1-based; element `a[i, j]` is the PLC element
`[lower[1]+i-1, lower[2]+j-1]`. The lower bounds are only stored.

Memory order: in the PLC (as in C) the last index varies fastest, in Julia the first;
`decode`/`encode` swap the order accordingly.
"""
struct PLCArray{E<:PLCType,N} <: PLCType
    elem::E
    dims::NTuple{N,Int}
    lower::NTuple{N,Int}
    function PLCArray(elem::E, dims::NTuple{N,Integer};
                      lower::NTuple{N,Integer} = ntuple(_ -> 0, N)) where {E<:PLCType,N}
        N >= 1 || throw(ArgumentError("array needs at least one dimension"))
        all(d -> d >= 1, dims) || throw(ArgumentError("array dimensions must be ≥ 1: $dims"))
        total = prod(Int.(dims)) * plc_sizeof(elem)
        total <= MAX_FRAME_SIZE || throw(ArgumentError("array too large: $total bytes"))
        return new{E,N}(elem, Int.(dims), Int.(lower))
    end
end
PLCArray(elem::PLCType, n::Integer; lower::Integer = 0) = PLCArray(elem, (n,); lower = (lower,))

"""
    PLCRaw(n)

Raw bytes of fixed size ↔ `Vector{UInt8}`. Fallback for types that neither the codec nor
the PLC's data type information describes (e.g. pointers).
"""
struct PLCRaw <: PLCType
    n::Int
    function PLCRaw(n::Integer)
        0 <= n <= MAX_FRAME_SIZE || throw(ArgumentError("size out of range: $n"))
        return new(Int(n))
    end
end

"""
    PLCBit(bit)

A BIT member of a struct: bit `bit` (0 = least significant … 7) of one byte. Occupies that
byte in the struct's layout; several BIT members may share a byte. Julia value: `Bool`.
Encoding sets or clears only this bit.
"""
struct PLCBit <: PLCType
    bit::Int
    function PLCBit(bit::Integer)
        0 <= bit <= 7 || throw(ArgumentError("bit number out of range 0…7: $bit"))
        return new(Int(bit))
    end
end

"""
    PLCStruct(fields, size; name = "")

STRUCT, function block or UNION of `size` bytes. `fields` is an iterable of
`(name::Symbol, offset::Integer, type::PLCType)` in the order of declaration; `offset` is the
byte offset of the member in the struct, so padding and packing are whatever the offsets
say. Julia value: `NamedTuple` with the member names as keys and `juliatype(type)` as
values, e.g. `@NamedTuple{nId::Int16, rValue::Float32}`. `name` is the PLC type name
(used in messages).

Members must lie within `size` bytes and have distinct names. Members may overlap (UNION);
such a struct can be read but not written. [`PLCBit`](@ref) members with different bit
numbers in the same byte do not overlap.

Encoding requires a `NamedTuple` with exactly the member names (in any order); a missing
or surplus field is an `ArgumentError` naming the field. Bytes not covered by any member
(padding) are written as zero. A gap between members that is at least as large as the
alignment of the following member (or, at the end, of the largest member) cannot be
padding; it holds data the members do not describe (e.g. internal data of a function
block), so such a struct can be read but not written.

Usually created from the PLC's data type information (see [`datatypeinfo`](@ref)); `read`
and `write` by symbol name do this automatically.
"""
struct PLCStruct{NT<:NamedTuple} <: PLCType
    name::String
    offsets::Vector{Int}
    types::Vector{PLCType}
    size::Int
    overlapping::Bool
    hole::Union{Nothing,Tuple{Int,Int}}     # first region that cannot be padding: (offset, length)
    function PLCStruct(fields, size::Integer; name::AbstractString = "")
        0 <= size <= MAX_FRAME_SIZE || throw(ArgumentError("struct size out of range: $size"))
        names = Symbol[]
        offsets = Int[]
        types = PLCType[]
        for (fname, off, t) in fields
            fname = Symbol(fname)
            fname in names && throw(ArgumentError(
                "struct $(repr(String(name))): duplicate member name $fname"))
            t isa PLCType || throw(ArgumentError(
                "struct $(repr(String(name))): member $fname has no type description: $t"))
            0 <= off && off + plc_sizeof(t) <= size || throw(ArgumentError(
                "struct $(repr(String(name))) ($size bytes): member $fname " *
                "($(plc_sizeof(t)) bytes at offset $off) lies outside the struct"))
            push!(names, fname)
            push!(offsets, Int(off))
            push!(types, t)
        end
        overlapping = any(_overlap(offsets[i], types[i], offsets[j], types[j])
                          for i in eachindex(types) for j in firstindex(types):i-1)
        # Padding before a member is shorter than its alignment, at the end shorter than
        # the largest alignment.
        hole = nothing
        pos = 0
        for k in sortperm(offsets)
            al = _plc_align(types[k])
            if hole === nothing && offsets[k] - pos >= al
                hole = (pos, offsets[k] - pos)
            end
            pos = max(pos, offsets[k] + plc_sizeof(types[k]))
        end
        maxal = maximum(_plc_align, types; init = 1)
        hole === nothing && size - pos >= maxal && (hole = (pos, size - pos))
        NT = NamedTuple{Tuple(names),Tuple{map(juliatype, types)...}}
        return new{NT}(String(name), offsets, types, Int(size), overlapping, hole)
    end
end

"""
    juliatype(pt::PLCType) -> Type
    juliatype(::Type{<:PLCType}) -> Type

Julia type returned by `decode(pt, …)`.
"""
juliatype(pt::PLCType) = juliatype(typeof(pt))
juliatype(::Type{PLCPrim{T}}) where {T} = T
juliatype(::Type{PLCString}) = String
juliatype(::Type{PLCTime{T}}) where {T} = T
juliatype(::Type{PLCRaw}) = Vector{UInt8}
juliatype(::Type{PLCBit}) = Bool
juliatype(::Type{PLCArray{E,N}}) where {E,N} = Array{juliatype(E),N}
juliatype(::Type{PLCStruct{NT}}) where {NT} = NT

"""
    plctype(T::Type) -> PLCType

Type description for a Julia type with a fixed PLC counterpart ([`PLCFixed`](@ref)),
e.g. `plctype(Int16) == PLCPrim{Int16}()`. `ArgumentError` for other types.
"""
plctype(::Type{T}) where {T<:PLCPrimitive} = PLCPrim{T}()
plctype(::Type{T}) where {T<:PLCTimeType} = PLCTime{T}()
plctype(T::Type) = throw(ArgumentError(
    "$T has no fixed PLC counterpart; specify a type description (PLCType)"))

plc_sizeof(::PLCPrim{T}) where {T} = sizeof(T)
plc_sizeof(pt::PLCString) = pt.wide ? 2 * (pt.n + 1) : pt.n + 1
plc_sizeof(::PLCTime{Nanosecond}) = 8
plc_sizeof(::PLCTime) = 4
plc_sizeof(pt::PLCArray) = prod(pt.dims) * plc_sizeof(pt.elem)
plc_sizeof(pt::PLCRaw) = pt.n
plc_sizeof(::PLCBit) = 1
plc_sizeof(pt::PLCStruct) = pt.size
plc_sizeof(::Type{T}) where {T<:PLCTimeType} = plc_sizeof(PLCTime{T}())

function Base.show(io::IO, pt::PLCString)
    print(io, "PLCString(", pt.n, pt.wide ? "; wide = true)" : ")")
end
Base.show(io::IO, ::PLCPrim{T}) where {T} = print(io, "PLCPrim(", T, ')')
Base.show(io::IO, ::PLCTime{T}) where {T} = print(io, "PLCTime(", T, ')')
Base.show(io::IO, pt::PLCBit) = print(io, "PLCBit(", pt.bit, ')')
function Base.show(io::IO, pt::PLCArray)
    print(io, "PLCArray(", pt.elem, ", ", pt.dims, "; lower = ", pt.lower, ')')
end
function Base.show(io::IO, pt::PLCStruct{NT}) where {NT}
    print(io, "PLCStruct(")
    isempty(pt.name) || print(io, pt.name, ": ")
    print(io, length(pt.types), " members, ", pt.size, " bytes)")
end

const _ENCODINGS = (:windows1252, :utf8)

function _check_encoding(encoding::Symbol)
    encoding in _ENCODINGS || throw(ArgumentError(
        "unknown string encoding $(repr(encoding)); allowed: :windows1252, :utf8"))
    return encoding
end

# ---------------------------------------------------------------------------
# decode / encode via type descriptions
# ---------------------------------------------------------------------------

function decode(pt::PLCType, bytes::AbstractVector{UInt8}; encoding::Symbol = :windows1252)
    _check_size(pt, plc_sizeof(pt), bytes)
    return _decode(pt, bytes, firstindex(bytes), _check_encoding(encoding))
end

function encode(pt::PLCType, x; encoding::Symbol = :windows1252)
    buf = zeros(UInt8, plc_sizeof(pt))
    _encode!(buf, 1, pt, x, _check_encoding(encoding))
    return buf
end

# Fallback: value does not match the type.
_encode!(::Vector{UInt8}, ::Int, pt::PLCType, x, ::Symbol) =
    throw(ArgumentError("value of type $(typeof(x)) cannot be encoded as $pt"))

# --- Primitive types ---

_decode(::PLCPrim{T}, bytes, f::Int, ::Symbol) where {T} =
    _from_unsigned(T, _load(_utype(T), bytes, f))

function _encode!(buf::Vector{UInt8}, f::Int, ::PLCPrim{T}, x::Real, ::Symbol) where {T}
    v = convert(T, x)::T        # InexactError if out of range / not exact
    _store!(buf, f, _to_unsigned(v))
    return buf
end

# --- BIT members ---

_decode(pt::PLCBit, bytes, f::Int, ::Symbol) = (bytes[f] >> pt.bit) & 0x01 == 0x01

function _encode!(buf::Vector{UInt8}, f::Int, pt::PLCBit, x::Real, ::Symbol)
    mask = 0x01 << pt.bit
    buf[f] = convert(Bool, x)::Bool ? buf[f] | mask : buf[f] & ~mask
    return buf
end

# --- Raw bytes ---

_decode(pt::PLCRaw, bytes, f::Int, ::Symbol) = Vector{UInt8}(bytes[f:f+pt.n-1])

function _encode!(buf::Vector{UInt8}, f::Int, pt::PLCRaw, x::AbstractVector{UInt8}, ::Symbol)
    length(x) == pt.n || throw(ArgumentError(
        "raw data: expected $(pt.n) bytes, got $(length(x))"))
    copyto!(buf, f, x, firstindex(x), pt.n)
    return buf
end

# Values with a fixed PLC counterpart of matching size may be written raw
# (e.g. an enum or alias that the codec only knows as raw bytes).
function _encode!(buf::Vector{UInt8}, f::Int, pt::PLCRaw, x::PLCFixed, enc::Symbol)
    q = plctype(typeof(x))
    plc_sizeof(q) == pt.n || throw(ArgumentError(
        "$(typeof(x)) has $(plc_sizeof(q)) bytes, but the variable has $(pt.n) bytes"))
    return _encode!(buf, f, q, x, enc)
end

# --- Time ---

const _UNIX_DATE = Date(1970, 1, 1)
const _UNIX_DATETIME = DateTime(1970, 1, 1)
const _MS_PER_DAY = 86_400_000

_decode(::PLCTime{Millisecond}, bytes, f::Int, ::Symbol) = Millisecond(_load(UInt32, bytes, f))

function _decode(::PLCTime{Time}, bytes, f::Int, ::Symbol)
    ms = _load(UInt32, bytes, f)
    ms < _MS_PER_DAY || throw(ArgumentError("TOD value outside one day: $ms ms"))
    return Time(Nanosecond(Int64(ms) * 1_000_000))
end

# Fractions of a day are truncated (DATE is the start of the day).
_decode(::PLCTime{Date}, bytes, f::Int, ::Symbol) =
    _UNIX_DATE + Day(div(_load(UInt32, bytes, f), UInt32(86_400)))

_decode(::PLCTime{DateTime}, bytes, f::Int, ::Symbol) =
    _UNIX_DATETIME + Second(_load(UInt32, bytes, f))

function _decode(::PLCTime{Nanosecond}, bytes, f::Int, ::Symbol)
    u = _load(UInt64, bytes, f)
    u <= typemax(Int64) || throw(ArgumentError("LTIME value too large for Nanosecond: $u"))
    return Nanosecond(Int64(u))
end

function _time_u32(v::Integer, what::AbstractString)
    0 <= v <= typemax(UInt32) || throw(ArgumentError("$what out of range: $v"))
    return UInt32(v)
end

function _encode!(buf::Vector{UInt8}, f::Int, ::PLCTime{Millisecond}, x::Dates.FixedPeriod, ::Symbol)
    ms = Dates.value(convert(Millisecond, x))    # InexactError if not a whole number
    _store!(buf, f, _time_u32(ms, "TIME (0 … $(typemax(UInt32)) ms)"))
    return buf
end

function _encode!(buf::Vector{UInt8}, f::Int, ::PLCTime{Time}, x::Time, ::Symbol)
    ns = Dates.value(x)
    rem(ns, 1_000_000) == 0 || throw(ArgumentError("TOD has a resolution of 1 ms: $x"))
    _store!(buf, f, UInt32(div(ns, 1_000_000)))
    return buf
end

function _encode!(buf::Vector{UInt8}, f::Int, ::PLCTime{Date}, x::Date, ::Symbol)
    days = Dates.value(x - _UNIX_DATE)
    s = Int64(days) * 86_400
    _store!(buf, f, _time_u32(s, "DATE (1970-01-01 … 2106-02-07): $x,"))
    return buf
end

function _encode!(buf::Vector{UInt8}, f::Int, ::PLCTime{DateTime}, x::DateTime, ::Symbol)
    ms = Dates.value(x - _UNIX_DATETIME)
    rem(ms, 1000) == 0 || throw(ArgumentError("DT has a resolution of 1 s: $x"))
    _store!(buf, f, _time_u32(div(ms, 1000), "DT (1970-01-01T00:00:00 … 2106-02-07T06:28:15): $x,"))
    return buf
end

_encode!(buf::Vector{UInt8}, f::Int, pt::PLCTime{DateTime}, x::Date, enc::Symbol) =
    _encode!(buf, f, pt, DateTime(x), enc)

function _encode!(buf::Vector{UInt8}, f::Int, ::PLCTime{Nanosecond}, x::Dates.FixedPeriod, ::Symbol)
    ns = Dates.value(convert(Nanosecond, x))
    ns >= 0 || throw(ArgumentError("LTIME must not be negative: $x"))
    _store!(buf, f, UInt64(ns))
    return buf
end

# Julia type level for the time types.
decode(::Type{T}, bytes::AbstractVector{UInt8}) where {T<:PLCTimeType} = decode(PLCTime{T}(), bytes)
encode(x::PLCTimeType) = encode(PLCTime{typeof(x)}(), x)

# --- Strings ---

# Windows-1252, bytes 0x80–0x9F (otherwise identical to Unicode U+0000–U+00FF). The five
# bytes 0x81, 0x8D, 0x8F, 0x90, 0x9D, which are undefined in Windows-1252, map to the
# C1 control characters with the same code (as in WHATWG), so that no byte is lost.
const _CP1252_HIGH = (
    0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
    0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008D, 0x017D, 0x008F,
    0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178,
)
const _CP1252_REVERSE = Dict{Char,UInt8}(Char(c) => UInt8(0x80 + i - 1)
                                         for (i, c) in enumerate(_CP1252_HIGH))

function _cp1252_decode(bytes::AbstractVector{UInt8})
    all(<(0x80), bytes) && return String(Vector{UInt8}(bytes))
    io = IOBuffer(sizehint = 2 * length(bytes))
    for b in bytes
        print(io, 0x80 <= b <= 0x9f ? Char(_CP1252_HIGH[b-0x7f]) : Char(b))
    end
    return String(take!(io))
end

function _cp1252_byte(c::Char)
    isvalid(c) || throw(ArgumentError("invalid character in string"))
    u = UInt32(c)
    (u < 0x80 || 0xa0 <= u <= 0xff) && return UInt8(u)
    b = get(_CP1252_REVERSE, c, nothing)
    b === nothing && throw(ArgumentError(
        "character $(repr(c)) (U+$(uppercase(string(u; base = 16, pad = 4)))) cannot be represented in Windows-1252"))
    return b
end

# Encoded text (without null byte) of a string.
function _string_bytes(s::AbstractString, encoding::Symbol)
    if encoding === :utf8
        isvalid(s) || throw(ArgumentError("string is not valid UTF-8: $(repr(s))"))
        b = Vector{UInt8}(codeunits(String(s)))
    else
        b = UInt8[_cp1252_byte(c) for c in s]
    end
    0x00 in b && throw(ArgumentError("string contains a null character: $(repr(s))"))
    return b
end

function _decode(pt::PLCString, bytes, f::Int, encoding::Symbol)
    if pt.wide
        nunits = pt.n + 1
        units = Vector{UInt16}(undef, 0)
        sizehint!(units, nunits)
        for i in 0:nunits-1
            u = _load(UInt16, bytes, f + 2i)
            u == 0x0000 && break
            push!(units, u)
        end
        return transcode(String, units)
    else
        lastidx = f + pt.n          # index of the last byte (n + 1 bytes in total)
        stop = lastidx
        for i in f:lastidx
            if bytes[i] == 0x00
                stop = i - 1
                break
            end
        end
        v = view(bytes, f:stop)
        return encoding === :utf8 ? String(Vector{UInt8}(v)) : _cp1252_decode(v)
    end
end

function _encode!(buf::Vector{UInt8}, f::Int, pt::PLCString, x::AbstractString, enc::Symbol)
    if pt.wide
        isvalid(x) || throw(ArgumentError("string is not valid UTF-8: $(repr(x))"))
        units = transcode(UInt16, String(x))
        0x0000 in units && throw(ArgumentError("string contains a null character: $(repr(x))"))
        length(units) <= pt.n || throw(ArgumentError(
            "text does not fit into WSTRING($(pt.n)): $(length(units)) UTF-16 code units, " *
            "at most $(pt.n) allowed: $(repr(x))"))
        for (i, u) in enumerate(units)
            _store!(buf, f + 2(i - 1), u)
        end
    else
        b = _string_bytes(x, enc)
        length(b) <= pt.n || throw(ArgumentError(
            "text does not fit into STRING($(pt.n)): $(length(b)) bytes ($enc), at most " *
            "$(pt.n) allowed: $(repr(x))"))
        copyto!(buf, f, b, 1, length(b))
    end
    return buf                  # the rest stays zero (buf is pre-filled with zeros)
end

# --- Arrays ---

function _decode(pt::PLCArray{E,N}, bytes, f::Int, enc::Symbol) where {E,N}
    T = juliatype(E)
    es = plc_sizeof(pt.elem)
    n = prod(pt.dims)
    flat = Vector{T}(undef, n)
    for i in 1:n
        flat[i] = _decode(pt.elem, bytes, f + (i - 1) * es, enc)
    end
    N == 1 && return flat
    # PLC order (last index fastest) = Julia order of the reversed dimensions;
    # then swap the dimensions back.
    return permutedims(reshape(flat, reverse(pt.dims)), ntuple(i -> N + 1 - i, N))::Array{T,N}
end

function _encode!(buf::Vector{UInt8}, f::Int, pt::PLCArray{E,N}, x::AbstractArray,
                  enc::Symbol) where {E,N}
    size(x) == pt.dims || (N == 1 && ndims(x) == 1 && length(x) == pt.dims[1]) ||
        throw(ArgumentError("array has size $(size(x)), the PLC variable $(pt.dims)"))
    xs = N == 1 ? x : permutedims(x, ntuple(i -> N + 1 - i, N))
    es = plc_sizeof(pt.elem)
    for (i, v) in enumerate(xs)
        _encode!(buf, f + (i - 1) * es, pt.elem, v, enc)
    end
    return buf
end

# --- Structs ---

function _decode(pt::PLCStruct{NT}, bytes, f::Int, enc::Symbol) where {NT}
    vals = ntuple(i -> _decode(pt.types[i], bytes, f + pt.offsets[i], enc), length(pt.types))
    return NT(vals)
end

_structname(pt::PLCStruct) = isempty(pt.name) ? "struct" : pt.name

# Natural alignment of a type in bytes (TwinCAT aligns to at most 8 bytes).
_plc_align(::PLCPrim{T}) where {T} = sizeof(T)
_plc_align(pt::PLCTime) = plc_sizeof(pt)
_plc_align(pt::PLCString) = pt.wide ? 2 : 1
_plc_align(pt::PLCArray) = _plc_align(pt.elem)
_plc_align(pt::PLCStruct) = maximum(_plc_align, pt.types; init = 1)
_plc_align(::PLCRaw) = 1
_plc_align(::PLCBit) = 1

# Whether two members occupy common memory; BIT members only if they name the same bit.
function _overlap(o1::Int, t1::PLCType, o2::Int, t2::PLCType)
    t1 isa PLCBit && t2 isa PLCBit && o1 == o2 && return t1.bit == t2.bit
    return o1 < o2 + plc_sizeof(t2) && o2 < o1 + plc_sizeof(t1)
end

function _encode!(buf::Vector{UInt8}, f::Int, pt::PLCStruct{NT}, x::NamedTuple,
                  enc::Symbol) where {NT}
    names = fieldnames(NT)
    for k in keys(x)
        k in names || throw(ArgumentError(
            "$(_structname(pt)) has no member $k (members: $(join(names, ", ")))"))
    end
    for k in names
        haskey(x, k) || throw(ArgumentError("value for $(_structname(pt)) lacks member $k"))
    end
    pt.overlapping && throw(ArgumentError(
        "$(_structname(pt)) has overlapping members (UNION) and cannot be written as a whole"))
    pt.hole === nothing || throw(ArgumentError(
        "$(_structname(pt)) has $(pt.hole[2]) bytes at offset $(pt.hole[1]) that no member " *
        "describes (e.g. internal data of a function block); it cannot be written as a " *
        "whole, write its members individually"))
    for (i, k) in enumerate(names)
        try
            _encode!(buf, f + pt.offsets[i], pt.types[i], x[k], enc)
        catch e
            e isa ArgumentError || rethrow()
            throw(ArgumentError(string("member ", k, ": ", e.msg)))
        end
    end
    return buf
end

Base.:(==)(a::PLCStruct, b::PLCStruct) =
    typeof(a) === typeof(b) && a.name == b.name && a.offsets == b.offsets &&
    a.types == b.types && a.size == b.size
Base.hash(pt::PLCStruct, h::UInt) =
    hash((typeof(pt), pt.name, pt.offsets, pt.types, pt.size), hash(:PLCStruct, h))
Base.:(==)(a::PLCArray, b::PLCArray) = a.elem == b.elem && a.dims == b.dims && a.lower == b.lower
Base.hash(pt::PLCArray, h::UInt) = hash((pt.elem, pt.dims, pt.lower), hash(:PLCArray, h))

# ---------------------------------------------------------------------------
# TwinCAT type names
# ---------------------------------------------------------------------------

const _SIMPLE_TYPES = Dict{String,PLCType}(
    "BOOL" => PLCPrim{Bool}(), "BYTE" => PLCPrim{UInt8}(), "USINT" => PLCPrim{UInt8}(),
    "SINT" => PLCPrim{Int8}(), "WORD" => PLCPrim{UInt16}(), "UINT" => PLCPrim{UInt16}(),
    "INT" => PLCPrim{Int16}(), "DWORD" => PLCPrim{UInt32}(), "UDINT" => PLCPrim{UInt32}(),
    "DINT" => PLCPrim{Int32}(), "LWORD" => PLCPrim{UInt64}(), "ULINT" => PLCPrim{UInt64}(),
    "LINT" => PLCPrim{Int64}(), "REAL" => PLCPrim{Float32}(), "LREAL" => PLCPrim{Float64}(),
    "TIME" => PLCTime{Millisecond}(), "TOD" => PLCTime{Time}(),
    "TIME_OF_DAY" => PLCTime{Time}(), "DATE" => PLCTime{Date}(),
    "DT" => PLCTime{DateTime}(), "DATE_AND_TIME" => PLCTime{DateTime}(),
    "LTIME" => PLCTime{Nanosecond}(),
)

"Length of `STRING`/`WSTRING` without a length specification."
const DEFAULT_STRING_LENGTH = 80

const _RE_STRING = r"^(W?STRING)\s*(?:[\(\[]\s*([^\)\]]*?)\s*[\)\]])?$"i
const _RE_ARRAY = r"^ARRAY\s*\[([^\]]*)\]\s*OF\s+(.+)$"is
const _RE_BOUND = r"^\s*([+-]?\d+)\s*\.\.\s*([+-]?\d+)\s*$"

# Type description without a size check; `nothing` for unknown types. Invalid
# specifications in known forms (e.g. upper bound < lower bound) are an ArgumentError.
function _parse_plctype(typename::AbstractString)
    s = strip(typename)
    simple = get(_SIMPLE_TYPES, uppercase(s), nothing)
    simple === nothing || return simple
    m = match(_RE_STRING, s)
    if m !== nothing
        wide = uppercase(m.captures[1]) == "WSTRING"
        arg = m.captures[2]
        n = if arg === nothing
            DEFAULT_STRING_LENGTH
        else
            v = tryparse(Int, arg)
            (v === nothing || v < 0) && throw(ArgumentError(
                "invalid string length in $(repr(typename))"))
            v
        end
        return PLCString(n, wide)
    end
    a = _parse_array_name(s)
    if a !== nothing
        dims, lower, elemname = a
        elem = _parse_plctype(elemname)
        elem === nothing && return nothing
        return PLCArray(elem, dims; lower)
    end
    return nothing
end

# `ARRAY [lo..hi, …] OF elem` with numeric bounds: `(dims, lower, elem type name)`;
# `nothing` for other names or symbolic bounds. Upper bound < lower bound: ArgumentError.
function _parse_array_name(typename::AbstractString)
    m = match(_RE_ARRAY, strip(typename))
    m === nothing && return nothing
    bounds = split(m.captures[1], ',')
    lower = Int[]
    dims = Int[]
    for b in bounds
        bm = match(_RE_BOUND, b)
        bm === nothing && return nothing     # e.g. symbolic bounds: unknown
        lo = parse(Int, bm.captures[1])
        hi = parse(Int, bm.captures[2])
        hi >= lo || throw(ArgumentError(
            "array upper bound $hi smaller than lower bound $lo in $(repr(String(typename)))"))
        push!(lower, lo)
        push!(dims, hi - lo + 1)
    end
    N = length(dims)
    return NTuple{N,Int}(dims), NTuple{N,Int}(lower), String(m.captures[2])
end

"""
    parse_plctype(typename::AbstractString, size::Integer) -> PLCType

Type description for a TwinCAT type name as returned by the symbol information, e.g.
`"INT"`, `"STRING(80)"`, `"STRING"` (= `STRING(80)`), `"WSTRING(10)"`, `"TIME"`, `"TOD"`,
`"DATE_AND_TIME"`, `"ARRAY [0..9] OF INT"`, `"ARRAY [1..2,0..3] OF REAL"`,
`"ARRAY [0..4] OF STRING(20)"`. Case and whitespace do not matter.

Unknown types (structs, enums, aliases, pointers, arrays with symbolic bounds
or an unknown element type) yield `PLCRaw(size)`; access by symbol name resolves such
types from the PLC's data type information instead (see [`datatypeinfo`](@ref)). For known
types the computed size must equal `size` (the reported symbol size), otherwise
`ArgumentError`.
"""
function parse_plctype(typename::AbstractString, size::Integer)
    size >= 0 || throw(ArgumentError("negative symbol size: $size"))
    pt = _parse_plctype(typename)
    pt === nothing && return PLCRaw(size)
    plc_sizeof(pt) == size || throw(ArgumentError(
        "type $(repr(String(typename))) has $(plc_sizeof(pt)) bytes, the PLC reports $size bytes"))
    return pt
end
