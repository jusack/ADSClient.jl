# Kodierung von SPS-Datentypen <-> Julia.
#
# Zwei Ebenen:
# - Julia-Typ-Ebene für Typen, die 1:1 einem SPS-Typ entsprechen: `plc_sizeof(T)`,
#   `decode(T, bytes)`, `encode(x)` (Grundtypen und die Zeit-Typen aus `Dates`).
# - Typbeschreibungen (`PLCType`) für alles, was eine Größe oder Kodierung braucht
#   (STRING(n), WSTRING(n), ARRAY …) oder nicht eindeutig ist: `plc_sizeof(pt)`,
#   `decode(pt, bytes; encoding)`, `encode(pt, x; encoding)`, `juliatype(pt)`.
#   `parse_plctype` erzeugt sie aus TwinCAT-Typnamen.
# Alle Werte sind Little-Endian, unabhängig von der Byteorder des Rechners.

"""
    PLCPrimitive

Julia-Typen, die direkt einem SPS-Grundtyp entsprechen: `Bool` (BOOL), `Int8`…`Int64`,
`UInt8`…`UInt64` (SINT…LINT, USINT/BYTE…ULINT/LWORD), `Float32` (REAL), `Float64` (LREAL).
"""
const PLCPrimitive = Union{Bool,Int8,Int16,Int32,Int64,UInt8,UInt16,UInt32,UInt64,
                           Float32,Float64}

"""
    PLCTimeType

Julia-Typen der SPS-Zeit-Typen: `Dates.Millisecond` (TIME), `Dates.Time` (TOD),
`Dates.Date` (DATE), `Dates.DateTime` (DT), `Dates.Nanosecond` (LTIME).
"""
const PLCTimeType = Union{Millisecond,Time,Date,DateTime,Nanosecond}

"""
    PLCFixed

Julia-Typen mit fester SPS-Entsprechung: [`PLCPrimitive`](@ref) und [`PLCTimeType`](@ref).
Für sie funktionieren `plc_sizeof(T)`, `decode(T, bytes)` und `encode(x)` ohne Typbeschreibung.
"""
const PLCFixed = Union{PLCPrimitive,PLCTimeType}

"""
    plc_sizeof(T) -> Int
    plc_sizeof(pt::PLCType) -> Int

Größe des SPS-Datentyps zu `T` bzw. zur Typbeschreibung `pt` in Byte (BOOL belegt 1 Byte).
"""
plc_sizeof(::Type{T}) where {T<:PLCPrimitive} = sizeof(T)

_utype(::Type{T}) where {T<:PLCPrimitive} =
    sizeof(T) == 1 ? UInt8 : sizeof(T) == 2 ? UInt16 : sizeof(T) == 4 ? UInt32 : UInt64

function _check_size(what, n::Integer, bytes::AbstractVector{UInt8})
    length(bytes) == n || throw(ArgumentError(
        "decode($what): erwartet $n Byte, erhalten $(length(bytes))"))
    return nothing
end

_check_size(::Type{T}, bytes::AbstractVector{UInt8}) where {T} = _check_size(T, plc_sizeof(T), bytes)

"""
    decode(T, bytes) -> T
    decode(pt::PLCType, bytes; encoding = :windows1252)

Wandelt die Rohdaten eines SPS-Werts in einen Julia-Wert. `bytes` muss genau
`plc_sizeof(T)` bzw. `plc_sizeof(pt)` Byte lang sein, sonst `ArgumentError`.
BOOL: jedes Byte ≠ 0 ist `true`. Das Ergebnis der zweiten Form hat den Typ `juliatype(pt)`;
`encoding` gilt nur für STRING (siehe [`PLCString`](@ref)).
"""
function decode(::Type{T}, bytes::AbstractVector{UInt8}) where {T<:PLCPrimitive}
    _check_size(T, bytes)
    return _from_unsigned(T, _load(_utype(T), bytes, firstindex(bytes)))
end

# Liest eine vorzeichenlose Zahl (Little-Endian) ab Index `f`, ohne Längenprüfung.
@inline function _load(::Type{U}, bytes::AbstractVector{UInt8}, f::Int) where {U<:Unsigned}
    u = zero(U)
    @inbounds for i in 0:sizeof(U)-1
        u |= U(bytes[f+i]) << (8 * i)
    end
    return u
end

# Schreibt eine vorzeichenlose Zahl (Little-Endian) ab Index `f`.
@inline function _store!(buf::AbstractVector{UInt8}, f::Int, u::Unsigned)
    @inbounds for i in 0:sizeof(u)-1
        buf[f+i] = (u >> (8 * i)) % UInt8
    end
    return buf
end

_from_unsigned(::Type{Bool}, u::UInt8) = u != 0x00
_from_unsigned(::Type{T}, u::Unsigned) where {T<:PLCPrimitive} = reinterpret(T, u)

"""
    encode(x) -> Vector{UInt8}
    encode(pt::PLCType, x; encoding = :windows1252) -> Vector{UInt8}

Rohdaten (Little-Endian) eines Julia-Werts für die SPS. BOOL wird als 0x00/0x01 kodiert.
Die erste Form gilt für [`PLCFixed`](@ref)-Werte. Die zweite kodiert `x` passend zur
Typbeschreibung und konvertiert dabei sinnvoll: Zahlen werden mit `convert` auf den
SPS-Typ gebracht (außerhalb des Bereichs oder nicht exakt: `InexactError`), Strings
werden auf Länge und darstellbare Zeichen geprüft (`ArgumentError`), Zeitwerte auf ihren
Bereich (`ArgumentError`).
"""
function encode(x::PLCPrimitive)
    out = Vector{UInt8}(undef, sizeof(x))
    _store!(out, 1, _to_unsigned(x))
    return out
end

_to_unsigned(x::Bool) = x ? 0x01 : 0x00
_to_unsigned(x::PLCPrimitive) = reinterpret(_utype(typeof(x)), x)

# ---------------------------------------------------------------------------
# Typbeschreibungen
# ---------------------------------------------------------------------------

"""
    PLCType

Beschreibung eines SPS-Datentyps (Größe, Kodierung, zugehöriger Julia-Typ). Untertypen:
[`PLCPrim`](@ref), [`PLCString`](@ref), [`PLCTime`](@ref), [`PLCArray`](@ref),
[`PLCRaw`](@ref). Schnittstelle: [`plc_sizeof`](@ref), [`decode`](@ref),
[`encode`](@ref), [`juliatype`](@ref).
"""
abstract type PLCType end

"""
    PLCPrim{T}()
    PLCPrim(T)

SPS-Grundtyp zum Julia-Typ `T <: PLCPrimitive` (z. B. `PLCPrim(Int16)` für INT).
"""
struct PLCPrim{T<:PLCPrimitive} <: PLCType end
PLCPrim(::Type{T}) where {T<:PLCPrimitive} = PLCPrim{T}()

"""
    PLCString(n; wide = false)

`STRING(n)`: höchstens `n` Byte Text plus Nullbyte, belegt `n + 1` Byte; kodiert als
Windows-1252 (Standard) oder UTF-8, wählbar über `encoding = :windows1252 | :utf8` bei
`decode`/`encode`.

`wide = true`: `WSTRING(n)`: höchstens `n` UTF-16-Codeeinheiten plus Null-Codeeinheit,
belegt `2(n + 1)` Byte, UTF-16LE. Zeichen außerhalb der BMP brauchen zwei Codeeinheiten.

Dekodieren liest bis zum ersten Nullbyte (bzw. zur ersten Null-Codeeinheit) und ignoriert
den Rest. Fehlt die Null, wird der ganze Puffer genommen.
"""
struct PLCString <: PLCType
    n::Int
    wide::Bool
    function PLCString(n::Integer, wide::Bool)
        0 <= n <= MAX_FRAME_SIZE || throw(ArgumentError("Stringlänge außerhalb des Bereichs: $n"))
        return new(Int(n), wide)
    end
end
PLCString(n::Integer; wide::Bool = false) = PLCString(n, wide)

"""
    PLCTime{T}()
    PLCTime(T)

SPS-Zeit-Typ zum Julia-Typ `T <: PLCTimeType`:

| SPS | Rohdaten | Julia |
|---|---|---|
| TIME | UInt32, ms | `Dates.Millisecond` |
| TOD / TIME_OF_DAY | UInt32, ms seit Mitternacht | `Dates.Time` |
| DATE | UInt32, s seit 1970-01-01 (Tagesanfang) | `Dates.Date` |
| DT / DATE_AND_TIME | UInt32, s seit 1970-01-01 | `Dates.DateTime` |
| LTIME | UInt64, ns | `Dates.Nanosecond` |
"""
struct PLCTime{T<:PLCTimeType} <: PLCType end
PLCTime(::Type{T}) where {T<:PLCTimeType} = PLCTime{T}()

"""
    PLCArray(elem::PLCType, dims; lower = (0, …))
    PLCArray(elem::PLCType, n::Integer; lower = 0)

`ARRAY [lower[1]..lower[1]+dims[1]-1, …] OF elem`. Julia-Wert: `Array{juliatype(elem),N}`
mit `size == dims`, 1-basiert; Element `a[i, j]` ist das SPS-Element
`[lower[1]+i-1, lower[2]+j-1]`. Die unteren Grenzen werden nur gespeichert.

Speicherreihenfolge: In der SPS läuft (wie in C) der letzte Index am schnellsten, in
Julia der erste; `decode`/`encode` tauschen die Reihenfolge entsprechend.
"""
struct PLCArray{E<:PLCType,N} <: PLCType
    elem::E
    dims::NTuple{N,Int}
    lower::NTuple{N,Int}
    function PLCArray(elem::E, dims::NTuple{N,Integer};
                      lower::NTuple{N,Integer} = ntuple(_ -> 0, N)) where {E<:PLCType,N}
        N >= 1 || throw(ArgumentError("Array braucht mindestens eine Dimension"))
        all(d -> d >= 1, dims) || throw(ArgumentError("Array-Dimensionen müssen ≥ 1 sein: $dims"))
        total = prod(Int.(dims)) * plc_sizeof(elem)
        total <= MAX_FRAME_SIZE || throw(ArgumentError("Array zu groß: $total Byte"))
        return new{E,N}(elem, Int.(dims), Int.(lower))
    end
end
PLCArray(elem::PLCType, n::Integer; lower::Integer = 0) = PLCArray(elem, (n,); lower = (lower,))

"""
    PLCRaw(n)

Rohe Bytes fester Größe ↔ `Vector{UInt8}`. Rückfall für Typen, die der Codec nicht
kennt (Strukturen, Enums, Aliase, Zeiger …).
"""
struct PLCRaw <: PLCType
    n::Int
    function PLCRaw(n::Integer)
        0 <= n <= MAX_FRAME_SIZE || throw(ArgumentError("Größe außerhalb des Bereichs: $n"))
        return new(Int(n))
    end
end

"""
    juliatype(pt::PLCType) -> Type
    juliatype(::Type{<:PLCType}) -> Type

Julia-Typ, den `decode(pt, …)` liefert.
"""
juliatype(pt::PLCType) = juliatype(typeof(pt))
juliatype(::Type{PLCPrim{T}}) where {T} = T
juliatype(::Type{PLCString}) = String
juliatype(::Type{PLCTime{T}}) where {T} = T
juliatype(::Type{PLCRaw}) = Vector{UInt8}
juliatype(::Type{PLCArray{E,N}}) where {E,N} = Array{juliatype(E),N}

"""
    plctype(T::Type) -> PLCType

Typbeschreibung für einen Julia-Typ mit fester SPS-Entsprechung ([`PLCFixed`](@ref)),
z. B. `plctype(Int16) == PLCPrim{Int16}()`. Für andere Typen `ArgumentError`.
"""
plctype(::Type{T}) where {T<:PLCPrimitive} = PLCPrim{T}()
plctype(::Type{T}) where {T<:PLCTimeType} = PLCTime{T}()
plctype(T::Type) = throw(ArgumentError(
    "$T hat keine feste SPS-Entsprechung; Typbeschreibung (PLCType) angeben"))

plc_sizeof(::PLCPrim{T}) where {T} = sizeof(T)
plc_sizeof(pt::PLCString) = pt.wide ? 2 * (pt.n + 1) : pt.n + 1
plc_sizeof(::PLCTime{Nanosecond}) = 8
plc_sizeof(::PLCTime) = 4
plc_sizeof(pt::PLCArray) = prod(pt.dims) * plc_sizeof(pt.elem)
plc_sizeof(pt::PLCRaw) = pt.n
plc_sizeof(::Type{T}) where {T<:PLCTimeType} = plc_sizeof(PLCTime{T}())

function Base.show(io::IO, pt::PLCString)
    print(io, "PLCString(", pt.n, pt.wide ? "; wide = true)" : ")")
end
Base.show(io::IO, ::PLCPrim{T}) where {T} = print(io, "PLCPrim(", T, ')')
Base.show(io::IO, ::PLCTime{T}) where {T} = print(io, "PLCTime(", T, ')')
function Base.show(io::IO, pt::PLCArray)
    print(io, "PLCArray(", pt.elem, ", ", pt.dims, "; lower = ", pt.lower, ')')
end

const _ENCODINGS = (:windows1252, :utf8)

function _check_encoding(encoding::Symbol)
    encoding in _ENCODINGS || throw(ArgumentError(
        "unbekannte Zeichenkodierung $(repr(encoding)); erlaubt: :windows1252, :utf8"))
    return encoding
end

# ---------------------------------------------------------------------------
# decode / encode über Typbeschreibungen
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

# Fallback: Wert passt nicht zum Typ.
_encode!(::Vector{UInt8}, ::Int, pt::PLCType, x, ::Symbol) =
    throw(ArgumentError("Wert vom Typ $(typeof(x)) lässt sich nicht als $pt kodieren"))

# --- Grundtypen ---

_decode(::PLCPrim{T}, bytes, f::Int, ::Symbol) where {T} =
    _from_unsigned(T, _load(_utype(T), bytes, f))

function _encode!(buf::Vector{UInt8}, f::Int, ::PLCPrim{T}, x::Real, ::Symbol) where {T}
    v = convert(T, x)::T        # InexactError bei Bereichsüberschreitung / nicht exakt
    _store!(buf, f, _to_unsigned(v))
    return buf
end

# --- Rohe Bytes ---

_decode(pt::PLCRaw, bytes, f::Int, ::Symbol) = Vector{UInt8}(bytes[f:f+pt.n-1])

function _encode!(buf::Vector{UInt8}, f::Int, pt::PLCRaw, x::AbstractVector{UInt8}, ::Symbol)
    length(x) == pt.n || throw(ArgumentError(
        "Rohdaten: erwartet $(pt.n) Byte, erhalten $(length(x))"))
    copyto!(buf, f, x, firstindex(x), pt.n)
    return buf
end

# Werte mit fester SPS-Entsprechung passender Größe dürfen roh geschrieben werden
# (z. B. ein Enum oder Alias, den der Codec nur als rohe Bytes kennt).
function _encode!(buf::Vector{UInt8}, f::Int, pt::PLCRaw, x::PLCFixed, enc::Symbol)
    q = plctype(typeof(x))
    plc_sizeof(q) == pt.n || throw(ArgumentError(
        "$(typeof(x)) hat $(plc_sizeof(q)) Byte, die Variable aber $(pt.n) Byte"))
    return _encode!(buf, f, q, x, enc)
end

# --- Zeit ---

const _UNIX_DATE = Date(1970, 1, 1)
const _UNIX_DATETIME = DateTime(1970, 1, 1)
const _MS_PER_DAY = 86_400_000

_decode(::PLCTime{Millisecond}, bytes, f::Int, ::Symbol) = Millisecond(_load(UInt32, bytes, f))

function _decode(::PLCTime{Time}, bytes, f::Int, ::Symbol)
    ms = _load(UInt32, bytes, f)
    ms < _MS_PER_DAY || throw(ArgumentError("TOD-Wert außerhalb eines Tages: $ms ms"))
    return Time(Nanosecond(Int64(ms) * 1_000_000))
end

# Anteile unter einem Tag werden abgeschnitten (DATE ist der Tagesanfang).
_decode(::PLCTime{Date}, bytes, f::Int, ::Symbol) =
    _UNIX_DATE + Day(div(_load(UInt32, bytes, f), UInt32(86_400)))

_decode(::PLCTime{DateTime}, bytes, f::Int, ::Symbol) =
    _UNIX_DATETIME + Second(_load(UInt32, bytes, f))

function _decode(::PLCTime{Nanosecond}, bytes, f::Int, ::Symbol)
    u = _load(UInt64, bytes, f)
    u <= typemax(Int64) || throw(ArgumentError("LTIME-Wert zu groß für Nanosecond: $u"))
    return Nanosecond(Int64(u))
end

function _time_u32(v::Integer, what::AbstractString)
    0 <= v <= typemax(UInt32) || throw(ArgumentError("$what außerhalb des Bereichs: $v"))
    return UInt32(v)
end

function _encode!(buf::Vector{UInt8}, f::Int, ::PLCTime{Millisecond}, x::Dates.FixedPeriod, ::Symbol)
    ms = Dates.value(convert(Millisecond, x))    # InexactError, wenn nicht ganzzahlig
    _store!(buf, f, _time_u32(ms, "TIME (0 … $(typemax(UInt32)) ms)"))
    return buf
end

function _encode!(buf::Vector{UInt8}, f::Int, ::PLCTime{Time}, x::Time, ::Symbol)
    ns = Dates.value(x)
    rem(ns, 1_000_000) == 0 || throw(ArgumentError("TOD hat Auflösung 1 ms: $x"))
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
    rem(ms, 1000) == 0 || throw(ArgumentError("DT hat Auflösung 1 s: $x"))
    _store!(buf, f, _time_u32(div(ms, 1000), "DT (1970-01-01T00:00:00 … 2106-02-07T06:28:15): $x,"))
    return buf
end

_encode!(buf::Vector{UInt8}, f::Int, pt::PLCTime{DateTime}, x::Date, enc::Symbol) =
    _encode!(buf, f, pt, DateTime(x), enc)

function _encode!(buf::Vector{UInt8}, f::Int, ::PLCTime{Nanosecond}, x::Dates.FixedPeriod, ::Symbol)
    ns = Dates.value(convert(Nanosecond, x))
    ns >= 0 || throw(ArgumentError("LTIME darf nicht negativ sein: $x"))
    _store!(buf, f, UInt64(ns))
    return buf
end

# Julia-Typ-Ebene für die Zeit-Typen.
decode(::Type{T}, bytes::AbstractVector{UInt8}) where {T<:PLCTimeType} = decode(PLCTime{T}(), bytes)
encode(x::PLCTimeType) = encode(PLCTime{typeof(x)}(), x)

# --- Strings ---

# Windows-1252, Bytes 0x80–0x9F (sonst identisch mit Unicode U+0000–U+00FF). Die fünf
# in Windows-1252 unbelegten Bytes 0x81, 0x8D, 0x8F, 0x90, 0x9D werden auf die
# gleichnamigen C1-Steuerzeichen abgebildet (wie bei WHATWG), damit nichts verloren geht.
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
    isvalid(c) || throw(ArgumentError("ungültiges Zeichen im String"))
    u = UInt32(c)
    (u < 0x80 || 0xa0 <= u <= 0xff) && return UInt8(u)
    b = get(_CP1252_REVERSE, c, nothing)
    b === nothing && throw(ArgumentError(
        "Zeichen $(repr(c)) (U+$(uppercase(string(u; base = 16, pad = 4)))) ist in Windows-1252 nicht darstellbar"))
    return b
end

# Kodierter Text (ohne Nullbyte) eines Strings.
function _string_bytes(s::AbstractString, encoding::Symbol)
    if encoding === :utf8
        isvalid(s) || throw(ArgumentError("String ist kein gültiges UTF-8: $(repr(s))"))
        b = Vector{UInt8}(codeunits(String(s)))
    else
        b = UInt8[_cp1252_byte(c) for c in s]
    end
    0x00 in b && throw(ArgumentError("String enthält ein Nullzeichen: $(repr(s))"))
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
        lastidx = f + pt.n          # Index des letzten Bytes (n + 1 Byte insgesamt)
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
        isvalid(x) || throw(ArgumentError("String ist kein gültiges UTF-8: $(repr(x))"))
        units = transcode(UInt16, String(x))
        0x0000 in units && throw(ArgumentError("String enthält ein Nullzeichen: $(repr(x))"))
        length(units) <= pt.n || throw(ArgumentError(
            "Text passt nicht in WSTRING($(pt.n)): $(length(units)) UTF-16-Codeeinheiten, " *
            "höchstens $(pt.n) erlaubt: $(repr(x))"))
        for (i, u) in enumerate(units)
            _store!(buf, f + 2(i - 1), u)
        end
    else
        b = _string_bytes(x, enc)
        length(b) <= pt.n || throw(ArgumentError(
            "Text passt nicht in STRING($(pt.n)): $(length(b)) Byte ($enc), höchstens " *
            "$(pt.n) erlaubt: $(repr(x))"))
        copyto!(buf, f, b, 1, length(b))
    end
    return buf                  # Rest bleibt null (buf ist mit Nullen vorbelegt)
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
    # SPS-Reihenfolge (letzter Index am schnellsten) = Julia-Reihenfolge der umgekehrten
    # Dimensionen; danach die Dimensionen zurücktauschen.
    return permutedims(reshape(flat, reverse(pt.dims)), ntuple(i -> N + 1 - i, N))::Array{T,N}
end

function _encode!(buf::Vector{UInt8}, f::Int, pt::PLCArray{E,N}, x::AbstractArray,
                  enc::Symbol) where {E,N}
    size(x) == pt.dims || (N == 1 && ndims(x) == 1 && length(x) == pt.dims[1]) ||
        throw(ArgumentError("Array hat Größe $(size(x)), die SPS-Variable $(pt.dims)"))
    xs = N == 1 ? x : permutedims(x, ntuple(i -> N + 1 - i, N))
    es = plc_sizeof(pt.elem)
    for (i, v) in enumerate(xs)
        _encode!(buf, f + (i - 1) * es, pt.elem, v, enc)
    end
    return buf
end

# ---------------------------------------------------------------------------
# TwinCAT-Typnamen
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

"Länge von `STRING`/`WSTRING` ohne Längenangabe."
const DEFAULT_STRING_LENGTH = 80

const _RE_STRING = r"^(W?STRING)\s*(?:[\(\[]\s*([^\)\]]*?)\s*[\)\]])?$"i
const _RE_ARRAY = r"^ARRAY\s*\[([^\]]*)\]\s*OF\s+(.+)$"is
const _RE_BOUND = r"^\s*([+-]?\d+)\s*\.\.\s*([+-]?\d+)\s*$"

# Typbeschreibung ohne Größenprüfung; `nothing` für unbekannte Typen. Fehlerhafte
# Angaben bei bekannten Formen (z. B. Obergrenze < Untergrenze) sind ein ArgumentError.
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
                "ungültige Stringlänge in $(repr(typename))"))
            v
        end
        return PLCString(n, wide)
    end
    m = match(_RE_ARRAY, s)
    if m !== nothing
        bounds = split(m.captures[1], ',')
        lower = Int[]
        dims = Int[]
        for b in bounds
            bm = match(_RE_BOUND, b)
            bm === nothing && return nothing     # z. B. symbolische Grenzen: unbekannt
            lo = parse(Int, bm.captures[1])
            hi = parse(Int, bm.captures[2])
            hi >= lo || throw(ArgumentError(
                "Array-Obergrenze $hi kleiner als Untergrenze $lo in $(repr(typename))"))
            push!(lower, lo)
            push!(dims, hi - lo + 1)
        end
        elem = _parse_plctype(m.captures[2])
        elem === nothing && return nothing
        N = length(dims)
        return PLCArray(elem, NTuple{N,Int}(dims); lower = NTuple{N,Int}(lower))
    end
    return nothing
end

"""
    parse_plctype(typename::AbstractString, size::Integer) -> PLCType

Typbeschreibung zu einem TwinCAT-Typnamen, wie ihn die Symbolinformation liefert, z. B.
`"INT"`, `"STRING(80)"`, `"STRING"` (= `STRING(80)`), `"WSTRING(10)"`, `"TIME"`, `"TOD"`,
`"DATE_AND_TIME"`, `"ARRAY [0..9] OF INT"`, `"ARRAY [1..2,0..3] OF REAL"`,
`"ARRAY [0..4] OF STRING(20)"`. Groß-/Kleinschreibung und Leerzeichen sind egal.

Unbekannte Typen (Strukturen, Enums, Aliase, Zeiger, Arrays mit symbolischen Grenzen
oder unbekanntem Elementtyp) ergeben `PLCRaw(size)`. Für bekannte Typen muss die
berechnete Größe gleich `size` (der gemeldeten Symbolgröße) sein, sonst `ArgumentError`.
"""
function parse_plctype(typename::AbstractString, size::Integer)
    size >= 0 || throw(ArgumentError("Symbolgröße negativ: $size"))
    pt = _parse_plctype(typename)
    pt === nothing && return PLCRaw(size)
    plc_sizeof(pt) == size || throw(ArgumentError(
        "Typ $(repr(String(typename))) hat $(plc_sizeof(pt)) Byte, die SPS meldet $size Byte"))
    return pt
end
