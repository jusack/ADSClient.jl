# Data type information: `DataTypeInfo` and the `AdsDatatypeEntry` from
# ADSIGRP_SYM_DT_INFOBYNAMEEX.
#
# Pure functions without network access; client and mock server use the same code.
# The entry layout follows the data type parser of jisotalo/ads-client (MIT, commit
# 31b8404), the flag values its ADS_DATA_TYPE_FLAGS table; no code was copied. All fields
# little-endian:
#   entryLength u32 (the whole entry, including this field), version u32, hashValue u32,
#   typeHashValue u32, size u32, offs u32, dataType u32, flags u32,
#   nameLength u16, typeLength u16, commentLength u16, arrayDim u16, subItems u16
# (42 bytes), then name, type name and comment, each null-terminated (the lengths do not
# count the null), then `arrayDim` pairs (lower bound i32, number of elements u32), then
# `subItems` entries of the same layout, each with its own entryLength. Further data up
# to entryLength (type GUID, copy mask, method, attribute and enum information, selected
# by flags) is skipped here: member layout, arrays, aliases and enums need none of it.
# Tested against TwinCAT 3.1.4026 with a struct of elementary, STRING and ARRAY members;
# entries of aliases, enums and nested types are unverified on hardware (the mock server
# uses the same encoder).

"Size of the fixed header of an `AdsDatatypeEntry` in bytes."
const DATATYPE_ENTRY_HEADER_SIZE = 42

# Flags (ADSDATATYPEFLAG_*) evaluated by the client.
const _DTFLAG_REFERENCETO = UInt32(0x0000_0004)
const _DTFLAG_BITVALUES = UInt32(0x0000_0020)
const _DTFLAG_PROPITEM = UInt32(0x0000_0040)
const _DTFLAG_TCCOMIFACEPTR = UInt32(0x0000_0400)
const _DTFLAG_STATIC = UInt32(0x0002_0000)
const _DTFLAG_PLCPOINTERTYPE = UInt32(0x0080_0000)

# Limit for nested sub-item entries and for chains of type references (alias of an alias
# of …); real type information stays far below it, broken information could otherwise
# recurse without bound.
const _DT_MAX_DEPTH = 32

"""
    DataTypeInfo

Data type information from the PLC (an `AdsDatatypeEntry` from
`ADSIGRP_SYM_DT_INFOBYNAMEEX`):

- `name`: type name (for a member: the member name)
- `typename`: base type (alias, enum), element type (array) or member type; empty for
  structs and base types
- `comment`
- `size`: size in bytes
- `offset`: byte offset of a member within its struct (0 for types)
- `datatype`: ADS data type id (raw value)
- `flags`: data type flags (raw value)
- `version`, `hash`, `typehash`: raw values
- `arraydims`: one `(lower bound, number of elements)` pair per array dimension
- `subitems`: members of a struct or function block, as `DataTypeInfo`

    DataTypeInfo(name, typename, size; comment = "", offset = 0, datatype = 0, flags = 0,
                 version = 1, hash = 0, typehash = 0, arraydims = [], subitems = [])

See [`datatypeinfo`](@ref).
"""
struct DataTypeInfo
    name::String
    typename::String
    comment::String
    size::UInt32
    offset::UInt32
    datatype::UInt32
    flags::UInt32
    version::UInt32
    hash::UInt32
    typehash::UInt32
    arraydims::Vector{Tuple{Int32,UInt32}}
    subitems::Vector{DataTypeInfo}
end

function DataTypeInfo(name::AbstractString, typename::AbstractString, size::Integer;
                      comment::AbstractString = "", offset::Integer = 0, datatype::Integer = 0,
                      flags::Integer = 0, version::Integer = 1, hash::Integer = 0,
                      typehash::Integer = 0, arraydims = Tuple{Int32,UInt32}[],
                      subitems = DataTypeInfo[])
    return DataTypeInfo(String(name), String(typename), String(comment), size, offset,
                        datatype, flags, version, hash, typehash,
                        Tuple{Int32,UInt32}[(Int32(lo), UInt32(n)) for (lo, n) in arraydims],
                        collect(DataTypeInfo, subitems))
end

const _DT_FIELDS = fieldnames(DataTypeInfo)

Base.:(==)(a::DataTypeInfo, b::DataTypeInfo) =
    all(f -> getfield(a, f) == getfield(b, f), _DT_FIELDS)
Base.hash(dt::DataTypeInfo, h::UInt) =
    foldl((h, f) -> hash(getfield(dt, f), h), _DT_FIELDS; init = hash(:DataTypeInfo, h))

function Base.show(io::IO, dt::DataTypeInfo)
    print(io, "DataTypeInfo(", repr(dt.name))
    isempty(dt.typename) || print(io, " : ", repr(dt.typename))
    print(io, ", ", Int(dt.size), " bytes")
    isempty(dt.arraydims) || print(io, ", ", length(dt.arraydims), "-dim array")
    isempty(dt.subitems) || print(io, ", ", length(dt.subitems), " members")
    print(io, ')')
end

"""
    parse_datatype_entry(bytes) -> DataTypeInfo

Reads an `AdsDatatypeEntry` (response to `ADSIGRP_SYM_DT_INFOBYNAMEEX`) including its
sub-item entries. All lengths are checked against the available bytes before reading;
`entryLength` must cover the header, texts, array information and sub-items and must not
extend beyond the data; every sub-item must lie within its parent's `entryLength`. Bytes
after `entryLength` and extension data within it are ignored. Violations: `ProtocolError`.
"""
parse_datatype_entry(bytes::AbstractVector{UInt8}) = first(_parse_datatype_entry(bytes, 0))

# Returns (info, entryLength).
function _parse_datatype_entry(bytes::AbstractVector{UInt8}, depth::Int)
    depth <= _DT_MAX_DEPTH || throw(ProtocolError(
        "AdsDatatypeEntry: sub-items nested deeper than $_DT_MAX_DEPTH levels"))
    entrylen = _read(_Reader(bytes, "AdsDatatypeEntry"), UInt32, "entryLength")
    entrylen >= DATATYPE_ENTRY_HEADER_SIZE || throw(ProtocolError(
        "AdsDatatypeEntry: entryLength $entrylen smaller than the header " *
        "($DATATYPE_ENTRY_HEADER_SIZE bytes)"))
    entrylen <= length(bytes) || throw(ProtocolError(
        "AdsDatatypeEntry: entryLength $entrylen larger than the data ($(length(bytes)) bytes)"))
    f = firstindex(bytes)
    # Everything below reads within entryLength only.
    r = _Reader(view(bytes, f+4:f+Int(entrylen)-1), "AdsDatatypeEntry")
    version = _read(r, UInt32, "version")
    hash = _read(r, UInt32, "hashValue")
    typehash = _read(r, UInt32, "typeHashValue")
    size = _read(r, UInt32, "size")
    offset = _read(r, UInt32, "offs")
    datatype = _read(r, UInt32, "dataType")
    flags = _read(r, UInt32, "flags")
    namelen = _read(r, UInt16, "nameLength")
    typelen = _read(r, UInt16, "typeLength")
    commentlen = _read(r, UInt16, "commentLength")
    ndims = _read(r, UInt16, "arrayDim")
    nsub = _read(r, UInt16, "subItems")
    function text(n, field)
        b = _readbytes(r, n, field)
        _read(r, UInt8, "null byte after $field") == 0x00 ||
            throw(ProtocolError("AdsDatatypeEntry: $field not null-terminated"))
        return _symtext(b)
    end
    name = text(namelen, "name")
    typename = text(typelen, "type name")
    comment = text(commentlen, "comment")
    dims = Tuple{Int32,UInt32}[]
    for k in 1:ndims
        lo = reinterpret(Int32, _read(r, UInt32, "lower bound of dimension $k"))
        push!(dims, (lo, _read(r, UInt32, "elements of dimension $k")))
    end
    subs = DataTypeInfo[]
    for k in 1:nsub
        sub, sublen = try
            _parse_datatype_entry(view(r.data, r.pos:lastindex(r.data)), depth + 1)
        catch e
            e isa ProtocolError || rethrow()
            throw(ProtocolError(string("member $k of ", repr(name), ": ", e.msg)))
        end
        _skip(r, sublen, "member $k")
        push!(subs, sub)
    end
    info = DataTypeInfo(name, typename, comment, size, offset, datatype, flags, version,
                        hash, typehash, dims, subs)
    return info, Int(entrylen)
end

"""
    encode_datatype_entry(info::DataTypeInfo; extra = UInt8[]) -> Vector{UInt8}

Counterpart to [`parse_datatype_entry`](@ref) (for the mock server): header, texts as
UTF-8, null-terminated, array information, sub-items (encoded the same way, without extra
data), followed by `extra`; `entryLength` covers everything.
"""
function encode_datatype_entry(info::DataTypeInfo; extra::AbstractVector{UInt8} = UInt8[])
    name = codeunits(info.name)
    tn = codeunits(info.typename)
    cm = codeunits(info.comment)
    io = IOBuffer()
    for v in (info.version, info.hash, info.typehash, info.size, info.offset, info.datatype,
              info.flags)
        _put!(io, v)
    end
    _put!(io, _u16(length(name), "nameLength"))
    _put!(io, _u16(length(tn), "typeLength"))
    _put!(io, _u16(length(cm), "commentLength"))
    _put!(io, _u16(length(info.arraydims), "arrayDim"))
    _put!(io, _u16(length(info.subitems), "subItems"))
    for b in (name, tn, cm)
        write(io, b)
        write(io, 0x00)
    end
    for (lo, n) in info.arraydims
        _put!(io, reinterpret(UInt32, lo))
        _put!(io, n)
    end
    for s in info.subitems
        write(io, encode_datatype_entry(s))
    end
    write(io, extra)
    body = take!(io)
    out = IOBuffer(sizehint = 4 + length(body))
    _put!(out, _u32(4 + length(body), "entryLength"))
    write(out, body)
    return take!(out)
end
