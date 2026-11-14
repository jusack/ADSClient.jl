# Symbol information: `SymbolInfo` and the `AdsSymbolEntry` from ADSIGRP_SYM_INFOBYNAMEEX.
#
# Pure functions without network access; client and mock server use the same code.
# Header layout (30 bytes, packed) based on AdsDef.h from Beckhoff/ADS,
# © 2015 Beckhoff Automation GmbH & Co. KG, MIT:
#   entryLength u32, iGroup u32, iOffs u32, size u32, dataType u32, flags u32,
#   nameLength u16, typeLength u16, commentLength u16,
# followed by name, type name and comment, each null-terminated (the lengths do not count
# the null). `entryLength` covers the whole entry; real controllers append further data
# after the comment, which is skipped here.

"Size of the fixed header of an `AdsSymbolEntry` in bytes."
const SYMBOL_ENTRY_HEADER_SIZE = 30

"""
    SymbolInfo

Symbol information of a PLC variable (from `ADSIGRP_SYM_INFOBYNAMEEX`):

- `name`, `typename`, `comment`: strings as reported by the PLC
- `size`: size in bytes
- `group`, `offset`: IndexGroup/IndexOffset of the memory location
- `datatype`: ADS data type id (raw value)
- `flags`: symbol flags (raw value, e.g. bit 5 = read-only according to AdsDef.h)

See [`symbolinfo`](@ref).
"""
struct SymbolInfo
    name::String
    typename::String
    size::UInt32
    group::UInt32
    offset::UInt32
    datatype::UInt32
    flags::UInt32
    comment::String
end

function Base.show(io::IO, si::SymbolInfo)
    print(io, "SymbolInfo(", repr(si.name), ", ", repr(si.typename), ", ", Int(si.size),
          " bytes @ 0x", string(si.group; base = 16, pad = 4), ":0x",
          string(si.offset; base = 16), ')')
end

# Text from the symbol information: valid UTF-8 is taken as is, otherwise read as
# Windows-1252 (pure ASCII is identical in both).
# Unverified on hardware: which encoding TwinCAT uses for names/comments here.
function _symtext(b::Vector{UInt8})
    s = String(copy(b))
    return isvalid(s) ? s : _cp1252_decode(b)
end

"""
    parse_symbol_entry(bytes) -> SymbolInfo

Reads an `AdsSymbolEntry` (response to `ADSIGRP_SYM_INFOBYNAMEEX`). All lengths are
checked against the available bytes before reading; `entryLength` must cover the header,
texts and null bytes and must not extend beyond the data. Bytes after `entryLength`
and extra data within `entryLength` after the comment are ignored.
Violations: `ProtocolError`.
"""
function parse_symbol_entry(bytes::AbstractVector{UInt8})
    r = _Reader(bytes, "AdsSymbolEntry")
    entrylen = _read(r, UInt32, "entryLength")
    group = _read(r, UInt32, "iGroup")
    offset = _read(r, UInt32, "iOffs")
    size = _read(r, UInt32, "size")
    datatype = _read(r, UInt32, "dataType")
    flags = _read(r, UInt32, "flags")
    namelen = _read(r, UInt16, "nameLength")
    typelen = _read(r, UInt16, "typeLength")
    commentlen = _read(r, UInt16, "commentLength")
    needed = SYMBOL_ENTRY_HEADER_SIZE + Int(namelen) + Int(typelen) + Int(commentlen) + 3
    entrylen >= needed || throw(ProtocolError(
        "AdsSymbolEntry: entryLength $entrylen smaller than header and texts ($needed bytes)"))
    entrylen <= length(bytes) || throw(ProtocolError(
        "AdsSymbolEntry: entryLength $entrylen larger than the data ($(length(bytes)) bytes)"))
    function text(n, field)
        b = _readbytes(r, n, field)
        _read(r, UInt8, "null byte after $field") == 0x00 ||
            throw(ProtocolError("AdsSymbolEntry: $field not null-terminated"))
        return _symtext(b)
    end
    name = text(namelen, "name")
    typename = text(typelen, "type name")
    comment = text(commentlen, "comment")
    return SymbolInfo(name, typename, size, group, offset, datatype, flags, comment)
end

"""
    encode_symbol_entry(info::SymbolInfo; extra = UInt8[]) -> Vector{UInt8}

Counterpart to [`parse_symbol_entry`](@ref) (for the mock server): header, name, type name
and comment as UTF-8, null-terminated, followed by `extra`; `entryLength` covers everything.
"""
function encode_symbol_entry(info::SymbolInfo; extra::AbstractVector{UInt8} = UInt8[])
    name = codeunits(info.name)
    tn = codeunits(info.typename)
    cm = codeunits(info.comment)
    total = SYMBOL_ENTRY_HEADER_SIZE + length(name) + length(tn) + length(cm) + 3 + length(extra)
    io = IOBuffer(sizehint = total)
    _put!(io, _u32(total, "entryLength"))
    _put!(io, info.group)
    _put!(io, info.offset)
    _put!(io, info.size)
    _put!(io, info.datatype)
    _put!(io, info.flags)
    _put!(io, _u16(length(name), "nameLength"))
    _put!(io, _u16(length(tn), "typeLength"))
    _put!(io, _u16(length(cm), "commentLength"))
    for b in (name, tn, cm)
        write(io, b)
        write(io, 0x00)
    end
    write(io, extra)
    return take!(io)
end

# Entry in the symbol cache of a connection. `ptype` is the type description from the
# symbol information or the error that `parse_plctype` threw for it (reported only on
# untyped access). `hashandle == false`: info only, no handle.
# `conngen`: number of the connection on which the handle was obtained; accesses via the
# handle are bound to exactly this connection.
struct _SymEntry
    info::SymbolInfo
    ptype::Union{PLCType,ArgumentError}
    handle::UInt32
    hashandle::Bool
    conngen::Int
end

function _SymEntry(info::SymbolInfo, handle::Union{Nothing,UInt32}, conngen::Int)
    pt = try
        parse_plctype(info.typename, info.size)
    catch e
        e isa ArgumentError || rethrow()
        e
    end
    return _SymEntry(info, pt, handle === nothing ? UInt32(0) : handle, handle !== nothing, conngen)
end
