# Data type information for the mock server (included by MockServer.jl): a table of
# `DataTypeInfo` per server, served via ADSIGRP_SYM_DT_INFOBYNAMEEX with the package's own
# encoder, and helpers that lay out structs the way TwinCAT 3 does by default (every member
# aligned to its natural alignment, at most 8 bytes; the struct size rounded up to the
# largest alignment of its members).

using BeckhoffADS: DataTypeInfo, encode_datatype_entry, ADSIGRP_SYM_DT_INFOBYNAMEEX,
                   PLCPrim, PLCTime, PLCString, PLCArray, PLCType, plc_sizeof

"Flags of a data type entry for a type (ADSDATATYPEFLAG_DATATYPE)."
const DTFLAG_DATATYPE = UInt32(0x0001)
"Flags of a member entry (ADSDATATYPEFLAG_DATAITEM)."
const DTFLAG_DATAITEM = UInt32(0x0002)
"Enum values follow the entry (ADSDATATYPEFLAG_ENUMINFOS)."
const DTFLAG_ENUMINFOS = UInt32(0x2000)
"Default packing of the struct helpers (largest alignment in bytes)."
const DEFAULT_PACK = 8

# Server -> (normalized type name -> (entry, extra bytes after the entry)). The table is
# keyed weakly so that it disappears with the server; accessed under `s.lock`.
const _DATATYPES = WeakKeyDict{Server,Dict{String,Tuple{DataTypeInfo,Vector{UInt8}}}}()

_dtable(s::Server) = get!(Dict{String,Tuple{DataTypeInfo,Vector{UInt8}}}, _DATATYPES, s)

"""
    add_datatype!(server, info::DataTypeInfo; extra = UInt8[]) -> info

Adds or replaces the data type information for `info.name` (case-insensitive). `extra`
is appended to the encoded entry (e.g. enum values).
"""
function add_datatype!(s::Server, info::DataTypeInfo; extra::AbstractVector{UInt8} = UInt8[])
    @lock s.lock _dtable(s)[lowercase(info.name)] = (info, Vector{UInt8}(extra))
    return info
end

"""
    remove_datatype!(server, name)
"""
function remove_datatype!(s::Server, name::AbstractString)
    @lock s.lock delete!(_dtable(s), lowercase(name))
    return nothing
end

"Data type information stored for `name`, or `nothing`."
get_datatype(s::Server, name::AbstractString) =
    @lock s.lock (e = get(_dtable(s), lowercase(name), nothing); e === nothing ? nothing : e[1])

# ADSIGRP_SYM_DT_INFOBYNAMEEX (called under s.lock from handle_readwrite).
function handle_datatype_query(s::Server, readlen::UInt32, data::Vector{UInt8})
    e = get(_dtable(s), _name_from(data), nothing)
    e === nothing && return UInt32(ADSERR_DEVICE_SYMBOLNOTFOUND), UInt8[]
    entry = encode_datatype_entry(e[1]; extra = e[2])
    readlen >= length(entry) || return UInt32(ADSERR_DEVICE_INVALIDSIZE), UInt8[]
    return UInt32(0), entry
end

# All data type entries one after the other, sorted by name (ADSIGRP_SYM_DT_UPLOAD; called
# under s.lock).
function _datatype_table(s::Server)
    io = IOBuffer()
    t = _dtable(s)
    for name in sort!(collect(keys(t)))
        write(io, encode_datatype_entry(t[name][1]; extra = t[name][2]))
    end
    return take!(io)
end

# (size, alignment) of a type: codec types, arrays, and types in the table.
function _layout(s::Server, typename::AbstractString, pack::Integer)
    pt = BeckhoffADS._parse_plctype(typename)
    pt === nothing || return plc_sizeof(pt), min(_align(pt), pack)
    a = BeckhoffADS._parse_array_name(typename)
    if a !== nothing
        sz, al = _layout(s, a[3], pack)
        return sz * prod(a[1]), al
    end
    info = get_datatype(s, typename)
    info === nothing && throw(ArgumentError("mock server: unknown type $typename"))
    if !isempty(info.arraydims) || (isempty(info.subitems) && !isempty(info.typename))
        return Int(info.size), last(_layout(s, info.typename, pack))
    end
    al = maximum((last(_layout(s, m.typename, pack)) for m in info.subitems); init = 1)
    return Int(info.size), al
end

_align(::PLCPrim{T}) where {T} = sizeof(T)
_align(pt::PLCTime) = plc_sizeof(pt)
_align(pt::PLCString) = pt.wide ? 2 : 1
_align(pt::PLCArray) = _align(pt.elem)

"""
    add_struct_type!(server, name, members; pack = 8, comment = "") -> DataTypeInfo

Adds a STRUCT type. `members` is a list of `member name => type name` in declaration
order; the types must be known to the codec or already be in the table. Offsets follow
natural alignment up to `pack` bytes (padding included), the size is rounded up to the
largest member alignment.
"""
function add_struct_type!(s::Server, name::AbstractString, members; pack::Integer = DEFAULT_PACK,
                          comment::AbstractString = "")
    subs = DataTypeInfo[]
    off = 0
    maxal = 1
    for (mname, mtype) in members
        sz, al = _layout(s, mtype, pack)
        off = cld(off, al) * al
        push!(subs, DataTypeInfo(mname, mtype, sz; offset = off, flags = DTFLAG_DATAITEM))
        off += sz
        maxal = max(maxal, al)
    end
    size = cld(off, maxal) * maxal
    return add_datatype!(s, DataTypeInfo(name, "", size; comment, flags = DTFLAG_DATATYPE,
                                         subitems = subs))
end

"""
    add_enum_type!(server, name, base, values) -> DataTypeInfo

Adds an ENUM type with base type `base` (e.g. `"INT"`); `values` is a list of
`name => integer` written as enum information after the entry.
"""
function add_enum_type!(s::Server, name::AbstractString, base::AbstractString, values)
    pt = BeckhoffADS._parse_plctype(base)
    pt isa PLCPrim || throw(ArgumentError("enum base type must be an integer type: $base"))
    io = IOBuffer()
    write(io, htol(UInt16(length(values))))
    for (n, v) in values
        write(io, UInt8(ncodeunits(n)), codeunits(n), 0x00)
        write(io, BeckhoffADS.encode(pt, v))
    end
    info = DataTypeInfo(name, base, plc_sizeof(pt); flags = DTFLAG_DATATYPE | DTFLAG_ENUMINFOS)
    return add_datatype!(s, info; extra = take!(io))
end

"""
    add_alias_type!(server, name, base) -> DataTypeInfo

Adds an alias (`TYPE name : base; END_TYPE`).
"""
function add_alias_type!(s::Server, name::AbstractString, base::AbstractString)
    sz, _ = _layout(s, base, DEFAULT_PACK)
    return add_datatype!(s, DataTypeInfo(name, base, sz; flags = DTFLAG_DATATYPE))
end

"""
    add_array_type!(server, name, elemtype, dims) -> DataTypeInfo

Adds data type information for an array type name (e.g. one with symbolic bounds);
`dims` is a list of `(lower bound, number of elements)`.
"""
function add_array_type!(s::Server, name::AbstractString, elemtype::AbstractString, dims)
    sz, _ = _layout(s, elemtype, DEFAULT_PACK)
    n = prod(last, dims)
    return add_datatype!(s, DataTypeInfo(name, elemtype, sz * n; flags = DTFLAG_DATATYPE,
                                         arraydims = dims))
end

"""
    mock_plctype(server, typename) -> PLCType

Type description of a type in the table, built with the package's resolver.
"""
function mock_plctype(s::Server, typename::AbstractString)
    info = get_datatype(s, typename)
    info === nothing && throw(ArgumentError("mock server: unknown type $typename"))
    return BeckhoffADS._build_type(n -> get_datatype(s, n), typename, info.size, typename)
end

"""
    add_struct_symbol!(server, name, typename, value; encoding = :windows1252)

Adds a variable of a type in the table; its bytes are `value` encoded with
[`mock_plctype`](@ref) (or raw bytes if `value` is a byte vector).
"""
function add_struct_symbol!(s::Server, name::AbstractString, typename::AbstractString, value;
                            encoding::Symbol = :windows1252)
    bytes = value isa AbstractVector{UInt8} ? Vector{UInt8}(value) :
            BeckhoffADS.encode(mock_plctype(s, typename), value; encoding)
    return add_symbol!(s, name, typename, length(bytes); value = bytes)
end
