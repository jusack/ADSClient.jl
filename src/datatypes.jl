# Type descriptions from the PLC's data type information: structs, function blocks,
# aliases, enums and arrays of these, resolved to `PLCType`.
#
# Data type information is fetched one type at a time by name (ADSIGRP_SYM_DT_INFOBYNAMEEX)
# rather than as the whole table (ADSIGRP_SYM_DT_UPLOAD): the table of a real project
# contains every library type and can be several MB, and it would have to be transferred
# again after every program change and reconnect, while only the types of the variables
# actually accessed are needed. A name query returns a type with its direct members; the
# types of the members are queried by their names in turn.
#
# Cache: `plc.dtcache` (normalized type name -> `DataTypeInfo`) under `plc.lock`, filled
# outside the lock like the symbol cache. It is emptied whenever `symgen` is incremented
# (program change 0x711, reconnect, close); an entry fetched before such an increment is
# not stored.

"Read length for `ADSIGRP_SYM_DT_INFOBYNAMEEX` (function blocks with many members and methods have large entries)."
const DATATYPEINFO_READLEN = 1024 * 1024

# Device errors meaning "the PLC has no data type information for this name": not found
# (0x710, 0x70C), and service or index group not supported (0x701, 0x702; controllers
# without 0xF011).
# Unverified on hardware: the codes TwinCAT returns for an unknown type name.
const _NO_DTINFO_CODES = (0x0710, 0x070C, 0x0701, 0x0702)

const _RE_POINTER = r"^(POINTER|REFERENCE)\s+TO\s"i

# Unverified on hardware: which of these name forms and flags TwinCAT reports for pointer,
# reference and interface members.
_ispointer(typename::AbstractString) = occursin(_RE_POINTER, strip(typename))
_ispointer(dt::DataTypeInfo) =
    _ispointer(dt.name) ||
    dt.flags & (_DTFLAG_REFERENCETO | _DTFLAG_TCCOMIFACEPTR | _DTFLAG_PLCPOINTERTYPE) != 0

"""
    _build_type(lookup, typename, size, path; toplevel = false) -> PLCType

Type description for the PLC type `typename` of `size` bytes. Types the codec knows are
taken from it; all others from `lookup(name) -> Union{DataTypeInfo,Nothing}` (`nothing`:
the PLC has no information for the name). `path` names the variable or member in error
messages.

Unsupported or inconsistent types are an `ArgumentError` naming `path` and the type:
pointers and references, BIT members, types without information, types whose
information has neither members, array dimensions nor a base type, and sizes that do not
match. With `toplevel = true`, a pointer or a type without information yields
`PLCRaw(size)` instead (raw access to a variable whose type is not described).
"""
function _build_type(lookup, typename::AbstractString, size::Integer, path::AbstractString;
                     toplevel::Bool = false)
    return _build_type(lookup, typename, Int(size), String(path), toplevel, 0)
end

function _build_type(lookup, typename::AbstractString, size::Int, path::String,
                     toplevel::Bool, depth::Int)
    depth <= _DT_MAX_DEPTH || throw(ArgumentError(
        "$path: type $(repr(String(typename))) nests more than $_DT_MAX_DEPTH levels " *
        "of type references"))
    pt = _parse_plctype(typename)
    if pt !== nothing
        plc_sizeof(pt) == size || throw(ArgumentError(
            "$path: type $(repr(String(typename))) has $(plc_sizeof(pt)) bytes, " *
            "the PLC reports $size bytes"))
        return pt
    end
    # Arrays with numeric bounds of an element type the codec does not know: the element
    # type is resolved, the array itself needs no query.
    a = _parse_array_name(typename)
    if a !== nothing
        dims, lower, elemname = a
        n = prod(dims)
        size % n == 0 || throw(ArgumentError(
            "$path: $(repr(String(typename))) has $size bytes, not a multiple of $n elements"))
        elem = _build_type(lookup, elemname, size ÷ n, path * "[]", false, depth + 1)
        return PLCArray(elem, dims; lower)
    end
    if _ispointer(typename)
        toplevel && return PLCRaw(size)
        throw(ArgumentError("$path: type $(repr(String(typename))): pointers and " *
                            "references are not supported"))
    end
    dt = lookup(typename)
    if dt === nothing
        toplevel && return PLCRaw(size)
        throw(ArgumentError("$path: the PLC has no data type information for " *
                            "$(repr(String(typename)))"))
    end
    dt = dt::DataTypeInfo
    Int(dt.size) == size || throw(ArgumentError(
        "$path: type $(repr(dt.name)) has $(Int(dt.size)) bytes according to its data type " *
        "information, the PLC reports $size bytes"))
    if _ispointer(dt)
        toplevel && return PLCRaw(size)
        throw(ArgumentError("$path: type $(repr(dt.name)): pointers and references are " *
                            "not supported"))
    end
    if !isempty(dt.arraydims)
        dims = ntuple(k -> Int(dt.arraydims[k][2]), length(dt.arraydims))
        lower = ntuple(k -> Int(dt.arraydims[k][1]), length(dt.arraydims))
        all(>=(1), dims) || throw(ArgumentError(
            "$path: array type $(repr(dt.name)) has a dimension without elements: $dims"))
        n = prod(dims)
        size % n == 0 || throw(ArgumentError(
            "$path: array type $(repr(dt.name)) has $size bytes, not a multiple of $n elements"))
        elem = _build_type(lookup, dt.typename, size ÷ n, path * "[]", false, depth + 1)
        return PLCArray(elem, dims; lower)
    elseif !isempty(dt.subitems)
        return _build_struct(lookup, dt, path, depth)
    elseif !isempty(dt.typename)
        # Alias or enum (the enum's base type; values are read as integers).
        # Unverified on hardware: that TwinCAT reports the enum's base type here.
        return _build_type(lookup, dt.typename, size, path, false, depth + 1)
    elseif size == 0
        return PLCStruct((), 0; name = dt.name)       # empty struct
    else
        throw(ArgumentError(
            "$path: type $(repr(dt.name)) ($size bytes) is not supported: its data type " *
            "information has neither members, array dimensions nor a base type"))
    end
end

# Members of a struct or function block. Static members and properties are not part of the
# instance's memory and are left out.
# Unverified on hardware: whether TwinCAT reports such members (and BIT members) in the
# sub-items with the flags used here.
function _build_struct(lookup, dt::DataTypeInfo, path::String, depth::Int)
    fields = Tuple{Symbol,Int,PLCType}[]
    for sub in dt.subitems
        sub.flags & (_DTFLAG_STATIC | _DTFLAG_PROPITEM) != 0 && continue
        mpath = string(path, '.', sub.name)
        isempty(sub.name) && throw(ArgumentError(
            "$path: type $(repr(dt.name)) has a member without a name"))
        (uppercase(strip(sub.typename)) == "BIT" || sub.flags & _DTFLAG_BITVALUES != 0) &&
            throw(ArgumentError("$mpath: type $(repr(sub.typename)): BIT members are not supported"))
        t = _build_type(lookup, sub.typename, Int(sub.size), mpath, false, depth + 1)
        Int(sub.offset) + Int(sub.size) <= Int(dt.size) || throw(ArgumentError(
            "$mpath: member ($(Int(sub.size)) bytes at offset $(Int(sub.offset))) lies " *
            "outside type $(repr(dt.name)) ($(Int(dt.size)) bytes)"))
        push!(fields, (Symbol(sub.name), Int(sub.offset), t))
    end
    return PLCStruct(fields, Int(dt.size); name = dt.name)
end

# ---------------------------------------------------------------------------
# Network and cache
# ---------------------------------------------------------------------------

# Data type information for `name` from the cache or the PLC. Requests are bound to
# connection `conngen`. Device errors, connection errors and broken entries
# (ProtocolError) are thrown. The name is sent without a null byte, as for symbol names.
# Unverified on hardware: that TwinCAT accepts the name without a null byte and answers
# with the read length DATATYPEINFO_READLEN.
function _fetch_datatype(plc::ADSConnection, name::AbstractString, conngen::Int)
    key = _symkey(name)
    cached, gen = lock(plc.lock) do
        get(plc.dtcache, key, nothing), plc.symgen
    end
    cached === nothing || return cached
    dt = parse_datatype_entry(_readwrite_raw(plc, ADSIGRP_SYM_DT_INFOBYNAMEEX, 0,
                                             DATATYPEINFO_READLEN, _name_bytes(plc, name),
                                             "datatypeinfo $name"; conngen))
    lock(plc.lock) do
        plc.symgen == gen && (plc.dtcache[key] = dt)
    end
    return dt
end

# As `_fetch_datatype`, but `nothing` if the PLC has no information for `name`
# (see _NO_DTINFO_CODES).
function _datatype(plc::ADSConnection, name::AbstractString, conngen::Int)
    try
        return _fetch_datatype(plc, name, conngen)
    catch e
        (e isa ADSError && e.code in _NO_DTINFO_CODES) && return nothing
        rethrow()
    end
end

# Type description of a variable: from the codec, otherwise from the data type information.
# Inconsistent or unsupported types and broken data type information are returned as an
# ArgumentError (reported on untyped access, as for `parse_plctype`); connection and other
# device errors are thrown.
function _symbol_ptype(plc::ADSConnection, info::SymbolInfo, conngen::Int)
    pt = try
        parse_plctype(info.typename, info.size)
    catch e
        e isa ArgumentError || rethrow()
        return e
    end
    pt isa PLCRaw || return pt
    try
        return _build_type(n -> _datatype(plc, n, conngen), info.typename, info.size, info.name;
                           toplevel = true)
    catch e
        e isa ArgumentError && return e
        e isa ProtocolError && return ArgumentError(string(
            info.name, ": data type information not decodable: ", e.msg))
        rethrow()
    end
end

"""
    datatypeinfo(plc, typename) -> DataTypeInfo

Data type information of the PLC type `typename` (e.g. `"ST_Motor"`; case-insensitive) via
`ADSIGRP_SYM_DT_INFOBYNAMEEX`, with its direct members. The result is cached in the
connection until the PLC program changes (0x711), the connection is re-established or
closed. Unknown type: the device's `ADSError` (e.g. 0x710).

`read` and `write` by symbol name use this information for types the codec does not know.
"""
function datatypeinfo(plc::ADSConnection, typename::AbstractString)
    _ensure_connected(plc, "datatypeinfo")
    return _fetch_datatype(plc, typename, @lock(plc.lock, plc.conngen))
end
