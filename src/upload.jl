# Upload of the complete symbol and data type tables (ADSIGRP_SYM_UPLOADINFO2,
# ADSIGRP_SYM_UPLOAD, ADSIGRP_SYM_DT_UPLOAD).
#
# Layout as TwinCAT 3.1.4026 sends it: UPLOADINFO2 returns six UInt32: number of symbols,
# size of the symbol table in bytes, number of data types, size of the data type table,
# maximum and used number of dynamic symbols. The tables are the `AdsSymbolEntry` and
# `AdsDatatypeEntry` records one after the other, each beginning with its own entryLength
# (checked against an upload of 65 symbols and 95 data types).

"Size of the response of `ADSIGRP_SYM_UPLOADINFO2` in bytes."
const UPLOADINFO2_SIZE = 24

# (number of symbols, symbol table size, number of data types, data type table size)
function _upload_info(plc::ADSConnection, gen::Int, ctx::AbstractString)
    b = _read_raw(plc, ADSIGRP_SYM_UPLOADINFO2, 0, UPLOADINFO2_SIZE, ctx; conngen = gen)
    u(i) = Int(decode(UInt32, b[4i+1:4i+4]))
    return u(0), u(1), u(2), u(3)
end

# Splits a table into its entries by their entryLength. Throws a ProtocolError if an
# entry is shorter than its length field, runs past the end, or the count differs from
# the one in the upload information.
function _split_table(b::Vector{UInt8}, count::Int, what::AbstractString)
    entries = Vector{Vector{UInt8}}()
    i = 1
    while i <= length(b)
        i + 3 <= length(b) || throw(ProtocolError(
            "$what: $(length(b) - i + 1) bytes left at the end, too few for an entry"))
        n = Int(decode(UInt32, b[i:i+3]))
        n >= 4 && i + n - 1 <= length(b) || throw(ProtocolError(
            "$what: entry $(length(entries) + 1) has length $n, $(length(b) - i + 1) bytes left"))
        push!(entries, b[i:i+n-1])
        i += n
    end
    length(entries) == count || throw(ProtocolError(
        "$what: $(length(entries)) entries, the upload information reports $count"))
    return entries
end

"""
    symbols(plc) -> Vector{SymbolInfo}

The PLC's symbol table: one [`SymbolInfo`](@ref) for every variable with a symbol, in
the order the PLC sends them. The table lists the variables of programs, GVLs and
function block statics by their full names (e.g. `"MAIN.nCount"`, `"GVL.stAxis"`);
members of structs and function blocks are not listed separately, their layout is in the
data types ([`datatypes`](@ref)). Variables with `{attribute 'hide'}` have no symbol.

Two requests: the size of the table, then the table itself; the table must fit in one
response (16 MiB, see [`TCPTransport`](@ref)) and arrive within the connection's
`timeout`. The result is not cached; every call returns the current table, also after a
change of the PLC program. If the program changes between the two requests, the call
fails with the device's error or a `ProtocolError` (size or number of entries).
"""
function symbols(plc::ADSConnection)
    ctx = "symbols"
    gen = _ensure_connected(plc, ctx)
    nsym, symsize, _, _ = _upload_info(plc, gen, ctx)
    b = _read_raw(plc, ADSIGRP_SYM_UPLOAD, 0, symsize, ctx; conngen = gen)
    return SymbolInfo[parse_symbol_entry(e) for e in _split_table(b, nsym, "symbol table")]
end

"""
    datatypes(plc) -> Vector{DataTypeInfo}

The PLC's data type table: one [`DataTypeInfo`](@ref) for every data type the program
uses (structs, function blocks, enums, aliases, arrays, and library types), each with its
direct members, as [`datatypeinfo`](@ref) returns them by name. Requests, limits and
program changes as for [`symbols`](@ref). The result is not cached and does not fill the
cache that `read` and `write` use.
"""
function datatypes(plc::ADSConnection)
    ctx = "datatypes"
    gen = _ensure_connected(plc, ctx)
    _, _, ndt, dtsize = _upload_info(plc, gen, ctx)
    b = _read_raw(plc, ADSIGRP_SYM_DT_UPLOAD, 0, dtsize, ctx; conngen = gen)
    return DataTypeInfo[parse_datatype_entry(e) for e in _split_table(b, ndt, "data type table")]
end
