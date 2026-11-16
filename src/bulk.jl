# Sum commands: several accesses in one ReadWrite, raw and by symbol name.
#
# Layouts (IndexOffset = number N of sub-commands) based on the comments on
# ADSIGRP_SUMUP_* in AdsDef.h from Beckhoff/ADS, © 2015 Beckhoff Automation GmbH & Co. KG,
# MIT:
#   0xF080 READ:      W = N×(group, offset, length)
#                     R = N×result, followed by the data of all entries in the requested length
#   0xF081 WRITE:     W = N×(group, offset, length), followed by all data
#                     R = N×result
#   0xF082 READWRITE: W = N×(group, offset, read length, write length), followed by all write data
#                     R = N×(result, length), followed by the data in the returned length
# All fields UInt32, little-endian. The upper limit of 500 sub-commands and the limit of
# the response by the router memory (default 2048 kB) are taken from Beckhoff Infosys.
# Unverified on hardware: whether TwinCAT with 0xF080 also returns data in the full
# requested length for failed entries (required here) and whether with 0xF082 it reports
# length 0 for failed entries (here only: length ≤ read length).

"Maximum number of sub-commands per sum command (value from Beckhoff Infosys)."
const SUM_MAX_ENTRIES = 500
"Upper limit for the request and response size of a sum command in bytes (well below the router's 2048 kB)."
const SUM_MAX_BYTES = 512 * 1024

"""
    SumResult

Result of a sub-command: `(result::UInt32, data::Vector{UInt8})`. `result == 0`
means success; otherwise `data` is empty or meaningless.
"""
const SumResult = NamedTuple{(:result, :data),Tuple{UInt32,Vector{UInt8}}}

# Splits entries into groups: at most `max_entries` per group, request and response size
# at most `max_bytes`. An entry that is too large on its own forms its own group (the
# device then decides).
function _chunks(reqsz::Vector{Int}, respsz::Vector{Int}, max_entries::Integer, max_bytes::Integer)
    max_entries >= 1 || throw(ArgumentError("max_entries must be ≥ 1: $max_entries"))
    max_bytes >= 1 || throw(ArgumentError("max_bytes must be ≥ 1: $max_bytes"))
    out = UnitRange{Int}[]
    n = length(reqsz)
    i = 1
    while i <= n
        j = i
        rq = reqsz[i]
        rp = respsz[i]
        while j < n && j - i + 1 < max_entries && rq + reqsz[j+1] <= max_bytes &&
              rp + respsz[j+1] <= max_bytes
            j += 1
            rq += reqsz[j]
            rp += respsz[j]
        end
        push!(out, i:j)
        i = j + 1
    end
    return out
end

_sumctx(ctx, rg, n) = length(rg) == n ? ctx : string(ctx, " [", first(rg), ":", last(rg), "/", n, "]")

function _sum_read(plc::ADSConnection, reqs::Vector{NTuple{3,UInt32}}, ctx::AbstractString;
                   max_entries::Integer = SUM_MAX_ENTRIES, max_bytes::Integer = SUM_MAX_BYTES,
                   kw...)
    n = length(reqs)
    out = Vector{SumResult}(undef, n)
    n == 0 && return out
    respsz = Int[4 + Int(r[3]) for r in reqs]
    for rg in _chunks(fill(12, n), respsz, max_entries, max_bytes)
        m = length(rg)
        c = _sumctx(ctx, rg, n)
        io = IOBuffer(sizehint = 12m)
        readlen = 4m
        for k in rg
            g, o, len = reqs[k]
            _put!(io, g); _put!(io, o); _put!(io, len)
            readlen += Int(len)
        end
        resp = _readwrite_raw(plc, ADSIGRP_SUMUP_READ, m, readlen, take!(io), c; kw...)
        length(resp) == readlen || throw(ProtocolError(
            "$c: sum read response has $(length(resp)) instead of $readlen bytes"))
        r = _Reader(resp, "sum read response")
        results = UInt32[_read(r, UInt32, "result") for _ in 1:m]
        for (j, k) in enumerate(rg)
            out[k] = (result = results[j], data = _readbytes(r, reqs[k][3], "data"))
        end
    end
    return out
end

function _sum_write(plc::ADSConnection, reqs::Vector{Tuple{UInt32,UInt32,Vector{UInt8}}},
                    ctx::AbstractString; max_entries::Integer = SUM_MAX_ENTRIES,
                    max_bytes::Integer = SUM_MAX_BYTES, kw...)
    n = length(reqs)
    out = Vector{SumResult}(undef, n)
    n == 0 && return out
    reqsz = Int[12 + length(r[3]) for r in reqs]
    for rg in _chunks(reqsz, fill(4, n), max_entries, max_bytes)
        m = length(rg)
        c = _sumctx(ctx, rg, n)
        io = IOBuffer(sizehint = sum(view(reqsz, rg)))
        for k in rg
            g, o, data = reqs[k]
            _put!(io, g); _put!(io, o); _put!(io, _datalen(data))
        end
        for k in rg
            write(io, reqs[k][3])
        end
        resp = _readwrite_raw(plc, ADSIGRP_SUMUP_WRITE, m, 4m, take!(io), c; kw...)
        length(resp) == 4m || throw(ProtocolError(
            "$c: sum write response has $(length(resp)) instead of $(4m) bytes"))
        r = _Reader(resp, "sum write response")
        for k in rg
            out[k] = (result = _read(r, UInt32, "result"), data = UInt8[])
        end
    end
    return out
end

function _sum_readwrite(plc::ADSConnection, reqs::Vector{Tuple{UInt32,UInt32,UInt32,Vector{UInt8}}},
                        ctx::AbstractString; max_entries::Integer = SUM_MAX_ENTRIES,
                        max_bytes::Integer = SUM_MAX_BYTES, kw...)
    n = length(reqs)
    out = Vector{SumResult}(undef, n)
    n == 0 && return out
    reqsz = Int[16 + length(r[4]) for r in reqs]
    respsz = Int[8 + Int(r[3]) for r in reqs]
    for rg in _chunks(reqsz, respsz, max_entries, max_bytes)
        m = length(rg)
        c = _sumctx(ctx, rg, n)
        io = IOBuffer(sizehint = sum(view(reqsz, rg)))
        readlen = 8m
        for k in rg
            g, o, rl, data = reqs[k]
            _put!(io, g); _put!(io, o); _put!(io, rl); _put!(io, _datalen(data))
            readlen += Int(rl)
        end
        for k in rg
            write(io, reqs[k][4])
        end
        resp = _readwrite_raw(plc, ADSIGRP_SUMUP_READWRITE, m, readlen, take!(io), c; kw...)
        r = _Reader(resp, "sum ReadWrite response")
        results = Vector{UInt32}(undef, m)
        lens = Vector{UInt32}(undef, m)
        for j in 1:m
            results[j] = _read(r, UInt32, "result")
            lens[j] = _read(r, UInt32, "length")
            lens[j] <= reqs[rg[j]][3] || throw(ProtocolError(
                "$c: entry $(rg[j]) returns $(lens[j]) bytes, requested $(reqs[rg[j]][3])"))
        end
        total = sum(Int, lens)
        _remaining(r) == total || throw(ProtocolError(
            "$c: sum ReadWrite response has $(_remaining(r)) bytes of data, reported $total"))
        for (j, k) in enumerate(rg)
            out[k] = (result = results[j], data = _readbytes(r, lens[j], "data"))
        end
    end
    return out
end

"""
    sum_read(plc, requests; max_entries = SUM_MAX_ENTRIES, max_bytes = SUM_MAX_BYTES) -> Vector{SumResult}

Several reads in one sum command (`ADSIGRP_SUMUP_READ`). `requests` contains
`(group, offset, length)` per entry. Result per entry `(result, data)`; with
`result == 0`, `data` has exactly `length` bytes.

More than `max_entries` entries or more than `max_bytes` bytes of request or response
are automatically split across several sum commands (one round trip each). The response
is checked strictly (`ProtocolError` on a wrong length). Errors of the whole command:
`ADSError`. Empty `requests`: empty result without network access.
"""
function sum_read(plc::ADSConnection, requests; max_entries::Integer = SUM_MAX_ENTRIES,
                  max_bytes::Integer = SUM_MAX_BYTES)
    reqs = NTuple{3,UInt32}[(_u32(g, "IndexGroup"), _u32(o, "IndexOffset"), _u32(n, "length"))
                            for (g, o, n) in requests]
    return _sum_read(plc, reqs, "sum_read"; max_entries, max_bytes)
end

"""
    sum_write(plc, requests; max_entries = SUM_MAX_ENTRIES, max_bytes = SUM_MAX_BYTES) -> Vector{SumResult}

Several writes in one sum command (`ADSIGRP_SUMUP_WRITE`). `requests`
contains `(group, offset, data::AbstractVector{UInt8})` per entry. Result per entry
`(result, data)` with empty `data`. Splitting and checking as for [`sum_read`](@ref).
"""
function sum_write(plc::ADSConnection, requests; max_entries::Integer = SUM_MAX_ENTRIES,
                   max_bytes::Integer = SUM_MAX_BYTES)
    reqs = Tuple{UInt32,UInt32,Vector{UInt8}}[
        (_u32(g, "IndexGroup"), _u32(o, "IndexOffset"), Vector{UInt8}(d)) for (g, o, d) in requests]
    return _sum_write(plc, reqs, "sum_write"; max_entries, max_bytes)
end

"""
    sum_readwrite(plc, requests; max_entries = SUM_MAX_ENTRIES, max_bytes = SUM_MAX_BYTES) -> Vector{SumResult}

Several ReadWrite accesses in one sum command (`ADSIGRP_SUMUP_READWRITE`).
`requests` contains `(group, offset, readlen, data::AbstractVector{UInt8})` per entry.
Result per entry `(result, data)`, `data` at most `readlen` bytes (returned length).
Splitting and checking as for [`sum_read`](@ref).
"""
function sum_readwrite(plc::ADSConnection, requests; max_entries::Integer = SUM_MAX_ENTRIES,
                       max_bytes::Integer = SUM_MAX_BYTES)
    reqs = Tuple{UInt32,UInt32,UInt32,Vector{UInt8}}[
        (_u32(g, "IndexGroup"), _u32(o, "IndexOffset"), _u32(rl, "read length"), Vector{UInt8}(d))
        for (g, o, rl, d) in requests]
    return _sum_readwrite(plc, reqs, "sum_readwrite"; max_entries, max_bytes)
end

# ---------------------------------------------------------------------------
# By symbol name
# ---------------------------------------------------------------------------

"""
    ADSBulkError(op, errors)

Error of a bulk access: `errors` is the list `name => ADSError` of ALL
failed entries; the remaining entries succeeded (for writes: were written). If the
client cannot decode the data of an entry (e.g. TOD value above 24 h, type does not
match the reported size), the list contains `ADSError(0x706)` with the cause in the
context; the remaining entries are not affected.
"""
struct ADSBulkError <: Exception
    op::String
    errors::Vector{Pair{String,ADSError}}
end

function Base.showerror(io::IO, e::ADSBulkError)
    print(io, "ADSBulkError: ", e.op, ": ", length(e.errors), " entries failed")
    for (name, err) in e.errors
        print(io, "\n  ", name, " => 0x", string(err.code; base = 16, pad = 4), " (",
              error_name(err.code), "): ", error_description(err.code))
    end
end

function _check_onerror(onerror::Symbol)
    onerror in (:throw, :return) || throw(ArgumentError(
        "onerror must be :throw or :return, not $(repr(onerror))"))
    return onerror
end

function _finish(out::AbstractVector, names::Vector{String}, onerror::Symbol, op::String)
    if onerror === :throw
        errs = Pair{String,ADSError}[names[i] => out[i] for i in eachindex(names)
                                     if out[i] isa ADSError]
        isempty(errs) || throw(ADSBulkError(op, errs))
    end
    return out
end

# Number of the connection to which the handles of entries `idx` belong. If they come from
# different connections (reconnect in the middle of the access), the access is invalid.
function _common_conngen(entries, idx::Vector{Int}, ctx::AbstractString)
    gen = (entries[idx[1]]::_SymEntry).conngen
    all(i -> (entries[i]::_SymEntry).conngen == gen, idx) || throw(ADSError(_CONN_LOST,
        _ctx(ctx, "connection was re-established during the access")))
    return gen
end

# Reads the values of entries `idx` in one sum read via their handles (bound to the
# connection of the handles). An error of the whole command with a stale code is
# distributed to all entries.
function _sum_read_values(plc::ADSConnection, entries, idx::Vector{Int})
    ctx = "read ($(length(idx)) symbols)"
    gen = _common_conngen(entries, idx, ctx)
    reqs = NTuple{3,UInt32}[(ADSIGRP_SYM_VALBYHND, (entries[i]::_SymEntry).handle,
                             UInt32(plc_sizeof((entries[i]::_SymEntry).ptype::PLCType)))
                            for i in idx]
    try
        return _sum_read(plc, reqs, ctx; conngen = gen)
    catch e
        (e isa ADSError && _isstale(e.code)) || rethrow()
        return SumResult[(result = e.code, data = UInt8[]) for _ in idx]
    end
end

# Core of the bulk read: fills `out` with values or ADSError. Entries with a stale code
# are discarded, resolved again (replaced in `entries`) and read once more. An entry whose
# type or data the client cannot decode becomes an error of this entry only
# (`ADSError(0x706)`, see `_entry_data_error`).
function _bulk_read!(out::AbstractVector, plc::ADSConnection, names::Vector{String},
                     entries::Vector{Union{_SymEntry,ADSError}})
    # Do not even read entries without a usable type description.
    function readable!(i, e)
        if e isa ADSError
            out[i] = e
            return false
        elseif e.ptype isa ArgumentError
            out[i] = _entry_data_error("read $(names[i])", e.ptype)
            return false
        end
        return true
    end
    todo = Int[i for i in eachindex(names) if readable!(i, entries[i])]
    for attempt in 1:2
        isempty(todo) && break
        res = _sum_read_values(plc, entries, todo)
        stale = Int[]
        codes = UInt32[]
        for (j, i) in enumerate(todo)
            r = res[j]
            e = entries[i]::_SymEntry
            if r.result == 0
                out[i] = try
                    decode(e.ptype::PLCType, r.data; encoding = plc.string_encoding)
                catch err
                    _is_decode_error(err) || rethrow()
                    _entry_data_error("read $(names[i])", err)
                end
            elseif attempt == 1 && _isstale(r.result)
                push!(stale, i)
                push!(codes, r.result)
            else
                out[i] = ADSError(r.result, "read $(names[i])")
            end
        end
        isempty(stale) && break
        for (i, c) in zip(stale, codes)
            _invalidate!(plc, _symkey(names[i]), entries[i]::_SymEntry, c)
        end
        fresh = _resolve!(plc, names[stale])
        empty!(todo)
        for (k, i) in enumerate(stale)
            entries[i] = fresh[k]
            readable!(i, fresh[k]) && push!(todo, i)
        end
    end
    return out
end

"""
    read(plc::ADSConnection, names::AbstractVector{<:AbstractString}; onerror = :throw) -> Vector{Any}
    read(plc::ADSConnection, (a = "MAIN.a", b = "MAIN.b"); onerror = :throw) -> NamedTuple
    read(plc::ADSConnection, (:a => "MAIN.a", :b => "MAIN.b"); onerror = :throw) -> NamedTuple

Reads several PLC variables with one sum command (types from the symbol information as
for `read(plc, name)`). Missing handles and symbol information are fetched in bulk on the
first call and cached; after that it is exactly ONE round trip per call, as long as
everything fits into one sum command (500 entries, [`SUM_MAX_BYTES`](@ref)).
Stale handles (0x711, 0x710, 0x70C) are renewed transparently.

Errors of individual entries (including undecodable data, see [`ADSBulkError`](@ref)):
with `onerror = :throw` an `ADSBulkError` with all failed names, with
`onerror = :return` the `ADSError` takes their place. Errors of the whole request
(connection, timeout) are always thrown. A vector of names must be 1-based. For cyclic
reading see [`SymbolGroup`](@ref).
"""
function Base.read(plc::ADSConnection, names::AbstractVector{<:AbstractString};
                   onerror::Symbol = :throw)
    Base.require_one_based_indexing(names)
    _check_onerror(onerror)
    ns = String[String(x) for x in names]
    out = Vector{Any}(undef, length(ns))
    isempty(ns) && return out
    entries = _resolve!(plc, ns)
    _bulk_read!(out, plc, ns, entries)
    return _finish(out, ns, onerror, "read")
end

function Base.read(plc::ADSConnection, spec::NamedTuple{K,<:Tuple{Vararg{AbstractString}}};
                   onerror::Symbol = :throw) where {K}
    vals = read(plc, String[String(v) for v in values(spec)]; onerror)
    return NamedTuple{K}(Tuple(vals))
end

Base.read(plc::ADSConnection, spec::Tuple{Vararg{Pair{Symbol,<:AbstractString}}};
          onerror::Symbol = :throw) =
    read(plc, NamedTuple{map(first, spec)}(map(last, spec)); onerror)

"""
    write(plc::ADSConnection, pairs::AbstractVector{<:Pair{<:AbstractString}}; onerror = :throw)

Writes several PLC variables with one sum command, e.g.
`write(plc, ["MAIN.a" => 1, "MAIN.b" => 2.0])`. Conversion as for
`write(plc, name, x)`; conversion errors are reported before sending (then nothing
is written). Errors of individual entries as for the bulk read: `onerror = :throw`
throws [`ADSBulkError`](@ref) (otherwise returns `nothing`), `onerror = :return` returns
`nothing` or the `ADSError` per entry. `pairs` must be 1-based.
"""
function Base.write(plc::ADSConnection, pairs::AbstractVector{<:Pair{<:AbstractString}};
                    onerror::Symbol = :throw)
    Base.require_one_based_indexing(pairs)
    _check_onerror(onerror)
    ns = String[String(first(p)) for p in pairs]
    vals = Any[last(p) for p in pairs]
    out = Vector{Union{Nothing,ADSError}}(nothing, length(ns))
    if !isempty(ns)
        entries = _resolve!(plc, ns)
        todo = Int[]
        for i in eachindex(ns)
            entries[i] isa ADSError ? (out[i] = entries[i]) : push!(todo, i)
        end
        for attempt in 1:2
            isempty(todo) && break
            reqs = Tuple{UInt32,UInt32,Vector{UInt8}}[]
            sent = Int[]
            for i in todo
                e = entries[i]::_SymEntry
                data = try
                    encode(_write_ptype(e, vals[i]), vals[i]; encoding = plc.string_encoding)
                catch err
                    # First pass: report before sending, nothing is written.
                    # In the second pass (type changed after a program change) other entries
                    # have already been written: error of this entry only.
                    (attempt == 2 && _is_decode_error(err)) || rethrow()
                    out[i] = _entry_data_error("write $(ns[i])", err)
                    continue
                end
                push!(reqs, (ADSIGRP_SYM_VALBYHND, e.handle, data))
                push!(sent, i)
            end
            todo = sent
            isempty(todo) && break
            ctx = "write ($(length(todo)) symbols)"
            res = try
                _sum_write(plc, reqs, ctx; conngen = _common_conngen(entries, todo, ctx))
            catch err
                (err isa ADSError && _isstale(err.code)) || rethrow()
                SumResult[(result = err.code, data = UInt8[]) for _ in todo]
            end
            stale = Int[]
            for (j, i) in enumerate(todo)
                r = res[j].result
                if r == 0
                    out[i] = nothing
                elseif attempt == 1 && _isstale(r)
                    _invalidate!(plc, _symkey(ns[i]), entries[i]::_SymEntry, r)
                    push!(stale, i)
                else
                    out[i] = ADSError(r, "write $(ns[i])")
                end
            end
            isempty(stale) && break
            fresh = _resolve!(plc, ns[stale])
            empty!(todo)
            for (k, i) in enumerate(stale)
                entries[i] = fresh[k]
                fresh[k] isa ADSError ? (out[i] = fresh[k]) : push!(todo, i)
            end
        end
    end
    _finish(out, ns, onerror, "write")
    return onerror === :throw ? nothing : out
end

"""
    SymbolGroup(plc, names::AbstractVector{<:AbstractString}; onerror = :throw)
    SymbolGroup(plc, (a = "MAIN.a", b = "MAIN.b"); onerror = :throw)
    SymbolGroup(plc, (:a => "MAIN.a", :b => "MAIN.b"); onerror = :throw)

Prepared group of PLC variables for cyclic reading. The constructor fetches all handles
and symbol information (in bulk) and throws an [`ADSBulkError`](@ref) for unknown symbols
(with `onerror = :return` they remain as `ADSError`). A vector of names must be 1-based.

`read(group)` reads all values with exactly one sum read (without name resolution or
cache accesses) and returns a `Vector{Any}` or, for the named form, a
`NamedTuple`. `read!(group, values)` fills an existing vector. Stale handles
(e.g. after a new PLC program, 0x711) are renewed transparently, as are handles after a
reconnect (see [`ADSConnection`](@ref)); a cycle during which the connection drops
throws the connection error and is not repeated. Several tasks may read the same group;
their calls run one after another.
"""
mutable struct SymbolGroup{K}             # K: `nothing` or tuple of field names
    const plc::ADSConnection
    const names::Vector{String}
    const onerror::Symbol
    const lock::ReentrantLock
    entries::Vector{Union{_SymEntry,ADSError}}
    gen::Int
end

function _symbolgroup(plc::ADSConnection, names::Vector{String}, keys, onerror::Symbol)
    _check_onerror(onerror)
    gen = @lock plc.lock plc.symgen
    entries = isempty(names) ? Union{_SymEntry,ADSError}[] : _resolve!(plc, names)
    if onerror === :throw
        errs = Pair{String,ADSError}[names[i] => entries[i] for i in eachindex(names)
                                     if entries[i] isa ADSError]
        isempty(errs) || throw(ADSBulkError("SymbolGroup", errs))
    end
    for e in entries
        e isa _SymEntry && _ptype(e)
    end
    return SymbolGroup{keys}(plc, names, onerror, ReentrantLock(), entries, gen)
end

function SymbolGroup(plc::ADSConnection, names::AbstractVector{<:AbstractString};
                     onerror::Symbol = :throw)
    Base.require_one_based_indexing(names)
    return _symbolgroup(plc, String[String(n) for n in names], nothing, onerror)
end

SymbolGroup(plc::ADSConnection, spec::NamedTuple{K,<:Tuple{Vararg{AbstractString}}};
            onerror::Symbol = :throw) where {K} =
    _symbolgroup(plc, String[String(v) for v in values(spec)], K, onerror)

SymbolGroup(plc::ADSConnection, spec::Tuple{Vararg{Pair{Symbol,<:AbstractString}}};
            onerror::Symbol = :throw) =
    SymbolGroup(plc, NamedTuple{map(first, spec)}(map(last, spec)); onerror)

Base.length(g::SymbolGroup) = length(g.names)

function Base.show(io::IO, g::SymbolGroup)
    print(io, "SymbolGroup(", length(g.names), " symbols @ ", g.plc.target, ')')
end

"""
    read!(group::SymbolGroup, values::AbstractVector) -> values

Reads all values of the group into `values` (1-based, length = number of symbols). Error
handling according to the group's `onerror`.
"""
function Base.read!(g::SymbolGroup, values::AbstractVector)
    Base.require_one_based_indexing(values)
    length(values) == length(g.names) || throw(ArgumentError(
        "values has $(length(values)) entries, the group $(length(g.names))"))
    isempty(values) && return values
    lock(g.lock) do
        # Reconnect first if needed: a reconnect increments `symgen`, and the group then
        # fetches its handles again instead of failing on handles of the old connection in
        # the first cycle afterwards.
        _ensure_connected(g.plc, "read (SymbolGroup)")
        gen = @lock g.plc.lock g.plc.symgen
        if gen != g.gen
            # Program change detected elsewhere: fetch entries again from the cache.
            g.entries = _resolve!(g.plc, g.names)
            g.gen = gen
        end
        _bulk_read!(values, g.plc, g.names, g.entries)
    end
    return _finish(values, g.names, g.onerror, "read")
end

"""
    read(group::SymbolGroup) -> Vector{Any} or NamedTuple

Reads all values of the group with one sum read, see [`SymbolGroup`](@ref).
"""
Base.read(g::SymbolGroup{nothing}) = read!(g, Vector{Any}(undef, length(g.names)))

Base.read(g::SymbolGroup{K}) where {K} =
    NamedTuple{K}(Tuple(read!(g, Vector{Any}(undef, length(g.names)))))
