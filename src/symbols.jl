# Access by symbol name: symbol information, handle cache, read/write by name,
# `ADSSymbol`.
#
# Cache: `plc.symcache` (normalized name -> `_SymEntry`) under `plc.lock`. Network
# round trips never run under the lock: whoever needs an entry looks it up under the lock,
# fetches what is missing without the lock and then stores it under the lock. If two tasks
# fetched the same handle at the same time, the one stored first wins; the other is
# released again.

"Read length for `ADSIGRP_SYM_INFOBYNAMEEX` for single queries."
const SYMINFO_READLEN = 0xFFFF
"Read length per entry for `ADSIGRP_SYM_INFOBYNAMEEX` in sum commands (on 0x705 a single query follows)."
const SYMINFO_BULK_READLEN = 2048
"Timeout in seconds for releasing the handles in `close`."
const CLOSE_RELEASE_TIMEOUT = 1.0

# Error codes for which a cached handle (or the symbol info) is considered stale:
# 0x711 symbol version invalid (PLC program reloaded; discard all handles),
# 0x710 symbol not found and 0x70C not found (handle unknown; discard only this
# entry). After discarding, the access is repeated exactly once.
# Unverified on hardware: which code TwinCAT reports for an invalid handle.
const _STALE_CODES = (0x0711, 0x0710, 0x070C)
_isstale(code::Integer) = code in _STALE_CODES

# Errors attributable to a single symbol (device errors 0x700–0x73F).
# Everything else (connection, timeout, router) affects the whole request.
_is_entry_error(e) = e isa ADSError && 0x0700 <= e.code < 0x0740

_symkey(name::AbstractString) = lowercase(strip(name))

# Name as bytes for HNDBYNAME/INFOBYNAMEEX (without null byte), in the connection's encoding.
# Unverified on hardware: encoding of non-ASCII characters in symbol names.
_name_bytes(plc::ADSConnection, name::AbstractString) = _string_bytes(name, plc.string_encoding)

function _ptype(e::_SymEntry)
    pt = e.ptype
    pt isa ArgumentError && throw(ArgumentError(string(e.info.name, ": ", pt.msg)))
    return pt::PLCType
end

# ---------------------------------------------------------------------------
# Fetching symbol info and handles
# ---------------------------------------------------------------------------

# The data of a single entry is not usable in the client (broken symbol information,
# value outside the type's range such as TOD > 24 h, type does not match the reported
# size): error for this entry only, as `ADSError(0x706)` ("invalid data") with the cause in
# the context. This keeps the error vector of `ADSBulkError` uniformly `name => ADSError`.
function _entry_data_error(ctx::AbstractString, e)
    msg = e isa Union{ProtocolError,ArgumentError} ? e.msg : sprint(showerror, e)
    return ADSError(0x0706, string(ctx, ": not decodable in the client: ", msg))
end

# Errors while decoding an entry that count as entry errors.
_is_decode_error(e) = e isa Union{ProtocolError,ArgumentError,InexactError}

_decode_handle(b::Vector{UInt8}, name) = length(b) == 4 ? decode(UInt32, b) :
    throw(ProtocolError("handle for $name: expected 4 bytes, got $(length(b))"))

# Individually via ReadWrite. Returns (info, handle), each a value, ADSError or nothing.
# `conngen`: connection to which the requests are bound (see `_acquire!`).
function _fetch_one(plc::ADSConnection, name::String, needinfo::Bool, needhnd::Bool;
                    readlen::Integer = SYMINFO_READLEN, conngen::Union{Nothing,Int} = nothing)
    nb = _name_bytes(plc, name)
    info = nothing
    if needinfo
        info = try
            parse_symbol_entry(_readwrite_raw(plc, ADSIGRP_SYM_INFOBYNAMEEX, 0, readlen, nb,
                                              "symbolinfo $name"; conngen))
        catch e
            if _is_entry_error(e)
                e
            elseif e isa ProtocolError
                _entry_data_error("symbolinfo $name", e)
            else
                rethrow()
            end
        end
    end
    h = nothing
    if needhnd && !(info isa ADSError)
        h = try
            _decode_handle(_readwrite_raw(plc, ADSIGRP_SYM_HNDBYNAME, 0, 4, nb, "handle $name";
                                          conngen), name)
        catch e
            if _is_entry_error(e)
                e
            elseif e isa ProtocolError
                _entry_data_error("handle $name", e)
            else
                rethrow()
            end
        end
    end
    return info, h
end

# Bundled via a sum ReadWrite (0xF082): infos and handles in one round trip.
# If a later step throws (single query on 0x705), the handles already obtained are
# released so that no orphaned handles remain on the device.
function _fetch_many(plc::ADSConnection, names::Vector{String}, needinfo::Vector{Bool},
                     needhnd::Vector{Bool}; conngen::Union{Nothing,Int} = nothing)
    n = length(names)
    infos = Vector{Any}(nothing, n)
    hnds = Vector{Any}(nothing, n)
    reqs = Tuple{UInt32,UInt32,UInt32,Vector{UInt8}}[]
    tags = Tuple{Int,Bool}[]                 # (index, is info)
    for i in 1:n
        nb = _name_bytes(plc, names[i])
        if needinfo[i]
            push!(reqs, (ADSIGRP_SYM_INFOBYNAMEEX, UInt32(0), UInt32(SYMINFO_BULK_READLEN), nb))
            push!(tags, (i, true))
        end
        if needhnd[i]
            push!(reqs, (ADSIGRP_SYM_HNDBYNAME, UInt32(0), UInt32(4), nb))
            push!(tags, (i, false))
        end
    end
    res = _sum_readwrite(plc, reqs, "resolve symbols ($n)"; conngen)
    # First all handles, then the infos (which may need a further request).
    for (k, (i, isinfo)) in enumerate(tags)
        isinfo && continue
        r = res[k]
        hnds[i] = if r.result != 0
            ADSError(r.result, "handle $(names[i])")
        else
            try
                _decode_handle(r.data, names[i])
            catch e
                e isa ProtocolError || rethrow()
                _entry_data_error("handle $(names[i])", e)
            end
        end
    end
    try
        for (k, (i, isinfo)) in enumerate(tags)
            isinfo || continue
            r = res[k]
            infos[i] = if r.result == 0
                try
                    parse_symbol_entry(r.data)
                catch e
                    e isa ProtocolError || rethrow()
                    _entry_data_error("symbolinfo $(names[i])", e)
                end
            elseif r.result == 0x0705
                # Entry larger than SYMINFO_BULK_READLEN: individually with a large read length.
                first(_fetch_one(plc, names[i], true, false; conngen))
            else
                ADSError(r.result, "symbolinfo $(names[i])")
            end
        end
    catch
        _release_handles(plc, UInt32[h for h in hnds if h isa UInt32]; conngen)
        rethrow()
    end
    return infos, hnds
end

"""
    _resolve!(plc, names; handles = true) -> Vector{Union{_SymEntry,ADSError}}

Returns for each name the cache entry (with handle if `handles`) or the device's error
for that symbol. Missing data is fetched in as few round trips as possible
(one name: individually, several: one sum command) and cached. Reconnects first if
needed (a reconnect clears the cache); all requests are bound to this connection. If a
reconnect happens meanwhile, an `isdisconnected` error follows (the handles belong to the
old connection and are neither cached nor released).
"""
function _resolve!(plc::ADSConnection, names::Vector{String}; handles::Bool = true)
    n = length(names)
    _ensure_connected(plc, "resolve symbols")
    keys = map(_symkey, names)
    # Snapshot and connection number match: all entries with a handle in the cache
    # belong to the current connection.
    snap, gen = lock(plc.lock) do
        Union{Nothing,_SymEntry}[get(plc.symcache, k, nothing) for k in keys], plc.conngen
    end
    out = Vector{Union{_SymEntry,ADSError}}(undef, n)
    # What is missing, only once per key.
    work = Dict{String,Int}()            # key -> position in fnames
    fnames = String[]
    finfo = Bool[]
    fhnd = Bool[]
    for i in 1:n
        s = snap[i]
        if s !== nothing && (s.hashandle || !handles)
            out[i] = s
        elseif !haskey(work, keys[i])
            push!(fnames, names[i])
            push!(finfo, s === nothing)
            push!(fhnd, handles)
            work[keys[i]] = length(fnames)
        end
    end
    isempty(fnames) && return out
    infos, hnds = length(fnames) == 1 ?
        (r = _fetch_one(plc, fnames[1], finfo[1], fhnd[1]; conngen = gen); (Any[r[1]], Any[r[2]])) :
        _fetch_many(plc, fnames, finfo, fhnd; conngen = gen)
    # Type descriptions of the newly fetched infos (may query data type information).
    ptypes = Vector{Union{Nothing,PLCType,ArgumentError}}(nothing, length(fnames))
    try
        for j in eachindex(fnames)
            info = infos[j]
            info isa SymbolInfo && !(hnds[j] isa ADSError) &&
                (ptypes[j] = _symbol_ptype(plc, info, gen))
        end
    catch
        _release_handles(plc, UInt32[h for h in hnds if h isa UInt32]; conngen = gen)
        rethrow()
    end
    surplus = UInt32[]
    results = Vector{Union{_SymEntry,ADSError}}(undef, length(fnames))
    lock(plc.lock) do
        gen == plc.conngen || throw(ADSError(_CONN_LOST,
            "resolve symbols: connection was re-established in the meantime"))
        for (j, name) in enumerate(fnames)
            key = _symkey(name)
            info, h = infos[j], hnds[j]
            if info isa ADSError || h isa ADSError
                h isa UInt32 && push!(surplus, h)
                results[j] = info isa ADSError ? info : h
                continue
            end
            cur = get(plc.symcache, key, nothing)
            pt = ptypes[j]
            if info === nothing             # info was already in the cache
                src = cur !== nothing ? cur : snap[findfirst(==(key), keys)]
                info, pt = src.info, src.ptype
            end
            if cur !== nothing && (cur.hashandle || !handles)
                # Another task was faster: its entry wins.
                h isa UInt32 && push!(surplus, h)
                results[j] = cur
            else
                e = _SymEntry(info, pt, h isa UInt32 ? h : nothing, gen)
                plc.symcache[key] = e
                results[j] = e
            end
        end
    end
    _release_handles(plc, surplus; conngen = gen)
    for i in 1:n
        isassigned(out, i) || (out[i] = results[work[keys[i]]])
    end
    return out
end

# A single entry (throws the device error).
function _symentry(plc::ADSConnection, name::AbstractString; handle::Bool = true)
    r = _resolve!(plc, [String(name)]; handles = handle)[1]
    r isa ADSError && throw(r)
    return r::_SymEntry
end

# After an error with code `code`, discards entry `e` unless another task has already
# replaced it. On 0x711 (new PLC program) additionally discards all entries without a
# handle (their info may be stale), empties the data type cache and increments `symgen`;
# entries with a handle remain until they report a stale error themselves. Clearing the
# whole cache would lose handles that another task has already validly obtained after the
# program change.
# The discarded handle is not released (it is considered invalid; releasing it could hit
# a newly assigned identical number after a program change).
# Unverified on hardware: whether TwinCAT cleans up old handles itself after 0x711.
function _invalidate!(plc::ADSConnection, key::String, e::_SymEntry, code::Integer)
    lock(plc.lock) do
        cur = get(plc.symcache, key, nothing)
        cur == e || return nothing
        delete!(plc.symcache, key)
        if code == 0x0711
            filter!(kv -> last(kv).hashandle, plc.symcache)
            empty!(plc.dtcache)
            plc.symgen += 1
        end
        return nothing
    end
end

# Releases handles: one via Write, several via sum Write to ADSIGRP_SYM_RELEASEHND.
# A connection that is gone has taken its handles with it, so a connection error is not a
# failure here; every other error is thrown, including the result of a single release.
function _release_handles(plc::ADSConnection, hs::Vector{UInt32}; kw...)
    isempty(hs) && return nothing
    try
        if length(hs) == 1
            _write_raw(plc, ADSIGRP_SYM_RELEASEHND, 0, encode(only(hs)), "release handle"; kw...)
        else
            res = _sum_write(plc, [(ADSIGRP_SYM_RELEASEHND, UInt32(0), encode(h)) for h in hs],
                             "release handles"; kw...)
            for r in res
                check(r.result, "release handle")
            end
        end
    catch e
        (e isa ADSError && isdisconnected(e)) || rethrow()
    end
    return nothing
end

# Runs `f(entry)`; on a stale code the entry is discarded, fetched again and `f` is
# repeated exactly once.
function _with_symbol(f, plc::ADSConnection, name::AbstractString)
    e = _symentry(plc, name)
    try
        return f(e)
    catch err
        (err isa ADSError && _isstale(err.code)) || rethrow()
        _invalidate!(plc, _symkey(name), e, err.code)
    end
    return f(_symentry(plc, name))
end

# ---------------------------------------------------------------------------
# Public functions
# ---------------------------------------------------------------------------

"""
    symbolinfo(plc, name) -> SymbolInfo

Symbol information of the variable `name` (e.g. `"MAIN.nCount"`; case-insensitive)
via `ADSIGRP_SYM_INFOBYNAMEEX`. The result is cached in the connection and fetched
again only after an access has reported a stale error (e.g. 0x711). Unknown symbol:
`ADSError(0x710)` (see `isnotfound`).
"""
symbolinfo(plc::ADSConnection, name::AbstractString) = _symentry(plc, name; handle = false).info

# Type description for a typed access with Julia type `T`.
function _ptype_for(::Type{T}, e::_SymEntry) where {T}
    pt = e.ptype
    pt isa PLCType && juliatype(pt) === T && return pt
    sz = Int(e.info.size)
    if T isa DataType && T <: PLCFixed
        q = plctype(T)
        plc_sizeof(q) == sz || throw(ArgumentError(
            "$(e.info.name): $T has $(plc_sizeof(q)) bytes, the PLC variable " *
            "($(e.info.typename)) $sz bytes"))
        return q
    end
    T === Vector{UInt8} && return PLCRaw(sz)
    pt isa ArgumentError && _ptype(e)
    throw(ArgumentError("$(e.info.name) is $(e.info.typename) " *
                        "(Julia: $(juliatype(pt::PLCType))) and cannot be read as $T"))
end

# Type description for writing `x`.
function _write_ptype(e::_SymEntry, x)
    pt = e.ptype
    sz = Int(e.info.size)
    pt isa PLCStruct && x isa AbstractVector{UInt8} && length(x) == sz && return PLCRaw(sz)
    pt isa PLCType && return pt
    x isa AbstractVector{UInt8} && length(x) == sz && return PLCRaw(sz)
    x isa PLCFixed && plc_sizeof(typeof(x)) == sz && return plctype(typeof(x))
    return _ptype(e)        # throws
end

_read_entry(plc::ADSConnection, e::_SymEntry, pt::PLCType, name::AbstractString) =
    decode(pt, _read_raw(plc, ADSIGRP_SYM_VALBYHND, e.handle, plc_sizeof(pt), "read $name";
                         conngen = e.conngen);
           encoding = plc.string_encoding)

"""
    read(plc::ADSConnection, name::AbstractString) -> Any
    read(plc::ADSConnection, name::AbstractString, T::Type) -> T

Reads the PLC variable `name` via its handle (`ADSIGRP_SYM_VALBYHND`). The handle and
symbol information are fetched on first access and cached.

Without `T` the type from the symbol information determines the result (deliberately
type-unstable, see [`parse_plctype`](@ref)). Types the codec does not know (STRUCT,
function block, alias, ENUM, arrays of these) are described by the PLC's data type
information (see [`datatypeinfo`](@ref)): a struct is read as a `NamedTuple` with the
member names as keys (nested structs as nested `NamedTuple`s), an enum as the integer
value of its base type, an alias as its base type. A type for which the PLC has no data
type information, and a pointer or reference, is read as `Vector{UInt8}`. A struct with an
unsupported member (pointer, reference, BIT, a type without data type information) is an
`ArgumentError` naming the member; it can still be read as `Vector{UInt8}`.
With `T` the call is type-stable: `T` must match the PLC type (`Int16` for INT, `String`
for STRING(n)/WSTRING(n), `Vector{Int16}` for `ARRAY [..] OF INT`, `Matrix{Float32}` for
a 2D array of REAL, `juliatype(pt)` for a struct with type description `pt`, …). A [`PLCFixed`](@ref) type of the same size is always allowed
(bytes are reinterpreted), `Vector{UInt8}` always returns the raw bytes. Otherwise
`ArgumentError`.

If the PLC has reloaded the program (0x711) or the handle is unknown (0x710,
0x70C), the handle and symbol information are fetched again and the access is repeated
once; if it fails again, the error is passed on.
"""
Base.read(plc::ADSConnection, name::AbstractString) =
    _with_symbol(e -> _read_entry(plc, e, _ptype(e), name), plc, name)

function Base.read(plc::ADSConnection, name::AbstractString, ::Type{T}) where {T}
    return _with_symbol(e -> _read_entry(plc, e, _ptype_for(T, e), name)::T, plc, name)::T
end

"""
    write(plc::ADSConnection, name::AbstractString, x) -> nothing

Writes `x` to the PLC variable `name` via its handle. `x` is converted to the PLC type
from the symbol information: numbers via `convert` (out of range or float → integer not
exact: `InexactError`), strings with length and character checks, arrays with size checks
(`ArgumentError`). A struct is written as a whole from a `NamedTuple` with exactly its
member names (see [`PLCStruct`](@ref)); a missing or surplus field is an `ArgumentError`
naming it, and padding bytes are written as zero; raw bytes of the struct's size are
written as they are. For PLC types without a type description, raw bytes or a
[`PLCFixed`](@ref) value of matching size are allowed.
"""
function Base.write(plc::ADSConnection, name::AbstractString, x)
    _with_symbol(plc, name) do e
        data = encode(_write_ptype(e, x), x; encoding = plc.string_encoding)
        _write_raw(plc, ADSIGRP_SYM_VALBYHND, e.handle, data, "write $name"; conngen = e.conngen)
    end
    return nothing
end

"""
    ADSSymbol{T}

Reference to a PLC variable that behaves like a `Ref`: `sym[]` reads (result of type
`T`), `sym[] = x` writes. Created with `plc[name]` (T from the symbol information,
type-unstable) or [`symbol`](@ref)`(plc, name, T)` (type-stable).
Handle and type come from the connection's cache.
"""
struct ADSSymbol{T}
    plc::ADSConnection
    name::String
end

"""
    getindex(plc::ADSConnection, name::AbstractString) -> ADSSymbol

`plc["MAIN.nCount"]`: [`ADSSymbol`](@ref) with the Julia type from the symbol information.
"""
function Base.getindex(plc::ADSConnection, name::AbstractString)
    T = juliatype(_ptype(_symentry(plc, name)))
    return ADSSymbol{T}(plc, String(name))
end

"""
    symbol(plc, name) -> ADSSymbol
    symbol(plc, name, T::Type) -> ADSSymbol{T}

Creates an [`ADSSymbol`](@ref). Type-stable with `T`; checks immediately that `T` matches
the PLC variable (same rules as for `read(plc, name, T)`).
"""
symbol(plc::ADSConnection, name::AbstractString) = plc[name]

function symbol(plc::ADSConnection, name::AbstractString, ::Type{T}) where {T}
    _ptype_for(T, _symentry(plc, name))
    return ADSSymbol{T}(plc, String(name))
end

Base.getindex(s::ADSSymbol{T}) where {T} = read(s.plc, s.name, T)

function Base.setindex!(s::ADSSymbol, x)
    write(s.plc, s.name, x)
    return s
end

Base.eltype(::Type{ADSSymbol{T}}) where {T} = T

"""
    symbolinfo(sym::ADSSymbol) -> SymbolInfo

Symbol information of the variable behind `sym`.
"""
symbolinfo(s::ADSSymbol) = symbolinfo(s.plc, s.name)

function Base.show(io::IO, s::ADSSymbol{T}) where {T}
    print(io, "ADSSymbol{", T, "}(", repr(s.name), " @ ", s.plc.target, ')')
end
