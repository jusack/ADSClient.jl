# Zugriff über Symbolnamen: Symbolinformation, Handle-Cache, read/write über Namen,
# `ADSSymbol`.
#
# Cache: `plc.symcache` (normalisierter Name -> `_SymEntry`) unter `plc.lock`. Netzwerk-
# Roundtrips laufen nie unter dem Lock: Wer einen Eintrag braucht, sieht unter dem Lock
# nach, holt Fehlendes ohne Lock und trägt es danach unter dem Lock ein. Haben zwei Tasks
# denselben Handle gleichzeitig geholt, gewinnt der zuerst eingetragene; der andere wird
# wieder freigegeben.

"Leselänge für `ADSIGRP_SYM_INFOBYNAMEEX` bei Einzelabfragen."
const SYMINFO_READLEN = 0xFFFF
"Leselänge je Eintrag für `ADSIGRP_SYM_INFOBYNAMEEX` in Sum-Kommandos (bei 0x705 folgt eine Einzelabfrage)."
const SYMINFO_BULK_READLEN = 2048
"Zeitgrenze in Sekunden für das Freigeben der Handles in `close`."
const CLOSE_RELEASE_TIMEOUT = 1.0

# Fehlercodes, bei denen ein gecachter Handle (bzw. die Symbolinfo) als veraltet gilt:
# 0x711 Symbolversion ungültig (SPS-Programm neu geladen; alle Handles verwerfen),
# 0x710 Symbol nicht gefunden und 0x70C nicht gefunden (Handle unbekannt; nur diesen
# Eintrag verwerfen). Nach dem Verwerfen wird der Zugriff genau einmal wiederholt.
# Auf Hardware ungeprüft: welchen Code TwinCAT für einen ungültigen Handle meldet.
const _STALE_CODES = (0x0711, 0x0710, 0x070C)
_isstale(code::Integer) = code in _STALE_CODES

# Fehler, die einem einzelnen Symbol zuzuordnen sind (Gerätefehler 0x700–0x73F).
# Alles andere (Verbindung, Zeitüberschreitung, Router) betrifft die ganze Anfrage.
_is_entry_error(e) = e isa ADSError && 0x0700 <= e.code < 0x0740

_symkey(name::AbstractString) = lowercase(strip(name))

# Name als Bytes für HNDBYNAME/INFOBYNAMEEX (ohne Nullbyte), Kodierung der Verbindung.
# Auf Hardware ungeprüft: Kodierung von Nicht-ASCII-Zeichen in Symbolnamen.
_name_bytes(plc::ADSConnection, name::AbstractString) = _string_bytes(name, plc.string_encoding)

function _ptype(e::_SymEntry)
    pt = e.ptype
    pt isa ArgumentError && throw(ArgumentError(string(e.info.name, ": ", pt.msg)))
    return pt::PLCType
end

# ---------------------------------------------------------------------------
# Holen von Symbolinfo und Handles
# ---------------------------------------------------------------------------

# Daten eines einzelnen Eintrags sind im Client nicht verwertbar (kaputte Symbolinformation,
# Wert außerhalb des Typbereichs wie TOD > 24 h, Typ passt nicht zur gemeldeten Größe):
# Fehler nur dieses Eintrags als `ADSError(0x706)` („ungültige Daten") mit der Ursache im
# Kontext. So bleibt der Fehler-Vektor von `ADSBulkError` einheitlich `name => ADSError`.
function _entry_data_error(ctx::AbstractString, e)
    msg = e isa Union{ProtocolError,ArgumentError} ? e.msg : sprint(showerror, e)
    return ADSError(0x0706, string(ctx, ": im Client nicht dekodierbar: ", msg))
end

# Fehler beim Dekodieren eines Eintrags, die als Eintragsfehler gelten.
_is_decode_error(e) = e isa Union{ProtocolError,ArgumentError,InexactError}

_decode_handle(b::Vector{UInt8}, name) = length(b) == 4 ? decode(UInt32, b) :
    throw(ProtocolError("Handle für $name: erwartet 4 Byte, erhalten $(length(b))"))

# Einzeln über ReadWrite. Liefert (info, handle), jeweils Wert, ADSError oder nothing.
# `conngen`: Verbindung, an die die Anfragen gebunden sind (siehe `_acquire!`).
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

# Gebündelt über ein Sum-ReadWrite (0xF082): Infos und Handles in einem Roundtrip.
# Wirft ein späterer Schritt (Einzelabfrage bei 0x705), werden die schon geholten Handles
# freigegeben, damit auf dem Gerät keine verwaisten Handles bleiben.
function _fetch_many(plc::ADSConnection, names::Vector{String}, needinfo::Vector{Bool},
                     needhnd::Vector{Bool}; conngen::Union{Nothing,Int} = nothing)
    n = length(names)
    infos = Vector{Any}(nothing, n)
    hnds = Vector{Any}(nothing, n)
    reqs = Tuple{UInt32,UInt32,UInt32,Vector{UInt8}}[]
    tags = Tuple{Int,Bool}[]                 # (Index, ist Info)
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
    res = try
        _sum_readwrite(plc, reqs, "symbole auflösen ($n)"; conngen)
    catch e
        # Gerät ohne Sum-Kommandos: einzeln. Auf Hardware ungeprüft (TwinCAT 3 kann sie).
        (e isa ADSError && e.code in (0x0701, 0x0702)) || rethrow()
        try
            for i in 1:n
                infos[i], hnds[i] = _fetch_one(plc, names[i], needinfo[i], needhnd[i]; conngen)
            end
        catch
            _release_handles(plc, UInt32[h for h in hnds if h isa UInt32]; conngen)
            rethrow()
        end
        return infos, hnds
    end
    # Erst alle Handles, dann die Infos (die ggf. eine weitere Anfrage brauchen).
    for (k, (i, isinfo)) in enumerate(tags)
        isinfo && continue
        r = res[k]
        hnds[i] = if r.result != 0
            ADSError(r.result, "handle $(names[i])")
        else
            try
                _decode_handle(r.data, names[i])
            catch e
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
                # Eintrag größer als SYMINFO_BULK_READLEN: einzeln mit großer Leselänge.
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

Liefert für jeden Namen den Cache-Eintrag (mit Handle, wenn `handles`) oder den Fehler
des Geräts für dieses Symbol. Fehlendes wird in so wenigen Roundtrips wie möglich geholt
(ein Name: einzeln, mehrere: ein Sum-Kommando) und gecacht. Verbindet vorher ggf. neu
(ein Neuaufbau leert den Cache); alle Anfragen sind an diese Verbindung gebunden. Wird
währenddessen neu verbunden, folgt ein `isdisconnected`-Fehler (die Handles gehören zur
alten Verbindung und werden weder gecacht noch freigegeben).
"""
function _resolve!(plc::ADSConnection, names::AbstractVector{String}; handles::Bool = true)
    n = length(names)
    _ensure_connected(plc, "symbole auflösen")
    keys = map(_symkey, names)
    # Schnappschuss und Verbindungsnummer passen zusammen: alle Einträge mit Handle im
    # Cache gehören zur aktuellen Verbindung.
    snap, gen = lock(plc.lock) do
        Union{Nothing,_SymEntry}[get(plc.symcache, k, nothing) for k in keys], plc.conngen
    end
    out = Vector{Union{_SymEntry,ADSError}}(undef, n)
    # Was fehlt, je Schlüssel nur einmal.
    work = Dict{String,Int}()            # Schlüssel -> Position in fnames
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
    surplus = UInt32[]
    results = Vector{Union{_SymEntry,ADSError}}(undef, length(fnames))
    lock(plc.lock) do
        gen == plc.conngen || throw(ADSError(_CONN_LOST,
            "symbole auflösen: Verbindung wurde währenddessen neu aufgebaut"))
        for (j, name) in enumerate(fnames)
            key = _symkey(name)
            info, h = infos[j], hnds[j]
            if info isa ADSError || h isa ADSError
                h isa UInt32 && push!(surplus, h)
                results[j] = info isa ADSError ? info : h
                continue
            end
            cur = get(plc.symcache, key, nothing)
            if info === nothing             # Info war schon im Cache
                info = cur !== nothing ? cur.info : snap[findfirst(==(key), keys)].info
            end
            if cur !== nothing && (cur.hashandle || !handles)
                # Eine andere Task war schneller: deren Eintrag gilt.
                h isa UInt32 && push!(surplus, h)
                results[j] = cur
            else
                e = _SymEntry(info, h isa UInt32 ? h : nothing, gen)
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

# Ein Eintrag (wirft den Gerätefehler).
function _symentry(plc::ADSConnection, name::AbstractString; handle::Bool = true)
    r = _resolve!(plc, [String(name)]; handles = handle)[1]
    r isa ADSError && throw(r)
    return r::_SymEntry
end

# Verwirft nach einem Fehler mit Code `code` den Eintrag `e`, sofern ihn nicht schon eine
# andere Task ersetzt hat. Bei 0x711 (neues SPS-Programm) zusätzlich alle Einträge ohne
# Handle (deren Info kann veraltet sein) und `symgen` erhöhen; Einträge mit Handle bleiben,
# bis sie selbst einen Veraltet-Fehler melden. Den ganzen Cache zu leeren würde Handles
# verlieren, die eine andere Task nach dem Programmwechsel schon gültig geholt hat.
# Der verworfene Handle wird nicht freigegeben (er gilt als ungültig; eine Freigabe
# könnte nach einem Programmwechsel eine neu vergebene gleiche Nummer treffen).
# Auf Hardware ungeprüft: ob TwinCAT nach 0x711 alte Handles selbst aufräumt.
function _invalidate!(plc::ADSConnection, key::String, e::_SymEntry, code::Integer)
    lock(plc.lock) do
        cur = get(plc.symcache, key, nothing)
        cur == e || return nothing
        delete!(plc.symcache, key)
        if code == 0x0711
            filter!(kv -> last(kv).hashandle, plc.symcache)
            plc.symgen += 1
        end
        return nothing
    end
end

# Gibt Handles frei (best effort, Fehler werden verschluckt): einer per Write, mehrere
# per Sum-Write auf ADSIGRP_SYM_RELEASEHND.
function _release_handles(plc::ADSConnection, hs::Vector{UInt32}; kw...)
    isempty(hs) && return nothing
    try
        if length(hs) == 1
            _write_raw(plc, ADSIGRP_SYM_RELEASEHND, 0, encode(hs[1]), "release handle"; kw...)
        else
            _sum_write(plc, [(ADSIGRP_SYM_RELEASEHND, UInt32(0), encode(h)) for h in hs],
                       "release handles"; kw...)
        end
    catch e
        e isa InterruptException && rethrow()
    end
    return nothing
end

# Führt `f(entry)` aus; bei einem Veraltet-Code wird der Eintrag verworfen, neu geholt
# und `f` genau einmal wiederholt.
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
# Öffentliche Funktionen
# ---------------------------------------------------------------------------

"""
    symbolinfo(plc, name) -> SymbolInfo

Symbolinformation der Variablen `name` (z. B. `"MAIN.nCount"`; Groß-/Kleinschreibung
egal) über `ADSIGRP_SYM_INFOBYNAMEEX`. Das Ergebnis wird in der Verbindung gecacht und
erst neu geholt, nachdem ein Zugriff einen Veraltet-Fehler (z. B. 0x711) gemeldet hat. Unbekanntes Symbol:
`ADSError(0x710)` (siehe `isnotfound`).
"""
symbolinfo(plc::ADSConnection, name::AbstractString) = _symentry(plc, name; handle = false).info

# Typbeschreibung für einen typisierten Zugriff mit Julia-Typ `T`.
function _ptype_for(::Type{T}, e::_SymEntry) where {T}
    pt = e.ptype
    pt isa PLCType && juliatype(pt) === T && return pt
    sz = Int(e.info.size)
    if T isa DataType && T <: PLCFixed
        q = plctype(T)
        plc_sizeof(q) == sz || throw(ArgumentError(
            "$(e.info.name): $T hat $(plc_sizeof(q)) Byte, die SPS-Variable " *
            "($(e.info.typename)) $sz Byte"))
        return q
    end
    T === Vector{UInt8} && return PLCRaw(sz)
    pt isa ArgumentError && _ptype(e)
    throw(ArgumentError("$(e.info.name) ist $(e.info.typename) " *
                        "(Julia: $(juliatype(pt::PLCType))) und lässt sich nicht als $T lesen"))
end

# Typbeschreibung zum Schreiben von `x`.
function _write_ptype(e::_SymEntry, x)
    pt = e.ptype
    pt isa PLCType && return pt
    sz = Int(e.info.size)
    x isa AbstractVector{UInt8} && length(x) == sz && return PLCRaw(sz)
    x isa PLCFixed && plc_sizeof(typeof(x)) == sz && return plctype(typeof(x))
    return _ptype(e)        # wirft
end

_read_entry(plc::ADSConnection, e::_SymEntry, pt::PLCType, name::AbstractString) =
    decode(pt, _read_raw(plc, ADSIGRP_SYM_VALBYHND, e.handle, plc_sizeof(pt), "read $name";
                         conngen = e.conngen);
           encoding = plc.string_encoding)

"""
    read(plc::ADSConnection, name::AbstractString) -> Any
    read(plc::ADSConnection, name::AbstractString, T::Type) -> T

Liest die SPS-Variable `name` über ihren Handle (`ADSIGRP_SYM_VALBYHND`). Handle und
Symbolinformation werden beim ersten Zugriff geholt und gecacht.

Ohne `T` bestimmt der Typ aus der Symbolinformation das Ergebnis (bewusst typinstabil,
siehe [`parse_plctype`](@ref); unbekannte Typen ergeben `Vector{UInt8}`).
Mit `T` ist der Aufruf typstabil: `T` muss zum SPS-Typ passen (`Int16` für INT, `String`
für STRING(n)/WSTRING(n), `Vector{Int16}` für `ARRAY [..] OF INT`, `Matrix{Float32}` für
ein 2D-Array aus REAL, …). Ein [`PLCFixed`](@ref)-Typ gleicher Größe ist immer erlaubt
(Bytes werden umgedeutet), `Vector{UInt8}` liefert immer die rohen Bytes. Sonst
`ArgumentError`.

Hat die SPS das Programm neu geladen (0x711) oder ist der Handle unbekannt (0x710,
0x70C), werden Handle und Symbolinformation neu geholt und der Zugriff einmal
wiederholt; schlägt er wieder fehl, wird der Fehler durchgereicht.
"""
Base.read(plc::ADSConnection, name::AbstractString) =
    _with_symbol(e -> _read_entry(plc, e, _ptype(e), name), plc, name)

function Base.read(plc::ADSConnection, name::AbstractString, ::Type{T}) where {T}
    return _with_symbol(e -> _read_entry(plc, e, _ptype_for(T, e), name)::T, plc, name)::T
end

"""
    write(plc::ADSConnection, name::AbstractString, x) -> nothing

Schreibt `x` in die SPS-Variable `name` über ihren Handle. `x` wird auf den SPS-Typ aus
der Symbolinformation konvertiert: Zahlen per `convert` (außerhalb des Bereichs oder
Float → Ganzzahl nicht exakt: `InexactError`), Strings mit Längen- und Zeichenprüfung,
Arrays mit Größenprüfung (`ArgumentError`). Bei unbekannten SPS-Typen sind rohe Bytes
oder ein [`PLCFixed`](@ref)-Wert passender Größe erlaubt.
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

Verweis auf eine SPS-Variable, der sich wie ein `Ref` verhält: `sym[]` liest (Ergebnis
vom Typ `T`), `sym[] = x` schreibt. Erzeugt mit `plc[name]` (T aus der
Symbolinformation, typinstabil) oder [`symbol`](@ref)`(plc, name, T)` (typstabil).
Handle und Typ kommen aus dem Cache der Verbindung.
"""
struct ADSSymbol{T}
    plc::ADSConnection
    name::String
end

"""
    getindex(plc::ADSConnection, name::AbstractString) -> ADSSymbol

`plc["MAIN.nCount"]`: [`ADSSymbol`](@ref) mit dem Julia-Typ aus der Symbolinformation.
"""
function Base.getindex(plc::ADSConnection, name::AbstractString)
    T = juliatype(_ptype(_symentry(plc, name)))
    return ADSSymbol{T}(plc, String(name))
end

"""
    symbol(plc, name) -> ADSSymbol
    symbol(plc, name, T::Type) -> ADSSymbol{T}

Erzeugt ein [`ADSSymbol`](@ref). Mit `T` typstabil; prüft sofort, dass `T` zur
SPS-Variablen passt (Regeln wie bei `read(plc, name, T)`).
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

Symbolinformation der Variablen hinter `sym`.
"""
symbolinfo(s::ADSSymbol) = symbolinfo(s.plc, s.name)

function Base.show(io::IO, s::ADSSymbol{T}) where {T}
    print(io, "ADSSymbol{", T, "}(", repr(s.name), " @ ", s.plc.target, ')')
end
