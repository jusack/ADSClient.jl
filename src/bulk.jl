# Sum-Kommandos: mehrere Zugriffe in einem ReadWrite, roh und über Symbolnamen.
#
# Layouts (IndexOffset = Anzahl N der Unterkommandos) nach den Kommentaren zu
# ADSIGRP_SUMUP_* in AdsDef.h aus Beckhoff/ADS, © 2015 Beckhoff Automation GmbH & Co. KG,
# MIT:
#   0xF080 READ:      W = N×(Group, Offset, Länge)
#                     R = N×Ergebnis, danach die Daten aller Einträge in angefragter Länge
#   0xF081 WRITE:     W = N×(Group, Offset, Länge), danach alle Daten
#                     R = N×Ergebnis
#   0xF082 READWRITE: W = N×(Group, Offset, Leselänge, Schreiblänge), danach alle Schreibdaten
#                     R = N×(Ergebnis, Länge), danach die Daten in gelieferter Länge
# Alle Felder UInt32, Little-Endian. Die Obergrenze von 500 Unterkommandos und die
# Begrenzung der Antwort durch den Router-Speicher (Standard 2048 kB) sind Angaben aus
# Beckhoff Infosys.
# Auf Hardware ungeprüft: ob TwinCAT bei 0xF080 auch für fehlgeschlagene Einträge Daten
# in voller angefragter Länge liefert (hier verlangt) und ob es bei 0xF082 für
# fehlgeschlagene Einträge die Länge 0 meldet (hier nur: Länge ≤ Leselänge).

"Höchstzahl der Unterkommandos je Sum-Kommando (Angabe aus Beckhoff Infosys)."
const SUM_MAX_ENTRIES = 500
"Obergrenze für Anfrage- und Antwortgröße eines Sum-Kommandos in Byte (deutlich unter den 2048 kB des Routers)."
const SUM_MAX_BYTES = 512 * 1024

"""
    SumResult

Ergebnis eines Unterkommandos: `(result::UInt32, data::Vector{UInt8})`. `result == 0`
heißt Erfolg; sonst ist `data` leer bzw. ohne Bedeutung.
"""
const SumResult = NamedTuple{(:result, :data),Tuple{UInt32,Vector{UInt8}}}

# Teilt Einträge in Gruppen: höchstens `max_entries` je Gruppe, Anfrage- und
# Antwortgröße höchstens `max_bytes`. Ein Eintrag, der allein zu groß ist, bildet eine
# eigene Gruppe (das Gerät entscheidet dann).
function _chunks(reqsz::Vector{Int}, respsz::Vector{Int}, max_entries::Integer, max_bytes::Integer)
    max_entries >= 1 || throw(ArgumentError("max_entries muss ≥ 1 sein: $max_entries"))
    max_bytes >= 1 || throw(ArgumentError("max_bytes muss ≥ 1 sein: $max_bytes"))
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
            "$c: Sum-Read-Antwort hat $(length(resp)) statt $readlen Byte"))
        r = _Reader(resp, "Sum-Read-Antwort")
        results = UInt32[_read(r, UInt32, "Ergebnis") for _ in 1:m]
        for (j, k) in enumerate(rg)
            out[k] = (result = results[j], data = _readbytes(r, reqs[k][3], "Daten"))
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
            "$c: Sum-Write-Antwort hat $(length(resp)) statt $(4m) Byte"))
        r = _Reader(resp, "Sum-Write-Antwort")
        for k in rg
            out[k] = (result = _read(r, UInt32, "Ergebnis"), data = UInt8[])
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
        r = _Reader(resp, "Sum-ReadWrite-Antwort")
        results = Vector{UInt32}(undef, m)
        lens = Vector{UInt32}(undef, m)
        for j in 1:m
            results[j] = _read(r, UInt32, "Ergebnis")
            lens[j] = _read(r, UInt32, "Länge")
            lens[j] <= reqs[rg[j]][3] || throw(ProtocolError(
                "$c: Eintrag $(rg[j]) liefert $(lens[j]) Byte, angefragt $(reqs[rg[j]][3])"))
        end
        total = sum(Int, lens)
        _remaining(r) == total || throw(ProtocolError(
            "$c: Sum-ReadWrite-Antwort hat $(_remaining(r)) Byte Daten, gemeldet $total"))
        for (j, k) in enumerate(rg)
            out[k] = (result = results[j], data = _readbytes(r, lens[j], "Daten"))
        end
    end
    return out
end

"""
    sum_read(plc, requests; max_entries = SUM_MAX_ENTRIES, max_bytes = SUM_MAX_BYTES) -> Vector{SumResult}

Mehrere Lesezugriffe in einem Sum-Kommando (`ADSIGRP_SUMUP_READ`). `requests` enthält
je Eintrag `(group, offset, length)`. Ergebnis je Eintrag `(result, data)`; bei
`result == 0` hat `data` genau `length` Byte.

Mehr als `max_entries` Einträge oder mehr als `max_bytes` Byte Anfrage bzw. Antwort
werden automatisch auf mehrere Sum-Kommandos verteilt (je ein Roundtrip). Die Antwort
wird streng geprüft (`ProtocolError` bei falscher Länge). Fehler des ganzen Kommandos:
`ADSError`. Leere `requests`: leeres Ergebnis ohne Netzwerkzugriff.
"""
function sum_read(plc::ADSConnection, requests; max_entries::Integer = SUM_MAX_ENTRIES,
                  max_bytes::Integer = SUM_MAX_BYTES)
    reqs = NTuple{3,UInt32}[(_u32(g, "IndexGroup"), _u32(o, "IndexOffset"), _u32(n, "Länge"))
                            for (g, o, n) in requests]
    return _sum_read(plc, reqs, "sum_read"; max_entries, max_bytes)
end

"""
    sum_write(plc, requests; max_entries = SUM_MAX_ENTRIES, max_bytes = SUM_MAX_BYTES) -> Vector{SumResult}

Mehrere Schreibzugriffe in einem Sum-Kommando (`ADSIGRP_SUMUP_WRITE`). `requests`
enthält je Eintrag `(group, offset, data::AbstractVector{UInt8})`. Ergebnis je Eintrag
`(result, data)` mit leerem `data`. Aufteilung und Prüfung wie bei [`sum_read`](@ref).
"""
function sum_write(plc::ADSConnection, requests; max_entries::Integer = SUM_MAX_ENTRIES,
                   max_bytes::Integer = SUM_MAX_BYTES)
    reqs = Tuple{UInt32,UInt32,Vector{UInt8}}[
        (_u32(g, "IndexGroup"), _u32(o, "IndexOffset"), Vector{UInt8}(d)) for (g, o, d) in requests]
    return _sum_write(plc, reqs, "sum_write"; max_entries, max_bytes)
end

"""
    sum_readwrite(plc, requests; max_entries = SUM_MAX_ENTRIES, max_bytes = SUM_MAX_BYTES) -> Vector{SumResult}

Mehrere ReadWrite-Zugriffe in einem Sum-Kommando (`ADSIGRP_SUMUP_READWRITE`).
`requests` enthält je Eintrag `(group, offset, readlen, data::AbstractVector{UInt8})`.
Ergebnis je Eintrag `(result, data)`, `data` höchstens `readlen` Byte (gelieferte Länge).
Aufteilung und Prüfung wie bei [`sum_read`](@ref).
"""
function sum_readwrite(plc::ADSConnection, requests; max_entries::Integer = SUM_MAX_ENTRIES,
                       max_bytes::Integer = SUM_MAX_BYTES)
    reqs = Tuple{UInt32,UInt32,UInt32,Vector{UInt8}}[
        (_u32(g, "IndexGroup"), _u32(o, "IndexOffset"), _u32(rl, "Leselänge"), Vector{UInt8}(d))
        for (g, o, rl, d) in requests]
    return _sum_readwrite(plc, reqs, "sum_readwrite"; max_entries, max_bytes)
end

# ---------------------------------------------------------------------------
# Über Symbolnamen
# ---------------------------------------------------------------------------

"""
    ADSBulkError(op, errors)

Fehler eines Sammelzugriffs: `errors` ist die Liste `name => ADSError` ALLER
fehlgeschlagenen Einträge; die übrigen Einträge waren erfolgreich (beim Schreiben:
wurden geschrieben). Kann der Client die Daten eines Eintrags nicht dekodieren (z. B.
TOD-Wert über 24 h, Typ passt nicht zur gemeldeten Größe), steht dort
`ADSError(0x706)` mit der Ursache im Kontext; die übrigen Einträge sind davon nicht
betroffen.
"""
struct ADSBulkError <: Exception
    op::String
    errors::Vector{Pair{String,ADSError}}
end

function Base.showerror(io::IO, e::ADSBulkError)
    print(io, "ADSBulkError: ", e.op, ": ", length(e.errors), " Einträge fehlgeschlagen")
    for (name, err) in e.errors
        print(io, "\n  ", name, " => 0x", string(err.code; base = 16, pad = 4), " (",
              error_name(err.code), "): ", error_description(err.code))
    end
end

function _check_onerror(onerror::Symbol)
    onerror in (:throw, :return) || throw(ArgumentError(
        "onerror muss :throw oder :return sein, nicht $(repr(onerror))"))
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

# Nummer der Verbindung, zu der die Handles der Einträge `idx` gehören. Stammen sie aus
# verschiedenen Verbindungen (Neuaufbau mitten im Zugriff), ist der Zugriff ungültig.
function _common_conngen(entries, idx::Vector{Int}, ctx::AbstractString)
    gen = (entries[idx[1]]::_SymEntry).conngen
    all(i -> (entries[i]::_SymEntry).conngen == gen, idx) || throw(ADSError(_CONN_LOST,
        _ctx(ctx, "Verbindung wurde während des Zugriffs neu aufgebaut")))
    return gen
end

# Liest die Werte der Einträge `idx` in einem Sum-Read über ihre Handles (gebunden an die
# Verbindung der Handles). Ein Fehler des ganzen Kommandos mit Veraltet-Code wird auf alle
# Einträge verteilt.
function _sum_read_values(plc::ADSConnection, entries, idx::Vector{Int})
    ctx = "read ($(length(idx)) Symbole)"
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

# Kern des Sammel-Lesens: füllt `out` mit Werten bzw. ADSError. Einträge mit
# Veraltet-Code werden verworfen, neu aufgelöst (in `entries` ersetzt) und einmal neu
# gelesen. Ein Eintrag, dessen Typ oder Daten der Client nicht dekodieren kann, wird zum
# Fehler nur dieses Eintrags (`ADSError(0x706)`, siehe `_entry_data_error`).
function _bulk_read!(out::AbstractVector, plc::ADSConnection, names::Vector{String},
                     entries::Vector{Union{_SymEntry,ADSError}})
    # Einträge ohne verwertbare Typbeschreibung gar nicht erst lesen.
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

Liest mehrere SPS-Variablen mit einem Sum-Kommando (Typen aus der Symbolinformation wie
bei `read(plc, name)`). Fehlende Handles und Symbolinformationen werden beim ersten
Aufruf gebündelt geholt und gecacht; danach ist es genau EIN Roundtrip je Aufruf,
solange alles in ein Sum-Kommando passt (500 Einträge, [`SUM_MAX_BYTES`](@ref)).
Veraltete Handles (0x711, 0x710, 0x70C) werden transparent erneuert.

Fehler einzelner Einträge (auch nicht dekodierbare Daten, siehe [`ADSBulkError`](@ref)):
mit `onerror = :throw` ein `ADSBulkError` mit allen fehlgeschlagenen Namen, mit
`onerror = :return` steht an deren Stelle der `ADSError`. Fehler der ganzen Anfrage
(Verbindung, Zeitüberschreitung) werden immer geworfen. Für zyklisches Lesen siehe
[`SymbolGroup`](@ref).
"""
function Base.read(plc::ADSConnection, names::AbstractVector{<:AbstractString};
                   onerror::Symbol = :throw)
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

Schreibt mehrere SPS-Variablen mit einem Sum-Kommando, z. B.
`write(plc, ["MAIN.a" => 1, "MAIN.b" => 2.0])`. Konvertierung wie bei
`write(plc, name, x)`; Konvertierungsfehler werden vor dem Senden gemeldet (dann wird
nichts geschrieben). Fehler einzelner Einträge wie beim Sammel-Lesen: `onerror = :throw`
wirft [`ADSBulkError`](@ref) (gibt sonst `nothing` zurück), `onerror = :return` liefert
je Eintrag `nothing` oder den `ADSError`.
"""
function Base.write(plc::ADSConnection, pairs::AbstractVector{<:Pair{<:AbstractString}};
                    onerror::Symbol = :throw)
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
                    # Im ersten Durchgang: vor dem Senden melden, nichts wird geschrieben.
                    # Im zweiten (Typ nach Programmwechsel geändert) sind andere Einträge
                    # schon geschrieben: Fehler nur dieses Eintrags.
                    (attempt == 2 && _is_decode_error(err)) || rethrow()
                    out[i] = _entry_data_error("write $(ns[i])", err)
                    continue
                end
                push!(reqs, (ADSIGRP_SYM_VALBYHND, e.handle, data))
                push!(sent, i)
            end
            todo = sent
            isempty(todo) && break
            ctx = "write ($(length(todo)) Symbole)"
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

Vorbereitete Gruppe von SPS-Variablen für zyklisches Lesen. Der Konstruktor holt alle
Handles und Symbolinformationen (gebündelt) und wirft bei unbekannten Symbolen einen
[`ADSBulkError`](@ref) (mit `onerror = :return` bleiben sie als `ADSError` stehen).

`read(group)` liest alle Werte mit genau einem Sum-Read (ohne Namensauflösung und
Cache-Zugriffe) und liefert einen `Vector{Any}` bzw. bei benannter Form ein
`NamedTuple`. `read!(group, values)` füllt einen vorhandenen Vektor. Veraltete Handles
(z. B. nach neuem SPS-Programm, 0x711) werden transparent erneuert, ebenso nach einem
Neuaufbau der Verbindung (siehe [`ADSConnection`](@ref)); ein Zyklus, während dessen die
Verbindung abbricht, wirft den Verbindungsfehler und wird nicht wiederholt. Mehrere Tasks
dürfen dieselbe Gruppe lesen; ihre Aufrufe laufen nacheinander.
"""
mutable struct SymbolGroup{K}             # K: `nothing` oder Tupel der Feldnamen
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

SymbolGroup(plc::ADSConnection, names::AbstractVector{<:AbstractString}; onerror::Symbol = :throw) =
    _symbolgroup(plc, String[String(n) for n in names], nothing, onerror)

SymbolGroup(plc::ADSConnection, spec::NamedTuple{K,<:Tuple{Vararg{AbstractString}}};
            onerror::Symbol = :throw) where {K} =
    _symbolgroup(plc, String[String(v) for v in values(spec)], K, onerror)

SymbolGroup(plc::ADSConnection, spec::Tuple{Vararg{Pair{Symbol,<:AbstractString}}};
            onerror::Symbol = :throw) =
    SymbolGroup(plc, NamedTuple{map(first, spec)}(map(last, spec)); onerror)

Base.length(g::SymbolGroup) = length(g.names)

function Base.show(io::IO, g::SymbolGroup)
    print(io, "SymbolGroup(", length(g.names), " Symbole @ ", g.plc.target, ')')
end

"""
    read!(group::SymbolGroup, values::AbstractVector) -> values

Liest alle Werte der Gruppe nach `values` (Länge = Anzahl Symbole). Fehlerbehandlung
nach `onerror` der Gruppe.
"""
function Base.read!(g::SymbolGroup, values::AbstractVector)
    length(values) == length(g.names) || throw(ArgumentError(
        "values hat $(length(values)) Einträge, die Gruppe $(length(g.names))"))
    isempty(values) && return values
    lock(g.lock) do
        # Zuerst ggf. neu verbinden: ein Neuaufbau erhöht `symgen`, die Gruppe holt dann ihre
        # Handles neu, statt im ersten Zyklus danach an Handles der alten Verbindung zu scheitern.
        _ensure_connected(g.plc, "read (SymbolGroup)")
        gen = @lock g.plc.lock g.plc.symgen
        if gen != g.gen
            # Programmwechsel an anderer Stelle erkannt: Einträge neu aus dem Cache holen.
            g.entries = _resolve!(g.plc, g.names)
            g.gen = gen
        end
        _bulk_read!(values, g.plc, g.names, g.entries)
    end
    return _finish(values, g.names, g.onerror, "read")
end

"""
    read(group::SymbolGroup) -> Vector{Any} oder NamedTuple

Liest alle Werte der Gruppe mit einem Sum-Read, siehe [`SymbolGroup`](@ref).
"""
Base.read(g::SymbolGroup{nothing}) = read!(g, Vector{Any}(undef, length(g.names)))

Base.read(g::SymbolGroup{K}) where {K} =
    NamedTuple{K}(Tuple(read!(g, Vector{Any}(undef, length(g.names)))))
