# Symbolinformation: `SymbolInfo` und der `AdsSymbolEntry` aus ADSIGRP_SYM_INFOBYNAMEEX.
#
# Reine Funktionen ohne Netzwerk; Client und Mockserver benutzen denselben Code.
# Layout des Kopfs (30 Byte, gepackt) nach AdsDef.h aus Beckhoff/ADS,
# © 2015 Beckhoff Automation GmbH & Co. KG, MIT:
#   entryLength u32, iGroup u32, iOffs u32, size u32, dataType u32, flags u32,
#   nameLength u16, typeLength u16, commentLength u16,
# danach Name, Typname und Kommentar, jeweils nullterminiert (die Längen zählen die Null
# nicht mit). `entryLength` umfasst den ganzen Eintrag; echte Steuerungen hängen nach dem
# Kommentar weitere Daten an, die hier übersprungen werden.

"Größe des festen Kopfs eines `AdsSymbolEntry` in Byte."
const SYMBOL_ENTRY_HEADER_SIZE = 30

"""
    SymbolInfo

Symbolinformation einer SPS-Variablen (aus `ADSIGRP_SYM_INFOBYNAMEEX`):

- `name`, `typename`, `comment`: Strings, wie von der SPS gemeldet
- `size`: Größe in Byte
- `group`, `offset`: IndexGroup/IndexOffset des Speicherplatzes
- `datatype`: ADS-Datentyp-Id (Rohwert)
- `flags`: Symbol-Flags (Rohwert, z. B. Bit 5 = schreibgeschützt laut AdsDef.h)

Siehe [`symbolinfo`](@ref).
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
          " Byte @ 0x", string(si.group; base = 16, pad = 4), ":0x",
          string(si.offset; base = 16), ')')
end

# Text aus der Symbolinformation: gültiges UTF-8 wird so übernommen, sonst als
# Windows-1252 gelesen (reines ASCII ist in beiden gleich).
# Auf Hardware ungeprüft: in welcher Kodierung TwinCAT Namen/Kommentare hier liefert.
function _symtext(b::Vector{UInt8})
    s = String(copy(b))
    return isvalid(s) ? s : _cp1252_decode(b)
end

"""
    parse_symbol_entry(bytes) -> SymbolInfo

Liest einen `AdsSymbolEntry` (Antwort auf `ADSIGRP_SYM_INFOBYNAMEEX`). Alle Längen werden
vor dem Lesen gegen die vorhandenen Bytes geprüft; `entryLength` muss Kopf, Texte und
Nullbytes umfassen und darf nicht über die Daten hinausgehen. Bytes nach `entryLength`
und Zusatzdaten innerhalb von `entryLength` nach dem Kommentar werden ignoriert.
Verstöße: `ProtocolError`.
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
        "AdsSymbolEntry: entryLength $entrylen kleiner als Kopf und Texte ($needed Byte)"))
    entrylen <= length(bytes) || throw(ProtocolError(
        "AdsSymbolEntry: entryLength $entrylen größer als die Daten ($(length(bytes)) Byte)"))
    function text(n, field)
        b = _readbytes(r, n, field)
        _read(r, UInt8, "Nullbyte nach $field") == 0x00 ||
            throw(ProtocolError("AdsSymbolEntry: $field nicht nullterminiert"))
        return _symtext(b)
    end
    name = text(namelen, "Name")
    typename = text(typelen, "Typname")
    comment = text(commentlen, "Kommentar")
    return SymbolInfo(name, typename, size, group, offset, datatype, flags, comment)
end

"""
    encode_symbol_entry(info::SymbolInfo; extra = UInt8[]) -> Vector{UInt8}

Gegenstück zu [`parse_symbol_entry`](@ref) (für den Mockserver): Kopf, Name, Typname und
Kommentar als UTF-8, nullterminiert, danach `extra`; `entryLength` umfasst alles.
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

# Eintrag im Symbol-Cache einer Verbindung. `ptype` ist die Typbeschreibung aus der
# Symbolinformation oder der Fehler, den `parse_plctype` dabei geworfen hat (wird erst
# beim untypisierten Zugriff gemeldet). `hashandle == false`: nur Info, kein Handle.
# `conngen`: Nummer der Verbindung, auf der der Handle geholt wurde; Zugriffe über den
# Handle sind an genau diese Verbindung gebunden.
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
