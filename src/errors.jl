# Fehlertypen und Tabelle der ADS-Rückgabecodes.
#
# Nummern und Bezeichner sind Schnittstellen-Fakten aus der Tabelle der ADS-Rückgabecodes
# in Beckhoff Infosys (https://infosys.beckhoff.com/content/1033/tc3_ads_intro/374277003.html)
# sowie, für die zusätzlichen Namen in `ERROR_ALIASES`, nach AdsDef.h aus Beckhoff/ADS,
# © 2015 Beckhoff Automation GmbH & Co. KG, MIT. Die Beschreibungen sind eigene Kurztexte.

"""
    ADSError(code, context = "")

Vom Gerät, Router oder Client gemeldeter ADS-Fehler. `code` ist der ADS-Rückgabecode,
`context` beschreibt kurz den Aufruf (z. B. `"read MAIN.nCount"`).
"""
struct ADSError <: Exception
    code::UInt32
    context::String
end

ADSError(code::Integer) = ADSError(code, "")

"""
    ProtocolError(msg)

Ungültige oder unerwartete Daten aus dem Netz (falsche Längen, zu kurze Pakete usw.).
"""
struct ProtocolError <: Exception
    msg::String
end

Base.showerror(io::IO, e::ProtocolError) = print(io, "ProtocolError: ", e.msg)

"""
    ERRORS

Tabelle `code => (name, beschreibung)` aller bekannten ADS-Rückgabecodes.
"""
const ERRORS = Dict{UInt32,Tuple{String,String}}(
    # --- global (0x0…) ---
    0x0000 => ("ERR_NOERROR", "kein Fehler"),
    0x0001 => ("ERR_INTERNAL", "interner Fehler"),
    0x0002 => ("ERR_NORTIME", "keine Echtzeit verfügbar"),
    0x0003 => ("ERR_ALLOCLOCKEDMEM", "gesperrter Speicher konnte nicht reserviert werden"),
    0x0004 => ("ERR_INSERTMAILBOX", "Nachricht passt nicht mehr in die Mailbox"),
    0x0005 => ("ERR_WRONGRECEIVEHMSG", "unerwartete Nachricht empfangen"),
    0x0006 => ("ERR_TARGETPORTNOTFOUND", "Ziel-AMS-Port nicht gefunden"),
    0x0007 => ("ERR_TARGETMACHINENOTFOUND", "Zielrechner nicht gefunden"),
    0x0008 => ("ERR_UNKNOWNCMDID", "unbekannte Kommando-Id"),
    0x0009 => ("ERR_BADTASKID", "ungültige Task-Id"),
    0x000A => ("ERR_NOIO", "kein I/O verfügbar"),
    0x000B => ("ERR_UNKNOWNAMSCMD", "unbekanntes AMS-Kommando"),
    0x000C => ("ERR_WIN32ERROR", "Fehler im Win32-Subsystem"),
    0x000D => ("ERR_PORTNOTCONNECTED", "Port nicht verbunden"),
    0x000E => ("ERR_INVALIDAMSLENGTH", "ungültige AMS-Länge"),
    0x000F => ("ERR_INVALIDAMSNETID", "ungültige AMS-NetId"),
    0x0010 => ("ERR_LOWINSTLEVEL", "Installationsstufe zu niedrig"),
    0x0011 => ("ERR_NODEBUGINTAVAILABLE", "Debugging nicht verfügbar"),
    0x0012 => ("ERR_PORTDISABLED", "Port deaktiviert"),
    0x0013 => ("ERR_PORTALREADYCONNECTED", "Port bereits verbunden"),
    0x0014 => ("ERR_AMSSYNC_W32ERROR", "AMS-Sync: Win32-Fehler"),
    0x0015 => ("ERR_AMSSYNC_TIMEOUT", "AMS-Sync: Zeitüberschreitung"),
    0x0016 => ("ERR_AMSSYNC_AMSERROR", "AMS-Sync: AMS-Fehler"),
    0x0017 => ("ERR_AMSSYNC_NOINDEXINMAP", "AMS-Sync: keine Zuordnung für die Invoke-Id"),
    0x0018 => ("ERR_INVALIDAMSPORT", "ungültiger AMS-Port"),
    0x0019 => ("ERR_NOMEMORY", "kein Speicher frei"),
    0x001A => ("ERR_TCPSEND", "Fehler beim Senden über TCP"),
    0x001B => ("ERR_HOSTUNREACHABLE", "Host nicht erreichbar"),
    0x001C => ("ERR_INVALIDAMSFRAGMENT", "ungültiges AMS-Fragment"),
    0x001D => ("ERR_TLSSEND", "Fehler beim Senden über TLS"),
    0x001E => ("ERR_ACCESSDENIED", "Zugriff verweigert"),
    # --- Router (0x500…) ---
    0x0500 => ("ROUTERERR_NOLOCKEDMEMORY", "Router: kein gesperrter Speicher verfügbar"),
    0x0501 => ("ROUTERERR_RESIZEMEMORY", "Router: Speichergröße konnte nicht geändert werden"),
    0x0502 => ("ROUTERERR_MAILBOXFULL", "Router: Mailbox voll"),
    0x0503 => ("ROUTERERR_DEBUGBOXFULL", "Router: Debug-Mailbox voll"),
    0x0504 => ("ROUTERERR_UNKNOWNPORTTYPE", "Router: unbekannter Porttyp"),
    0x0505 => ("ROUTERERR_NOTINITIALIZED", "Router nicht initialisiert"),
    0x0506 => ("ROUTERERR_PORTALREADYINUSE", "Router: Portnummer bereits vergeben"),
    0x0507 => ("ROUTERERR_NOTREGISTERED", "Router: Port nicht registriert"),
    0x0508 => ("ROUTERERR_NOMOREQUEUES", "Router: Höchstzahl an Ports erreicht"),
    0x0509 => ("ROUTERERR_INVALIDPORT", "Router: ungültiger Port"),
    0x050A => ("ROUTERERR_NOTACTIVATED", "Router nicht aktiv"),
    0x050B => ("ROUTERERR_FRAGMENTBOXFULL", "Router: Mailbox für Fragmente voll"),
    0x050C => ("ROUTERERR_FRAGMENTTIMEOUT", "Router: Zeitüberschreitung bei Fragmenten"),
    0x050D => ("ROUTERERR_TOBEREMOVED", "Router: Port wird entfernt"),
    # --- allgemeine ADS-Fehler, Gerät (0x700…) ---
    0x0700 => ("ADSERR_DEVICE_ERROR", "allgemeiner Gerätefehler"),
    0x0701 => ("ADSERR_DEVICE_SRVNOTSUPP", "Dienst wird vom Server nicht unterstützt"),
    0x0702 => ("ADSERR_DEVICE_INVALIDGRP", "ungültige IndexGroup"),
    0x0703 => ("ADSERR_DEVICE_INVALIDOFFSET", "ungültiger IndexOffset"),
    0x0704 => ("ADSERR_DEVICE_INVALIDACCESS", "Lesen oder Schreiben nicht erlaubt"),
    0x0705 => ("ADSERR_DEVICE_INVALIDSIZE", "falsche Datengröße"),
    0x0706 => ("ADSERR_DEVICE_INVALIDDATA", "ungültige Daten"),
    0x0707 => ("ADSERR_DEVICE_NOTREADY", "Gerät nicht bereit"),
    0x0708 => ("ADSERR_DEVICE_BUSY", "Gerät beschäftigt"),
    0x0709 => ("ADSERR_DEVICE_INVALIDCONTEXT", "ungültiger Kontext"),
    0x070A => ("ADSERR_DEVICE_NOMEMORY", "Gerät: kein Speicher frei"),
    0x070B => ("ADSERR_DEVICE_INVALIDPARM", "ungültige Parameter"),
    0x070C => ("ADSERR_DEVICE_NOTFOUND", "nicht gefunden"),
    0x070D => ("ADSERR_DEVICE_SYNTAX", "Syntaxfehler"),
    0x070E => ("ADSERR_DEVICE_INCOMPATIBLE", "Objekte passen nicht zusammen"),
    0x070F => ("ADSERR_DEVICE_EXISTS", "Objekt existiert bereits"),
    0x0710 => ("ADSERR_DEVICE_SYMBOLNOTFOUND", "Symbol nicht gefunden"),
    0x0711 => ("ADSERR_DEVICE_SYMBOLVERSIONINVALID", "Symbolversion ungültig"),
    0x0712 => ("ADSERR_DEVICE_INVALIDSTATE", "Gerät im falschen Zustand"),
    0x0713 => ("ADSERR_DEVICE_TRANSMODENOTSUPP", "Transmodus nicht unterstützt"),
    0x0714 => ("ADSERR_DEVICE_NOTIFYHNDINVALID", "Notification-Handle ungültig"),
    0x0715 => ("ADSERR_DEVICE_CLIENTUNKNOWN", "Notification-Client nicht registriert"),
    0x0716 => ("ADSERR_DEVICE_NOMOREHDLS", "keine weiteren Handles verfügbar"),
    0x0717 => ("ADSERR_DEVICE_INVALIDWATCHSIZE", "Größe für die Überwachung zu groß"),
    0x0718 => ("ADSERR_DEVICE_NOTINIT", "Gerät nicht initialisiert"),
    0x0719 => ("ADSERR_DEVICE_TIMEOUT", "Zeitüberschreitung im Gerät"),
    0x071A => ("ADSERR_DEVICE_NOINTERFACE", "Schnittstellenabfrage fehlgeschlagen"),
    0x071B => ("ADSERR_DEVICE_INVALIDINTERFACE", "falsche Schnittstelle angefordert"),
    0x071C => ("ADSERR_DEVICE_INVALIDCLSID", "ungültige Klassen-Id"),
    0x071D => ("ADSERR_DEVICE_INVALIDOBJID", "ungültige Objekt-Id"),
    0x071E => ("ADSERR_DEVICE_PENDING", "Anfrage noch in Bearbeitung"),
    0x071F => ("ADSERR_DEVICE_ABORTED", "Anfrage abgebrochen"),
    0x0720 => ("ADSERR_DEVICE_WARNING", "Warnung"),
    0x0721 => ("ADSERR_DEVICE_INVALIDARRAYIDX", "ungültiger Array-Index"),
    0x0722 => ("ADSERR_DEVICE_SYMBOLNOTACTIVE", "Symbol nicht aktiv"),
    0x0723 => ("ADSERR_DEVICE_ACCESSDENIED", "Zugriff verweigert"),
    0x0724 => ("ADSERR_DEVICE_LICENSENOTFOUND", "Lizenz fehlt"),
    0x0725 => ("ADSERR_DEVICE_LICENSEEXPIRED", "Lizenz abgelaufen"),
    0x0726 => ("ADSERR_DEVICE_LICENSEEXCEEDED", "Lizenz überschritten"),
    0x0727 => ("ADSERR_DEVICE_LICENSEINVALID", "Lizenz ungültig"),
    0x0728 => ("ADSERR_DEVICE_LICENSESYSTEMID", "Lizenz passt nicht zur System-Id"),
    0x0729 => ("ADSERR_DEVICE_LICENSENOTIMELIMIT", "Lizenz ohne Zeitbegrenzung"),
    0x072A => ("ADSERR_DEVICE_LICENSEFUTUREISSUE", "Ausstellungsdatum der Lizenz liegt in der Zukunft"),
    0x072B => ("ADSERR_DEVICE_LICENSETIMETOLONG", "Lizenzzeitraum zu lang"),
    0x072C => ("ADSERR_DEVICE_EXCEPTION", "Ausnahme im gerätespezifischen Code"),
    0x072D => ("ADSERR_DEVICE_LICENSEDUPLICATED", "Lizenzdatei doppelt gelesen"),
    0x072E => ("ADSERR_DEVICE_SIGNATUREINVALID", "ungültige Signatur"),
    0x072F => ("ADSERR_DEVICE_CERTIFICATEINVALID", "ungültiges Zertifikat"),
    0x0730 => ("ADSERR_DEVICE_LICENSEOEMNOTFOUND", "OEM-Lizenz nicht gefunden"),
    0x0731 => ("ADSERR_DEVICE_LICENSERESTRICTED", "Lizenz eingeschränkt"),
    0x0732 => ("ADSERR_DEVICE_LICENSEDEMODENIED", "Demolizenz verweigert"),
    0x0733 => ("ADSERR_DEVICE_INVALIDFNCID", "ungültige Funktions-Id"),
    0x0734 => ("ADSERR_DEVICE_OUTOFRANGE", "außerhalb des gültigen Bereichs"),
    0x0735 => ("ADSERR_DEVICE_INVALIDALIGNMENT", "ungültige Ausrichtung"),
    0x0736 => ("ADSERR_DEVICE_LICENSEPLATFORM", "Lizenz passt nicht zur Plattform"),
    0x0737 => ("ADSERR_DEVICE_FORWARD_PL", "Weiterleitung an Passive Level"),
    0x0738 => ("ADSERR_DEVICE_FORWARD_DL", "Weiterleitung an Dispatch Level"),
    0x0739 => ("ADSERR_DEVICE_FORWARD_RT", "Weiterleitung an Echtzeit"),
    # --- allgemeine ADS-Fehler, Client (0x740…) ---
    0x0740 => ("ADSERR_CLIENT_ERROR", "allgemeiner Client-Fehler"),
    0x0741 => ("ADSERR_CLIENT_INVALIDPARM", "ungültiger Parameter beim Aufruf"),
    0x0742 => ("ADSERR_CLIENT_LISTEMPTY", "Abfrageliste leer"),
    0x0743 => ("ADSERR_CLIENT_VARUSED", "Variablenverbindung bereits belegt"),
    0x0744 => ("ADSERR_CLIENT_DUPLINVOKEID", "Invoke-Id bereits vergeben"),
    0x0745 => ("ADSERR_CLIENT_SYNCTIMEOUT", "Zeitüberschreitung beim Warten auf die Antwort"),
    0x0746 => ("ADSERR_CLIENT_W32ERROR", "Fehler im Win32-Subsystem des Clients"),
    0x0747 => ("ADSERR_CLIENT_TIMEOUTINVALID", "ungültiger Timeout-Wert"),
    0x0748 => ("ADSERR_CLIENT_PORTNOTOPEN", "ADS-Port nicht geöffnet"),
    0x0749 => ("ADSERR_CLIENT_NOAMSADDR", "keine AMS-Adresse"),
    0x0750 => ("ADSERR_CLIENT_SYNCINTERNAL", "interner Fehler bei synchroner Anfrage"),
    0x0751 => ("ADSERR_CLIENT_ADDHASH", "Überlauf der Hash-Tabelle"),
    0x0752 => ("ADSERR_CLIENT_REMOVEHASH", "Schlüssel nicht in der Hash-Tabelle"),
    0x0753 => ("ADSERR_CLIENT_NOMORESYM", "keine weiteren Symbole im Cache"),
    0x0754 => ("ADSERR_CLIENT_SYNCRESINVALID", "ungültige Antwort empfangen"),
    0x0755 => ("ADSERR_CLIENT_SYNCPORTLOCKED", "synchroner Port gesperrt"),
    0x0756 => ("ADSERR_CLIENT_REQUESTCANCELLED", "Anfrage abgebrochen"),
    # --- RTime (0x1000…) ---
    0x1000 => ("RTERR_INTERNAL", "interner Fehler im Echtzeitsystem"),
    0x1001 => ("RTERR_BADTIMERPERIODS", "ungültige Timer-Einstellung"),
    0x1002 => ("RTERR_INVALIDTASKPTR", "ungültiger Task-Zeiger"),
    0x1003 => ("RTERR_INVALIDSTACKPTR", "ungültiger Stack-Zeiger"),
    0x1004 => ("RTERR_PRIOEXISTS", "Task-Priorität bereits vergeben"),
    0x1005 => ("RTERR_NOMORETCB", "keine freien Task-Kontrollblöcke"),
    0x1006 => ("RTERR_NOMORESEMAS", "keine freien Semaphoren"),
    0x1007 => ("RTERR_NOMOREQUEUES", "keine freien Warteschlangen"),
    0x100D => ("RTERR_EXTIRQALREADYDEF", "externer Interrupt bereits belegt"),
    0x100E => ("RTERR_EXTIRQNOTDEF", "externer Interrupt nicht belegt"),
    0x100F => ("RTERR_EXTIRQINSTALLFAILED", "externer Interrupt konnte nicht eingerichtet werden"),
    0x1010 => ("RTERR_IRQLNOTLESSOREQUAL", "Aufruf auf falscher IRQ-Ebene"),
    0x1017 => ("RTERR_VMXNOTSUPPORTED", "CPU unterstützt keine Virtualisierung (VT-x)"),
    0x1018 => ("RTERR_VMXDISABLED", "Virtualisierung (VT-x) im BIOS abgeschaltet"),
    0x1019 => ("RTERR_VMXCONTROLSMISSING", "benötigte VT-x-Funktionen fehlen"),
    0x101A => ("RTERR_VMXENABLEFAILS", "VT-x konnte nicht eingeschaltet werden"),
    # --- TCP/Winsock ---
    0x274C => ("WSAETIMEDOUT", "TCP: Zeitüberschreitung beim Verbinden"),
    0x274D => ("WSAECONNREFUSED", "TCP: Verbindung abgelehnt"),
    0x2751 => ("WSAEHOSTUNREACH", "TCP: Host nicht erreichbar"),
)

"""
    ERROR_ALIASES

Zusätzliche Namen aus AdsDef.h (Beckhoff/ADS), die in der Infosys-Tabelle anders heißen
oder fehlen: `code => [namen...]`.
"""
const ERROR_ALIASES = Dict{UInt32,Vector{String}}(
    0x0000 => ["ADSERR_NOERR"],
    0x0006 => ["GLOBALERR_TARGET_PORT"],
    0x0007 => ["GLOBALERR_MISSING_ROUTE"],
    0x0019 => ["GLOBALERR_NO_MEMORY"],
    0x001A => ["GLOBALERR_TCP_SEND"],
)

# Hinweise auf die wahrscheinliche Ursache häufiger Fehler (eigene Texte).
const ERROR_HINTS = Dict{UInt32,String}(
    0x0006 => "Der AMS-Port ist auf dem Zielsystem nicht offen: läuft die SPS-Laufzeit " *
              "(TwinCAT im RUN-Modus, Projekt geladen) und stimmt der Port (z. B. 851)?",
    0x0007 => "Das Zielsystem kennt diesen Client nicht: Meist fehlt auf der Steuerung eine " *
              "Route für die NetId und IP dieses Rechners, oder die Ziel-NetId ist falsch.",
    0x0745 => "Keine Antwort in der Wartezeit: Netzwerk, Firewall (TCP 48898), Route auf der " *
              "Steuerung und Ziel-NetId prüfen.",
    0x0710 => "Den Symbolnamen prüfen, einschließlich Präfix (z. B. \"MAIN.x\" oder " *
              "\"GVL.x\"); das Symbol muss im geladenen SPS-Projekt existieren.",
    0x0711 => "Die Symboltabelle hat sich geändert (z. B. Online-Change oder neuer Download): " *
              "Handles freigeben und neu anfordern.",
    0x0748 => "Die TCP-Verbindung zum Zielsystem besteht nicht mehr (getrennt oder " *
              "geschlossen): eine neue Verbindung aufbauen.",
    0x0714 => "Das Notification-Handle gilt nicht mehr (z. B. nach Online-Change oder " *
              "Neustart): Notification neu anlegen.",
)

"""
    error_name(code) -> String

Symbolischer Name eines ADS-Rückgabecodes; für unbekannte Codes `"UNKNOWN"`.
"""
error_name(code::Integer) = _lookup(code, 1, "UNKNOWN")

"""
    error_description(code) -> String

Kurze deutsche Beschreibung eines ADS-Rückgabecodes; für unbekannte Codes
`"unbekannter Fehlercode"`.
"""
error_description(code::Integer) = _lookup(code, 2, "unbekannter Fehlercode")

function _lookup(code::Integer, idx::Int, default::String)
    0 <= code <= typemax(UInt32) || return default
    entry = get(ERRORS, UInt32(code), nothing)
    return entry === nothing ? default : entry[idx]
end

"""
    error_code(name) -> Union{UInt32,Nothing}

Rückgabecode zu einem symbolischen Namen (auch Namen aus `ERROR_ALIASES`), sonst `nothing`.
"""
function error_code(name::AbstractString)
    for (code, (n, _)) in ERRORS
        n == name && return code
    end
    for (code, names) in ERROR_ALIASES
        name in names && return code
    end
    return nothing
end

function Base.showerror(io::IO, e::ADSError)
    print(io, "ADSError 0x", string(e.code; base = 16, pad = 4), " (", error_name(e.code),
          "): ", error_description(e.code))
    isempty(e.context) || print(io, " [", e.context, "]")
    hint = get(ERROR_HINTS, e.code, nothing)
    hint === nothing || print(io, "\nHinweis: ", hint)
end

"""
    check(code, context = "")

Wirft `ADSError(code, context)`, wenn `code ≠ 0`; sonst `nothing`.
"""
function check(code::Integer, context::AbstractString = "")
    code == 0 && return nothing
    0 <= code <= typemax(UInt32) ||
        throw(ArgumentError("ADS-Rückgabecode außerhalb des UInt32-Bereichs: $code"))
    throw(ADSError(UInt32(code), String(context)))
end

const _TIMEOUT_CODES = (0x0015, 0x0719, 0x0745, 0x274C)
const _NOTFOUND_CODES = (0x070C, 0x0710)

"""
    istimeout(e) -> Bool

`true`, wenn `e` ein `ADSError` mit einem Zeitüberschreitungs-Code ist
(0x15, 0x719, 0x745 oder 0x274C).
"""
istimeout(e::ADSError) = e.code in _TIMEOUT_CODES
istimeout(::Any) = false

"""
    isnotfound(e) -> Bool

`true`, wenn `e` ein `ADSError` „nicht gefunden" ist (0x70C allgemein, 0x710 Symbol).
"""
isnotfound(e::ADSError) = e.code in _NOTFOUND_CODES
isnotfound(::Any) = false

# Codes, die der Client für eine fehlende oder verlorene TCP-Verbindung verwendet:
# 0x0D Port nicht verbunden (Verbindungsaufbau aus sonstigem Grund gescheitert),
# 0x1A Senden über TCP fehlgeschlagen, 0x748 Verbindung getrennt bzw. Transport
# geschlossen, 0x274C/0x274D/0x2751 Verbindungsaufbau: Zeitüberschreitung, abgelehnt,
# Host nicht erreichbar.
const _DISCONNECTED_CODES = (0x000D, 0x001A, 0x0748, 0x274C, 0x274D, 0x2751)

"""
    isdisconnected(e) -> Bool

`true`, wenn `e` ein `ADSError` ist, der eine fehlende oder verlorene Verbindung meldet:
0x748 (Verbindung getrennt oder Transport geschlossen; so enden auch alle wartenden
Anfragen bei einem Verbindungsabbruch), 0x1A (Senden fehlgeschlagen), 0x0D (nicht
verbunden) sowie die Winsock-Codes des Verbindungsaufbaus 0x274C, 0x274D und 0x2751.
"""
isdisconnected(e::ADSError) = e.code in _DISCONNECTED_CODES
isdisconnected(::Any) = false
