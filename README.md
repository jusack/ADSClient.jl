# BeckhoffADS.jl

Native Julia-Implementierung des ADS-Protokolls (Automation Device Specification)
für die Kommunikation mit entfernten TwinCAT-3-Steuerungen. Ohne Binärabhängigkeit,
läuft überall, wo Julia läuft.

> **Status:** in Entwicklung. Bisher nur gegen einen Mockserver getestet,
> **auf Hardware ungeprüft**.

BeckhoffADS.jl ist kein Produkt der Beckhoff Automation GmbH & Co. KG.
„Beckhoff", „TwinCAT" und „ADS" sind Marken bzw. Produktnamen ihrer Inhaber.

## Kurzbeispiel

```julia
using BeckhoffADS, Dates
using BeckhoffADS: isdisconnected, istimeout

# AMS-NetId und AMS-Port der Steuerung, IP-Adresse unter `host`
plc = ADSConnection("5.12.82.20.1.1", 851; host = "192.168.0.10",
                    timeout = Second(2), connect_timeout = Second(2))

n = read(plc, "MAIN.nCount")             # Typ aus der Symbolinformation der SPS
t = read(plc, "GVL.rTemp", Float32)      # typstabil
write(plc, "MAIN.rSollwert", 12.5)

# Zyklisches Abfragen: alle Variablen mit einem einzigen Roundtrip je Zyklus
grp = SymbolGroup(plc, (count = "MAIN.nCount", temp = "GVL.rTemp", name = "GVL.sName"))
while true
    try
        v = read(grp)
        @info "Werte" v.count v.temp v.name
    catch e
        if isdisconnected(e)    # Verbindung weg: der nächste Zyklus verbindet neu
            @warn "keine Verbindung zur Steuerung" exception = e
        elseif istimeout(e)     # keine Antwort innerhalb von `timeout`
            @warn "Zeitüberschreitung"
        else
            rethrow()           # z. B. ADSBulkError: einzelne Variablen fehlerhaft
        end
    end
    sleep(0.5)
end
```

Die Verbindung baut sich nach Netzunterbrechungen, Neustarts der Steuerung und
Programmwechseln selbst wieder auf; ein Zyklus, der in die Störung fällt, wirft einen
Fehler und wird nicht wiederholt (Einzelheiten im Docstring von `ADSConnection`).
`close(plc)` beendet die Verbindung.

Auf der Steuerung muss eine **Route** für diesen Rechner eingetragen sein: dessen
AMS-NetId (ohne Angabe abgeleitet aus der lokalen IP-Adresse als `a.b.c.d.1.1`, sonst
über `local_netid` festgelegt) und dessen IP-Adresse. Fehlt sie, antwortet die Steuerung
nicht oder mit Fehler 0x7. Eine Firewall auf oder vor der Steuerung muss TCP-Port 48898
durchlassen.

Status: Das Beispiel läuft gegen den Mockserver der Tests; gegen eine echte Steuerung ist
es **auf Hardware ungeprüft**.

## Stand und offene Punkte

Umgesetzt: Protokoll, TCP-Transport, Verbindung mit automatischem Wiederverbinden,
Grundtypen, STRING/WSTRING, Zeit-Typen, Arrays, Zugriff über Symbolnamen,
Sum-Kommandos, `SymbolGroup`.

Noch offen:

- Referenztests gegen Beckhoffs C-Bibliothek (Client und Mockserver stammen bisher aus
  derselben Hand).
- Abnahme auf Hardware gegen eine TwinCAT-3-Steuerung. Die betroffenen Stellen sind im
  Code mit „auf Hardware ungeprüft" markiert.
- Symbol- und Datentyp-Upload, Strukturen, UDP-Routen, Notifications.

## Tests

```bash
julia --project -e "using Pkg; Pkg.test()"
```

Die Tests sind als `@testitem` (TestItemRunner.jl) geschrieben und lassen sich
auch einzeln aus VS Code starten.

## Lizenz

MIT, siehe [LICENSE](LICENSE) und [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
