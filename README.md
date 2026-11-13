# BeckhoffADS.jl

Native Julia-Implementierung des ADS-Protokolls (Automation Device Specification)
für die Kommunikation mit entfernten TwinCAT-3-Steuerungen. Ohne Binärabhängigkeit,
läuft überall, wo Julia läuft.

> **Status:** in Entwicklung. Bisher nur gegen einen Mockserver getestet,
> **auf Hardware ungeprüft**.

BeckhoffADS.jl ist kein Produkt der Beckhoff Automation GmbH & Co. KG.
„Beckhoff", „TwinCAT" und „ADS" sind Marken bzw. Produktnamen ihrer Inhaber.

## Tests

```bash
julia --project -e "using Pkg; Pkg.test()"
```

Die Tests sind als `@testitem` (TestItemRunner.jl) geschrieben und lassen sich
auch einzeln aus VS Code starten.

## Lizenz

MIT, siehe [LICENSE](LICENSE) und [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
