# Gemeinsamer Testcode: lädt den Mockserver und stellt Hilfsfunktionen bereit.

@testmodule MockSetup begin
    include(joinpath(@__DIR__, "mockserver", "MockServer.jl"))

    using Sockets
    using Dates
    using BeckhoffADS
    using BeckhoffADS: AMS_TCP_HEADER_SIZE, decode_tcp_header, decode_frame, encode_frame,
                       AMS_REQUEST

    "Feste Client-NetId für die Tests."
    const CLIENT_NETID = netid"10.0.0.1.1.1"

    "Verbindung zum Mockserver (Zeitgrenze 2 s, sofern nicht anders angegeben)."
    connect(server; timeout = 2, kw...) =
        ADSConnection(server.netid, server.port; host = "127.0.0.1",
                      tcp_port = server.tcp_port, local_netid = CLIENT_NETID, timeout, kw...)

    "Transport zum Mockserver."
    transport(server; kw...) =
        BeckhoffADS.TCPTransport("127.0.0.1", server.tcp_port; local_netid = CLIENT_NETID, kw...)

    "Zieladresse des Mockservers."
    target(server) = AmsAddr(server.netid, server.port)

    "Liest einen vollständigen Frame von einem rohen Socket."
    function read_frame(sock)
        hdr = read(sock, AMS_TCP_HEADER_SIZE)
        length(hdr) == AMS_TCP_HEADER_SIZE || throw(EOFError())
        len = decode_tcp_header(hdr)
        body = read(sock, len)
        length(body) == len || throw(EOFError())
        return decode_frame(vcat(hdr, body))
    end

    "Rohe Anfrage über einen Socket: sendet und liest die Antwort (Kopf, Nutzdaten)."
    function raw_request(sock, target::AmsAddr, cmd, payload; invokeid = 1,
                         source = AmsAddr(CLIENT_NETID, 30000))
        write(sock, encode_frame(target, source, cmd, AMS_REQUEST, invokeid, payload))
        return read_frame(sock)
    end

    "Wartet höchstens `secs` Sekunden, bis `f()` wahr ist; liefert das Ergebnis von `f()`."
    function waitfor(f, secs = 5.0)
        timedwait(f, secs; pollint = 0.005)
        return f()
    end

    "Ergebnis von `f()` oder die geworfene Ausnahme."
    catcherr(f) = try
        f()
    catch e
        e
    end

    "`true`, wenn alle `tasks` innerhalb von `secs` Sekunden fertig sind (sonst `false`, ohne zu hängen)."
    alldone(tasks, secs) = timedwait(() -> all(istaskdone, tasks), secs; pollint = 0.01) === :ok

    "Verbindungs- oder Zeitüberschreitungsfehler (die erlaubten Fehler bei Störungen)."
    isconnerror(e) = e isa ADSError && (BeckhoffADS.isdisconnected(e) || BeckhoffADS.istimeout(e))

    """
    30 Variablen gemischter Typen für die Abnahmetests: `(name, typ, startwert)`. Die
    Werte von `GVL.nDint`, `GVL.sName`, `GVL.rLreal` und `GVL.aInt` ändert der Test je Zyklus
    über `cycle_values(k)`.
    """
    const ABNAHME_DEFS = [
        ("GVL.bRun", "BOOL", true), ("GVL.nByte", "BYTE", 0x12), ("GVL.nSint", "SINT", Int8(-5)),
        ("GVL.nUsint", "USINT", 0xfa), ("GVL.nWord", "WORD", 0xbeef),
        ("GVL.nUint", "UINT", UInt16(60000)), ("GVL.nDword", "DWORD", 0xdeadbeef),
        ("GVL.nDint", "DINT", Int32(0)), ("GVL.nUdint", "UDINT", UInt32(4000000000)),
        ("GVL.nLword", "LWORD", 0x0123456789abcdef), ("GVL.nLint", "LINT", Int64(-1) << 40),
        ("GVL.nUlint", "ULINT", typemax(UInt64)), ("GVL.rReal", "REAL", 3.25f0),
        ("GVL.rLreal", "LREAL", 0.0), ("GVL.tTime", "TIME", Millisecond(1500)),
        ("GVL.tTod", "TOD", Time(12, 30)), ("GVL.dDate", "DATE", Date(2026, 11, 13)),
        ("GVL.dtStamp", "DT", DateTime(2026, 11, 13, 8, 15, 0)),
        ("GVL.tLtime", "LTIME", Nanosecond(123456789)), ("GVL.sName", "STRING", "Start"),
        ("GVL.sLong", "STRING(255)", repeat("x", 200)), ("GVL.wText", "WSTRING(10)", "Ωmega"),
        ("GVL.aInt", "ARRAY [0..9] OF INT", zeros(Int16, 10)),
        ("GVL.aReal", "ARRAY [1..2,0..3] OF REAL", Float32[1 2 3 4; 5 6 7 8]),
        ("GVL.aStr", "ARRAY [0..4] OF STRING(20)", ["a", "b", "c", "d", "e"]),
        ("GVL.aLreal", "ARRAY [0..2] OF LREAL", [0.5, 1.5, 2.5]),
        ("GVL.aCube", "ARRAY [0..1,0..1,0..1] OF BYTE", reshape(UInt8.(1:8), 2, 2, 2)),
        ("GVL.nInt", "INT", Int16(-1234)), ("GVL.sShort", "STRING(20)", "Größe: 5 €"),
        ("GVL.aDint", "ARRAY [0..3] OF DINT", Int32[1, 2, 3, 4]),
    ]

    "Werte, die der Abnahmetest in Zyklus `k` setzt: `name => wert`."
    cycle_values(k) = ("GVL.nDint" => Int32(k), "GVL.sName" => "Zyklus $k",
                       "GVL.rLreal" => k / 8, "GVL.aInt" => Int16.((1:10) .+ k % 1000))

    "Legt die 30 Variablen an; liefert `(namen, erwartete Werte)`."
    function add_abnahme_symbols!(server)
        for (n, t, v) in ABNAHME_DEFS
            MockServer.add_typed_symbol!(server, n, t, v)
        end
        return first.(ABNAHME_DEFS), Any[last.(ABNAHME_DEFS)...]
    end

end
