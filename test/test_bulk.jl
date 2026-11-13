# Sum-Kommandos (roh und über Namen), SymbolGroup, Abnahmetest des Hauptanwendungsfalls.

@testitem "Sum: Layout der gesendeten Bytes (von Hand hergeleitet)" tags = [:integration] setup = [MockSetup] begin
    using Sockets
    using BeckhoffADS: sum_read, sum_write, sum_readwrite, encode_readwrite_request,
                       decode_readwrite_response
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    MockServer.add_symbol!(server, "A.b", "INT", 2; value = UInt8[0x05, 0x00])
    plc = MockSetup.connect(server)
    payload() = MockServer.received_frames(server)[end][39:end]
    command() = MockServer.received_frames(server)[end][23:24]
    try
        write(plc, 0x4020, 0, UInt8[0xaa, 0xbb])
        write(plc, 0x4020, 10, UInt8[1, 2, 3, 4])

        # 0xF080: ReadWrite(Group 0xF080, Offset N = 2, Leselänge 4*2 + 2 + 4 = 14,
        # Schreiblänge 24), dann 2 × (Group, Offset, Länge)
        r = sum_read(plc, [(0x4020, 0, 2), (0x4020, 10, 4)])
        @test command() == [0x09, 0x00]
        @test payload() == UInt8[0x80, 0xf0, 0, 0, 0x02, 0, 0, 0, 0x0e, 0, 0, 0, 0x18, 0, 0, 0,
                                 0x20, 0x40, 0, 0, 0x00, 0, 0, 0, 0x02, 0, 0, 0,
                                 0x20, 0x40, 0, 0, 0x0a, 0, 0, 0, 0x04, 0, 0, 0]
        @test r == [(result = 0x0, data = UInt8[0xaa, 0xbb]), (result = 0x0, data = UInt8[1, 2, 3, 4])]

        # 0xF081: Leselänge 4*2 = 8, Schreiblänge 24 + 6 = 30, Köpfe, dann alle Daten
        r = sum_write(plc, [(0x4020, 0x20, UInt8[0xaa, 0xbb]), (0x4020, 0x30, UInt8[1, 2, 3, 4])])
        @test payload() == UInt8[0x81, 0xf0, 0, 0, 0x02, 0, 0, 0, 0x08, 0, 0, 0, 0x1e, 0, 0, 0,
                                 0x20, 0x40, 0, 0, 0x20, 0, 0, 0, 0x02, 0, 0, 0,
                                 0x20, 0x40, 0, 0, 0x30, 0, 0, 0, 0x04, 0, 0, 0,
                                 0xaa, 0xbb, 0x01, 0x02, 0x03, 0x04]
        @test [x.result for x in r] == [0, 0]
        @test read(plc, 0x4020, 0x20, 2) == [0xaa, 0xbb]
        @test read(plc, 0x4020, 0x30, 4) == [1, 2, 3, 4]

        # 0xF082: Leselänge 8*2 + 4 + 0 = 20, Schreiblänge 32 + 3 = 35
        r = sum_readwrite(plc, [(0xF003, 0, 4, codeunits("A.b")), (0x4020, 0, 0, UInt8[])])
        @test payload() == UInt8[0x82, 0xf0, 0, 0, 0x02, 0, 0, 0, 0x14, 0, 0, 0, 0x23, 0, 0, 0,
                                 0x03, 0xf0, 0, 0, 0, 0, 0, 0, 0x04, 0, 0, 0, 0x03, 0, 0, 0,
                                 0x20, 0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                 0x41, 0x2e, 0x62]
        @test r[1].result == 0 && length(r[1].data) == 4
        @test r[2] == (result = 0x0702, data = UInt8[])
        @test MockServer.handle_count(server) == 1

        # Antwort des Mockservers über einen rohen Socket gegen feste Bytes: Ergebnisse,
        # danach die Daten in angefragter Länge (fehlgeschlagener Eintrag mit Nullbytes).
        sock = connect(ip"127.0.0.1", server.tcp_port)
        req = encode_readwrite_request(0xF080, 2, 11,
                                       UInt8[0x20, 0x40, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0,
                                             0x99, 0x99, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0])
        _, p = MockSetup.raw_request(sock, MockSetup.target(server), 9, req)
        @test decode_readwrite_response(p) ==
              (0, UInt8[0, 0, 0, 0, 0x02, 0x07, 0, 0, 0xaa, 0xbb, 0x00])
        close(sock)
    finally
        close(plc)
        close(server)
    end
end

@testitem "Sum: Teilfehler, Verschachtelung, leere Liste" tags = [:integration] setup = [MockSetup] begin
    using BeckhoffADS: sum_read, sum_write, sum_readwrite
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    plc = MockSetup.connect(server)
    try
        write(plc, 0x4020, 0, UInt8[7, 8])
        r = sum_read(plc, [(0x4020, 0, 1), (0x9999, 0, 1), (0x4020, 70000, 2), (0x4020, 1, 1)])
        @test [x.result for x in r] == [0, 0x702, 0x703, 0]
        @test r[1].data == [7] && r[4].data == [8]
        # verschachteltes Sum-Kommando wird abgelehnt
        @test sum_read(plc, [(0xF080, 1, 4)])[1].result == 0x701
        @test sum_write(plc, [(0xF081, 1, UInt8[1])])[1].result == 0x701
        @test sum_readwrite(plc, [(0xF082, 1, 4, UInt8[])])[1].result == 0x701
        w = sum_write(plc, [(0x4020, 5, UInt8[1]), (0x9999, 0, UInt8[1])])
        @test [x.result for x in w] == [0, 0x702]
        # leere Liste: kein Netzwerk
        n0 = server.request_count
        @test isempty(sum_read(plc, []))
        @test isempty(sum_write(plc, []))
        @test isempty(sum_readwrite(plc, []))
        @test server.request_count == n0
        @test_throws ArgumentError sum_read(plc, [(0x4020, 0, -1)])
    finally
        close(plc)
        close(server)
    end
end

@testitem "Sum: Aufteilung (500 Einträge, Größenlimit)" tags = [:integration] setup = [MockSetup] begin
    using BeckhoffADS: sum_read, sum_write
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    plc = MockSetup.connect(server)
    try
        write(plc, 0x4020, 0, UInt8[i % 256 for i in 0:1000])
        reqs = [(0x4020, i, 1) for i in 0:1000]
        n0 = server.request_count
        r = sum_read(plc, reqs)
        @test server.request_count - n0 == 3              # 500 + 500 + 1
        @test all(r[i].result == 0 && r[i].data == [UInt8((i - 1) % 256)] for i in 1:1001)
        # Gerät lehnt mehr als 500 ab: ohne Aufteilung Fehler für das ganze Kommando
        e = try sum_read(plc, reqs[1:501]; max_entries = 600) catch ex ex end
        @test e isa ADSError && e.code == 0x70b
        n0 = server.request_count
        sum_read(plc, reqs[1:250]; max_entries = 100)
        @test server.request_count - n0 == 3
        # Größenlimit: je Eintrag 12 Byte Anfrage, 4 + 10 Byte Antwort -> 7 je Kommando
        n0 = server.request_count
        r = sum_read(plc, [(0x4020, 10i, 10) for i in 0:19]; max_bytes = 100)
        @test server.request_count - n0 == 3
        @test all(r[i+1].data == UInt8[(10i + k) % 256 for k in 0:9] for i in 0:19)
        # ein Eintrag größer als das Limit: allein in einem Kommando
        n0 = server.request_count
        r = sum_read(plc, [(0x4020, 0, 200), (0x4020, 0, 1)]; max_bytes = 100)
        @test server.request_count - n0 == 2 && length(r[1].data) == 200
        # Schreiben wird ebenfalls aufgeteilt
        n0 = server.request_count
        w = sum_write(plc, [(0x4020, 2000 + i, UInt8[i % 256]) for i in 0:599])
        @test server.request_count - n0 == 2 && all(x -> x.result == 0, w)
        @test read(plc, 0x4020, 2000 + 599, 1) == [UInt8(599 % 256)]
        @test_throws ArgumentError sum_read(plc, reqs; max_entries = 0)
    finally
        close(plc)
        close(server)
    end
end

@testitem "Sum: kaputte Antworten" tags = [:integration] setup = [MockSetup] begin
    using BeckhoffADS: sum_read, sum_write, sum_readwrite, ProtocolError
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    MockServer.add_typed_symbol!(server, "A.b", "INT", 5)
    plc = MockSetup.connect(server)
    hook!(grp, f) = (server.readwrite_hook = (g, o, res, out) -> g == grp ? f(res, out) : (res, out))
    err(f) = try f(); nothing catch ex ex end
    try
        rq = [(0x4020, 0, 2), (0x4020, 2, 2)]
        hook!(0xF080, (res, out) -> (res, out[1:end-1]))                 # zu kurz
        @test err(() -> sum_read(plc, rq)) isa ProtocolError
        hook!(0xF080, (res, out) -> (res, vcat(out, 0x00)))              # zu lang
        e = err(() -> sum_read(plc, rq))
        @test e isa ADSError && e.code == 0x705
        hook!(0xF080, (res, out) -> (res, UInt8[1, 2]))                  # nicht einmal die Ergebnisse
        @test err(() -> sum_read(plc, rq)) isa ProtocolError
        hook!(0xF080, (res, out) -> (0x0701, UInt8[]))                   # ganzes Kommando abgelehnt
        e = err(() -> sum_read(plc, rq))
        @test e isa ADSError && e.code == 0x701
        hook!(0xF081, (res, out) -> (res, out[1:end-1]))
        @test err(() -> sum_write(plc, [(0x4020, 0, UInt8[1])])) isa ProtocolError
        hook!(0xF082, (res, out) -> (res, (o = copy(out); o[5:8] .= 0xff; o)))  # Länge > angefragt
        @test err(() -> sum_readwrite(plc, [(0xF003, 0, 4, codeunits("A.b"))])) isa ProtocolError
        hook!(0xF082, (res, out) -> (res, out[1:end-1]))                 # Daten fehlen
        @test err(() -> sum_readwrite(plc, [(0xF003, 0, 4, codeunits("A.b"))])) isa ProtocolError
        hook!(0xF082, (res, out) -> (res, vcat(out, 0x00)))              # Daten über die Längen hinaus
        @test err(() -> sum_readwrite(plc, [(0xF003, 0, 100, codeunits("A.b"))])) isa ProtocolError
        # auch über die Namensebene sauber
        hook!(0xF082, (res, out) -> (res, out[1:end-1]))
        @test err(() -> read(plc, ["A.b", "A.b2"])) isa ProtocolError
        server.readwrite_hook = nothing
        @test isopen(plc)
        @test state(plc).ads == ADSSTATE_RUN
        @test sum_read(plc, rq)[1].result == 0
    finally
        close(plc)
        close(server)
    end
end

@testitem "Sammel: read/write über Namen, NamedTuple, Fehler je Eintrag" tags = [:integration] setup = [MockSetup] begin
    using BeckhoffADS: ADSBulkError, isnotfound
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    MockServer.add_typed_symbol!(server, "MAIN.a", "INT", 1)
    MockServer.add_typed_symbol!(server, "MAIN.b", "LREAL", 2.5)
    MockServer.add_typed_symbol!(server, "GVL.c", "STRING(10)", "x")
    MockServer.add_typed_symbol!(server, "MAIN.d", "ARRAY [0..2] OF DINT", [1, 2, 3])
    plc = MockSetup.connect(server)
    group_of(f) = reinterpret(UInt32, f[39:42])[1]
    offset_of(f) = reinterpret(UInt32, f[43:46])[1]
    try
        names = ["MAIN.a", "MAIN.b", "GVL.c"]
        n0 = server.request_count
        @test read(plc, names) == Any[Int16(1), 2.5, "x"]
        @test server.request_count - n0 == 2               # Auflösen + Lesen
        fr = MockServer.received_frames(server)
        @test group_of(fr[end-1]) == 0xF082 && offset_of(fr[end-1]) == 6   # 3 Infos + 3 Handles
        @test group_of(fr[end]) == 0xF080 && offset_of(fr[end]) == 3
        n0 = server.request_count
        @test read(plc, (a = "MAIN.a", c = "GVL.c")) == (a = Int16(1), c = "x")
        @test read(plc, (:b => "MAIN.b", :a => "main.A")) == (b = 2.5, a = Int16(1))
        @test read(plc, ["MAIN.a", "main.a", "MAIN.d"]) == Any[Int16(1), Int16(1), Int32[1, 2, 3]]
        @test server.request_count - n0 == 2 + 3          # je ein Roundtrip; MAIN.d neu: Info + Handle + Lesen
        @test read(plc, String[]) == Any[]
        @test read(plc, ()) == NamedTuple()

        # Fehler je Eintrag
        e = try read(plc, ["MAIN.a", "X.y", "X.z"]) catch ex ex end
        @test e isa ADSBulkError
        @test first.(e.errors) == ["X.y", "X.z"]
        @test all(p -> isnotfound(last(p)), e.errors)
        msg = sprint(showerror, e)
        @test occursin("X.y", msg) && occursin("X.z", msg) && occursin("0x0710", msg)
        v = read(plc, ["MAIN.a", "X.y"]; onerror = :return)
        @test v[1] === Int16(1) && v[2] isa ADSError && v[2].code == 0x710
        @test_throws ArgumentError read(plc, names; onerror = :ignore)

        # Sammel-Schreiben
        n0 = server.request_count
        @test write(plc, ["MAIN.a" => 5, "MAIN.b" => 1, "GVL.c" => "äö", "MAIN.d" => [7, 8, 9]]) === nothing
        @test server.request_count - n0 == 1
        @test MockServer.symbol_value(server, "MAIN.a") == [0x05, 0x00]
        @test MockServer.symbol_value(server, "MAIN.b") == [0, 0, 0, 0, 0, 0, 0xf0, 0x3f]
        @test MockServer.symbol_value(server, "GVL.c")[1:3] == [0xe4, 0xf6, 0x00]
        @test MockServer.symbol_value(server, "MAIN.d") == [7, 0, 0, 0, 8, 0, 0, 0, 9, 0, 0, 0]
        # Konvertierungsfehler vor dem Senden: nichts geschrieben
        n0 = server.request_count
        @test_throws InexactError write(plc, ["MAIN.b" => 0, "MAIN.a" => 70000])
        @test server.request_count == n0
        @test MockServer.symbol_value(server, "MAIN.b") == [0, 0, 0, 0, 0, 0, 0xf0, 0x3f]
        # unbekannter Name: die anderen werden geschrieben
        e = try write(plc, ["MAIN.a" => 6, "X.y" => 1]) catch ex ex end
        @test e isa ADSBulkError && first.(e.errors) == ["X.y"]
        @test MockServer.symbol_value(server, "MAIN.a") == [0x06, 0x00]
        r = write(plc, ["MAIN.a" => 7, "X.y" => 1]; onerror = :return)
        @test r[1] === nothing && r[2] isa ADSError
        @test write(plc, Pair{String,Int}[]) === nothing
    finally
        close(plc)
        close(server)
    end
end

@testitem "Sammel: Symbolversion, Typwechsel, viele Symbole" tags = [:integration] setup = [MockSetup] begin
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    MockServer.add_typed_symbol!(server, "MAIN.a", "INT", 1)
    MockServer.add_typed_symbol!(server, "MAIN.b", "STRING(5)", "ab")
    MockServer.add_typed_symbol!(server, "MAIN.c", "REAL", 1.5f0)
    plc = MockSetup.connect(server)
    names = ["MAIN.a", "MAIN.b", "MAIN.c"]
    try
        @test read(plc, names) == Any[Int16(1), "ab", 1.5f0]
        MockServer.bump_symbol_version!(server)
        n0 = server.request_count
        @test read(plc, names) == Any[Int16(1), "ab", 1.5f0]
        @test server.request_count - n0 == 3              # 0x711, Auflösen, Lesen
        # Typ und Größe ändern sich
        MockServer.add_typed_symbol!(server, "MAIN.a", "LINT", -5)
        MockServer.add_typed_symbol!(server, "MAIN.b", "WSTRING(8)", "Ωmega")
        MockServer.bump_symbol_version!(server)
        @test read(plc, names) == Any[Int64(-5), "Ωmega", 1.5f0]
        # ein einzelner Handle serverseitig weg (0x710): nur dieser wird erneuert
        write(plc, 0xF006, 0, plc.symcache["main.c"].handle)
        @test read(plc, names) == Any[Int64(-5), "Ωmega", 1.5f0]
        # Symbol entfernt: Fehler nur für diesen Eintrag
        MockServer.remove_symbol!(server, "MAIN.c")
        MockServer.bump_symbol_version!(server)
        v = read(plc, names; onerror = :return)
        @test v[1] == -5 && v[2] == "Ωmega" && v[3] isa ADSError && v[3].code == 0x710
        # Sammel-Schreiben nach Versionswechsel
        MockServer.add_typed_symbol!(server, "MAIN.c", "REAL", 0.0f0)
        MockServer.bump_symbol_version!(server)
        write(plc, ["MAIN.a" => 3, "MAIN.c" => 2])
        @test MockServer.get_value(server, "MAIN.a") == 3
        @test MockServer.get_value(server, "MAIN.c") == 2.0f0

        # 600 Symbole: Auflösen und Lesen werden aufgeteilt
        for i in 1:600
            MockServer.add_symbol!(server, "GVL.v$i", "DINT", 4; value = reinterpret(UInt8, [Int32(i)]))
        end
        many = ["GVL.v$i" for i in 1:600]
        n0 = server.request_count
        @test read(plc, many) == Any[Int32(i) for i in 1:600]
        @test server.request_count - n0 == 3 + 2          # 1200 Auflöse-Einträge, 600 Lese-Einträge
        n0 = server.request_count
        @test read(plc, many) == Any[Int32(i) for i in 1:600]
        @test server.request_count - n0 == 2
        @test MockServer.handle_count(server) == 602    # a (neu), c, 600; b noch mit altem Handle im Cache
        close(plc)
        @test MockServer.handle_count(server) == 0
    finally
        close(plc)
        close(server)
    end
end

@testitem "Abnahme: 30 Variablen zyklisch in einem Roundtrip" tags = [:integration] setup = [MockSetup] begin
    using Dates
    median(x) = (s = sort(x); n = length(s); isodd(n) ? s[(n+1)÷2] : (s[n÷2] + s[n÷2+1]) / 2)
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    defs = [
        ("GVL.bRun", "BOOL", true),
        ("GVL.nByte", "BYTE", 0x12),
        ("GVL.nSint", "SINT", Int8(-5)),
        ("GVL.nUsint", "USINT", 0xfa),
        ("GVL.nWord", "WORD", 0xbeef),
        ("GVL.nUint", "UINT", UInt16(60000)),
        ("GVL.nDword", "DWORD", 0xdeadbeef),
        ("GVL.nDint", "DINT", Int32(-100000)),
        ("GVL.nUdint", "UDINT", UInt32(4000000000)),
        ("GVL.nLword", "LWORD", 0x0123456789abcdef),
        ("GVL.nLint", "LINT", Int64(-1) << 40),
        ("GVL.nUlint", "ULINT", typemax(UInt64)),
        ("GVL.rReal", "REAL", 3.25f0),
        ("GVL.rLreal", "LREAL", -1.0e-3),
        ("GVL.tTime", "TIME", Millisecond(1500)),
        ("GVL.tTod", "TOD", Time(12, 30)),
        ("GVL.dDate", "DATE", Date(2026, 11, 13)),
        ("GVL.dtStamp", "DT", DateTime(2026, 11, 13, 8, 15, 0)),
        ("GVL.tLtime", "LTIME", Nanosecond(123456789)),
        ("GVL.sName", "STRING", "Förderband 1"),
        ("GVL.sLong", "STRING(255)", repeat("x", 200)),
        ("GVL.wText", "WSTRING(10)", "Ωmega"),
        ("GVL.aInt", "ARRAY [0..9] OF INT", Int16.(1:10)),
        ("GVL.aReal", "ARRAY [1..2,0..3] OF REAL", Float32[1 2 3 4; 5 6 7 8]),
        ("GVL.aStr", "ARRAY [0..4] OF STRING(20)", ["a", "b", "c", "d", "e"]),
        ("GVL.aLreal", "ARRAY [0..2] OF LREAL", [0.5, 1.5, 2.5]),
        ("GVL.aCube", "ARRAY [0..1,0..1,0..1] OF BYTE", reshape(UInt8.(1:8), 2, 2, 2)),
    ]
    for (n, t, v) in defs
        MockServer.add_typed_symbol!(server, n, t, v)
    end
    # drei Variablen mit von Hand hergeleiteten Bytes (nicht über den Codec)
    MockServer.add_symbol!(server, "GVL.nInt", "INT", 2; value = UInt8[0x2e, 0xfb])     # -1234
    MockServer.add_symbol!(server, "GVL.sShort", "STRING(20)", 21;                       # "Größe: 5 €"
                           value = UInt8[0x47, 0x72, 0xf6, 0xdf, 0x65, 0x3a, 0x20, 0x35, 0x20, 0x80,
                                         zeros(UInt8, 11)...])
    MockServer.add_symbol!(server, "GVL.stMotor", "ST_Motor", 12; value = UInt8.(1:12))
    names = vcat(first.(defs), ["GVL.nInt", "GVL.sShort", "GVL.stMotor"])
    expected = Any[last.(defs)..., Int16(-1234), "Größe: 5 €", UInt8.(1:12)]
    @test length(names) == 30

    plc = MockSetup.connect(server)
    try
        # erster Zugriff baut den Cache auf: 1× Auflösen (Sum-ReadWrite), 1× Lesen
        n0 = server.request_count
        v = read(plc, names)
        @test server.request_count - n0 == 2
        @test v == expected
        @test all(typeof(v[i]) === typeof(expected[i]) for i in 1:30)
        # Zyklen mit zwischendurch geänderten Werten: je genau EIN Frame
        for k in 1:5
            MockServer.set_value!(server, "GVL.nDint", Int32(k))
            MockServer.set_value!(server, "GVL.sName", "Zyklus $k")
            MockServer.set_value!(server, "GVL.aReal", Float32[k 0 0 0; 0 0 0 -k])
            MockServer.set_symbol_value!(server, "GVL.nInt", UInt8[k, 0x00])
            n0 = server.request_count
            v = read(plc, names)
            @test server.request_count - n0 == 1
            @test v[8] === Int32(k)
            @test v[20] == "Zyklus $k"
            @test v[24] == Float32[k 0 0 0; 0 0 0 -k]
            @test v[28] === Int16(k)
            @test v[22] == "Ωmega" && v[29] == "Größe: 5 €"
        end
        expected[8] = Int32(5); expected[20] = "Zyklus 5"
        expected[24] = Float32[5 0 0 0; 0 0 0 -5]; expected[28] = Int16(5)
        @test read(plc, names) == expected

        # Zykluszeit: Median über 50 Zyklen (nach dem Aufwärmen)
        for _ in 1:5
            read(plc, names)
        end
        n0 = server.request_count
        times = [(@elapsed read(plc, names)) for _ in 1:50]
        @test server.request_count - n0 == 50
        med = median(times)
        @info "Sammel-Lesen 30 Variablen gegen Mockserver" median_ms = round(1000med; digits = 3) max_ms = round(1000maximum(times); digits = 3)
        @test med < 0.05

        # dasselbe über SymbolGroup (benannt)
        spec = NamedTuple{Tuple(Symbol.(replace.(names, "GVL." => "")))}(Tuple(names))
        n0 = server.request_count
        g = SymbolGroup(plc, spec)
        @test server.request_count == n0                   # alles im Cache
        nt = read(g)
        @test nt isa NamedTuple && collect(values(nt)) == expected
        @test nt.nDint === Int32(5) && nt.sShort == "Größe: 5 €"
        for k in 6:8
            MockServer.set_value!(server, "GVL.tTime", Millisecond(k))
            n0 = server.request_count
            @test read(g).tTime == Millisecond(k)
            @test server.request_count - n0 == 1
        end
        expected[15] = Millisecond(8)
        for _ in 1:5
            read(g)
        end
        gtimes = [(@elapsed read(g)) for _ in 1:50]
        @info "SymbolGroup 30 Variablen gegen Mockserver" median_ms = round(1000median(gtimes); digits = 3)
        @test median(gtimes) < 0.05
        vals = Vector{Any}(undef, 30)
        @test read!(SymbolGroup(plc, names), vals) === vals && vals == expected

        # neues SPS-Programm: SymbolGroup baut transparent neu auf
        MockServer.bump_symbol_version!(server)
        n0 = server.request_count
        @test collect(values(read(g))) == expected
        @test server.request_count - n0 == 3               # 0x711, Auflösen, Lesen
        n0 = server.request_count
        @test collect(values(read(g))) == expected
        @test server.request_count - n0 == 1

        # Versionswechsel über einen anderen Weg erkannt: Gruppe löst nur aus dem Cache neu auf
        MockServer.bump_symbol_version!(server)
        @test read(plc, "GVL.nDint") === Int32(5)          # verwirft den Cache (symgen steigt)
        n0 = server.request_count
        @test collect(values(read(g))) == expected
        @test server.request_count - n0 == 3               # Lesen (29× 0x711), Auflösen, Lesen

        # gleichzeitige Sammel-Lesezugriffe aus mehreren Tasks
        n0 = server.request_count
        tasks = [Threads.@spawn begin
                     ok = true
                     for _ in 1:20
                         ok &= read(plc, names) == expected
                         ok &= collect(values(read(g))) == expected
                     end
                     ok
                 end for _ in 1:8]
        @test all(fetch.(tasks))
        @test server.request_count - n0 == 8 * 20 * 2
    finally
        close(plc)
        close(server)
    end
    @test MockServer.handle_count(server) == 0
end

@testitem "SymbolGroup: Fehlerfälle, show, leere Gruppe" tags = [:integration] setup = [MockSetup] begin
    using BeckhoffADS: ADSBulkError
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    MockServer.add_typed_symbol!(server, "MAIN.a", "INT", 1)
    plc = MockSetup.connect(server)
    try
        e = try SymbolGroup(plc, ["MAIN.a", "MAIN.x"]) catch ex ex end
        @test e isa ADSBulkError && first.(e.errors) == ["MAIN.x"]
        g = SymbolGroup(plc, (:a => "MAIN.a", :x => "MAIN.x"); onerror = :return)
        r = read(g)
        @test r.a === Int16(1) && r.x isa ADSError
        @test length(g) == 2
        @test occursin("SymbolGroup(2 Symbole", sprint(show, g))
        @test read(SymbolGroup(plc, String[])) == Any[]
        @test_throws ArgumentError read!(SymbolGroup(plc, ["MAIN.a"]), Vector{Any}(undef, 2))
        @test_throws ArgumentError SymbolGroup(plc, ["MAIN.a"]; onerror = :egal)
        close(plc)
        e = try read(SymbolGroup(plc, ["MAIN.a"])) catch ex ex end
        @test e isa ADSError && BeckhoffADS.isdisconnected(e)
    finally
        close(plc)
        close(server)
    end
end

@testitem "Sammel: Dekodierfehler eines Eintrags bricht den Zugriff nicht ab" tags = [:integration] setup = [MockSetup] begin
    using Dates
    using BeckhoffADS: ADSBulkError
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    MockServer.add_typed_symbol!(server, "MAIN.a", "INT", 1)
    # TOD mit 25 h (außerhalb eines Tages), INT mit gemeldeten 4 Byte (Typ passt nicht)
    MockServer.add_symbol!(server, "MAIN.tod", "TOD", 4; value = reinterpret(UInt8, [htol(UInt32(90_000_000))]))
    MockServer.add_symbol!(server, "MAIN.bad", "INT", 4)
    MockServer.add_typed_symbol!(server, "MAIN.c", "LREAL", 2.5)
    plc = MockSetup.connect(server)
    names = ["MAIN.a", "MAIN.tod", "MAIN.bad", "MAIN.c"]
    try
        e = try read(plc, names) catch ex ex end
        @test e isa ADSBulkError
        @test first.(e.errors) == ["MAIN.tod", "MAIN.bad"]
        @test all(p -> last(p).code == 0x706, e.errors)
        @test occursin("TOD", last(e.errors[1]).context)
        @test occursin("MAIN.bad", sprint(showerror, e))
        v = read(plc, names; onerror = :return)
        @test v[1] === Int16(1) && v[4] === 2.5
        @test v[2] isa ADSError && v[3] isa ADSError
        @test isopen(plc)
        # SymbolGroup: jeder Zyklus liefert die übrigen Werte
        g = SymbolGroup(plc, ["MAIN.a", "MAIN.tod", "MAIN.c"]; onerror = :return)
        r = read(g)
        @test r[1] === Int16(1) && r[2] isa ADSError && r[2].code == 0x706 && r[3] === 2.5
        MockServer.set_symbol_value!(server, "MAIN.tod", reinterpret(UInt8, [htol(UInt32(3_600_000))]))
        @test read(g)[2] == Time(1)
        # Einzelzugriff meldet den Dekodierfehler weiterhin als ArgumentError
        MockServer.set_symbol_value!(server, "MAIN.tod", reinterpret(UInt8, [htol(UInt32(90_000_000))]))
        @test_throws ArgumentError read(plc, "MAIN.tod")
    finally
        close(plc)
        close(server)
    end
end
