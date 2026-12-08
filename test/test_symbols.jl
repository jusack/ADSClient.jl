# Symbol information, access by name, ADSSymbol, handle cache.

@testitem "AdsSymbolEntry: fixed byte sequence" tags = [:unit] begin
    using BeckhoffADS: parse_symbol_entry, encode_symbol_entry, SymbolInfo

    # By hand: entryLength 52, group 0x4040, offset 0x1000, size 2, data type 2,
    # flags 0x08, lengths 6/3/6, "MAIN.n\0" "INT\0" "Café 1\0", 4 extra bytes. The comment
    # contains a non-ASCII character in Windows-1252 (é = 0xE9).
    bytes = UInt8[0x34, 0, 0, 0, 0x40, 0x40, 0, 0, 0x00, 0x10, 0, 0, 0x02, 0, 0, 0,
                  0x02, 0, 0, 0, 0x08, 0, 0, 0, 0x06, 0x00, 0x03, 0x00, 0x06, 0x00,
                  0x4d, 0x41, 0x49, 0x4e, 0x2e, 0x6e, 0x00,
                  0x49, 0x4e, 0x54, 0x00,
                  0x43, 0x61, 0x66, 0xe9, 0x20, 0x31, 0x00,
                  0xde, 0xad, 0xbe, 0xef]
    @test length(bytes) == 52
    si = parse_symbol_entry(bytes)
    @test si == SymbolInfo("MAIN.n", "INT", 2, 0x4040, 0x1000, 2, 8, "Café 1")
    @test parse_symbol_entry(vcat(bytes, 0x01, 0x02)) == si      # bytes after entryLength
    @test occursin("MAIN.n", sprint(show, si)) && occursin("0x4040:0x1000", sprint(show, si))
    # Comment as UTF-8 (é = 0xC3 0xA9)
    u = copy(bytes)
    u = vcat(u[1:41], [0x43, 0x61, 0x66, 0xc3, 0xa9, 0x21, 0x00], u[49:end])  # "Café!"
    @test parse_symbol_entry(u).comment == "Café!"
    # Counterpart for the mock server
    e = encode_symbol_entry(SymbolInfo("MAIN.n", "INT", 2, 0x4040, 0x1000, 2, 8, "Cafe 1");
                            extra = [0xde, 0xad, 0xbe, 0xef])
    @test e == vcat(bytes[1:41], codeunits("Cafe 1"), 0x00, bytes[49:end])
end

@testitem "AdsSymbolEntry: broken lengths" tags = [:unit] begin
    using BeckhoffADS: parse_symbol_entry, encode_symbol_entry, SymbolInfo, ProtocolError

    good = encode_symbol_entry(SymbolInfo("MAIN.n", "INT", 2, 0x4040, 0, 2, 0, ""))
    @test length(good) == 30 + 7 + 4 + 1
    setlen(b, n) = (c = copy(b); c[1:4] = reinterpret(UInt8, [htol(UInt32(n))]); c)
    @test_throws ProtocolError parse_symbol_entry(good[1:20])           # header incomplete
    @test_throws ProtocolError parse_symbol_entry(good[1:end-1])        # entryLength > data
    @test_throws ProtocolError parse_symbol_entry(setlen(good, 41))     # too small for the texts
    @test_throws ProtocolError parse_symbol_entry(setlen(good, 0xffffffff))
    big = copy(good); big[25:26] = [0xff, 0xff]                        # nameLength 65535
    @test_throws ProtocolError parse_symbol_entry(big)
    nonull = copy(good); nonull[37] = 0x41                             # name without null
    @test_throws ProtocolError parse_symbol_entry(nonull)
    @test_throws ProtocolError parse_symbol_entry(UInt8[])
end

@testitem "Symbols: read/write by name, hand-derived bytes" tags = [:integration] setup = [MockSetup] begin
    using Dates
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    add! = (n, t, b) -> MockServer.add_symbol!(server, n, t, length(b); value = UInt8.(b))
    add!("MAIN.bFlag", "BOOL", [0x01])
    add!("MAIN.nByte", "BYTE", [0xfe])
    add!("MAIN.nSint", "SINT", [0xfe])
    add!("MAIN.nUsint", "USINT", [0x80])
    add!("MAIN.nWord", "WORD", [0xef, 0xbe])
    add!("MAIN.nInt", "INT", [0xfe, 0xff])
    add!("MAIN.nUint", "UINT", [0x34, 0x12])
    add!("MAIN.nDword", "DWORD", [0xef, 0xbe, 0xad, 0xde])
    add!("MAIN.nDint", "DINT", [0x00, 0x00, 0x00, 0x80])
    add!("MAIN.nUdint", "UDINT", [0x78, 0x56, 0x34, 0x12])
    add!("MAIN.nLword", "LWORD", [1, 0, 0, 0, 0, 0, 0, 0x80])
    add!("MAIN.nLint", "LINT", fill(0xff, 8))
    add!("MAIN.nUlint", "ULINT", [0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01])
    add!("MAIN.rReal", "REAL", [0x00, 0x00, 0xc0, 0x3f])                       # 1.5f0
    add!("MAIN.rLreal", "LREAL", [0, 0, 0, 0, 0, 0, 0x04, 0xc0])               # -2.5
    add!("MAIN.tTime", "TIME", [0x88, 0x13, 0x00, 0x00])                       # 5000 ms
    add!("MAIN.tTod", "TOD", [0xff, 0x5b, 0x26, 0x05])                         # 23:59:59.999
    add!("MAIN.dDate", "DATE", [0x80, 0x43, 0x6d, 0x38])                       # 2000-01-01
    add!("MAIN.dtDt", "DT", [0x81, 0x43, 0x6d, 0x38])                          # 2000-01-01T00:00:01
    add!("MAIN.tLtime", "LTIME", [0x40, 0x42, 0x0f, 0, 0, 0, 0, 0])            # 1 ms
    add!("MAIN.sText", "STRING(10)", [0x48, 0xe4, 0x80, 0x00, 0x41, 0, 0, 0, 0, 0, 0])
    add!("MAIN.wText", "WSTRING(3)", [0x61, 0x00, 0x3d, 0xd8, 0x00, 0xde, 0x00, 0x00])
    add!("MAIN.aInt", "ARRAY [0..2] OF INT", [0x01, 0x00, 0xfe, 0xff, 0x03, 0x00])
    add!("MAIN.aReal2", "ARRAY [1..2,0..1] OF REAL",
         [0, 0, 0x80, 0x3f, 0, 0, 0, 0x40, 0, 0, 0x40, 0x40, 0, 0, 0x80, 0x40])  # 1 2 3 4
    add!("MAIN.aStr", "ARRAY [0..1] OF STRING(3)", [0x61, 0x62, 0, 0, 0x80, 0, 0, 0])
    add!("MAIN.stMotor", "ST_Motor", [1, 2, 3])

    plc = MockSetup.connect(server)
    try
        expected = (
            "MAIN.bFlag" => true, "MAIN.nByte" => 0xfe, "MAIN.nSint" => Int8(-2),
            "MAIN.nUsint" => 0x80, "MAIN.nWord" => 0xbeef, "MAIN.nInt" => Int16(-2),
            "MAIN.nUint" => 0x1234, "MAIN.nDword" => 0xdeadbeef, "MAIN.nDint" => typemin(Int32),
            "MAIN.nUdint" => 0x12345678, "MAIN.nLword" => 0x8000000000000001,
            "MAIN.nLint" => Int64(-1), "MAIN.nUlint" => 0x0102030405060708,
            "MAIN.rReal" => 1.5f0, "MAIN.rLreal" => -2.5, "MAIN.tTime" => Millisecond(5000),
            "MAIN.tTod" => Time(23, 59, 59, 999), "MAIN.dDate" => Date(2000, 1, 1),
            "MAIN.dtDt" => DateTime(2000, 1, 1, 0, 0, 1), "MAIN.tLtime" => Nanosecond(1_000_000),
            "MAIN.sText" => "Hä€", "MAIN.wText" => "a😀", "MAIN.aInt" => Int16[1, -2, 3],
            "MAIN.aReal2" => Float32[1 2; 3 4], "MAIN.aStr" => ["ab", "€"],
            "MAIN.stMotor" => UInt8[1, 2, 3])
        for (name, val) in expected
            v = read(plc, name)
            @test v == val
            @test typeof(v) === typeof(val)
            @test read(plc, name, typeof(val)) == val
        end
        # Write and check the raw bytes in the server
        sv = n -> MockServer.symbol_value(server, n)
        write(plc, "MAIN.nInt", 5);                 @test sv("MAIN.nInt") == [0x05, 0x00]
        write(plc, "MAIN.nDint", -2);               @test sv("MAIN.nDint") == [0xfe, 0xff, 0xff, 0xff]
        write(plc, "MAIN.bFlag", false);            @test sv("MAIN.bFlag") == [0x00]
        write(plc, "MAIN.rReal", 3.5f0);            @test sv("MAIN.rReal") == [0x00, 0x00, 0x60, 0x40]
        write(plc, "MAIN.rLreal", 1);               @test sv("MAIN.rLreal") == [0, 0, 0, 0, 0, 0, 0xf0, 0x3f]
        write(plc, "MAIN.tTime", Second(1));        @test sv("MAIN.tTime") == [0xe8, 0x03, 0x00, 0x00]
        write(plc, "MAIN.dDate", Date(1970, 1, 2)); @test sv("MAIN.dDate") == [0x80, 0x51, 0x01, 0x00]
        write(plc, "MAIN.sText", "€");              @test sv("MAIN.sText") == [0x80; zeros(UInt8, 10)]
        write(plc, "MAIN.wText", "ä");              @test sv("MAIN.wText") == [0xe4; zeros(UInt8, 7)]
        write(plc, "MAIN.aInt", [7, 8, 9]);         @test sv("MAIN.aInt") == [7, 0, 8, 0, 9, 0]
        write(plc, "MAIN.aReal2", Float32[0 0; 0 1])
        @test sv("MAIN.aReal2")[13:16] == [0, 0, 0x80, 0x3f]
        write(plc, "MAIN.stMotor", UInt8[9, 8, 7]); @test sv("MAIN.stMotor") == [9, 8, 7]
        # Symbol information via 0xF009 and reading via its group/offset
        si = symbolinfo(plc, "main.ninT")
        @test si.name == "MAIN.nInt" && si.typename == "INT" && si.size == 2
        @test read(plc, si.group, si.offset, Int16) === Int16(5)
    finally
        close(plc)
        close(server)
    end
end

@testitem "Symbols: typed/untyped, conversion, range errors" tags = [:integration] setup = [MockSetup] begin
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    MockServer.add_typed_symbol!(server, "MAIN.nInt", "INT", 42)
    MockServer.add_typed_symbol!(server, "MAIN.bFlag", "BOOL", true)
    MockServer.add_typed_symbol!(server, "MAIN.rReal", "REAL", 1.0f0)
    MockServer.add_typed_symbol!(server, "MAIN.sText", "STRING(4)", "ab")
    MockServer.add_typed_symbol!(server, "MAIN.aInt", "ARRAY [0..2] OF INT", [1, 2, 3])
    MockServer.add_symbol!(server, "MAIN.eState", "E_State", 2; value = UInt8[0x03, 0x00])
    plc = MockSetup.connect(server)
    try
        @test (@inferred read(plc, "MAIN.nInt", Int16)) === Int16(42)
        @test (@inferred read(plc, "MAIN.sText", String)) == "ab"
        @test (@inferred read(plc, "MAIN.aInt", Vector{Int16})) == Int16[1, 2, 3]
        @test read(plc, "MAIN.nInt", UInt16) === UInt16(42)          # same size: reinterpreted
        @test read(plc, "MAIN.nInt", Vector{UInt8}) == [0x2a, 0x00]   # raw is always possible
        @test read(plc, "MAIN.eState") == [0x03, 0x00]                # unknown type: raw
        @test read(plc, "MAIN.eState", Int16) === Int16(3)
        @test_throws ArgumentError read(plc, "MAIN.nInt", Int32)
        @test_throws ArgumentError read(plc, "MAIN.sText", Int16)
        @test_throws ArgumentError read(plc, "MAIN.aInt", Vector{Int32})
        @test_throws ArgumentError read(plc, "MAIN.nInt", String)

        write(plc, "MAIN.nInt", 5)                                    # Int64 -> INT
        @test read(plc, "MAIN.nInt") === Int16(5)
        write(plc, "MAIN.nInt", 3.0)
        @test read(plc, "MAIN.nInt") === Int16(3)
        @test_throws InexactError write(plc, "MAIN.nInt", 70000)
        @test_throws InexactError write(plc, "MAIN.nInt", 3.5)
        @test_throws InexactError write(plc, "MAIN.bFlag", 2)
        @test_throws ArgumentError write(plc, "MAIN.nInt", "5")
        write(plc, "MAIN.rReal", 0.25)
        @test read(plc, "MAIN.rReal") === 0.25f0
        @test_throws ArgumentError write(plc, "MAIN.sText", "abcde")
        @test_throws ArgumentError write(plc, "MAIN.sText", "😀")
        @test_throws ArgumentError write(plc, "MAIN.aInt", [1, 2])
        write(plc, "MAIN.eState", Int16(7))                           # alias: fixed type of matching size
        @test MockServer.symbol_value(server, "MAIN.eState") == [0x07, 0x00]
        @test_throws ArgumentError write(plc, "MAIN.eState", Int32(7))
        @test read(plc, "MAIN.nInt") === Int16(3)                     # nothing overwritten
    finally
        close(plc)
        close(server)
    end
end

@testitem "Symbols: ADSSymbol" tags = [:integration] setup = [MockSetup] begin
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    MockServer.add_typed_symbol!(server, "MAIN.nCount", "INT", 42; comment = "counter (ä)")
    plc = MockSetup.connect(server)
    try
        s = plc["MAIN.nCount"]
        @test s isa ADSSymbol{Int16}
        @test s[] === Int16(42)
        s[] = 7
        @test s[] === Int16(7)
        @test MockServer.symbol_value(server, "MAIN.nCount") == [0x07, 0x00]
        t = symbol(plc, "main.ncount", Int16)
        @test (@inferred t[]) === Int16(7)
        @test eltype(t) === Int16
        @test symbol(plc, "MAIN.nCount") isa ADSSymbol{Int16}
        @test symbol(plc, "MAIN.nCount", UInt16)[] === UInt16(7)
        @test_throws ArgumentError symbol(plc, "MAIN.nCount", Float64)
        @test sprint(show, s) == "ADSSymbol{Int16}(\"MAIN.nCount\" @ 5.1.2.3.1.1:851)"
        si = symbolinfo(s)
        @test si.typename == "INT" && si.comment == "counter (ä)"
        e = try plc["MAIN.missing"] catch ex ex end
        @test e isa ADSError && e.code == 0x710
    finally
        close(plc)
        close(server)
    end
end

@testitem "Symbols: unknown symbol" tags = [:integration] setup = [MockSetup] begin
    using BeckhoffADS: isnotfound
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    plc = MockSetup.connect(server)
    try
        for f in (() -> read(plc, "MAIN.missing"), () -> read(plc, "MAIN.missing", Int16),
                  () -> write(plc, "MAIN.missing", 1), () -> symbolinfo(plc, "MAIN.missing"))
            e = try f() catch ex ex end
            @test e isa ADSError && e.code == 0x710 && isnotfound(e)
            @test occursin("MAIN.missing", e.context)
        end
        @test MockServer.handle_count(server) == 0
        @test isempty(plc.symcache)
    finally
        close(plc)
        close(server)
    end
end

@testitem "Symbols: handle cache" tags = [:integration] setup = [MockSetup] begin
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    MockServer.add_typed_symbol!(server, "MAIN.nInt", "INT", 1)
    MockServer.add_typed_symbol!(server, "MAIN.rReal", "REAL", 2.0f0)
    plc = MockSetup.connect(server)
    group_of(frame) = reinterpret(UInt32, frame[39:42])[1]
    try
        n0 = server.request_count
        @test read(plc, "MAIN.nInt") === Int16(1)
        @test server.request_count - n0 == 4            # symbol version, info, handle, value
        fr = MockServer.received_frames(server)
        @test group_of(fr[end-3]) == 0xF008
        @test group_of(fr[end-2]) == 0xF009 && group_of(fr[end-1]) == 0xF003
        @test group_of(fr[end]) == 0xF005
        n1 = server.request_count
        @test read(plc, "main.NINT") === Int16(1)        # different case, same entry
        write(plc, "MAIN.nInt", 2)
        @test read(plc, "MAIN.nInt", Int16) === Int16(2)
        @test server.request_count - n1 == 3            # exactly one round trip each
        @test all(f -> group_of(f) == 0xF005, MockServer.received_frames(server)[end-2:end])
        @test MockServer.handle_count(server) == 1
        # symbolinfo first: info only; read then fetches only the handle
        n2 = server.request_count
        symbolinfo(plc, "MAIN.rReal")
        symbolinfo(plc, "MAIN.rReal")
        @test server.request_count - n2 == 1
        @test read(plc, "MAIN.rReal") === 2.0f0
        @test server.request_count - n2 == 3
        # Many tasks fetch the same new handle at the same time: surplus handles are released
        MockServer.add_typed_symbol!(server, "MAIN.nNew", "DINT", 9)
        tasks = [Threads.@spawn read(plc, "MAIN.nNew") for _ in 1:16]
        @test all(t -> fetch(t) === Int32(9), tasks)
        @test MockServer.handle_count(server) == 3
        @test count(e -> e.hashandle, values(plc.symcache)) == 3
    finally
        close(plc)
        close(server)
    end
end

@testitem "Symbols: a program change closes the connection" tags = [:integration] setup = [MockSetup] begin
    using BeckhoffADS: isdisconnected
    using Logging
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    MockServer.add_typed_symbol!(server, "MAIN.n", "INT", 11)
    MockServer.add_typed_symbol!(server, "MAIN.s", "STRING(5)", "ab")
    caught(f) = with_logger(NullLogger()) do
        try
            f()
            nothing
        catch e
            e
        end
    end
    isprogramchange(e) = e isa ADSError && e.code == 0x711 && !isdisconnected(e) &&
                         occursin("PLC program has changed", e.context)
    # New program: the access through the old handle reports 0x711
    plc = MockSetup.connect(server)
    try
        @test read(plc, "MAIN.n") === Int16(11)
        MockServer.bump_symbol_version!(server)
        n0 = server.request_count
        logger = Test.TestLogger()
        e = with_logger(logger) do
            try read(plc, "MAIN.n") catch ex ex end
        end
        @test isprogramchange(e) && occursin("0x0711", e.context)
        @test only(logger.logs).level == Logging.Error
        @test server.request_count - n0 == 1           # no new handle, no release
        @test !isopen(plc) && isempty(plc.symcache)
        @test isprogramchange(caught(() -> read(plc, "MAIN.s")))
        @test isprogramchange(caught(() -> write(plc, "MAIN.s", "x")))
        @test isprogramchange(caught(() -> state(plc)))
        close(plc)                                     # idempotent
        @test isprogramchange(caught(() -> read(plc, "MAIN.s")))
    finally
        close(plc)
    end
    # Handle unknown to the device (0x710)
    plc = MockSetup.connect(server)
    try
        @test read(plc, "MAIN.n") === Int16(11)
        write(plc, 0xF006, 0, plc.symcache["main.n"].handle)
        @test isprogramchange(caught(() -> write(plc, "MAIN.n", 1)))
        @test MockServer.symbol_value(server, "MAIN.n") == UInt8[11, 0]
    finally
        close(plc)
    end
    # Reconnect without a program change keeps working; a program change while the
    # connection is lost is noticed on the first access by name afterwards
    plc = MockSetup.connect(server; reconnect_delay = 0)
    try
        @test read(plc, "MAIN.n") === Int16(11)
        MockServer.disconnect_clients!(server)
        @test MockSetup.waitfor(() -> !isconnected(plc))
        @test read(plc, "MAIN.n") === Int16(11)
        MockServer.stop!(server)
        @test MockSetup.waitfor(() -> !isconnected(plc))
        MockServer.add_typed_symbol!(server, "MAIN.n", "DINT", 5)
        MockServer.bump_symbol_version!(server)
        MockServer.restart!(server)
        e = caught(() -> read(plc, "MAIN.n"))
        @test isprogramchange(e) && occursin("symbol version 2 -> 3", e.context)
        @test !isopen(plc)
    finally
        close(plc)
        close(server)
    end
end

@testitem "Symbols: close releases handles" tags = [:integration] setup = [MockSetup] begin
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    for i in 1:5
        MockServer.add_typed_symbol!(server, "GVL.v$i", "DINT", i)
    end
    try
        plc = MockSetup.connect(server)
        @test read(plc, "GVL.v1") == 1
        @test MockServer.handle_count(server) == 1
        close(plc)                                       # one handle: single Write
        @test MockServer.handle_count(server) == 0
        @test isempty(plc.symcache)
        close(plc)                                       # idempotent

        plc = MockSetup.connect(server)
        @test read(plc, ["GVL.v$i" for i in 1:5]) == Any[1, 2, 3, 4, 5]
        @test MockServer.handle_count(server) == 5
        n0 = server.request_count
        close(plc)                                       # several: one sum Write
        @test server.request_count - n0 == 1
        @test MockServer.handle_count(server) == 0

        # Connection already dead: no network access, no hang
        plc = MockSetup.connect(server)
        read(plc, "GVL.v1")
        MockServer.disconnect_clients!(server)
        @test MockSetup.waitfor(() -> !isopen(plc.transport))
        t = @elapsed close(plc)
        @test t < 1.0

        # Server does not respond: short timeout, reported as a warning
        plc = MockSetup.connect(server; timeout = 5)
        read(plc, "GVL.v2")
        server.drop_responses = true
        t = @elapsed @test_logs (:warn, r"releasing 1 symbol handles on close failed") close(plc)
        @test t < 3.0
        @test !isopen(plc) && !isopen(plc.transport)
        server.drop_responses = false

        # The device rejects the release of one handle: warning, connection closed anyway
        plc = MockSetup.connect(server)
        read(plc, ["GVL.v1", "GVL.v2"])
        server.readwrite_hook = (g, o, res, out) ->
            g == 0xF081 ? (res, vcat(BeckhoffADS.encode(UInt32(0)), BeckhoffADS.encode(UInt32(0x710)))) : (res, out)
        @test_logs (:warn, r"releasing 2 symbol handles on close failed") close(plc)
        @test !isopen(plc.transport)
        server.readwrite_hook = nothing

        # A device that rejects sum commands: the error reaches the caller
        plc = MockSetup.connect(server)
        server.readwrite_hook = (g, o, res, out) -> g == 0xF082 ? (0x0701, UInt8[]) : (res, out)
        e = try read(plc, ["GVL.v1", "GVL.v2"]) catch ex ex end
        @test e isa ADSError && e.code == 0x701
        server.readwrite_hook = nothing
        @test read(plc, ["GVL.v1", "GVL.v2"]) == Any[1, 2]
        close(plc)
    finally
        close(server)
    end
end

@testitem "Symbols: string_encoding = :utf8" tags = [:integration] setup = [MockSetup] begin
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    MockServer.add_symbol!(server, "MAIN.s", "STRING(6)", 7;
                           value = UInt8[0x48, 0xc3, 0xa4, 0xe2, 0x82, 0xac, 0x00])
    try
        plc = MockSetup.connect(server; string_encoding = :utf8)
        @test read(plc, "MAIN.s") == "Hä€"
        write(plc, "MAIN.s", "ü")
        @test MockServer.symbol_value(server, "MAIN.s") == [0xc3, 0xbc, 0, 0, 0, 0, 0]
        close(plc)
        plc = MockSetup.connect(server)                  # default Windows-1252
        @test read(plc, "MAIN.s") == "Ã¼"
        close(plc)
        @test_throws ArgumentError MockSetup.connect(server; string_encoding = :latin1)
    finally
        close(server)
    end
end

@testitem "MockServer: INFOBYNAMEEX, symbol area, symbol version" tags = [:integration] setup = [MockSetup] begin
    using BeckhoffADS: readwrite, parse_symbol_entry
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    MockServer.add_symbol!(server, "MAIN.x", "WORD", 2; value = UInt8[0x34, 0x12],
                           comment = "c", datatype = 18, flags = 1)
    server.info_extra = UInt8[1, 2, 3, 4, 5]
    plc = MockSetup.connect(server)
    try
        b = readwrite(plc, 0xF009, 0, 1000, Vector{UInt8}(codeunits("main.X")))
        @test length(b) == 30 + 7 + 5 + 2 + 5
        si = parse_symbol_entry(b)
        @test (si.name, si.typename, si.size, si.datatype, si.flags, si.comment) ==
              ("MAIN.x", "WORD", 2, 18, 1, "c")
        @test si.group == MockServer.SYMBOL_AREA
        @test read(plc, si.group, si.offset, UInt16) == 0x1234
        write(plc, si.group, si.offset + 1, 0xab)
        @test MockServer.symbol_value(server, "MAIN.x") == [0x34, 0xab]
        e = try readwrite(plc, 0xF009, 0, 10, Vector{UInt8}(codeunits("MAIN.x"))) catch ex ex end
        @test e isa ADSError && e.code == 0x705                       # read length too small
        e = try readwrite(plc, 0xF009, 0, 1000, Vector{UInt8}(codeunits("MAIN.y"))) catch ex ex end
        @test e isa ADSError && e.code == 0x710
        @test read(plc, 0xF008, 0, UInt8) == 0x01
        # bump_symbol_version! invalidates the handle (0x711), new handles work
        h = BeckhoffADS.decode(UInt32, readwrite(plc, 0xF003, 0, 4, Vector{UInt8}(codeunits("MAIN.x"))))
        MockServer.bump_symbol_version!(server)
        @test read(plc, 0xF008, 0, UInt8) == 0x02
        e = try read(plc, 0xF005, h, UInt16) catch ex ex end
        @test e isa ADSError && e.code == 0x711
        e = try write(plc, 0xF006, 0, h) catch ex ex end
        @test e isa ADSError && e.code == 0x711
        h2 = BeckhoffADS.decode(UInt32, readwrite(plc, 0xF003, 0, 4, Vector{UInt8}(codeunits("MAIN.x"))))
        @test read(plc, 0xF005, h2, UInt16) == 0xab34
        @test MockServer.handle_count(server) == 1
    finally
        close(plc)
        close(server)
    end
end

@testitem "Symbol and data type tables" tags = [:integration] setup = [MockSetup] begin
    using BeckhoffADS: SymbolInfo, DataTypeInfo, encode_symbol_entry, ProtocolError
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    MockServer.add_typed_symbol!(server, "MAIN.nCount", "DINT", Int32(1))
    MockServer.add_symbol!(server, "GVL.rTemp", "REAL", 4; comment = "Temperatur in °C")
    MockServer.add_enum_type!(server, "E_Mode", "INT", ["Off" => 0, "On" => 1])
    MockServer.add_struct_type!(server, "ST_Axis", ["bEnable" => "BOOL", "rPos" => "LREAL"])
    MockServer.add_struct_symbol!(server, "GVL.stAxis", "ST_Axis", (bEnable = true, rPos = 1.5))
    plc = MockSetup.connect(server)
    try
        syms = symbols(plc)
        @test syms isa Vector{SymbolInfo}
        @test [s.name for s in syms] == ["GVL.rTemp", "GVL.stAxis", "MAIN.nCount"]
        # The same entries as symbolinfo by name
        for s in syms
            si = symbolinfo(plc, s.name)
            @test (s.typename, s.size, s.group, s.offset, s.comment) ==
                  (si.typename, si.size, si.group, si.offset, si.comment)
        end
        dts = datatypes(plc)
        @test dts isa Vector{DataTypeInfo}
        @test sort([d.name for d in dts]) == ["E_Mode", "ST_Axis"]
        @test only(filter(d -> d.name == "ST_Axis", dts)) == datatypeinfo(plc, "ST_Axis")
        # Extra bytes inside each entry (as TwinCAT appends them) are skipped
        server.info_extra = UInt8[1, 2, 3, 4, 5, 6, 7, 8]
        @test [s.name for s in symbols(plc)] == ["GVL.rTemp", "GVL.stAxis", "MAIN.nCount"]
        # Every call returns the current table, also after a program change
        MockServer.add_typed_symbol!(server, "MAIN.nNew", "INT", Int16(0))
        MockServer.bump_symbol_version!(server)
        @test "MAIN.nNew" in [s.name for s in symbols(plc)]
        # A removed symbol is gone from the next table
        MockServer.remove_symbol!(server, "MAIN.nNew")
        server.info_extra = UInt8[]
        @test length(symbols(plc)) == 3
    finally
        close(plc)
        close(server)
    end
end

@testitem "Symbol table: broken tables" tags = [:unit] begin
    using BeckhoffADS: SymbolInfo, encode_symbol_entry, ProtocolError, _split_table
    e1 = encode_symbol_entry(SymbolInfo("MAIN.a", "INT", 2, 0x4040, 0, 2, 8, ""))
    e2 = encode_symbol_entry(SymbolInfo("MAIN.b", "DINT", 4, 0x4040, 2, 3, 8, ""))
    @test _split_table(vcat(e1, e2), 2, "t") == [e1, e2]
    @test_throws "2 entries, the upload information reports 3" _split_table(vcat(e1, e2), 3, "t")
    @test_throws "has length" _split_table(vcat(e1, e2[1:end-1]), 2, "t")
    @test_throws "too few for an entry" _split_table(vcat(e1, UInt8[1, 2]), 2, "t")
    @test_throws ProtocolError _split_table(vcat(e1, zeros(UInt8, 8)), 2, "t")   # length 0
end
