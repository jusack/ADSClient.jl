@testitem "Verbindung: do-Block, Zustand, Geräteinfo, timeout!" tags = [:integration] setup = [MockSetup] begin
    using Dates
    using BeckhoffADS: DeviceInfo, timeout, timeout!
    MockServer = MockSetup.MockServer
    server = MockServer.start(devicename = "MockPLC", version = v"3.1.4024")
    try
        local saved
        r = ADSConnection(server.netid, server.port; host = "127.0.0.1",
                          tcp_port = server.tcp_port, local_netid = "10.0.0.1.1.1") do plc
            saved = plc
            @test isopen(plc)
            @test state(plc) == (ads = ADSSTATE_RUN, device = 0x0000)
            @test deviceinfo(plc) == DeviceInfo("MockPLC", v"3.1.4024")
            @test setstate!(plc, ADSSTATE_STOP; device = 7) === plc
            @test state(plc) == (ads = ADSSTATE_STOP, device = 0x0007)
            setstate!(plc, 5)
            @test state(plc).ads == ADSSTATE_RUN
            @test timeout(plc) == Second(5)
            timeout!(plc, Second(2))
            @test timeout(plc) == Millisecond(2000)
            timeout!(plc, 0.25)
            @test timeout(plc) == Millisecond(250)
            @test_throws ArgumentError timeout!(plc, 0)
            @test occursin("ADSConnection(5.1.2.3.1.1:851, open)", sprint(show, plc))
            :fertig
        end
        @test r === :fertig
        @test !isopen(saved)
        @test occursin("closed", sprint(show, saved))
        close(saved)               # idempotent
        e = try
            state(saved)
        catch ex
            ex
        end
        @test e isa ADSError && BeckhoffADS.isdisconnected(e)

        # do-Block schließt auch bei Ausnahme
        local inner
        @test_throws ErrorException ADSConnection(server.netid; host = "127.0.0.1",
                                                  tcp_port = server.tcp_port) do plc
            inner = plc
            error("x")
        end
        @test !isopen(inner)

        # Timeout über die Verbindung
        plc = MockSetup.connect(server; timeout = Millisecond(200))
        server.drop_responses = true
        e = try
            state(plc)
        catch ex
            ex
        end
        @test e isa ADSError && e.code == 0x745
        @test occursin("state", e.context)
        server.drop_responses = false
        @test state(plc).ads == ADSSTATE_RUN
        close(plc)
        @test_throws UndefKeywordError ADSConnection(server.netid, server.port)
    finally
        close(server)
    end
end

@testitem "Verbindung: Rohzugriff Grundtypen über %M" tags = [:integration] setup = [MockSetup] begin
    using BeckhoffADS: readwrite
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    plc = MockSetup.connect(server)
    try
        off = 0
        for (T, x) in ((Bool, true), (Int8, Int8(-5)), (Int16, Int16(-12345)),
                       (Int32, Int32(-123456789)), (Int64, typemin(Int64)), (UInt8, 0xfe),
                       (UInt16, 0xbeef), (UInt32, 0xdeadbeef), (UInt64, 0x0123456789abcdef),
                       (Float32, 3.5f0), (Float64, -2.25e100))
            @test write(plc, 0x4020, off, x) === nothing
            @test read(plc, 0x4020, off, T) === x
            off += 8
        end
        # Little-Endian im Speicher des Geräts
        write(plc, 0x4020, 200, 0x11223344)
        @test read(plc, 0x4020, 200, 4) == [0x44, 0x33, 0x22, 0x11]
        @test MockServer.received_frames(server)[end-1][end-3:end] == [0x44, 0x33, 0x22, 0x11]
        # Vektoren, read!
        write(plc, 0x4020, 300, UInt8[1, 2, 3, 4, 5])
        @test read(plc, 0x4020, 300, 5) == UInt8[1, 2, 3, 4, 5]
        buf = zeros(UInt8, 3)
        @test read!(plc, 0x4020, 301, buf) === buf
        @test buf == UInt8[2, 3, 4]
        @test read(plc, 0x4020, 0, 0) == UInt8[]
        @test read(plc, 0x4025, 0, UInt32) == 65536
        @test_throws ArgumentError read(plc, 0x4020, 0, -1)
    finally
        close(plc)
        close(server)
    end
end

@testitem "Verbindung: Fehlercodes" tags = [:integration] setup = [MockSetup] begin
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    try
        function code(f)
            try
                f()
                return nothing
            catch e
                e isa ADSError || rethrow()
                return e
            end
        end
        plc = MockSetup.connect(server)
        e = code(() -> read(plc, 0x1234, 0, UInt8))
        @test e.code == 0x702
        @test e.context == "read 0x1234:0x0"
        e = code(() -> read(plc, 0x4020, 0x20000, UInt8))
        @test e.code == 0x703
        @test occursin("read 0x4020:0x20000", sprint(showerror, e))
        @test code(() -> write(plc, 0x4020, 65535, UInt16(1))).code == 0x705
        @test code(() -> write(plc, 0x9999, 0, UInt8[1])).code == 0x702
        close(plc)

        # falscher Zielport -> 0x6, falsche NetId -> 0x7 (AMS-Kopf)
        ADSConnection(server.netid, 852; host = "127.0.0.1", tcp_port = server.tcp_port) do plc
            e = code(() -> state(plc))
            @test e.code == 0x6
            @test occursin("Hinweis", sprint(showerror, e))
            @test isopen(plc)       # AMS-Fehler beenden die Verbindung nicht
        end
        ADSConnection("1.1.1.1.1.1", 851; host = "127.0.0.1", tcp_port = server.tcp_port) do plc
            @test code(() -> deviceinfo(plc)).code == 0x7
        end
    finally
        close(server)
    end
end

@testitem "Verbindung: Handle-Dienste roh" tags = [:integration] setup = [MockSetup] begin
    using BeckhoffADS: readwrite, ADSIGRP_SYM_HNDBYNAME, ADSIGRP_SYM_VALBYHND,
                       ADSIGRP_SYM_RELEASEHND, isnotfound
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    MockServer.add_symbol!(server, "MAIN.nCount", "INT", 2; value = UInt8[0x2a, 0x00])
    MockServer.add_symbol!(server, "GVL.rSoll", "LREAL", 8)
    plc = MockSetup.connect(server)
    try
        hb = readwrite(plc, ADSIGRP_SYM_HNDBYNAME, 0, 4, Vector{UInt8}(codeunits("MAIN.nCount")))
        @test length(hb) == 4
        h = BeckhoffADS.decode(UInt32, hb)
        @test read(plc, ADSIGRP_SYM_VALBYHND, h, Int16) === Int16(42)
        write(plc, ADSIGRP_SYM_VALBYHND, h, Int16(-7))
        @test read(plc, ADSIGRP_SYM_VALBYHND, h, Int16) === Int16(-7)
        @test MockServer.symbol_value(server, "main.ncount") == [0xf9, 0xff]
        # Groß-/Kleinschreibung egal, abschließendes Nullbyte erlaubt
        h2 = BeckhoffADS.decode(UInt32, readwrite(plc, ADSIGRP_SYM_HNDBYNAME, 0, 4,
                                                  vcat(codeunits("gvl.RSOLL"), 0x00)))
        @test h2 != h
        write(plc, ADSIGRP_SYM_VALBYHND, h2, 1.5)
        @test read(plc, ADSIGRP_SYM_VALBYHND, h2, Float64) === 1.5
        @test MockServer.handle_count(server) == 2
        # zu groß -> 0x705
        e = try read(plc, ADSIGRP_SYM_VALBYHND, h, Int32) catch ex ex end
        @test e isa ADSError && e.code == 0x705
        # unbekannter Name -> 0x710
        e = try readwrite(plc, ADSIGRP_SYM_HNDBYNAME, 0, 4, Vector{UInt8}(codeunits("MAIN.gibtsnicht"))) catch ex ex end
        @test e isa ADSError && e.code == 0x710 && isnotfound(e)
        # freigeben, danach ungültig
        write(plc, ADSIGRP_SYM_RELEASEHND, 0, h)
        @test MockServer.handle_count(server) == 1
        e = try read(plc, ADSIGRP_SYM_VALBYHND, h, Int16) catch ex ex end
        @test e isa ADSError && e.code == 0x710
        e = try write(plc, ADSIGRP_SYM_RELEASEHND, 0, h) catch ex ex end
        @test e isa ADSError && e.code == 0x710
        write(plc, ADSIGRP_SYM_RELEASEHND, 0, h2)
        @test MockServer.handle_count(server) == 0
    finally
        close(plc)
        close(server)
    end
end

@testitem "Verbindung: eigener Transport, Längenprüfung" tags = [:unit] begin
    using BeckhoffADS: AbstractTransport, readwrite, encode_read_response, local_address
    import BeckhoffADS: request

    # Transport, der feste Antworten liefert (prüft die abstrakte Schnittstelle).
    mutable struct FakeTransport <: AbstractTransport
        reply::Vector{UInt8}
        open::Bool
        last::Any
    end
    request(t::FakeTransport, target::AmsAddr, cmd::Integer, payload::AbstractVector{UInt8};
            timeout = 5, context = "") = (t.last = (target, cmd, copy(payload), timeout); t.reply)
    Base.isopen(t::FakeTransport) = t.open
    Base.close(t::FakeTransport) = (t.open = false; nothing)

    ft = FakeTransport(encode_read_response(0, UInt8[1, 2, 3]), true, nothing)
    plc = ADSConnection(ft, AmsAddr("1.2.3.4.1.1", 851); timeout = 0.5)
    @test read(plc, 0x4020, 0, 3) == UInt8[1, 2, 3]
    @test ft.last[1] == AmsAddr("1.2.3.4.1.1", 851)
    @test ft.last[2] == 2
    @test ft.last[4] == 0.5
    # weniger oder mehr Bytes als angefordert -> 0x705
    e = try read(plc, 0x4020, 0, 4) catch ex ex end
    @test e isa ADSError && e.code == 0x705
    e = try read(plc, 0x4020, 0, UInt16) catch ex ex end
    @test e isa ADSError && e.code == 0x705
    # readwrite darf kürzer sein, aber nicht länger
    @test readwrite(plc, 0xF003, 0, 8, UInt8[]) == UInt8[1, 2, 3]
    e = try readwrite(plc, 0xF003, 0, 2, UInt8[]) catch ex ex end
    @test e isa ADSError && e.code == 0x705
    # Ergebnis ≠ 0 läuft durch check
    ft.reply = UInt8[0x02, 0x07, 0x00, 0x00]
    e = try read(plc, 0x4020, 0x10, 1) catch ex ex end
    @test e == ADSError(0x702, "read 0x4020:0x10")
    close(plc)
    @test !isopen(plc)
    @test !ft.open
end
