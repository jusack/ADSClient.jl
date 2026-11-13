# Wiederverbinden: transparenter Neuaufbau, keine Wiederholung unterwegs abgebrochener
# Anfragen, reconnect_delay, reconnect_after_timeouts, Handles, Nebenläufigkeit, Lecks.

@testitem "Wiederverbinden: transparent, Handles neu, lokale Adresse gleich" tags = [:integration, :robustness] setup = [MockSetup] begin
    using BeckhoffADS: local_address, reconnects, isdisconnected, CMD_WRITE
    MockServer = MockSetup.MockServer
    catcherr = MockSetup.catcherr
    server = MockServer.start()
    # gleiche Größe, verschiedene Werte: ein vertauschter Handle fiele sofort auf
    MockServer.add_typed_symbol!(server, "MAIN.a", "DINT", 111)
    MockServer.add_typed_symbol!(server, "MAIN.b", "DINT", 222)
    plc = MockSetup.connect(server; timeout = 1, reconnect_delay = 0.3, connect_timeout = 0.5)
    try
        addr = local_address(plc.transport)
        @test read(plc, "MAIN.a") == 111
        @test read(plc, "MAIN.b") == 222
        @test isconnected(plc) && reconnects(plc) == 0

        # Abbruch erkannt, bevor die nächste Anfrage gesendet wird: transparent
        MockServer.disconnect_clients!(server)
        @test MockSetup.waitfor(() -> !isconnected(plc))
        @test isopen(plc)
        @test occursin("getrennt", sprint(show, plc))
        gen = plc.symgen
        @test read(plc, "MAIN.a") == 111
        @test reconnects(plc) == 1 && isconnected(plc)
        @test plc.symgen > gen                      # Cache ohne Freigabe verworfen
        @test local_address(plc.transport) == addr  # NetId und Port bleiben
        @test state(plc).ads == ADSSTATE_RUN

        # Anfrage unterwegs beim Abbruch: Fehler, KEINE Wiederholung (auch nicht Schreiben)
        server.drop_responses = true
        writes() = count(f -> f[23] == CMD_WRITE, MockServer.received_frames(server))
        w0 = writes()
        c0 = server.request_count
        task = Threads.@spawn catcherr(() -> write(plc, 0x4020, 0, UInt8[1, 2]))
        @test MockSetup.waitfor(() -> server.request_count == c0 + 1)
        MockServer.disconnect_clients!(server)
        e = fetch(task)
        @test e isa ADSError && isdisconnected(e)
        server.drop_responses = false
        @test writes() == w0 + 1
        @test server.request_count == c0 + 1        # nichts nachgeschickt
        @test read(plc, 0x4020, 0, 2) == UInt8[1, 2]   # nächster Aufruf verbindet neu
        @test reconnects(plc) == 2

        # Server aus: Fehler isdisconnected, danach innerhalb reconnect_delay sofort und
        # ohne Netzwerk
        MockServer.stop!(server)
        t = @elapsed e = catcherr(() -> read(plc, "MAIN.a"))
        @test e isa ADSError && isdisconnected(e)
        @test t < 1.5                                # höchstens connect_timeout + Reserve
        t = @elapsed e2 = catcherr(() -> state(plc))
        @test e2 isa ADSError && isdisconnected(e2)
        @test occursin("nächster Versuch", e2.context)
        @test t < 0.1
        @test isopen(plc) && !isconnected(plc)

        # Neustart: Handle-Nummern beginnen von vorn, B wird zuerst neu aufgelöst und
        # bekommt die alte Nummer von A. Ein alter Handle darf nie benutzt werden.
        MockServer.restart!(server)
        @test MockSetup.waitfor(() -> catcherr(() -> read(plc, "MAIN.b")) == 222, 3.0)
        @test read(plc, "MAIN.a") == 111
        @test read(plc, ["MAIN.a", "MAIN.b"]) == Any[111, 222]
        @test MockServer.handle_count(server) == 2

        # reconnect! erzwingt einen Neuaufbau
        n = reconnects(plc)
        @test reconnect!(plc) === plc
        @test reconnects(plc) == n + 1
        @test read(plc, "MAIN.b") == 222
        close(plc)
        @test !isopen(plc) && !isconnected(plc)
        e = catcherr(() -> reconnect!(plc))
        @test e isa ADSError && e.code == 0x748
        e = catcherr(() -> state(plc))
        @test e isa ADSError && e.code == 0x748
    finally
        close(plc)
        close(server)
    end
end

@testitem "Wiederverbinden: reconnect = false, transport_factory, Argumente" tags = [:integration] setup = [MockSetup] begin
    using BeckhoffADS: reconnects, isdisconnected
    MockServer = MockSetup.MockServer
    catcherr = MockSetup.catcherr
    server = MockServer.start()
    try
        # reconnect = false: bisheriges Verhalten, reconnect! trotzdem möglich
        plc = MockSetup.connect(server; reconnect = false)
        state(plc)
        MockServer.disconnect_clients!(server)
        @test MockSetup.waitfor(() -> !isopen(plc))
        e = catcherr(() -> state(plc))
        @test e isa ADSError && e.code == 0x748
        @test !isopen(plc)
        reconnect!(plc)
        @test isopen(plc) && state(plc).ads == ADSSTATE_RUN && reconnects(plc) == 1
        close(plc)

        # vorhandener Transport: ohne Fabrik kein Neuaufbau
        tgt = MockSetup.target(server)
        plc = ADSConnection(MockSetup.transport(server), tgt)
        state(plc)                       # Server hat die Verbindung sicher angenommen
        MockServer.disconnect_clients!(server)
        @test MockSetup.waitfor(() -> !isopen(plc))
        @test catcherr(() -> state(plc)).code == 0x748
        @test_throws ArgumentError reconnect!(plc)
        close(plc)
        @test_throws ArgumentError ADSConnection(MockSetup.transport(server), tgt; reconnect = true)

        # mit Fabrik
        calls = Threads.Atomic{Int}(0)
        fab() = (Threads.atomic_add!(calls, 1); MockSetup.transport(server))
        plc = ADSConnection(fab(), tgt; transport_factory = fab, timeout = 1)
        state(plc)
        MockServer.disconnect_clients!(server)
        @test MockSetup.waitfor(() -> !isconnected(plc))
        @test isopen(plc)
        @test state(plc).ads == ADSSTATE_RUN
        @test calls[] == 2 && reconnects(plc) == 1
        close(plc)

        # Fabrik, die etwas anderes als einen Verbindungsfehler wirft: isdisconnected
        bad = Ref(false)
        fab2() = bad[] ? error("kaputt") : MockSetup.transport(server)
        plc = ADSConnection(fab2(), tgt; transport_factory = fab2, reconnect_delay = 0)
        state(plc)
        bad[] = true
        MockServer.disconnect_clients!(server)
        @test MockSetup.waitfor(() -> !isconnected(plc))
        e = catcherr(() -> state(plc))
        @test e isa ADSError && isdisconnected(e) && occursin("kaputt", e.context)
        bad[] = false
        @test state(plc).ads == ADSSTATE_RUN       # reconnect_delay = 0: sofort wieder
        close(plc)

        @test_throws ArgumentError MockSetup.connect(server; reconnect_after_timeouts = -1)
        @test_throws ArgumentError MockSetup.connect(server; reconnect_delay = -1)
    finally
        close(server)
    end
end

@testitem "Wiederverbinden: reconnect_after_timeouts (schwarzes Loch)" tags = [:integration, :robustness] setup = [MockSetup] begin
    using BeckhoffADS: reconnects, istimeout
    MockServer = MockSetup.MockServer
    catcherr = MockSetup.catcherr
    server = MockServer.start()
    try
        plc = MockSetup.connect(server; timeout = 0.1, reconnect_after_timeouts = 3)
        server.drop_responses = true
        for i in 1:2
            @test istimeout(catcherr(() -> state(plc)))
            @test isconnected(plc)
        end
        # eine Antwort (auch eine Fehlerantwort) setzt den Zähler zurück
        server.drop_responses = false
        @test catcherr(() -> read(plc, 0x9999, 0, 1)).code == 0x702
        server.drop_responses = true
        for i in 1:2
            @test istimeout(catcherr(() -> state(plc)))
        end
        @test isconnected(plc)
        e = catcherr(() -> state(plc))               # dritte in Folge: Transport zu
        @test istimeout(e)
        @test !isconnected(plc) && isopen(plc)
        a0 = server.accept_count
        @test istimeout(catcherr(() -> state(plc)))  # verbindet neu (wird angenommen), Timeout
        @test server.accept_count == a0 + 1 && reconnects(plc) == 1
        server.drop_responses = false
        @test state(plc).ads == ADSSTATE_RUN
        close(plc)

        # abgeschaltet: Verbindung bleibt trotz vieler Timeouts
        plc = MockSetup.connect(server; timeout = 0.05, reconnect_after_timeouts = 0)
        server.drop_responses = true
        for _ in 1:5
            @test istimeout(catcherr(() -> state(plc)))
        end
        @test isconnected(plc)
        server.drop_responses = false
        @test state(plc).ads == ADSSTATE_RUN
        close(plc)
        @test MockSetup.waitfor(() -> MockServer.client_count(server) == 0)
    finally
        close(server)
    end
end

@testitem "Wiederverbinden: viele Tasks, genau ein Verbindungsversuch" tags = [:integration, :robustness] setup = [MockSetup] begin
    using BeckhoffADS: reconnects, isdisconnected
    MockServer = MockSetup.MockServer
    catcherr = MockSetup.catcherr
    server = MockServer.start()
    MockServer.add_typed_symbol!(server, "MAIN.x", "DINT", 5)
    tgt = MockSetup.target(server)
    try
        # Server erreichbar: 16 Tasks gleichzeitig nach einer Trennung -> ein Neuaufbau
        plc = MockSetup.connect(server; timeout = 2)
        read(plc, "MAIN.x")
        MockServer.disconnect_clients!(server)
        @test MockSetup.waitfor(() -> !isconnected(plc))
        a0 = server.accept_count
        tasks = [Threads.@spawn catcherr(() -> read(plc, "MAIN.x")) for _ in 1:16]
        @test MockSetup.alldone(tasks, 10)
        @test all(t -> fetch(t) == 5, tasks)
        @test server.accept_count == a0 + 1
        @test reconnects(plc) == 1
        @test MockSetup.waitfor(() -> MockServer.client_count(server) == 1)
        close(plc)

        # Server weg: ein einziger Versuch, alle anderen warten darauf bzw. scheitern sofort
        calls = Threads.Atomic{Int}(0)
        fab() = (Threads.atomic_add!(calls, 1); MockSetup.transport(server; connect_timeout = 0.5))
        plc = ADSConnection(fab(), tgt; transport_factory = fab, reconnect_delay = 5)
        state(plc)
        MockServer.stop!(server)
        @test MockSetup.waitfor(() -> !isconnected(plc))
        t = @elapsed begin
            tasks = [Threads.@spawn catcherr(() -> state(plc)) for _ in 1:16]
            ok = MockSetup.alldone(tasks, 10)
        end
        @test ok
        @test all(t -> (e = fetch(t); e isa ADSError && isdisconnected(e)), tasks)
        @test calls[] == 2                          # Erstaufbau + genau ein Versuch
        @test t < 2
        close(plc)
        @test !plc.connecting
    finally
        close(server)
    end
end

@testitem "Wiederverbinden: close während eines Verbindungsversuchs" tags = [:integration, :robustness] setup = [MockSetup] begin
    using BeckhoffADS: TCPTransport, isdisconnected
    MockServer = MockSetup.MockServer
    catcherr = MockSetup.catcherr
    server = MockServer.start()
    tgt = MockSetup.target(server)
    try
        # Fabrik blockiert, bis sie freigegeben wird: close wartet auf sie, verwirft den
        # neuen Transport und verbindet danach nie wieder.
        gate = Channel{Nothing}(1)
        entered = Threads.Event()
        calls = Threads.Atomic{Int}(0)
        function fab()
            Threads.atomic_add!(calls, 1)
            notify(entered)
            take!(gate)
            return MockSetup.transport(server)
        end
        plc = ADSConnection(MockSetup.transport(server), tgt; transport_factory = fab)
        state(plc)
        MockServer.disconnect_clients!(server)
        @test MockSetup.waitfor(() -> !isconnected(plc))
        req = Threads.@spawn catcherr(() -> state(plc))
        wait(entered)
        closer = Threads.@spawn close(plc)
        sleep(0.05)
        @test !istaskdone(closer)                  # wartet auf den laufenden Versuch
        put!(gate, nothing)
        @test MockSetup.alldone([req, closer], 5)
        e = fetch(req)
        @test e isa ADSError && isdisconnected(e)
        @test MockSetup.waitfor(() -> MockServer.client_count(server) == 0)
        @test catcherr(() -> state(plc)).code == 0x748
        @test calls[] == 1 && !isopen(plc) && !isconnected(plc)
        close(plc)                                 # doppelt

        # eingebauter Verbindungsaufbau wird von close abgebrochen (Ziel nicht routbar;
        # ohne Netz scheitert der Versuch sofort, close ist dann ebenso schnell)
        fac = cancel -> TCPTransport("192.0.2.1", 48898; connect_timeout = 10, _cancel = cancel)
        plc = ADSConnection(MockSetup.transport(server), tgt; reconnect = true, _factory = fac)
        state(plc)
        MockServer.disconnect_clients!(server)
        @test MockSetup.waitfor(() -> !isconnected(plc))
        req = Threads.@spawn catcherr(() -> state(plc))
        sleep(0.2)
        t = @elapsed close(plc)
        @test t < 1
        @test MockSetup.alldone([req], 2)
        e = fetch(req)
        @test e isa ADSError && isdisconnected(e)
        @test !plc.connecting
    finally
        close(server)
    end
end

@testitem "Wiederverbinden: keine Lecks bei 200× Trennen/Verbinden" tags = [:integration, :robustness] setup = [MockSetup] begin
    using BeckhoffADS: reconnects
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    MockServer.add_typed_symbol!(server, "MAIN.x", "DINT", 7)
    try
        plc = MockSetup.connect(server; timeout = 2)
        g = SymbolGroup(plc, ["MAIN.x"])
        old = Any[]
        for i in 1:200
            push!(old, plc.transport)
            MockServer.disconnect_clients!(server)
            @test MockSetup.waitfor(() -> !isconnected(plc)) || break
            @test read(g) == Any[7] || break
        end
        @test reconnects(plc) == 200
        @test all(t -> !isopen(t) && istaskdone(t.reader) && isempty(t.pending), old)
        @test isempty(plc.transport.pending)
        @test MockSetup.waitfor(() -> MockServer.client_count(server) == 1)
        close(plc)
        @test MockSetup.waitfor(() -> MockServer.client_count(server) == 0)

        # 200× Verbindung öffnen und schließen
        for i in 1:200
            ADSConnection(server.netid, server.port; host = "127.0.0.1", tcp_port = server.tcp_port,
                          local_netid = MockSetup.CLIENT_NETID) do c
                state(c)
            end
        end
        @test MockSetup.waitfor(() -> MockServer.client_count(server) == 0)
        @test length(server.tasks) < 50            # beendete Tasks werden ausgeräumt
    finally
        close(server)
    end
end
