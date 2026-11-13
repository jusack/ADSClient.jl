# Robustheit gegen kaputte Antworten, Schließen während laufender Anfragen, Nebenläufigkeit
# unter Störungen und der Abnahmetest des Hauptanwendungsfalls (PLAN_B 9.3, 9.4).

@testitem "Robustheit: zerstückelte und zusammengeklebte Antworten" tags = [:robustness] setup = [MockSetup] begin
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    names, expected = MockSetup.add_abnahme_symbols!(server)
    plc = MockSetup.connect(server; timeout = 5)
    try
        g = SymbolGroup(plc, names)
        # 1 Byte je write
        server.fragment = 1
        server.fragment_pause = 0.0
        @test read(g) == expected
        @test read(plc, names) == expected
        @test state(plc).ads == ADSSTATE_RUN
        server.fragment = 0
        # zwei Antworten in einem write
        write(plc, 0x4020, 0, UInt8[1, 2, 3, 4])
        write(plc, 0x4020, 100, UInt8[5, 6, 7, 8])
        for _ in 1:3
            MockServer.inject!(server, :glue)
            t1 = Threads.@spawn read(plc, 0x4020, 0, 4)
            t2 = Threads.@spawn read(plc, 0x4020, 100, 4)
            @test MockSetup.alldone([t1, t2], 5)
            @test fetch(t1) == UInt8[1, 2, 3, 4]
            @test fetch(t2) == UInt8[5, 6, 7, 8]
        end
        @test isconnected(plc)
        @test plc.transport.dropped == 0
        @test BeckhoffADS.reconnects(plc) == 0
    finally
        close(plc)
        close(server)
    end
end

@testitem "Robustheit: Abbruch mitten im Kopf und in den Nutzdaten" tags = [:robustness] setup = [MockSetup] begin
    using BeckhoffADS: isdisconnected, reconnects
    MockServer = MockSetup.MockServer
    catcherr = MockSetup.catcherr
    server = MockServer.start()
    names, expected = MockSetup.add_abnahme_symbols!(server)
    plc = MockSetup.connect(server; timeout = 2, reconnect_delay = 0)
    try
        g = SymbolGroup(plc, names)
        # ReadState-Antwort: 6 Byte AMS/TCP-Kopf, 32 Byte AMS-Kopf, 8 Byte Nutzdaten
        for k in (0, 3, 6 + 10, 6 + 32 + 2)
            MockServer.inject!(server, :cut; arg = k)
            t = @elapsed e = catcherr(() -> state(plc))
            @test e isa ADSError && isdisconnected(e)
            @test t < 1
            @test state(plc).ads == ADSSTATE_RUN        # nächster Aufruf verbindet neu
        end
        # Sammel-Antwort mitten in den Daten abgebrochen
        MockServer.inject!(server, :cut; arg = 200)
        e = catcherr(() -> read(g))
        @test e isa ADSError && isdisconnected(e)
        @test read(g) == expected
        @test reconnects(plc) == 5
    finally
        close(plc)
        close(server)
    end
end

@testitem "Robustheit: falsche Längen und reservierte Bytes" tags = [:robustness] setup = [MockSetup] begin
    using BeckhoffADS: isdisconnected, istimeout, reconnects
    MockServer = MockSetup.MockServer
    catcherr = MockSetup.catcherr
    server = MockServer.start()
    plc = MockSetup.connect(server; timeout = 0.3, reconnect_delay = 0)
    try
        n = 0
        # Länge im AMS/TCP-Kopf zu klein, riesig, kleiner als der AMS-Kopf; Länge im AMS-Kopf
        # falsch; reservierte Bytes ≠ 0: Protokollfehler, Verbindung wird geschlossen.
        for (fault, arg) in ((:tcp_length, x -> x - 4), (:tcp_length, 0xffffffff),
                             (:tcp_length, 5), (:tcp_length, 0),
                             (:ams_length, x -> x + 1), (:ams_length, x -> x - 1),
                             (:ams_length, 0xffffffff), (:reserved, 0))
            MockServer.inject!(server, fault; arg)
            t = @elapsed e = catcherr(() -> state(plc))
            @test e isa ADSError && isdisconnected(e)
            @test t < 0.3                               # nicht erst nach dem Timeout
            @test !isconnected(plc)
            @test state(plc).ads == ADSSTATE_RUN
            n += 1
        end
        # Länge zu groß: der Client wartet auf Bytes, die nie kommen -> Timeout; die nächste
        # Antwort deckt die Verschiebung auf (Protokollfehler) -> Verbindung zu.
        MockServer.inject!(server, :tcp_length; arg = x -> x + 10)
        @test istimeout(catcherr(() -> state(plc)))
        e = catcherr(() -> state(plc))
        @test e isa ADSError && isdisconnected(e)
        @test state(plc).ads == ADSSTATE_RUN
        @test reconnects(plc) == n + 1
    finally
        close(plc)
        close(server)
    end
end

@testitem "Robustheit: falsche Invoke-Id, doppelte, fremde und verspätete Antworten" tags = [:robustness] setup = [MockSetup] begin
    using BeckhoffADS: istimeout, reconnects
    MockServer = MockSetup.MockServer
    catcherr = MockSetup.catcherr
    server = MockServer.start()
    plc = MockSetup.connect(server; timeout = 0.15)
    try
        write(plc, 0x4020, 0, UInt8[0xa1, 0xa2])
        write(plc, 0x4020, 8, UInt8[0xb1, 0xb2])
        dropped() = plc.transport.dropped
        # falsche Invoke-Id und fremde Zieladresse: verworfen, Anfrage läuft in den Timeout,
        # Verbindung bleibt nutzbar
        for fault in (:invoke, :target)
            d0 = dropped()
            MockServer.inject!(server, fault)
            @test istimeout(catcherr(() -> read(plc, 0x4020, 0, 2)))
            @test MockSetup.waitfor(() -> dropped() == d0 + 1)
            @test isconnected(plc)
            @test read(plc, 0x4020, 8, 2) == UInt8[0xb1, 0xb2]
        end
        # doppelte Antwort: die zweite wird verworfen und nie einer späteren Anfrage zugeordnet
        d0 = dropped()
        MockServer.inject!(server, :duplicate)
        @test read(plc, 0x4020, 0, 2) == UInt8[0xa1, 0xa2]
        @test read(plc, 0x4020, 8, 2) == UInt8[0xb1, 0xb2]
        @test MockSetup.waitfor(() -> dropped() == d0 + 1)
        # verspätete Antwort nach dem Timeout: verworfen, die nächste Anfrage bekommt ihre
        # eigene Antwort
        d0 = dropped()
        server.delay = 0.4
        @test istimeout(catcherr(() -> read(plc, 0x4020, 0, 2)))
        server.delay = 0.0
        write(plc, 0x4020, 0, UInt8[0xc1, 0xc2])
        @test read(plc, 0x4020, 0, 2) == UInt8[0xc1, 0xc2]
        @test MockSetup.waitfor(() -> dropped() == d0 + 1)
        @test isconnected(plc) && reconnects(plc) == 0
        @test isempty(plc.transport.pending)
    finally
        close(plc)
        close(server)
    end
end

@testitem "Robustheit: Server nimmt an und schließt sofort" tags = [:robustness] setup = [MockSetup] begin
    MockServer = MockSetup.MockServer
    catcherr = MockSetup.catcherr
    server = MockServer.start()
    plc = MockSetup.connect(server; timeout = 0.5, reconnect_delay = 0)
    try
        state(plc)
        server.accept_close = true
        MockServer.disconnect_clients!(server)
        @test MockSetup.waitfor(() -> !isconnected(plc))
        for _ in 1:10
            t = @elapsed e = catcherr(() -> state(plc))
            @test MockSetup.isconnerror(e)
            @test t < 1
        end
        @test server.accept_count >= 5
        server.accept_close = false
        @test MockSetup.waitfor(() -> catcherr(() -> state(plc)) isa NamedTuple)
    finally
        close(plc)
        close(server)
    end
end

@testitem "Robustheit: close während laufender Anfragen, doppelt, Anfragen danach" tags = [:robustness] setup = [MockSetup] begin
    using BeckhoffADS: isdisconnected
    MockServer = MockSetup.MockServer
    catcherr = MockSetup.catcherr
    server = MockServer.start()
    names, _ = MockSetup.add_abnahme_symbols!(server)
    plc = MockSetup.connect(server; timeout = 20)
    try
        g = SymbolGroup(plc, names)
        server.drop_responses = true
        c0 = server.request_count
        tasks = vcat([Threads.@spawn(catcherr(() -> state(plc))) for _ in 1:4],
                     [Threads.@spawn(catcherr(() -> read(g))),
                      Threads.@spawn(catcherr(() -> read(plc, names))),
                      Threads.@spawn(catcherr(() -> write(plc, "GVL.nDint", 3)))])
        @test MockSetup.waitfor(() -> server.request_count == c0 + 7)
        a0 = server.accept_count
        closer = Threads.@spawn close(plc)       # aus einer anderen Task/einem anderen Thread
        @test MockSetup.alldone(vcat(tasks, closer), 5)
        @test all(t -> (e = fetch(t); e isa ADSError && isdisconnected(e)), tasks)
        close(plc)                                # doppelt
        server.drop_responses = false
        for f in (() -> state(plc), () -> read(g), () -> read(plc, "GVL.nDint"),
                  () -> write(plc, 0x4020, 0, UInt8[1]), () -> reconnect!(plc))
            e = catcherr(f)
            @test e isa ADSError && e.code == 0x748
        end
        @test server.accept_count == a0           # nie wieder verbunden
        @test !isopen(plc) && !isconnected(plc)
        @test MockSetup.waitfor(() -> MockServer.client_count(server) == 0)
    finally
        close(plc)
        close(server)
    end
end

@testitem "Robustheit: viele Tasks gemischt, Server trennt und startet neu" tags = [:robustness] setup = [MockSetup] begin
    MockServer = MockSetup.MockServer
    catcherr = MockSetup.catcherr
    isconnerror = MockSetup.isconnerror
    server = MockServer.start()
    # alle gleich groß mit verschiedenen, festen Werten: ein vertauschter Handle oder eine
    # vertauschte Antwort ergäbe sofort einen falschen Wert
    cnames = ["GVL.c$i" for i in 1:20]
    cvals = Any[Int32(1000i + 7) for i in 1:20]
    for i in 1:20
        MockServer.add_typed_symbol!(server, cnames[i], "DINT", cvals[i])
    end
    MockServer.add_typed_symbol!(server, "GVL.w", "DINT", 0)
    plc = MockSetup.connect(server; timeout = 0.5, connect_timeout = 0.5, reconnect_delay = 0.05)
    try
        g = SymbolGroup(plc, cnames)
        stop = Threads.Atomic{Bool}(false)
        nw = 6
        progress = [Threads.Atomic{Int}(0) for _ in 1:nw]
        failures = [Threads.Atomic{Int}(0) for _ in 1:nw]
        bad = Channel{Any}(10_000)
        lasterr = Vector{Any}(nothing, nw)
        wcount = Ref(0)
        rcount = Ref(0)
        ops = [
            () -> (i = rand(1:20); read(plc, cnames[i]) == cvals[i] || (:falsch, cnames[i])),
            () -> read(plc, cnames) == cvals || :falsch_sammel,
            () -> read(g) == cvals || :falsch_gruppe,
            () -> begin                            # Schreiben über Namen und zurücklesen
                wcount[] += 1
                write(plc, "GVL.w", wcount[])
                read(plc, "GVL.w") == wcount[] || :falsch_geschrieben
            end,
            () -> begin                            # Rohzugriff schreiben und zurücklesen
                rcount[] += 1
                write(plc, 0x4020, 64, UInt32(rcount[]))
                read(plc, 0x4020, 64, UInt32) == rcount[] || :falsch_roh
            end,
            () -> state(plc).ads == ADSSTATE_RUN || :falsch_zustand,
        ]
        workers = map(1:nw) do k
            Threads.@spawn begin
                while !stop[]
                    r = catcherr(ops[k])
                    if r === true
                        Threads.atomic_add!(progress[k], 1)
                    elseif isconnerror(r)
                        Threads.atomic_add!(failures[k], 1)
                        lasterr[k] = r
                        sleep(0.002)
                    else
                        put!(bad, (k, r))
                    end
                    yield()
                end
            end
        end
        # Fortschritt aller Worker abwarten (sonst fehlschlagen statt hängen)
        function allprogress()
            p0 = [p[] for p in progress]
            ok = MockSetup.waitfor(() -> all(progress[k][] > p0[k] for k in 1:nw), 10)
            ok || @error "kein Fortschritt" p0 = string(p0) progress = string([p[] for p in progress]) failures = string([f[] for f in failures]) lasterr = join(map(e -> e === nothing ? "-" : sprint(showerror, e), lasterr), "
")
            return ok
        end
        @test allprogress()
        disruptions = [() -> MockServer.disconnect_clients!(server),
                       () -> MockServer.restart!(server),
                       () -> MockServer.bump_symbol_version!(server),
                       () -> (MockServer.stop!(server); sleep(0.15); MockServer.restart!(server)),
                       () -> MockServer.disconnect_clients!(server),
                       () -> MockServer.restart!(server)]
        for d in disruptions
            d()
            @test allprogress()
        end
        stop[] = true
        @test MockSetup.alldone(workers, 15)       # kein Deadlock
        @test all(istaskdone, workers) && !any(istaskfailed, workers)
        close(bad)
        unexpected = collect(bad)
        @test isempty(unexpected)
        isempty(unexpected) || @error "unerwartete Ergebnisse" unexpected[1:min(end, 5)]
        @test sum(f[] for f in failures) > 0       # die Störungen sind wirklich angekommen
        @test BeckhoffADS.reconnects(plc) >= 5
        close(plc)
        @test MockSetup.waitfor(() -> MockServer.client_count(server) == 0)
    finally
        close(plc)
        close(server)
    end
end

@testitem "Abnahme: SymbolGroup mit 30 Variablen übersteht Störungen" tags = [:robustness] setup = [MockSetup] begin
    using BeckhoffADS: reconnects
    median(x) = (s = sort(x); n = length(s); isodd(n) ? s[(n+1)÷2] : (s[n÷2] + s[n÷2+1]) / 2)
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    names, expected = MockSetup.add_abnahme_symbols!(server)
    @test length(names) == 30
    pos = Dict(n => i for (i, n) in enumerate(names))
    TIMEOUT, CTIMEOUT, PERIOD, NCYCLES, RECOVER = 0.1, 0.3, 0.02, 300, 10
    plc = MockSetup.connect(server; timeout = TIMEOUT, connect_timeout = CTIMEOUT,
                            reconnect_delay = 0.1, reconnect_after_timeouts = 3)
    try
        g = SymbolGroup(plc, names)
        @test read(g) == expected                       # Aufwärmen
        # Störungen je Zyklus; Fenster (Beginn, Ende) der Störungen in Zyklen
        events = Dict(
            40 => () -> MockServer.disconnect_clients!(server),       # Netz kurz weg
            80 => () -> MockServer.stop!(server),                     # Steuerung aus ...
            110 => () -> MockServer.restart!(server),                 # ... und wieder an
            150 => () -> MockServer.bump_symbol_version!(server),     # Programmwechsel
            190 => () -> (server.drop_responses = true),              # schwarzes Loch ...
            205 => () -> (server.drop_responses = false),             # ... vorbei
            240 => () -> MockServer.restart!(server),                 # Neustart ohne Pause
            270 => () -> MockServer.disconnect_clients!(server))
        windows = [(40, 40), (80, 110), (150, 150), (190, 205), (240, 240), (270, 270)]
        disturbed(k) = any(a <= k <= b + RECOVER for (a, b) in windows)
        ok = falses(NCYCLES)
        dur = zeros(NCYCLES)
        frames = zeros(Int, NCYCLES)
        unexpected = Any[]
        next = time()
        for k in 1:NCYCLES
            haskey(events, k) && events[k]()
            for (n, v) in MockSetup.cycle_values(k)    # Werte im Server laufend ändern
                MockServer.set_value!(server, n, v)
                expected[pos[n]] = v
            end
            c0 = server.request_count
            t0 = time_ns()
            r = MockSetup.catcherr(() -> read(g))
            dur[k] = (time_ns() - t0) / 1e9
            frames[k] = server.request_count - c0
            if r isa Vector
                ok[k] = r == expected
                ok[k] || push!(unexpected, (k, :falscher_wert))
            elseif !MockSetup.isconnerror(r)
                push!(unexpected, (k, r))
            end
            next = max(next + PERIOD, time())
            sleep(max(0.0, next - time()))
        end
        quiet = [k for k in 1:NCYCLES if !disturbed(k)]
        failed = count(!, ok)
        med = median(dur[quiet])
        @info "Abnahme unter Störungen" zyklen = NCYCLES fehlgeschlagen = failed längster_ms = round(1000maximum(dur); digits = 1) median_störungsfrei_ms = round(1000med; digits = 2) neuverbindungen = reconnects(plc)
        @test isempty(unexpected)                      # nie ein falscher Wert, nur Verbindungsfehler
        @test all(ok[quiet])                           # Fehler nur während/kurz nach Störungen
        @test all(frames[quiet] .== 1)                 # störungsfrei genau 1 Frame je Zyklus
        for (a, b) in windows                          # nach jeder Störung schnell wieder gut
            @test any(ok[b+1:b+RECOVER])
        end
        @test failed >= 5                              # die Störungen wirkten tatsächlich
        @test maximum(dur) < TIMEOUT + CTIMEOUT + 0.5  # kein Zyklus hängt
        @test med < 0.05
        @test reconnects(plc) >= 5
        close(plc)
        @test MockSetup.waitfor(() -> MockServer.client_count(server) == 0)
        @test !isconnected(plc)
    finally
        close(plc)
        close(server)
    end
end
