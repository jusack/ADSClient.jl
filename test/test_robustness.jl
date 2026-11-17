# Robustness against broken responses, closing during running requests, concurrency under
# disruptions, and cyclic reading of a SymbolGroup with 30 variables under disruptions.

@testitem "Robustness: fragmented and concatenated responses" tags = [:robustness] setup = [MockSetup] begin
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    names, expected = MockSetup.add_mixed_symbols!(server)
    plc = MockSetup.connect(server; timeout = 5)
    try
        g = SymbolGroup(plc, names)
        # 1 byte per write
        server.fragment = 1
        server.fragment_pause = 0.0
        @test read(g) == expected
        @test read(plc, names) == expected
        @test state(plc).ads == ADSSTATE_RUN
        server.fragment = 0
        # Two responses in one write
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

@testitem "Robustness: disconnect in the middle of the header and of the payload" tags = [:robustness] setup = [MockSetup] begin
    using BeckhoffADS: isdisconnected, reconnects
    MockServer = MockSetup.MockServer
    catcherr = MockSetup.catcherr
    server = MockServer.start()
    names, expected = MockSetup.add_mixed_symbols!(server)
    plc = MockSetup.connect(server; timeout = 2, reconnect_delay = 0)
    try
        g = SymbolGroup(plc, names)
        # ReadState response: 6-byte AMS/TCP header, 32-byte AMS header, 8 bytes of payload
        for k in (0, 3, 6 + 10, 6 + 32 + 2)
            MockServer.inject!(server, :cut; arg = k)
            t = @elapsed e = catcherr(() -> state(plc))
            @test e isa ADSError && isdisconnected(e)
            @test t < 1
            @test state(plc).ads == ADSSTATE_RUN        # the next call reconnects
        end
        # Bulk response cut off in the middle of the data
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

@testitem "Robustness: wrong lengths and reserved bytes" tags = [:robustness] setup = [MockSetup] begin
    using BeckhoffADS: isdisconnected, istimeout, reconnects
    MockServer = MockSetup.MockServer
    catcherr = MockSetup.catcherr
    server = MockServer.start()
    plc = MockSetup.connect(server; timeout = 0.3, reconnect_delay = 0)
    try
        n = 0
        # Length in the AMS/TCP header too small, huge, smaller than the AMS header; wrong
        # length in the AMS header; reserved bytes ≠ 0: protocol error, the connection is closed.
        for (fault, arg) in ((:tcp_length, x -> x - 4), (:tcp_length, 0xffffffff),
                             (:tcp_length, 5), (:tcp_length, 0),
                             (:ams_length, x -> x + 1), (:ams_length, x -> x - 1),
                             (:ams_length, 0xffffffff), (:reserved, 0))
            MockServer.inject!(server, fault; arg)
            t = @elapsed e = catcherr(() -> state(plc))
            @test e isa ADSError && isdisconnected(e)
            @test t < 0.3                               # not only after the timeout
            @test !isconnected(plc)
            @test state(plc).ads == ADSSTATE_RUN
            n += 1
        end
        # Length too large: the client waits for bytes that never arrive -> timeout; the next
        # response reveals the offset (protocol error) -> connection closed.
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

@testitem "Robustness: wrong invoke id, duplicate, foreign and late responses" tags = [:robustness] setup = [MockSetup] begin
    using BeckhoffADS: istimeout, reconnects
    MockServer = MockSetup.MockServer
    catcherr = MockSetup.catcherr
    server = MockServer.start()
    plc = MockSetup.connect(server; timeout = 0.15)
    try
        write(plc, 0x4020, 0, UInt8[0xa1, 0xa2])
        write(plc, 0x4020, 8, UInt8[0xb1, 0xb2])
        dropped() = plc.transport.dropped
        # Wrong invoke id and foreign target address: discarded, the request times out, the
        # connection stays usable
        for fault in (:invoke, :target)
            d0 = dropped()
            MockServer.inject!(server, fault)
            @test istimeout(catcherr(() -> read(plc, 0x4020, 0, 2)))
            @test MockSetup.waitfor(() -> dropped() == d0 + 1)
            @test isconnected(plc)
            @test read(plc, 0x4020, 8, 2) == UInt8[0xb1, 0xb2]
        end
        # Duplicate response: the second one is discarded and never matched to a later request
        d0 = dropped()
        MockServer.inject!(server, :duplicate)
        @test read(plc, 0x4020, 0, 2) == UInt8[0xa1, 0xa2]
        @test read(plc, 0x4020, 8, 2) == UInt8[0xb1, 0xb2]
        @test MockSetup.waitfor(() -> dropped() == d0 + 1)
        # Late response after the timeout: discarded, the next request gets its own response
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

@testitem "Robustness: server accepts and closes immediately" tags = [:robustness] setup = [MockSetup] begin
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

@testitem "Robustness: close during running requests, twice, requests afterwards" tags = [:robustness] setup = [MockSetup] begin
    using BeckhoffADS: isdisconnected
    MockServer = MockSetup.MockServer
    catcherr = MockSetup.catcherr
    server = MockServer.start()
    names, _ = MockSetup.add_mixed_symbols!(server)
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
        closer = Threads.@spawn close(plc)       # from another task/thread
        @test MockSetup.alldone(vcat(tasks, closer), 5)
        @test all(t -> (e = fetch(t); e isa ADSError && isdisconnected(e)), tasks)
        close(plc)                                # twice
        server.drop_responses = false
        for f in (() -> state(plc), () -> read(g), () -> read(plc, "GVL.nDint"),
                  () -> write(plc, 0x4020, 0, UInt8[1]), () -> reconnect!(plc))
            e = catcherr(f)
            @test e isa ADSError && e.code == 0x748
        end
        @test server.accept_count == a0           # never reconnected
        @test !isopen(plc) && !isconnected(plc)
        @test MockSetup.waitfor(() -> MockServer.client_count(server) == 0)
    finally
        close(plc)
        close(server)
    end
end

@testitem "Robustness: many mixed tasks, server disconnects and restarts" tags = [:robustness] setup = [MockSetup] begin
    MockServer = MockSetup.MockServer
    catcherr = MockSetup.catcherr
    isconnerror = MockSetup.isconnerror
    server = MockServer.start()
    # All the same size with different fixed values: a swapped handle or a swapped
    # response would immediately produce a wrong value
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
            () -> (i = rand(1:20); read(plc, cnames[i]) == cvals[i] || (:wrong, cnames[i])),
            () -> read(plc, cnames) == cvals || :wrong_bulk,
            () -> read(g) == cvals || :wrong_group,
            () -> begin                            # write by name and read back
                wcount[] += 1
                write(plc, "GVL.w", wcount[])
                read(plc, "GVL.w") == wcount[] || :wrong_written
            end,
            () -> begin                            # raw write and read back
                rcount[] += 1
                write(plc, 0x4020, 64, UInt32(rcount[]))
                read(plc, 0x4020, 64, UInt32) == rcount[] || :wrong_raw
            end,
            () -> state(plc).ads == ADSSTATE_RUN || :wrong_state,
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
        # Wait for progress of all workers (fail instead of hanging otherwise)
        function allprogress()
            p0 = [p[] for p in progress]
            ok = MockSetup.waitfor(() -> all(progress[k][] > p0[k] for k in 1:nw), 10)
            ok || @error "no progress" p0 = string(p0) progress = string([p[] for p in progress]) failures = string([f[] for f in failures]) lasterr = join(map(e -> e === nothing ? "-" : sprint(showerror, e), lasterr), "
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
        @test MockSetup.alldone(workers, 15)       # no deadlock
        @test all(istaskdone, workers) && !any(istaskfailed, workers)
        close(bad)
        unexpected = collect(bad)
        @test isempty(unexpected)
        isempty(unexpected) || @error "unexpected results" unexpected[1:min(end, 5)]
        @test sum(f[] for f in failures) > 0       # the disruptions really took effect
        @test BeckhoffADS.reconnects(plc) >= 5
        close(plc)
        @test MockSetup.waitfor(() -> MockServer.client_count(server) == 0)
    finally
        close(plc)
        close(server)
    end
end

@testitem "Robustness: SymbolGroup with 30 variables survives disruptions" tags = [:robustness] setup = [MockSetup] begin
    using BeckhoffADS: reconnects
    median(x) = (s = sort(x); n = length(s); isodd(n) ? s[(n+1)÷2] : (s[n÷2] + s[n÷2+1]) / 2)
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    names, expected = MockSetup.add_mixed_symbols!(server)
    @test length(names) == 30
    pos = Dict(n => i for (i, n) in enumerate(names))
    TIMEOUT, CTIMEOUT, PERIOD, NCYCLES, RECOVER = 0.1, 0.3, 0.02, 300, 10
    plc = MockSetup.connect(server; timeout = TIMEOUT, connect_timeout = CTIMEOUT,
                            reconnect_delay = 0.1, reconnect_after_timeouts = 3)
    try
        g = SymbolGroup(plc, names)
        @test read(g) == expected                       # warm-up
        # Disruptions per cycle; windows (start, end) of the disruptions in cycles
        events = Dict(
            40 => () -> MockServer.disconnect_clients!(server),       # network briefly gone
            80 => () -> MockServer.stop!(server),                     # controller off ...
            110 => () -> MockServer.restart!(server),                 # ... and on again
            150 => () -> MockServer.bump_symbol_version!(server),     # program change
            190 => () -> (server.drop_responses = true),              # black hole ...
            205 => () -> (server.drop_responses = false),             # ... over
            240 => () -> MockServer.restart!(server),                 # restart without a pause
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
            for (n, v) in MockSetup.cycle_values(k)    # keep changing values in the server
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
                ok[k] || push!(unexpected, (k, :wrong_value))
            elseif !MockSetup.isconnerror(r)
                push!(unexpected, (k, r))
            end
            next = max(next + PERIOD, time())
            sleep(max(0.0, next - time()))
        end
        quiet = [k for k in 1:NCYCLES if !disturbed(k)]
        failed = count(!, ok)
        med = median(dur[quiet])
        @info "SymbolGroup under disruptions" cycles = NCYCLES failed longest_ms = round(1000maximum(dur); digits = 1) median_undisturbed_ms = round(1000med; digits = 2) reconnects = reconnects(plc)
        @test isempty(unexpected)                      # never a wrong value, only connection errors
        @test all(ok[quiet])                           # errors only during/shortly after disruptions
        @test all(frames[quiet] .== 1)                 # without disruptions exactly 1 frame per cycle
        for (a, b) in windows                          # quickly recovers after every disruption
            @test any(ok[b+1:b+RECOVER])
        end
        @test failed >= 5                              # the disruptions actually took effect
        @test maximum(dur) < TIMEOUT + CTIMEOUT + 0.5  # no cycle hangs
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

@testitem "Robustness: timeouts, notifications and reconnects while data flows" tags = [:robustness] setup = [MockSetup] begin
    # Many requests time out while responses and notifications keep arriving, and the
    # connection is replaced repeatedly. Requests and timers must never interrupt the task
    # that waits for socket data; doing so can hang the whole process.
    using BeckhoffADS: request, local_address, set_notification_sink!, encode_frame,
                       encode_notification_stream, AMS_REQUEST, reconnects
    MockServer = MockSetup.MockServer
    for psk in (nothing, MockSetup.TEST_PSK)
        server = psk === nothing ? MockServer.start() : MockServer.start(; psk)
        plc = psk === nothing ? MockSetup.connect(server; reconnect_delay = 0) :
                                MockSetup.connect_tls(server; reconnect_delay = 0)
        tgt = MockSetup.target(server)
        stop = Threads.Atomic{Bool}(false)
        try
            server.delay = 0.02             # responses arrive after short timeouts expire
            stream = encode_notification_stream([(0x01, [(0x05, UInt8[1, 2])])])
            noter = Threads.@spawn while !stop[]
                note = encode_frame(local_address(plc.transport), tgt, 8, AMS_REQUEST, 0, stream)
                MockServer.send_raw!(server, psk === nothing ? note : note[7:end])
                sleep(0.001)
            end
            workers = [Threads.@spawn begin
                           ok = 0
                           while !stop[]
                               t = plc.transport
                               try
                                   request(t, tgt, 4, UInt8[]; timeout = rand((0.005, 0.01, 0.5)))
                                   ok += 1
                               catch e
                                   e isa ADSError || rethrow()
                                   sleep(0.001)    # the transport may be closed: no busy loop
                               end
                           end
                           ok
                       end for _ in 1:6]
            t0 = time()
            while time() - t0 < 3
                sleep(0.05)
                reconnect!(plc)
            end
            stop[] = true
            @test MockSetup.alldone(workers, 10)
            @test MockSetup.alldone([noter], 10)
            @test sum(fetch.(workers)) > 0
            @test reconnects(plc) > 10
            server.delay = 0.0
            @test state(plc).ads == ADSSTATE_RUN
        finally
            stop[] = true
            close(plc)
            close(server)
        end
    end
end
