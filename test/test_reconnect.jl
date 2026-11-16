# Reconnect: transparent re-establishment, no repetition of requests aborted in flight,
# reconnect_delay, reconnect_after_timeouts, handles, concurrency, leaks.

@testitem "Reconnect: transparent, new handles, same local address" tags = [:integration, :robustness] setup = [MockSetup] begin
    using BeckhoffADS: local_address, reconnects, isdisconnected, CMD_WRITE
    MockServer = MockSetup.MockServer
    catcherr = MockSetup.catcherr
    server = MockServer.start()
    # Same size, different values: a swapped handle would show up immediately
    MockServer.add_typed_symbol!(server, "MAIN.a", "DINT", 111)
    MockServer.add_typed_symbol!(server, "MAIN.b", "DINT", 222)
    plc = MockSetup.connect(server; timeout = 1, reconnect_delay = 0.3, connect_timeout = 0.5)
    try
        addr = local_address(plc.transport)
        @test read(plc, "MAIN.a") == 111
        @test read(plc, "MAIN.b") == 222
        @test isconnected(plc) && reconnects(plc) == 0

        # Disconnect detected before the next request is sent: transparent
        MockServer.disconnect_clients!(server)
        @test MockSetup.waitfor(() -> !isconnected(plc))
        @test isopen(plc)
        @test occursin("disconnected", sprint(show, plc))
        gen = plc.symgen
        @test read(plc, "MAIN.a") == 111
        @test reconnects(plc) == 1 && isconnected(plc)
        @test plc.symgen > gen                      # cache discarded without releasing
        @test local_address(plc.transport) == addr  # NetId and port stay the same
        @test state(plc).ads == ADSSTATE_RUN

        # Request in flight at the disconnect: error, NO repetition (writes included)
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
        @test server.request_count == c0 + 1        # nothing re-sent
        @test read(plc, 0x4020, 0, 2) == UInt8[1, 2]   # the next call reconnects
        @test reconnects(plc) == 2

        # Server down: isdisconnected error, then within reconnect_delay immediately and
        # without network access
        MockServer.stop!(server)
        @test MockSetup.waitfor(() -> !isconnected(plc))
        t = @elapsed e = catcherr(() -> read(plc, "MAIN.a"))
        @test e isa ADSError && isdisconnected(e)
        @test t < 1.5                                # at most connect_timeout + margin
        t = @elapsed e2 = catcherr(() -> state(plc))
        @test e2 isa ADSError && isdisconnected(e2)
        @test occursin("next attempt", e2.context)
        @test t < 0.1
        @test isopen(plc) && !isconnected(plc)

        # Restart: handle numbers start over, B is resolved first and gets A's old
        # number. An old handle must never be used.
        MockServer.restart!(server)
        @test MockSetup.waitfor(() -> catcherr(() -> read(plc, "MAIN.b")) == 222, 3.0)
        @test read(plc, "MAIN.a") == 111
        @test read(plc, ["MAIN.a", "MAIN.b"]) == Any[111, 222]
        @test MockServer.handle_count(server) == 2

        # reconnect! forces a reconnect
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

@testitem "Reconnect: reconnect = false, transport_factory, arguments" tags = [:integration] setup = [MockSetup] begin
    using BeckhoffADS: reconnects, isdisconnected
    MockServer = MockSetup.MockServer
    catcherr = MockSetup.catcherr
    server = MockServer.start()
    try
        # reconnect = false: a disconnected connection stays disconnected, reconnect! still works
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

        # Existing transport: no reconnect without a factory
        tgt = MockSetup.target(server)
        plc = ADSConnection(MockSetup.transport(server), tgt)
        state(plc)                       # the server has definitely accepted the connection
        MockServer.disconnect_clients!(server)
        @test MockSetup.waitfor(() -> !isopen(plc))
        @test catcherr(() -> state(plc)).code == 0x748
        @test_throws ArgumentError reconnect!(plc)
        close(plc)
        @test_throws ArgumentError ADSConnection(MockSetup.transport(server), tgt; reconnect = true)

        # With a factory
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

        # Factory that fails with an I/O error: isdisconnected. Any other exception is a
        # defect in the factory and is passed on unchanged.
        bad = Ref{Any}(nothing)
        fab2() = bad[] === nothing ? MockSetup.transport(server) : throw(bad[])
        plc = ADSConnection(fab2(), tgt; transport_factory = fab2, reconnect_delay = 0)
        state(plc)
        bad[] = Base.IOError("refused by the test", Base.UV_ECONNREFUSED)
        MockServer.disconnect_clients!(server)
        @test MockSetup.waitfor(() -> !isconnected(plc))
        e = catcherr(() -> state(plc))
        @test e isa ADSError && isdisconnected(e) && occursin("refused by the test", e.context)
        bad[] = ErrorException("broken")
        @test_throws "broken" state(plc)
        @test catcherr(() -> state(plc)) isa ErrorException
        @test !plc.connecting
        bad[] = nothing
        @test state(plc).ads == ADSSTATE_RUN       # reconnect_delay = 0: reconnects immediately
        close(plc)

        @test_throws ArgumentError MockSetup.connect(server; reconnect_after_timeouts = -1)
        @test_throws ArgumentError MockSetup.connect(server; reconnect_delay = -1)
    finally
        close(server)
    end
end

@testitem "Reconnect: reconnect_after_timeouts (black hole)" tags = [:integration, :robustness] setup = [MockSetup] begin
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
        # A response (including an error response) resets the counter
        server.drop_responses = false
        @test catcherr(() -> read(plc, 0x9999, 0, 1)).code == 0x702
        server.drop_responses = true
        for i in 1:2
            @test istimeout(catcherr(() -> state(plc)))
        end
        @test isconnected(plc)
        e = catcherr(() -> state(plc))               # third in a row: transport closed
        @test istimeout(e)
        @test !isconnected(plc) && isopen(plc)
        a0 = server.accept_count
        @test istimeout(catcherr(() -> state(plc)))  # reconnects (accepted), timeout
        @test server.accept_count == a0 + 1 && reconnects(plc) == 1
        server.drop_responses = false
        @test state(plc).ads == ADSSTATE_RUN
        close(plc)

        # Disabled: the connection stays up despite many timeouts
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

@testitem "Reconnect: many tasks, exactly one connection attempt" tags = [:integration, :robustness] setup = [MockSetup] begin
    using BeckhoffADS: reconnects, isdisconnected
    MockServer = MockSetup.MockServer
    catcherr = MockSetup.catcherr
    server = MockServer.start()
    MockServer.add_typed_symbol!(server, "MAIN.x", "DINT", 5)
    tgt = MockSetup.target(server)
    try
        # Server reachable: 16 concurrent tasks after a disconnect -> one reconnect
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

        # Server gone: a single attempt; all others wait for it or fail immediately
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
        @test calls[] == 2                          # initial connect + exactly one attempt
        @test t < 2
        close(plc)
        @test !plc.connecting
    finally
        close(server)
    end
end

@testitem "Reconnect: close during a connection attempt" tags = [:integration, :robustness] setup = [MockSetup] begin
    using BeckhoffADS: TCPTransport, isdisconnected
    MockServer = MockSetup.MockServer
    catcherr = MockSetup.catcherr
    server = MockServer.start()
    tgt = MockSetup.target(server)
    try
        # The factory blocks until it is released: close waits for it, discards the new
        # transport and never reconnects afterwards.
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
        @test !istaskdone(closer)                  # waits for the running attempt
        put!(gate, nothing)
        @test MockSetup.alldone([req, closer], 5)
        e = fetch(req)
        @test e isa ADSError && isdisconnected(e)
        @test MockSetup.waitfor(() -> MockServer.client_count(server) == 0)
        @test catcherr(() -> state(plc)).code == 0x748
        @test calls[] == 1 && !isopen(plc) && !isconnected(plc)
        close(plc)                                 # twice

        # close aborts the built-in connection setup (target not routable; without a
        # network the attempt fails immediately, and close is just as fast)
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

@testitem "Reconnect: no leaks with 200× disconnect/reconnect" tags = [:integration, :robustness] setup = [MockSetup] begin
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
            # The first cycle after the disconnect notices it and fails, unless the
            # periodic check of the idle connection has noticed it before.
            r = MockSetup.catcherr(() -> read(g))
            @test r == Any[7] || (r isa ADSError && BeckhoffADS.isdisconnected(r)) || break
            @test read(g) == Any[7] || break
        end
        @test reconnects(plc) == 200
        @test all(t -> !isopen(t) && !isopen(t.idlecheck) && isempty(t.pending), old)
        @test MockSetup.waitfor(() -> all(t -> !t.reading, old))
        @test isempty(plc.transport.pending)
        @test MockSetup.waitfor(() -> MockServer.client_count(server) == 1)
        close(plc)
        @test MockSetup.waitfor(() -> MockServer.client_count(server) == 0)

        # Open and close a connection 200×
        for i in 1:200
            ADSConnection(server.netid, server.port; host = "127.0.0.1", tcp_port = server.tcp_port,
                          local_netid = MockSetup.CLIENT_NETID) do c
                state(c)
            end
        end
        @test MockSetup.waitfor(() -> MockServer.client_count(server) == 0)
        @test length(server.tasks) < 50            # finished tasks are cleaned up
    finally
        close(server)
    end
end
