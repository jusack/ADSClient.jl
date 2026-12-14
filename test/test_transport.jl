@testitem "Transport: request/response, address, show" tags = [:integration] setup = [MockSetup] begin
    using ADSClient: TCPTransport, request, local_address, decode_read_state_response,
                       decode_read_device_info_response, DeviceInfo
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    try
        t = MockSetup.transport(server; local_port = 30123)
        try
            @test isopen(t)
            @test local_address(t) == AmsAddr(MockSetup.CLIENT_NETID, 30123)
            p = request(t, MockSetup.target(server), 4, UInt8[]; timeout = 1)
            @test decode_read_state_response(p) == (0, ADSSTATE_RUN, 0)
            p = request(t, MockSetup.target(server), 1, UInt8[]; timeout = ADSClient.Dates.Second(1))
            @test decode_read_device_info_response(p)[2] == DeviceInfo("MockPLC", v"3.1.4024")
            s = sprint(show, t)
            @test occursin("TCPTransport(127.0.0.1:$(server.tcp_port)", s)
            @test occursin("open", s)
            @test_throws ArgumentError request(t, MockSetup.target(server), 4, UInt8[]; timeout = 0)
            @test_throws ArgumentError request(t, MockSetup.target(server), 4, UInt8[]; timeout = Inf)
        finally
            close(t)
        end
        @test !isopen(t)
        @test occursin("closed", sprint(show, t))

        # NetId derived from the local IP
        t2 = TCPTransport("127.0.0.1", server.tcp_port)
        @test local_address(t2).netid == netid"127.0.0.1.1.1"
        @test 30000 <= local_address(t2).port <= 32767
        close(t2)
    finally
        close(server)
    end
end

@testitem "Transport: many concurrent requests" tags = [:integration] setup = [MockSetup] begin
    using ADSClient: request, encode_write_request, decode_write_response,
                       encode_read_request, decode_read_response
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    t = MockSetup.transport(server)
    tgt = MockSetup.target(server)
    try
        ntasks, nreq = 8, 200
        tasks = map(1:ntasks) do k
            Threads.@spawn begin
                ok = 0
                for i in 1:nreq
                    v = UInt32(k) << 16 | UInt32(i)
                    bytes = reinterpret(UInt8, [htol(v)])
                    p = request(t, tgt, 3, encode_write_request(0x4020, 8k, bytes); timeout = 5)
                    decode_write_response(p) == 0 || continue
                    res, data = decode_read_response(
                        request(t, tgt, 2, encode_read_request(0x4020, 8k, 4); timeout = 5))
                    (res == 0 && data == bytes) && (ok += 1)
                end
                ok
            end
        end
        @test sum(fetch.(tasks)) == ntasks * nreq
        @test isempty(t.pending)
        @test t.dropped == 0
        @test server.request_count == 2 * ntasks * nreq
    finally
        close(t)
        close(server)
    end
end

@testitem "Transport: timeout, late response, fragmented" tags = [:integration] setup = [MockSetup] begin
    using ADSClient: request, istimeout, encode_read_request, decode_read_response
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    t = MockSetup.transport(server)
    tgt = MockSetup.target(server)
    try
        # No response -> 0x745
        server.drop_responses = true
        t0 = time()
        err = try
            request(t, tgt, 4, UInt8[]; timeout = 0.2, context = "probe")
        catch e
            e
        end
        @test err isa ADSError
        @test err.code == 0x745
        @test istimeout(err)
        @test occursin("probe", err.context)
        @test time() - t0 < 2
        @test isempty(t.pending)
        server.drop_responses = false

        # A late response is discarded and counted
        server.delay = 0.4
        @test_throws ADSError request(t, tgt, 4, UInt8[]; timeout = 0.1)
        server.delay = 0.0
        @test MockSetup.waitfor(() -> t.dropped == 1)
        @test isopen(t)
        @test length(request(t, tgt, 4, UInt8[]; timeout = 1)) == 8

        # Responses in small pieces
        server.fragment = 3
        res, data = decode_read_response(request(t, tgt, 2, encode_read_request(0x4020, 0, 100); timeout = 5))
        @test res == 0
        @test length(data) == 100
        server.fragment = 1
        @test length(request(t, tgt, 4, UInt8[]; timeout = 5)) == 8
        server.fragment = 0

        # Invoke id wraparound: 0xFFFFFFFF, then 1 (never 0)
        lock(t.lock) do
            t.next_invoke = typemax(UInt32) - 1
        end
        request(t, tgt, 4, UInt8[]; timeout = 1)
        request(t, tgt, 4, UInt8[]; timeout = 1)
        ids = [ADSClient.decode_frame(f)[1].invokeid for f in MockServer.received_frames(server)[end-1:end]]
        @test ids == [typemax(UInt32), 0x00000001]
    finally
        close(t)
        close(server)
    end
end

@testitem "Transport: connection loss and garbage from the server" tags = [:integration] setup = [MockSetup] begin
    using ADSClient: request, isdisconnected
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    tgt = MockSetup.target(server)
    try
        # Sequence: n requests stay open, then `action`; all end immediately with 0x748.
        function check_abort(action; n = 5)
            t = MockSetup.transport(server)
            server.drop_responses = true
            c0 = server.request_count
            tasks = [Threads.@spawn(try
                         request(t, tgt, 4, UInt8[]; timeout = 10)
                     catch e
                         e
                     end) for _ in 1:n]
            @test MockSetup.waitfor(() -> server.request_count == c0 + n)
            t0 = time()
            action(t)
            errs = fetch.(tasks)
            @test time() - t0 < 2
            @test all(e -> e isa ADSError && isdisconnected(e), errs)
            @test all(e -> e.code == 0x748, errs)
            @test !isopen(t)
            # Further requests fail immediately
            t1 = time()
            e2 = try
                request(t, tgt, 4, UInt8[]; timeout = 10)
            catch e
                e
            end
            @test e2 isa ADSError && isdisconnected(e2)
            @test time() - t1 < 1
            close(t)
            close(t)               # idempotent
            server.drop_responses = false
            return errs
        end

        errs = check_abort(_ -> MockServer.disconnect_clients!(server))
        @test occursin("closed by peer", errs[1].context)
        errs = check_abort(_ -> MockServer.send_raw!(server, UInt8[0x01, 0x00, 0x20, 0, 0, 0]))
        @test occursin("protocol error", errs[1].context)
        check_abort(_ -> MockServer.send_raw!(server, UInt8[0x00, 0x00, 0xff, 0xff, 0xff, 0xff]))
        # close from another task while requests are running
        errs = check_abort(t -> wait(Threads.@spawn close(t)))
        @test occursin("transport closed", errs[1].context)
        @test occursin("0x0748", sprint(showerror, errs[1]))
    finally
        close(server)
    end
end

@testitem "Transport: command id, notifications" tags = [:integration] setup = [MockSetup] begin
    using ADSClient: request, encode_frame, decode_frame, AMS_RESPONSE, AMS_REQUEST,
                       set_notification_sink!, local_address, encode_notification_stream,
                       decode_notification_stream
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    t = MockSetup.transport(server)
    tgt = MockSetup.target(server)
    try
        # Response with a matching invoke id but the wrong command -> 0x754
        server.drop_responses = true
        c0 = server.request_count
        task = Threads.@spawn try
            request(t, tgt, 4, UInt8[]; timeout = 5)
        catch e
            e
        end
        @test MockSetup.waitfor(() -> server.request_count == c0 + 1)
        h, _ = decode_frame(MockServer.received_frames(server)[end])
        MockServer.send_raw!(server, encode_frame(h.source, h.target, 2, AMS_RESPONSE, h.invokeid, UInt8[0, 0, 0, 0]))
        err = fetch(task)
        @test err isa ADSError && err.code == 0x754
        server.drop_responses = false
        @test isopen(t)

        # Notification without a receiver: discarded
        stream = encode_notification_stream([(0x01, [(0x05, UInt8[1, 2])])])
        note = encode_frame(local_address(t), tgt, 8, AMS_REQUEST, 0, stream)
        d0 = t.dropped
        MockServer.send_raw!(server, note)
        @test MockSetup.waitfor(() -> t.dropped == d0 + 1)
        # With a receiver
        ch = Channel{Any}(10)
        set_notification_sink!(t, (h, p) -> put!(ch, (h, p)))
        MockServer.send_raw!(server, note)
        @test MockSetup.waitfor(() -> isready(ch))   # does not hang if nothing arrives
        hn, pn = take!(ch)
        @test hn.command == 8
        @test decode_notification_stream(pn)[1].samples[1].data == UInt8[1, 2]
        # A throwing receiver does not disturb the transport
        # (the error message deliberately ends up in the log)
        calls = Threads.Atomic{Int}(0)
        set_notification_sink!(t, (h, p) -> (Threads.atomic_add!(calls, 1); error("broken")))
        MockServer.send_raw!(server, note)
        @test MockSetup.waitfor(() -> calls[] == 1)
        @test length(request(t, tgt, 4, UInt8[]; timeout = 2)) == 8
        @test isopen(t)
    finally
        close(t)
        close(server)
    end
end

@testitem "Transport: failed connection setup is reported cleanly" tags = [:integration] begin
    using Sockets
    using ADSClient: TCPTransport, isdisconnected
    # Bind a port and release it again: nobody listens there afterwards.
    l = listen(ip"127.0.0.1", 0)
    _, port = getsockname(l)
    close(l)
    t0 = time()
    err = try
        TCPTransport("127.0.0.1", port; connect_timeout = 0.5)
    catch e
        e
    end
    @test err isa ADSError
    @test isdisconnected(err)
    @test err.code in (0x274D, 0x274C)   # Windows retries SYNs, then reports a timeout instead of "refused"
    @test time() - t0 < 2.5
    @test_throws ArgumentError TCPTransport("127.0.0.1", 0)
    @test_throws ArgumentError TCPTransport("127.0.0.1", port; connect_timeout = -1)
end

@testitem "Transport: overlapping requests, timeouts, close while idle" tags = [:integration] setup = [MockSetup] begin
    using ADSClient: request, isdisconnected, istimeout
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    tgt = MockSetup.target(server)
    catcherr = MockSetup.catcherr
    try
        # Starts a request in its own task once the server has seen the previous one.
        function start(t; timeout = 5, delay = 0.0, drop = false)
            c0 = server.request_count
            server.delay = delay
            server.drop_responses = drop
            task = Threads.@spawn catcherr(() -> (request(t, tgt, 4, UInt8[]; timeout); time()))
            @test MockSetup.waitfor(() -> server.request_count == c0 + 1)
            server.delay = 0.0
            server.drop_responses = false
            return task
        end
        settled(t) = MockSetup.waitfor(() -> isempty(t.pending))

        # The earlier request finishes first.
        t = MockSetup.transport(server)
        a = start(t; delay = 0.2)
        b = start(t; delay = 0.6)
        @test fetch(a) < fetch(b)
        @test settled(t)

        # The earlier request is the slower one.
        a = start(t; delay = 0.6)
        b = start(t; delay = 0.1)
        @test fetch(b) < fetch(a)
        @test settled(t)

        # The earlier request times out; the other one still gets its response.
        a = start(t; timeout = 0.2, drop = true)
        b = start(t; delay = 0.6)
        @test istimeout(fetch(a))
        @test fetch(b) isa Float64
        @test settled(t)
        @test length(request(t, tgt, 4, UInt8[]; timeout = 1)) == 8

        # A connection closed by the peer while idle is noticed right away ...
        MockServer.disconnect_clients!(server)
        @test MockSetup.waitfor(() -> !isopen(t), 0.5)
        @test MockSetup.waitfor(() -> istaskdone(t.reader), 1.0)
        @test t.closereason == "connection closed by peer"
        close(t)

        # ... and a request in flight at that moment fails with the connection error.
        t = MockSetup.transport(server)
        request(t, tgt, 4, UInt8[]; timeout = 1)
        a = start(t; drop = true)
        MockServer.disconnect_clients!(server)
        e = fetch(a)
        @test e isa ADSError && isdisconnected(e)
        @test !isopen(t)
        close(t)
    finally
        close(server)
    end
end

@testitem "Transport: port registration at the local AMS router" tags = [:integration] setup = [MockSetup] begin
    using ADSClient: TCPTransport, request, local_address, decode_read_state_response,
                       encode_port_connect, encode_port_close, decode_port_connect_response,
                       ProtocolError
    MockServer = MockSetup.MockServer

    @test encode_port_connect() == UInt8[0x00, 0x10, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00]
    @test encode_port_close(851) == UInt8[0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x53, 0x03]
    answer = UInt8[0x00, 0x10, 0x08, 0x00, 0x00, 0x00, 10, 1, 2, 3, 1, 1, 0x40, 0x9c]
    @test decode_port_connect_response(answer) == AmsAddr(netid"10.1.2.3.1.1", 40000)
    @test_throws ProtocolError decode_port_connect_response(vcat(UInt8[0x01, 0x10], answer[3:end]))

    server = MockServer.start(router = true)
    try
        t = TCPTransport("127.0.0.1", server.tcp_port; register_port = true)
        @test local_address(t) == AmsAddr(server.netid, 40000)
        # A note of the router about its state is skipped
        MockServer.send_raw!(server, UInt8[0x01, 0x10, 0x04, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00])
        p = request(t, MockSetup.target(server), 4, UInt8[]; timeout = 1)
        @test decode_read_state_response(p) == (0, ADSSTATE_RUN, 0)
        @test isopen(t)
        close(t)
        @test timedwait(() -> server.released_ports == [40000], 2.0) === :ok

        @test_throws "differs from the NetId" TCPTransport("127.0.0.1", server.tcp_port;
                                                          register_port = true, local_netid = "1.2.3.4.1.1")

        # The connection keeps the NetId of the router across reconnects and registers again
        plc = ADSConnection(server.netid, server.port; host = "127.0.0.1", tcp_port = server.tcp_port,
                            register_port = true, timeout = 2, reconnect_delay = 0.1)
        try
            @test state(plc).ads == ADSSTATE_RUN
            MockServer.disconnect_clients!(server)
            @test timedwait(() -> try
                state(plc).ads == ADSSTATE_RUN
            catch
                false
            end, 5.0) === :ok
            # t, the refused local_netid, the connection and its reconnect
            @test length(server.router_ports) == 4
        finally
            close(plc)
        end
    finally
        close(server)
    end

    # A router that closes the connection instead of assigning a port
    plain = MockServer.start()
    try
        err = try
            TCPTransport("127.0.0.1", plain.tcp_port; register_port = true)
            nothing
        catch e
            e
        end
        @test err isa ADSError && err.code == 0x748
        @test occursin("Unix domain socket", sprint(showerror, err))
    finally
        close(plain)
    end
end

@testitem "Transport: local AMS router over a Unix domain socket" tags = [:integration] setup = [MockSetup] begin
    using ADSClient: UnixSocketTransport, request, local_address, decode_read_state_response
    MockServer = MockSetup.MockServer
    UnixBridge = MockSetup.UnixBridge

    server = MockServer.start(router = true)
    bridge = UnixBridge.start(server)
    try
        t = UnixSocketTransport(bridge.path)
        @test local_address(t) == AmsAddr(server.netid, 40000)
        @test occursin("UnixSocketTransport($(bridge.path)", sprint(show, t))
        # A note of the router about its state is skipped
        MockServer.send_raw!(server, UInt8[0x01, 0x10, 0x04, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00])
        p = request(t, MockSetup.target(server), 4, UInt8[]; timeout = 1)
        @test decode_read_state_response(p) == (0, ADSSTATE_RUN, 0)
        # Concurrent requests
        tasks = [Threads.@spawn request(t, MockSetup.target(server), 4, UInt8[]; timeout = 2) for _ in 1:200]
        @test all(p -> decode_read_state_response(p) == (0, ADSSTATE_RUN, 0), fetch.(tasks))
        close(t)
        @test !isopen(t)
        @test timedwait(() -> server.released_ports == [40000], 2.0) === :ok

        @test_throws "differs from the NetId" UnixSocketTransport(bridge.path; local_netid = "1.2.3.4.1.1")

        plc = ADSConnection(server.netid, server.port; socket = bridge.path, timeout = 2,
                            reconnect_delay = 0.1)
        try
            @test state(plc).ads == ADSSTATE_RUN
            # A response larger than one receive chunk (64 KiB)
            MockServer.add_symbol!(server, "MAIN.big", "ARRAY [0..99999] OF BYTE", 100_000;
                                   value = rand(UInt8, 100_000))
            @test read(plc, "MAIN.big", Vector{UInt8}) == MockServer.get_value(server, "MAIN.big")
            # The router ends the connection: the connection registers again
            MockServer.disconnect_clients!(server)
            @test timedwait(() -> try
                state(plc).ads == ADSSTATE_RUN
            catch
                false
            end, 5.0) === :ok
            @test local_address(plc.transport).netid == server.netid
        finally
            close(plc)
        end
    finally
        close(bridge)
        close(server)
    end

    # Nothing listens on the path
    err = try
        UnixSocketTransport(tempname() * ".sock")
        nothing
    catch e
        e
    end
    @test err isa ADSError

    # A router that closes the connection instead of assigning a port
    plain = MockServer.start()
    bridge = UnixBridge.start(plain)
    try
        closed = try
            UnixSocketTransport(bridge.path)
            nothing
        catch e
            e
        end
        @test closed isa ADSError && closed.code == 0x748
    finally
        close(bridge)
        close(plain)
    end

    @test_throws "exactly one of `host` and `socket`" ADSConnection(netid"1.2.3.4.1.1", 851)
    @test_throws "exactly one of `host` and `socket`" ADSConnection(netid"1.2.3.4.1.1", 851;
                                                                   host = "127.0.0.1", socket = "x")
    @test_throws "`tcp_port` is not allowed with `socket`" ADSConnection(netid"1.2.3.4.1.1", 851;
                                                                        socket = "x", tcp_port = 1)
    @test_throws "`psk` is not allowed with `socket`" ADSConnection(netid"1.2.3.4.1.1", 851;
                                                                   socket = "x", psk = MockSetup.TEST_PSK)
end
