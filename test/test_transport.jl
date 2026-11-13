@testitem "Transport: Request/Response, Adresse, show" tags = [:integration] setup = [MockSetup] begin
    using BeckhoffADS: TCPTransport, request, local_address, decode_read_state_response,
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
            p = request(t, MockSetup.target(server), 1, UInt8[]; timeout = BeckhoffADS.Dates.Second(1))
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

        # NetId aus der lokalen IP abgeleitet
        t2 = TCPTransport("127.0.0.1", server.tcp_port)
        @test local_address(t2).netid == netid"127.0.0.1.1.1"
        @test 30000 <= local_address(t2).port <= 32767
        close(t2)
    finally
        close(server)
    end
end

@testitem "Transport: viele gleichzeitige Anfragen" tags = [:integration] setup = [MockSetup] begin
    using BeckhoffADS: request, encode_write_request, decode_write_response,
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

@testitem "Transport: Timeout, verspätete Antwort, zerstückelt" tags = [:integration] setup = [MockSetup] begin
    using BeckhoffADS: request, istimeout, encode_read_request, decode_read_response
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    t = MockSetup.transport(server)
    tgt = MockSetup.target(server)
    try
        # keine Antwort -> 0x745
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

        # verspätete Antwort wird verworfen und gezählt
        server.delay = 0.4
        @test_throws ADSError request(t, tgt, 4, UInt8[]; timeout = 0.1)
        server.delay = 0.0
        @test MockSetup.waitfor(() -> t.dropped == 1)
        @test isopen(t)
        @test length(request(t, tgt, 4, UInt8[]; timeout = 1)) == 8

        # Antworten in kleinen Stücken
        server.fragment = 3
        res, data = decode_read_response(request(t, tgt, 2, encode_read_request(0x4020, 0, 100); timeout = 5))
        @test res == 0
        @test length(data) == 100
        server.fragment = 1
        @test length(request(t, tgt, 4, UInt8[]; timeout = 5)) == 8
        server.fragment = 0

        # Überlauf der Invoke-Id: 0xFFFFFFFF, dann 1 (nie 0)
        lock(t.lock) do
            t.next_invoke = typemax(UInt32) - 1
        end
        request(t, tgt, 4, UInt8[]; timeout = 1)
        request(t, tgt, 4, UInt8[]; timeout = 1)
        ids = [BeckhoffADS.decode_frame(f)[1].invokeid for f in MockServer.received_frames(server)[end-1:end]]
        @test ids == [typemax(UInt32), 0x00000001]
    finally
        close(t)
        close(server)
    end
end

@testitem "Transport: Verbindungsabbruch und Müll vom Server" tags = [:integration] setup = [MockSetup] begin
    using BeckhoffADS: request, isdisconnected
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    tgt = MockSetup.target(server)
    try
        # Ablauf: n Anfragen bleiben offen, dann `action`; alle enden sofort mit 0x748.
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
            # weitere Anfragen scheitern sofort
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
        @test occursin("Gegenseite", errs[1].context)
        errs = check_abort(_ -> MockServer.send_raw!(server, UInt8[0x01, 0x00, 0x20, 0, 0, 0]))
        @test occursin("Protokollfehler", errs[1].context)
        check_abort(_ -> MockServer.send_raw!(server, UInt8[0x00, 0x00, 0xff, 0xff, 0xff, 0xff]))
        # close aus einer anderen Task, während Anfragen laufen
        errs = check_abort(t -> wait(Threads.@spawn close(t)))
        @test occursin("geschlossen", errs[1].context)
        @test occursin("0x0748", sprint(showerror, errs[1]))
    finally
        close(server)
    end
end

@testitem "Transport: Kommando-Id, Notifications" tags = [:integration] setup = [MockSetup] begin
    using BeckhoffADS: request, encode_frame, decode_frame, AMS_RESPONSE, AMS_REQUEST,
                       set_notification_sink!, local_address, encode_notification_stream,
                       decode_notification_stream
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    t = MockSetup.transport(server)
    tgt = MockSetup.target(server)
    try
        # Antwort mit passender Invoke-Id, aber falschem Kommando -> 0x754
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

        # Notification ohne Empfänger: verworfen
        stream = encode_notification_stream([(0x01, [(0x05, UInt8[1, 2])])])
        note = encode_frame(local_address(t), tgt, 8, AMS_REQUEST, 0, stream)
        d0 = t.dropped
        MockServer.send_raw!(server, note)
        @test MockSetup.waitfor(() -> t.dropped == d0 + 1)
        # mit Empfänger
        ch = Channel{Any}(10)
        set_notification_sink!(t, (h, p) -> put!(ch, (h, p)))
        MockServer.send_raw!(server, note)
        @test MockSetup.waitfor(() -> isready(ch))   # kein Hängen, falls nichts ankommt
        hn, pn = take!(ch)
        @test hn.command == 8
        @test decode_notification_stream(pn)[1].samples[1].data == UInt8[1, 2]
        # ein werfender Empfänger legt die Lese-Task nicht lahm
        # (die Fehlermeldung landet absichtlich im Log der Lese-Task)
        calls = Threads.Atomic{Int}(0)
        set_notification_sink!(t, (h, p) -> (Threads.atomic_add!(calls, 1); error("kaputt")))
        MockServer.send_raw!(server, note)
        @test MockSetup.waitfor(() -> calls[] == 1)
        @test length(request(t, tgt, 4, UInt8[]; timeout = 2)) == 8
        @test isopen(t)
    finally
        close(t)
        close(server)
    end
end

@testitem "Transport: Verbindungsaufbau scheitert sauber" tags = [:integration] begin
    using Sockets
    using BeckhoffADS: TCPTransport, isdisconnected
    # Port belegen und wieder freigeben: dort lauscht dann niemand.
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
    @test err.code in (0x274D, 0x274C)   # Windows wiederholt SYNs, dann Timeout statt "abgelehnt"
    @test time() - t0 < 2.5
    @test_throws ArgumentError TCPTransport("127.0.0.1", 0)
    @test_throws ArgumentError TCPTransport("127.0.0.1", port; connect_timeout = -1)
end
