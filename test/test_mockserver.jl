# Mock server over raw sockets, independent of the package's transport.

@testitem "MockServer: raw commands" tags = [:integration] setup = [MockSetup] begin
    using Sockets
    using BeckhoffADS: encode_frame, AMS_REQUEST, AMS_RESPONSE, DeviceInfo,
                       decode_read_device_info_response, decode_read_state_response,
                       encode_write_control_request, decode_write_control_response,
                       encode_read_request, decode_read_response, encode_write_request,
                       decode_write_response, encode_add_notification_request,
                       decode_add_notification_response, encode_readwrite_request,
                       decode_readwrite_response
    MockServer = MockSetup.MockServer
    raw_request = MockSetup.raw_request

    server = MockServer.start(devicename = "TestPLC", version = v"3.1.4026")
    try
        @test server.tcp_port > 0
        @test server.tcp_port != 48898
        tgt = MockSetup.target(server)
        sock = connect(ip"127.0.0.1", server.tcp_port)
        try
            src = AmsAddr(MockSetup.CLIENT_NETID, 30001)
            h, p = raw_request(sock, tgt, 1, UInt8[]; invokeid = 77, source = src)
            @test h.invokeid == 77
            @test h.stateflags == AMS_RESPONSE
            @test h.command == 1
            @test h.target == src
            @test h.source == tgt
            @test h.errorcode == 0
            @test decode_read_device_info_response(p) == (0, DeviceInfo("TestPLC", v"3.1.4026"))

            h, p = raw_request(sock, tgt, 4, UInt8[])
            @test decode_read_state_response(p) == (0, ADSSTATE_RUN, 0)
            h, p = raw_request(sock, tgt, 5, encode_write_control_request(ADSSTATE_STOP, 3))
            @test decode_write_control_response(p) == 0
            h, p = raw_request(sock, tgt, 4, UInt8[])
            @test decode_read_state_response(p) == (0, ADSSTATE_STOP, 3)

            h, p = raw_request(sock, tgt, 3, encode_write_request(0x4020, 10, UInt8[1, 2, 3]))
            @test decode_write_response(p) == 0
            h, p = raw_request(sock, tgt, 2, encode_read_request(0x4020, 9, 5))
            @test decode_read_response(p) == (0, UInt8[0, 1, 2, 3, 0])
            # Errors in the memory model
            _, p = raw_request(sock, tgt, 2, encode_read_request(0x4020, 70000, 1))
            @test decode_read_response(p)[1] == 0x703
            _, p = raw_request(sock, tgt, 2, encode_read_request(0x4020, 65535, 2))
            @test decode_read_response(p)[1] == 0x705
            _, p = raw_request(sock, tgt, 2, encode_read_request(0x1234, 0, 1))
            @test decode_read_response(p)[1] == 0x702
            _, p = raw_request(sock, tgt, 9, encode_readwrite_request(0x1234, 0, 4, UInt8[]))
            @test decode_readwrite_response(p)[1] == 0x702
            _, p = raw_request(sock, tgt, 2, encode_read_request(0x4025, 0, 4))
            @test decode_read_response(p) == (0, UInt8[0, 0, 1, 0])     # 65536

            # Notifications: client-driven transmission modes are rejected, unknown handles too
            _, p = raw_request(sock, tgt, 6, encode_add_notification_request(0x4020, 0, 1, 1, 0, 0))
            @test decode_add_notification_response(p)[1] == 0x70B
            _, p = raw_request(sock, tgt, 6, encode_add_notification_request(0x4020, 70000, 1, 4, 0, 0))
            @test decode_add_notification_response(p)[1] == 0x703
            _, p = raw_request(sock, tgt, 7, UInt8[0x99, 0, 0, 0])
            @test decode_add_notification_response(p)[1] == 0x714
            # Unknown command -> AMS error 0x8
            h, p = raw_request(sock, tgt, 42, UInt8[])
            @test h.errorcode == 0x8
            # Payload does not match the command -> result 0x705
            h, p = raw_request(sock, tgt, 2, UInt8[1, 2, 3])
            @test h.errorcode == 0
            @test decode_read_response(p)[1] == 0x705

            # Wrong target port / wrong NetId -> AMS header error 0x6 / 0x7
            h, _ = raw_request(sock, AmsAddr(server.netid, 852), 4, UInt8[])
            @test h.errorcode == 0x6
            h, _ = raw_request(sock, AmsAddr("9.9.9.9.1.1", 851), 4, UInt8[])
            @test h.errorcode == 0x7

            # Counter and capture of the raw frames
            frame = encode_frame(tgt, src, 4, AMS_REQUEST, 4711, UInt8[])
            n = server.request_count
            write(sock, frame)
            MockSetup.read_frame(sock)
            @test server.request_count == n + 1
            @test MockServer.received_frames(server)[end] == frame
        finally
            close(sock)
        end
    finally
        close(server)
    end
end

@testitem "MockServer: broken frames, several clients, close" tags = [:integration] setup = [MockSetup] begin
    using Sockets
    using BeckhoffADS: decode_read_state_response
    MockServer = MockSetup.MockServer
    raw_request = MockSetup.raw_request

    server = MockServer.start()
    tgt = MockSetup.target(server)
    try
        for junk in (UInt8[0x01, 0x00, 0x20, 0x00, 0x00, 0x00],             # reserved ≠ 0
                     UInt8[0x00, 0x00, 0xff, 0xff, 0xff, 0xff],             # huge length
                     UInt8[0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 1, 2, 3, 4, 5],  # < AMS header
                     vcat(UInt8[0x00, 0x00, 0x20, 0x00, 0x00, 0x00], fill(0xff, 32)))  # wrong AMS length
            sock = connect(ip"127.0.0.1", server.tcp_port)
            write(sock, junk)
            # The server closes the connection: reading ends with EOF.
            @test isempty(read(sock))
            close(sock)
        end
        @test MockSetup.waitfor(() -> MockServer.client_count(server) == 0)

        # The server keeps running; two clients at the same time.
        a = connect(ip"127.0.0.1", server.tcp_port)
        b = connect(ip"127.0.0.1", server.tcp_port)
        @test MockSetup.waitfor(() -> MockServer.client_count(server) == 2)
        _, pa = raw_request(a, tgt, 4, UInt8[]; invokeid = 1)
        _, pb = raw_request(b, tgt, 4, UInt8[]; invokeid = 2)
        @test decode_read_state_response(pa)[1] == 0
        @test decode_read_state_response(pb)[1] == 0

        # disconnect_clients! disconnects all; send_raw! reaches all.
        MockServer.send_raw!(server, UInt8[0xaa, 0xbb])
        @test read(a, 2) == [0xaa, 0xbb]
        @test read(b, 2) == [0xaa, 0xbb]
        MockServer.disconnect_clients!(server)
        @test isempty(read(a))
        @test isempty(read(b))
        close(a); close(b)

        # close also ends connected clients.
        c = connect(ip"127.0.0.1", server.tcp_port)
        @test MockSetup.waitfor(() -> MockServer.client_count(server) == 1)
        close(server)
        @test isempty(read(c))
        close(c)
        close(server)          # idempotent
        @test server.closed
    finally
        close(server)
    end
end
