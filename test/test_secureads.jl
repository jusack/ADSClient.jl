# Secure ADS with a pre-shared key: PSK, TlsConnectInfo, TLSTransport against the mock
# server in Secure ADS mode. All keys and passwords here are made up.

@testitem "Secure ADS: PSK derivation and validation" tags = [:unit] begin
    # SHA-256("MYIDENTITY" * "myPassword"), computed independently with `openssl dgst`.
    p = PSK("myIdentity", "myPassword")
    @test p.identity == "myIdentity"
    @test p.key == hex2bytes("54ce47b038e23093cde5c136251cb4af29e2ea694379f2c181a572d7eddaf6d6")
    @test PSK("MYIDENTITY", "myPassword").key == p.key       # identity uppercased
    @test PSK("myidentity", "MyPassword").key != p.key       # password is case-sensitive
    @test PSK("TestIdentity", "made-up-test-password").key ==
          hex2bytes("9b0d8840303bbc1e1379bb780ee53905099e34f1ef2c0199779de368aa1de46a")

    raw = UInt8.(1:32)
    q = PSK("id", raw)
    @test q.key == raw && q.key !== raw                     # copied
    @test PSK("id", view(vcat(0x00, raw), 2:33)).key == raw

    # `show` never reveals the key or the password
    for x in (p, q, [p, q], (; psk = p))
        s = sprint(show, x)
        t = sprint(show, MIME"text/plain"(), x)
        for str in (s, t)
            @test !occursin(bytes2hex(p.key), str) && !occursin(bytes2hex(q.key), str)
            @test !occursin("myPassword", str)
            @test !occursin(string(p.key), str) && !occursin(string(raw), str)
        end
    end
    @test sprint(show, p) == "PSK(\"myIdentity\", <32-byte key hidden>)"

    @test_throws "PSK identity is empty" PSK("", "pw")
    @test_throws "PSK identity is empty" PSK("", raw)
    @test_throws "PSK password is empty" PSK("id", "")
    @test_throws "null character" PSK("a\0b", "pw")
    @test_throws "longer than 256 bytes" PSK(repeat("x", 257), raw)
    @test_throws "PSK identity must be ASCII" PSK("Grüße", "pw")
    @test PSK("Grüße", raw).identity == "Grüße"
    @test_throws "PSK key must have 1–512 bytes, got 0" PSK("id", UInt8[])
    @test_throws "PSK key must have 1–512 bytes, got 513" PSK("id", zeros(UInt8, 513))
end

@testitem "Secure ADS: TlsConnectInfo encoding against fixed bytes" tags = [:unit] begin
    using BeckhoffADS: TlsConnectInfo, encode_tls_connect_info, decode_tls_connect_info,
                       ProtocolError, TLSFLAG_RESPONSE, TLSFLAG_AMS_ALLOWED,
                       TLSFLAG_SELF_SIGNED, TLSFLAG_ADD_REMOTE, TLSFLAG_IP_ADDR
    using OffsetArrays

    # PSK request: no flags, version 1, client NetId, host name, no credentials
    req = TlsConnectInfo(0x0000, 0x01, 0x00, netid"10.0.0.1.1.1", "client-pc")
    bytes = encode_tls_connect_info(req)
    expected = vcat(
        UInt8[0x40, 0x00],                      # total length 64
        UInt8[0x00, 0x00],                      # flags
        UInt8[0x01],                            # version
        UInt8[0x00],                            # error code
        UInt8[10, 0, 0, 1, 1, 1],               # AMS NetId
        UInt8[0x00, 0x00],                      # user and password length
        zeros(UInt8, 18),                       # reserved
        Vector{UInt8}("client-pc"), zeros(UInt8, 32 - 9))
    @test length(expected) == 64
    @test bytes == expected
    @test decode_tls_connect_info(bytes) == req

    # Response: flags Response | AmsAllowed, error 4, PLC NetId, Windows-1252 host name
    resp = vcat(UInt8[0x40, 0x00, 0x03, 0x00, 0x01, 0x04, 5, 1, 2, 3, 1, 1, 0x00, 0x00],
                zeros(UInt8, 18), UInt8[0x50, 0x4c, 0x43, 0xe9], zeros(UInt8, 28))
    m = decode_tls_connect_info(resp)
    @test m.flags == TLSFLAG_RESPONSE | TLSFLAG_AMS_ALLOWED
    @test m.version == 1 && m.error == 4
    @test m.netid == netid"5.1.2.3.1.1"
    @test m.hostname == "PLCé"
    @test m.user == "" && m.password == ""
    @test encode_tls_connect_info(m) == resp
    for b in (OffsetArray(resp, -5), view(vcat(0xff, resp, 0xff), 2:65))
        @test decode_tls_connect_info(b) == m
    end

    # With credentials (route registration with a self-signed certificate)
    cred = TlsConnectInfo(TLSFLAG_ADD_REMOTE | TLSFLAG_SELF_SIGNED | TLSFLAG_IP_ADDR, 0x01, 0x00,
                          netid"10.0.0.1.1.1", "pc", "Administrator", "made-up")
    cb = encode_tls_connect_info(cred)
    @test length(cb) == 64 + 13 + 7
    @test cb[1:2] == UInt8[84, 0] && cb[3:4] == UInt8[0xb0, 0x00]
    @test cb[13] == 13 && cb[14] == 7
    @test cb[65:end] == Vector{UInt8}("Administratormade-up")
    @test decode_tls_connect_info(cb) == cred
    s = sprint(show, cred)
    @test occursin("Administrator", s) && !occursin("made-up", s) && occursin("password hidden", s)

    # Encoding errors
    @test_throws "longer than 32 bytes" encode_tls_connect_info(
        TlsConnectInfo(0x0000, 0x01, 0x00, netid"1.2.3.4.1.1", repeat("h", 33)))
    @test length(encode_tls_connect_info(
        TlsConnectInfo(0x0000, 0x01, 0x00, netid"1.2.3.4.1.1", repeat("h", 32)))) == 64
    @test_throws "cannot be represented in Windows-1252" encode_tls_connect_info(
        TlsConnectInfo(0x0000, 0x01, 0x00, netid"1.2.3.4.1.1", "Ω"))
    @test_throws "longer than 255 bytes" encode_tls_connect_info(
        TlsConnectInfo(0x0000, 0x01, 0x00, netid"1.2.3.4.1.1", "pc", repeat("u", 256), "p"))

    # Decoding errors
    @test_throws "not enough data for fixed part" decode_tls_connect_info(resp[1:63])
    @test_throws "does not match 65 bytes" decode_tls_connect_info(vcat(resp, 0x00))
    bad = copy(resp); bad[1] = 0x30
    @test_throws "length field 48 outside 64–512" decode_tls_connect_info(bad)
    bad = copy(resp); bad[13] = 0x02
    @test_throws "do not match length 64" decode_tls_connect_info(bad)
    @test_throws ProtocolError decode_tls_connect_info(bad)
end

@testitem "Secure ADS: AMS packet length without AMS/TCP header" tags = [:unit] begin
    using BeckhoffADS: decode_ams_length, encode_frame, AMS_REQUEST, ProtocolError
    f = encode_frame(AmsAddr(netid"1.2.3.4.1.1", 851), AmsAddr(netid"5.6.7.8.1.1", 30000),
                     2, AMS_REQUEST, 7, UInt8[1, 2, 3])
    pkt = f[7:end]
    @test decode_ams_length(pkt) == 32 + 3
    @test decode_ams_length(view(pkt, 1:32)) == 35
    @test_throws "not enough data for AMS header" decode_ams_length(pkt[1:31])
    @test_throws "above the limit 34" decode_ams_length(pkt; max_frame_size = 34)
    @test_throws ProtocolError decode_ams_length(pkt; max_frame_size = 34)
end

@testitem "Secure ADS: access, request bytes, show" tags = [:integration] setup = [MockSetup] begin
    using BeckhoffADS: TLSTransport, TLSFLAG_RESPONSE, local_address, decode_tls_connect_info,
                       SECURE_ADS_TCP_PORT, CMD_READ_STATE
    MockServer = MockSetup.MockServer
    server = MockServer.start(; psk = MockSetup.TEST_PSK)
    MockServer.add_typed_symbol!(server, "MAIN.n", "DINT", 42)
    MockServer.add_typed_symbol!(server, "MAIN.s", "STRING(20)", "Crème")
    try
        plc = MockSetup.connect_tls(server; local_port = 30555, tls_hostname = "test-client")
        try
            t = plc.transport
            @test t isa TLSTransport
            @test local_address(t) == AmsAddr(MockSetup.CLIENT_NETID, 30555)
            @test t.protocol == "TLSv1.2"
            @test t.cipher == "PSK-AES256-CBC-SHA384"
            @test t.remote_info.flags & TLSFLAG_RESPONSE != 0
            s = sprint(show, t)
            @test occursin("TLSTransport(127.0.0.1:$(server.tcp_port)", s)
            @test occursin("PSK identity \"TestIdentity\"", s) && occursin("open", s)
            @test !occursin(bytes2hex(MockSetup.TEST_PSK.key), s)

            @test state(plc) == (ads = ADSSTATE_RUN, device = 0x0000)
            @test deviceinfo(plc).name == "MockPLC"
            @test read(plc, "MAIN.n") == 42
            write(plc, "MAIN.n", Int32(-7))
            @test read(plc, "MAIN.n") === Int32(-7)
            @test MockServer.get_value(server, "MAIN.n") == -7
            @test read(plc, "MAIN.s") == "Crème"
            write(plc, 0x4020, 0, UInt8[1, 2, 3])
            @test read(plc, 0x4020, 0, 3) == UInt8[1, 2, 3]
            setstate!(plc, ADSSTATE_STOP)
            @test state(plc).ads == ADSSTATE_STOP

            # The TlsConnectInfo request: 64 bytes, no flags, version 1, client NetId,
            # host name; exactly one per connection
            @test length(server.tls_requests) == 1
            raw = server.tls_requests[1]
            @test length(raw) == 64
            r = decode_tls_connect_info(raw)
            @test r.flags == 0 && r.version == 1 && r.error == 0
            @test r.netid == MockSetup.CLIENT_NETID
            @test r.hostname == "test-client"
            @test r.user == "" && r.password == ""
            @test server.tls_identities == ["TestIdentity"]
            # The requests arrived as bare AMS packets (the mock decodes them as such)
            @test any(f -> f[23] == CMD_READ_STATE, MockServer.received_frames(server))
        finally
            close(plc)
        end
        @test !isconnected(plc)

        # Default host name: computer name with only letters, digits, '-', '_', '.'
        plc = MockSetup.connect_tls(server)
        @test plc.reconnect_delay == 5.0               # SECURE_ADS_RECONNECT_DELAY
        r = decode_tls_connect_info(server.tls_requests[end])
        @test 1 <= length(r.hostname) <= 31
        @test all(c -> isascii(c) && (isletter(c) || isdigit(c) || c in "-_."), r.hostname)
        close(plc)

        # Identity comparison on the mock is case-insensitive (TwinCAT's default); the
        # derived key is the same because the identity is uppercased.
        plc = MockSetup.connect_tls(server; psk = PSK("TESTIDENTITY", "made-up-test-password"))
        @test read(plc, "MAIN.n") === Int32(-7)
        close(plc)

        # Each offered cipher suite works on its own
        for c in split(BeckhoffADS.SECURE_ADS_PSK_CIPHERS, ':')
            server.tls_ciphers = c
            plc = MockSetup.connect_tls(server)
            @test plc.transport.cipher == c
            @test state(plc).ads == ADSSTATE_STOP
            close(plc)
        end
        server.tls_ciphers = BeckhoffADS.SECURE_ADS_PSK_CIPHERS

        # Without `tcp_port`, Secure ADS uses port 8016
        @test SECURE_ADS_TCP_PORT == 8016
        e = MockSetup.catcherr(() -> ADSConnection(server.netid, server.port; host = "127.0.0.1",
                                                   psk = MockSetup.TEST_PSK, connect_timeout = 2))
        @test e isa ADSError && occursin("127.0.0.1:8016", e.context)

        # `tls_hostname` only together with `psk`
        @test_throws "requires `psk`" MockSetup.connect(server; tls_hostname = "x")
        # An invalid host name fails before connecting
        n = server.accept_count
        @test_throws "longer than 32 bytes" MockSetup.connect_tls(server; tls_hostname = repeat("h", 33))
        @test server.accept_count == n
    finally
        close(server)
    end
end

@testitem "Secure ADS: 30 variables, concurrency" tags = [:integration] setup = [MockSetup] begin
    MockServer = MockSetup.MockServer
    server = MockServer.start(; psk = MockSetup.TEST_PSK)
    names, expected = MockSetup.add_mixed_symbols!(server)
    plc = MockSetup.connect_tls(server)
    try
        @test read(plc, names) == expected
        for k in 1:5
            for (n, v) in MockSetup.cycle_values(k)
                MockServer.set_value!(server, n, v)
                expected[findfirst(==(n), names)] = v
            end
            n0 = server.request_count
            @test read(plc, names) == expected
            @test server.request_count - n0 == 1        # one round trip per cycle
        end
        g = SymbolGroup(plc, names)
        @test collect(read(g)) == expected
        times = [(@elapsed read(g)) for _ in 1:30]
        @info "SymbolGroup of 30 variables over Secure ADS (mock server)" median_ms = round(1000sort(times)[15]; digits = 3)

        # Several tasks at once, with large frames in between (several TLS records each)
        big = rand(UInt8, 40000)
        tasks = [Threads.@spawn begin
                     ok = true
                     for i in 1:30
                         ok &= read(plc, names) == expected
                         if k == 1 && i % 10 == 0
                             write(plc, 0x4020, 0, big)
                             ok &= read(plc, 0x4020, 0, length(big)) == big
                         end
                     end
                     ok
                 end for k in 1:6]
        @test MockSetup.alldone(tasks, 60)
        @test all(fetch.(tasks))
        @test isempty(plc.transport.pending)
        @test plc.transport.dropped == 0
    finally
        close(plc)
        close(server)
    end
end

@testitem "Secure ADS: reconnect" tags = [:integration, :robustness] setup = [MockSetup] begin
    using BeckhoffADS: reconnects, isdisconnected, local_address, TLSTransport
    MockServer = MockSetup.MockServer
    catcherr = MockSetup.catcherr
    server = MockServer.start(; psk = MockSetup.TEST_PSK)
    MockServer.add_typed_symbol!(server, "MAIN.a", "DINT", 111)
    plc = MockSetup.connect_tls(server; timeout = 1, reconnect_delay = 0.3, connect_timeout = 1)
    try
        addr = local_address(plc.transport)
        @test read(plc, "MAIN.a") == 111

        # Peer drops the connection while idle: noticed, next call reconnects with TLS
        MockServer.disconnect_clients!(server)
        @test MockSetup.waitfor(() -> !isconnected(plc))
        @test read(plc, "MAIN.a") == 111
        @test reconnects(plc) == 1
        @test plc.transport isa TLSTransport && isconnected(plc)
        @test local_address(plc.transport) == addr
        @test length(server.tls_requests) == 2

        # In flight: error, no repetition, next call reconnects
        server.drop_responses = true
        c0 = server.request_count
        task = Threads.@spawn catcherr(() -> read(plc, "MAIN.a"))
        @test MockSetup.waitfor(() -> server.request_count == c0 + 1)
        MockServer.disconnect_clients!(server)
        e = fetch(task)
        @test e isa ADSError && isdisconnected(e)
        server.drop_responses = false
        @test read(plc, "MAIN.a") == 111
        @test reconnects(plc) == 2

        # The PLC refuses the TLS session: the reconnect fails with the cause, later
        # attempts wait for reconnect_delay
        server.tls_error = 0x04
        MockServer.disconnect_clients!(server)
        @test MockSetup.waitfor(() -> !isconnected(plc))
        e = catcherr(() -> state(plc))
        @test e isa ADSError && isdisconnected(e)
        @test occursin("PLC rejected the connection: login failed", e.context)
        e2 = catcherr(() -> state(plc))
        @test occursin("next attempt", e2.context)
        server.tls_error = 0x00
        sleep(0.35)
        @test state(plc).ads == ADSSTATE_RUN
        @test reconnects(plc) == 3

        # PLC restart
        MockServer.restart!(server)
        @test MockSetup.waitfor(() -> !isconnected(plc))
        sleep(0.35)
        @test read(plc, "MAIN.a") == 111
        @test reconnects(plc) == 4

        # reconnect! by hand
        reconnect!(plc)
        @test reconnects(plc) == 5 && read(plc, "MAIN.a") == 111
    finally
        close(plc)
        close(server)
    end
    @test MockSetup.waitfor(() -> MockServer.client_count(server) == 0)
end

@testitem "Secure ADS: random local NetId" tags = [:integration] setup = [MockSetup] begin
    using BeckhoffADS: TLSTransport, local_address, decode_tls_connect_info
    MockServer = MockSetup.MockServer
    server = MockServer.start(; psk = MockSetup.TEST_PSK)
    tls() = TLSTransport("127.0.0.1", server.tcp_port; psk = MockSetup.TEST_PSK, connect_timeout = 2)
    try
        # Without local_netid: the local IPv4 address plus two random bytes, never .1.1,
        # sent in TlsConnectInfo and used as the source of the AMS packets
        ids = AmsNetId[]
        for _ in 1:20
            t = tls()
            push!(ids, local_address(t).netid)
            close(t)
        end
        @test all(id -> id.b[1:4] == (127, 0, 0, 1) && id.b[5:6] != (0x01, 0x01), ids)
        @test length(unique(ids)) > 1
        @test decode_tls_connect_info(server.tls_requests[end]).netid == ids[end]
        # An ADSConnection keeps its NetId across reconnects
        plc = ADSConnection(server.netid, server.port; host = "127.0.0.1", tcp_port = server.tcp_port,
                            psk = MockSetup.TEST_PSK, reconnect_delay = 0.1)
        try
            id = local_address(plc.transport).netid
            @test id.b[1:4] == (127, 0, 0, 1) && id.b[5:6] != (0x01, 0x01)
            reconnect!(plc)
            @test local_address(plc.transport).netid == id
            @test state(plc).ads == ADSSTATE_RUN
        finally
            close(plc)
        end
        # A given local_netid is used as is
        t = TLSTransport("127.0.0.1", server.tcp_port; psk = MockSetup.TEST_PSK,
                         local_netid = "127.0.0.1.1.1", connect_timeout = 2)
        @test local_address(t).netid == AmsNetId("127.0.0.1.1.1")
        close(t)
    finally
        close(server)
    end
end

@testitem "Secure ADS: connection errors" tags = [:integration, :robustness] setup = [MockSetup] begin
    using BeckhoffADS: TLSTransport, isdisconnected, istimeout, encode_tls_connect_info,
                       TlsConnectInfo, TLSFLAG_RESPONSE
    MockServer = MockSetup.MockServer
    catcherr = MockSetup.catcherr
    server = MockServer.start(; psk = MockSetup.TEST_PSK)
    tls(; kw...) = TLSTransport("127.0.0.1", server.tcp_port; psk = MockSetup.TEST_PSK,
                                local_netid = MockSetup.CLIENT_NETID, connect_timeout = 2, kw...)
    try
        # Wrong key: the TLS handshake fails, with OpenSSL's reason
        e = catcherr(() -> tls(psk = PSK("TestIdentity", "wrong-password")))
        @test e isa ADSError && isdisconnected(e)
        @test_throws "TLS handshake failed" throw(e)
        @test_throws "wrong PSK identity or key" throw(e)
        @test occursin("alert", e.context)                 # OpenSSL error text
        @test !occursin(bytes2hex(MockSetup.TEST_PSK.key), sprint(showerror, e))
        @test_throws "TLS handshake failed" MockSetup.connect_tls(server; psk = PSK("TestIdentity", "wrong-password"))
        # Unknown identity
        @test_throws "TLS handshake failed" tls(psk = PSK("OtherIdentity", "made-up-test-password"))
        @test server.tls_identities[end] == "OtherIdentity"
        # No cipher suite in common
        server.tls_ciphers = "PSK-AES128-CBC-SHA"
        @test_throws "TLS handshake failed" tls()
        server.tls_ciphers = BeckhoffADS.SECURE_ADS_PSK_CIPHERS

        # TlsConnectInfo error codes
        for (code, msg) in ((1, "PLC rejected the connection: unknown TlsConnectInfo version"),
                            (2, "PLC rejected the connection: certificate name mismatch"),
                            (3, "PLC rejected the connection: certificate unknown"),
                            (4, "PLC rejected the connection: login failed"),
                            (9, "PLC rejected the connection: unknown TlsConnectInfo error code 9"))
            server.tls_error = code
            @test_throws msg tls()
        end
        server.tls_error = 4
        e = catcherr(() -> MockSetup.connect_tls(server))
        @test e isa ADSError && e.code == 0x0723
        @test_throws "PLC rejected the connection: login failed" throw(e)
        server.tls_error = 0

        # AmsAllowed missing
        server.tls_flags = TLSFLAG_RESPONSE
        @test_throws "does not allow AMS traffic" tls()
        server.tls_flags = 0x0002
        @test_throws "Response flag not set" tls()
        server.tls_flags = 0x0003

        # Malformed responses
        good = encode_tls_connect_info(TlsConnectInfo(0x0003, 0x01, 0x00, netid"0.0.0.0.0.0", "PLC"))
        bad = copy(good); bad[1] = 0x20
        server.tls_response = bad
        @test_throws "malformed TlsConnectInfo response: TlsConnectInfo: length field 32 outside 64–512" tls()
        bad = copy(good); bad[13] = 0x05; bad[1] = 0x46
        server.tls_response = vcat(bad, zeros(UInt8, 6))
        @test_throws "malformed TlsConnectInfo response: TlsConnectInfo: user length 5 and password length 0" tls()
        server.tls_response = good[1:40]          # short answer, then the PLC closes
        @test_throws "PLC closed the connection right after the TLS handshake" tls()
        server.tls_response = nothing

        # The PLC closes right after the handshake
        server.tls_close_after_handshake = true
        e = catcherr(tls)
        @test e isa ADSError && isdisconnected(e)
        @test_throws "PLC closed the connection right after the TLS handshake without answering TlsConnectInfo" throw(e)
        @test_throws "PSK identity or key that the PLC does not accept" throw(e)
        server.tls_close_after_handshake = false

        t = tls()                                   # still works afterwards
        @test isopen(t)
        close(t)
    finally
        close(server)
    end

    # A plain AMS/TCP port: the TLS handshake fails (server does not speak TLS)
    plain = MockServer.start()
    try
        e = catcherr(() -> TLSTransport("127.0.0.1", plain.tcp_port; psk = MockSetup.TEST_PSK,
                                        local_netid = MockSetup.CLIENT_NETID, connect_timeout = 2))
        @test e isa ADSError && isdisconnected(e)
        @test occursin("Secure ADS", e.context)
    finally
        close(plain)
    end

    # A server that accepts TCP but never answers: timeout covering the handshake
    listener = BeckhoffADS.Sockets.listen(BeckhoffADS.Sockets.ip"127.0.0.1", 0)
    _, port = BeckhoffADS.Sockets.getsockname(listener)
    held = []
    acc = @async while true
        s = try accept(listener) catch; break end
        push!(held, s)
    end
    try
        t = @elapsed e = catcherr(() -> TLSTransport("127.0.0.1", port; psk = MockSetup.TEST_PSK,
                                                     local_netid = MockSetup.CLIENT_NETID,
                                                     connect_timeout = 0.5))
        @test e isa ADSError && istimeout(e) && isdisconnected(e)
        @test_throws "TLS handshake not finished within 0.5 s" throw(e)
        @test t < 2
    finally
        close(listener)
        foreach(close, held)
    end
end

@testitem "Secure ADS: fragmented and glued records, notifications, peer close" tags = [:integration, :robustness] setup = [MockSetup] begin
    using BeckhoffADS: TLSTransport, request, local_address, set_notification_sink!,
                       encode_frame, encode_notification_stream, decode_notification_stream,
                       decode_read_state_response, AMS_REQUEST, isdisconnected
    MockServer = MockSetup.MockServer
    server = MockServer.start(; psk = MockSetup.TEST_PSK)
    tgt = MockSetup.target(server)
    t = TLSTransport("127.0.0.1", server.tcp_port; psk = MockSetup.TEST_PSK,
                     local_netid = MockSetup.CLIENT_NETID)
    try
        # Responses split into many TLS records
        server.fragment = 5
        for _ in 1:5
            @test decode_read_state_response(request(t, tgt, 4, UInt8[]; timeout = 2)) == (0, ADSSTATE_RUN, 0)
        end
        server.fragment = 0
        # Two responses in one TLS record
        MockServer.inject!(server, :glue)
        tasks = [Threads.@spawn request(t, tgt, 4, UInt8[]; timeout = 2) for _ in 1:2]
        @test all(p -> decode_read_state_response(p) == (0, ADSSTATE_RUN, 0), fetch.(tasks))
        @test isempty(t.pending) && t.dropped == 0

        # Notifications arriving outside of requests (read by the idle check)
        ch = Channel{Any}(10)
        set_notification_sink!(t, (h, p) -> put!(ch, (h, p)))
        stream = encode_notification_stream([(0x01, [(0x05, UInt8[1, 2])])])
        note = encode_frame(local_address(t), tgt, 8, AMS_REQUEST, 0, stream)
        MockServer.send_raw!(server, note[7:end])
        @test MockSetup.waitfor(() -> isready(ch))
        hn, pn = take!(ch)
        @test hn.command == 8
        @test decode_notification_stream(pn)[1].samples[1].data == UInt8[1, 2]

        # Bytes that do not form a valid AMS packet: protocol error, transport closed
        MockServer.send_raw!(server, vcat(zeros(UInt8, 20), UInt8[0xff, 0xff, 0xff, 0x7f], zeros(UInt8, 8)))
        @test MockSetup.waitfor(() -> !isopen(t))
        @test occursin("protocol error", t.closereason)
        e = MockSetup.catcherr(() -> request(t, tgt, 4, UInt8[]; timeout = 1))
        @test e isa ADSError && isdisconnected(e)
    finally
        close(t)
    end

    # The peer closes the connection while idle: noticed by the idle check
    t = TLSTransport("127.0.0.1", server.tcp_port; psk = MockSetup.TEST_PSK,
                     local_netid = MockSetup.CLIENT_NETID)
    try
        MockServer.disconnect_clients!(server)
        @test MockSetup.waitfor(() -> !isopen(t))
        @test t.closereason == "connection closed by peer"
    finally
        close(t)
        close(server)
    end
    @test t.session.ssl == C_NULL                  # OpenSSL objects freed
end
