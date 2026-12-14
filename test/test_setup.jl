# Shared test code: loads the mock server and provides helper functions.

@testmodule MockSetup begin
    include(joinpath(@__DIR__, "mockserver", "MockServer.jl"))
    include(joinpath(@__DIR__, "mockserver", "UnixBridge.jl"))

    using Sockets
    using Dates
    using Logging
    using ADSClient
    using ADSClient: AMS_TCP_HEADER_SIZE, decode_tcp_header, decode_frame, encode_frame,
                       AMS_REQUEST

    "Fixed client NetId for the tests."
    const CLIENT_NETID = netid"10.0.0.1.1.1"

    "Connection to the mock server (timeout 2 s unless specified otherwise)."
    connect(server; timeout = 2, kw...) =
        ADSConnection(server.netid, server.port; host = "127.0.0.1",
                      tcp_port = server.tcp_port, local_netid = CLIENT_NETID, timeout, kw...)

    "Transport to the mock server."
    transport(server; kw...) =
        ADSClient.TCPTransport("127.0.0.1", server.tcp_port; local_netid = CLIENT_NETID, kw...)

    "Made-up pre-shared key for the Secure ADS tests."
    const TEST_PSK = PSK("TestIdentity", "made-up-test-password")

    "Secure ADS connection to a mock server started with `psk` (default `TEST_PSK`)."
    connect_tls(server; psk = TEST_PSK, timeout = 2, kw...) =
        ADSConnection(server.netid, server.port; host = "127.0.0.1", psk,
                      tcp_port = server.tcp_port, local_netid = CLIENT_NETID, timeout, kw...)

    "Target address of the mock server."
    target(server) = AmsAddr(server.netid, server.port)

    "Reads a complete frame from a raw socket."
    function read_frame(sock)
        hdr = read(sock, AMS_TCP_HEADER_SIZE)
        length(hdr) == AMS_TCP_HEADER_SIZE || throw(EOFError())
        len = decode_tcp_header(hdr)
        body = read(sock, len)
        length(body) == len || throw(EOFError())
        return decode_frame(vcat(hdr, body))
    end

    "Raw request over a socket: sends it and reads the response (header, payload)."
    function raw_request(sock, target::AmsAddr, cmd, payload; invokeid = 1,
                         source = AmsAddr(CLIENT_NETID, 30000))
        write(sock, encode_frame(target, source, cmd, AMS_REQUEST, invokeid, payload))
        return read_frame(sock)
    end

    "Waits at most `secs` seconds until `f()` is true; returns the result of `f()`."
    function waitfor(f, secs = 5.0)
        timedwait(f, secs; pollint = 0.005)
        return f()
    end

    "Result of `f()` or the exception it throws."
    catcherr(f) = try
        f()
    catch e
        e
    end

    "`true` if all `tasks` finish within `secs` seconds (otherwise `false`, without hanging)."
    alldone(tasks, secs) = timedwait(() -> all(istaskdone, tasks), secs; pollint = 0.01) === :ok

    "Error that reports a program change (the connection closes itself)."
    isprogramchange(e) = e isa ADSError && e.code == 0x711 && !ADSClient.isdisconnected(e) &&
                         occursin("PLC program has changed", e.context)

    "Result of `f()` or the exception it throws, with log messages discarded."
    quietcatch(f) = with_logger(() -> catcherr(f), NullLogger())

    "Connection or timeout error (the errors allowed during disruptions)."
    isconnerror(e) = e isa ADSError && (ADSClient.isdisconnected(e) || ADSClient.istimeout(e))

    """
    30 variables of mixed types: `(name, type, initial value)`. The values of `GVL.nDint`,
    `GVL.sName`, `GVL.rLreal` and `GVL.aInt` are changed by the tests in every cycle via
    `cycle_values(k)`. `GVL.wText` and `GVL.sShort` contain non-ASCII characters to exercise
    the WSTRING and Windows-1252 STRING encodings.
    """
    const MIXED_DEFS = [
        ("GVL.bRun", "BOOL", true), ("GVL.nByte", "BYTE", 0x12), ("GVL.nSint", "SINT", Int8(-5)),
        ("GVL.nUsint", "USINT", 0xfa), ("GVL.nWord", "WORD", 0xbeef),
        ("GVL.nUint", "UINT", UInt16(60000)), ("GVL.nDword", "DWORD", 0xdeadbeef),
        ("GVL.nDint", "DINT", Int32(0)), ("GVL.nUdint", "UDINT", UInt32(4000000000)),
        ("GVL.nLword", "LWORD", 0x0123456789abcdef), ("GVL.nLint", "LINT", Int64(-1) << 40),
        ("GVL.nUlint", "ULINT", typemax(UInt64)), ("GVL.rReal", "REAL", 3.25f0),
        ("GVL.rLreal", "LREAL", 0.0), ("GVL.tTime", "TIME", Millisecond(1500)),
        ("GVL.tTod", "TOD", Time(12, 30)), ("GVL.dDate", "DATE", Date(2026, 11, 13)),
        ("GVL.dtStamp", "DT", DateTime(2026, 11, 13, 8, 15, 0)),
        ("GVL.tLtime", "LTIME", Nanosecond(123456789)), ("GVL.sName", "STRING", "Start"),
        ("GVL.sLong", "STRING(255)", repeat("x", 200)), ("GVL.wText", "WSTRING(10)", "Ωmega"),
        ("GVL.aInt", "ARRAY [0..9] OF INT", zeros(Int16, 10)),
        ("GVL.aReal", "ARRAY [1..2,0..3] OF REAL", Float32[1 2 3 4; 5 6 7 8]),
        ("GVL.aStr", "ARRAY [0..4] OF STRING(20)", ["a", "b", "c", "d", "e"]),
        ("GVL.aLreal", "ARRAY [0..2] OF LREAL", [0.5, 1.5, 2.5]),
        ("GVL.aCube", "ARRAY [0..1,0..1,0..1] OF BYTE", reshape(UInt8.(1:8), 2, 2, 2)),
        ("GVL.nInt", "INT", Int16(-1234)), ("GVL.sShort", "STRING(20)", "Crème: 5 €"),
        ("GVL.aDint", "ARRAY [0..3] OF DINT", Int32[1, 2, 3, 4]),
    ]

    "Values that the tests set in cycle `k`: `name => value`."
    cycle_values(k) = ("GVL.nDint" => Int32(k), "GVL.sName" => "cycle $k",
                       "GVL.rLreal" => k / 8, "GVL.aInt" => Int16.((1:10) .+ k % 1000))

    "Adds the 30 variables; returns `(names, expected values)`."
    function add_mixed_symbols!(server)
        for (n, t, v) in MIXED_DEFS
            MockServer.add_typed_symbol!(server, n, t, v)
        end
        return first.(MIXED_DEFS), Any[last.(MIXED_DEFS)...]
    end

    # One round of requests over plain ADS and Secure ADS before any test: it compiles
    # the server and client code, so that the first test of a run does not spend its
    # timeout of 2 s on compilation.
    let server = MockServer.start(), tls = MockServer.start(; psk = TEST_PSK)
        MockServer.add_typed_symbol!(server, "MAIN.n", "INT", Int16(1))
        MockServer.add_typed_symbol!(tls, "MAIN.n", "INT", Int16(1))
        try
            for plc in (connect(server; timeout = 60), connect_tls(tls; timeout = 60))
                write(plc, 0x4020, 0, UInt8[1, 2])
                read(plc, "MAIN.n")
                read(plc, ["MAIN.n", "MAIN.n"])
                close(plc)
            end
        finally
            close(server)
            close(tls)
        end
    end

end
