# Step 2: raw Secure ADS exchange, independent of the BeckhoffADS package.
#
#   julia +lts --project=test/hardware test/hardware/probe_raw.jl              # against the PLC
#   julia +lts --project=test/hardware test/hardware/probe_raw.jl --selftest   # offline checks
#   julia +lts --project=test/hardware test/hardware/probe_raw.jl --loopback   # local TLS test
#
# Against the PLC, two connections are made through `openssl s_client` (TLS 1.2, PSK):
#
#   A. TlsConnectInfo, then AMS frames WITHOUT the 6-byte AMS/TCP header:
#      ReadDeviceInfo to port 10000 (system service), ReadDeviceInfo and ReadState to the
#      PLC port. This is the expected protocol; the script passes if all three answer.
#   B. TlsConnectInfo, then one ReadDeviceInfo WITH the AMS/TCP header. Expected: the PLC
#      rejects it (closes the connection or does not answer). The outcome is reported, not
#      judged. Skip with --skip-header-test.
#
# Each request is sent only after the previous answer has arrived. Everything received is
# decoded; bytes that cannot be decoded are shown as a hex dump. The report is printed and
# saved to probe_raw_report.txt in the current directory (the key is never printed).
#
# Settings (environment): see README.md. Optional: BECKHOFF_ADS_LOCAL_NETID,
# BECKHOFF_ADS_LOCAL_PORT, BECKHOFF_ADS_LOCAL_HOSTNAME, BECKHOFF_ADS_PROBE_TIMEOUT
# (seconds per answer, default 10), BECKHOFF_ADS_RECONNECT_PAUSE (seconds between the two
# connections, default 5; TwinCAT may refuse PSK connections that follow each other
# quickly).

include(joinpath(@__DIR__, "common.jl"))

Base.@kwdef struct Target
    host::String
    tcp_port::Int
    identity::String
    key::Vector{UInt8}
    plc_netid::Vector{UInt8}
    ads_port::Int
    local_netid::Vector{UInt8}
    local_port::Int
    hostname::String
    timeout::Float64
    pause::Float64
end

function target_from_env()
    identity, key = psk_from_env()
    return Target(; host = env_required("BECKHOFF_ADS_HOST"),
                  tcp_port = env_int("BECKHOFF_ADS_TCP_PORT", 8016), identity, key,
                  plc_netid = parse_netid(env_required("BECKHOFF_ADS_NETID")),
                  ads_port = env_int("BECKHOFF_ADS_PORT", 851),
                  local_netid = local_netid(),
                  local_port = env_int("BECKHOFF_ADS_LOCAL_PORT", 32905),
                  hostname = local_hostname(),
                  timeout = env_float("BECKHOFF_ADS_PROBE_TIMEOUT", 10),
                  pause = env_float("BECKHOFF_ADS_RECONNECT_PAUSE", 5))
end

# `-quiet`: stdout carries only application data (no session summary); it also keeps the
# connection open when stdin is idle.
s_client_args(t::Target) =
    ["s_client", "-connect", "$(t.host):$(t.tcp_port)", "-tls1_2",
     "-cipher", join(PSK_CIPHERS, ":"), "-psk_identity", t.identity,
     "-psk", bytes2hex(t.key), "-quiet"]

# One connection: the openssl process plus a read cursor into its stdout.
mutable struct Conn
    p::OpenSSLProc
    cursor::Int   # number of stdout bytes already consumed
end

open_conn(t::Target) = Conn(start_openssl(s_client_args(t)), 0)

"""
    receive!(c, n, timeout, r, what) -> bytes or `nothing`

Read exactly `n` more bytes. On timeout or connection end, report what happened (including
everything received but not yet consumed, as hex) and return `nothing`.
"""
function receive!(c::Conn, n::Integer, timeout::Real, r::Report, what::AbstractString)
    status, all = await_stdout(c.p, c.cursor + n, timeout)
    if status !== :ok
        pending = all[c.cursor+1:end]
        say(r, "  ", what, ": ", status === :timeout ?
            "no complete answer within $(timeout) s" : "connection ended before a complete answer")
        say(r, "  bytes received for it: ", length(pending))
        isempty(pending) || say(r, hexdump(pending))
        err = strip(stderr_text(c.p))
        isempty(err) || say(r, "  openssl stderr:\n", join("    " .* split(err, '\n'), "\n"))
        return nothing
    end
    b = all[c.cursor+1:c.cursor+n]
    c.cursor += n
    return b
end

function check!(r::Report, ok::Bool, text::AbstractString)
    say(r, ok ? "  [ok]   " : "  [FAIL] ", text)
    return ok
end

"Send TlsConnectInfo and decode the answer. Returns `true` if the PLC accepted it."
function connect_info!(c::Conn, t::Target, r::Report)
    req = encode_tls_connect_info(; flags = 0, netid = t.local_netid, hostname = t.hostname)
    say(r, "TlsConnectInfo request (64 bytes):")
    say(r, describe_tls_connect_info(decode_tls_connect_info(req)))
    say(r, hexdump(req))
    send!(c.p, req)
    hdr = receive!(c, 64, t.timeout, r, "TlsConnectInfo answer")
    hdr === nothing && return false
    resp = decode_tls_connect_info(hdr)
    say(r, "TlsConnectInfo answer:")
    say(r, describe_tls_connect_info(resp))
    say(r, hexdump(hdr))
    ok = true
    ok &= check!(r, resp.total_length == 64, "total length is 64 (got $(resp.total_length))")
    if resp.total_length > 64
        extra = receive!(c, resp.total_length - 64, t.timeout, r, "TlsConnectInfo trailing bytes")
        extra === nothing || say(r, "  trailing bytes (not decoded):\n", hexdump(extra))
    end
    ok &= check!(r, resp.version == 1, "version is 1")
    ok &= check!(r, resp.error == 0, "error code is 0")
    check!(r, resp.flags & 0x0001 != 0, "Response flag is set (informational)")
    check!(r, resp.netid == t.plc_netid,
           "answer NetId equals BECKHOFF_ADS_NETID $(format_netid(t.plc_netid)) (informational)")
    return ok
end

"""
    ams_request!(c, t, r; target_port, command, invoke_id, tcp_header = false)

Send one AMS request without payload and decode the answer. Returns `:ok`, `:error`
(answer received, but with an error or inconsistency) or `:noanswer`.
"""
function ams_request!(c::Conn, t::Target, r::Report; target_port::Integer, command::Integer,
                      invoke_id::Integer, tcp_header::Bool = false)
    frame = encode_ams(; target = t.plc_netid, target_port, source = t.local_netid,
                       source_port = t.local_port, command, invoke_id)
    wire = tcp_header ? vcat(amstcp_header(length(frame)), frame) : frame
    say(r, "\nRequest: $(ADS_COMMANDS[command]) to port $target_port, invoke id $invoke_id",
        tcp_header ? ", WITH 6-byte AMS/TCP header" : ", without AMS/TCP header")
    say(r, hexdump(wire))
    send!(c.p, wire)
    hb = receive!(c, AMS_HEADER_LEN, t.timeout, r, "AMS answer header")
    hb === nothing && return :noanswer
    if rd16(hb, 1) == 0 && rd32(hb, 3) == AMS_HEADER_LEN + rd32(hb, 27)
        say(r, "  note: the answer starts like an AMS/TCP header (00 00 + length)")
    end
    h = decode_ams_header(hb)
    if h.data_length > 65536
        say(r, "  implausible AMS data length $(h.data_length); header bytes:\n", hexdump(hb))
        return :error
    end
    data = receive!(c, h.data_length, t.timeout, r, "AMS answer data")
    data === nothing && return :noanswer
    say(r, "Answer (", AMS_HEADER_LEN + h.data_length, " bytes):")
    say(r, describe_ams(h, data))
    say(r, hexdump(vcat(hb, data)))
    ok = true
    ok &= check!(r, h.invoke_id == invoke_id, "invoke id matches")
    ok &= check!(r, h.command == command, "command matches")
    ok &= check!(r, h.state_flags & 0x0001 != 0, "Response flag is set")
    ok &= check!(r, h.error == 0, "AMS error code is 0")
    ok &= check!(r, h.target == t.local_netid && h.target_port == t.local_port,
                 "answer is addressed to $(format_netid(t.local_netid)):$(t.local_port)")
    if length(data) >= 4
        ok &= check!(r, rd32(data, 1) == 0, "ADS result is 0")
    end
    return ok ? :ok : :error
end

function report_leftover(c::Conn, r::Report)
    sleep(0.3)
    rest = stdout_bytes(c.p)[c.cursor+1:end]
    isempty(rest) || say(r, "\nUnexpected extra bytes from the server ($(length(rest))):\n", hexdump(rest))
    return nothing
end

"""
Variant A (expected protocol). Returns `:pass` if everything answered without error,
`:connect_info_failed` if the TLS connection or the TlsConnectInfo exchange failed, and
`:ams_failed` otherwise.
"""
function variant_plain(t::Target, r::Report)
    say(r, "\n=== Variant A: AMS frames without AMS/TCP header ===")
    c = open_conn(t)
    try
        connect_info!(c, t, r) || return :connect_info_failed
        results = Symbol[]
        push!(results, ams_request!(c, t, r; target_port = 10000,
                                    command = CMD_READ_DEVICE_INFO, invoke_id = 1))
        results[end] === :noanswer && return :ams_failed
        push!(results, ams_request!(c, t, r; target_port = t.ads_port,
                                    command = CMD_READ_DEVICE_INFO, invoke_id = 2))
        results[end] === :noanswer && return :ams_failed
        push!(results, ams_request!(c, t, r; target_port = t.ads_port,
                                    command = CMD_READ_STATE, invoke_id = 3))
        report_leftover(c, r)
        return all(==(:ok), results) ? :pass : :ams_failed
    finally
        stop!(c.p)
    end
end

"Variant B (frame with AMS/TCP header). Returns a short description of the outcome."
function variant_header(t::Target, r::Report)
    say(r, "\n=== Variant B: AMS frame WITH 6-byte AMS/TCP header (expected to be rejected) ===")
    c = open_conn(t)
    try
        connect_info!(c, t, r) || return "TlsConnectInfo exchange failed; header test not reached"
        res = ams_request!(c, t, r; target_port = t.ads_port, command = CMD_READ_DEVICE_INFO,
                           invoke_id = 4, tcp_header = true)
        report_leftover(c, r)
        return res === :noanswer ?
               (process_exited(c.p) ? "rejected: connection closed by the server" :
                                      "rejected: no answer within $(t.timeout) s") :
               "ANSWERED ($(res)) - the PLC accepted a frame with AMS/TCP header"
    finally
        stop!(c.p)
    end
end

function run_probe(t::Target, r::Report; header_test::Bool = true)
    say(r, "Secure ADS raw probe")
    say(r, "  openssl          : ", openssl_version())
    say(r, "  server           : $(t.host):$(t.tcp_port)")
    say(r, "  PLC NetId / port : $(format_netid(t.plc_netid)) / $(t.ads_port)")
    say(r, "  local NetId/port : $(format_netid(t.local_netid)) / $(t.local_port)")
    say(r, "  local host name  : $(t.hostname)")
    say(r, "  PSK identity     : set ($(length(t.identity)) characters, not shown)")
    say(r, "  PSK ciphers      : ", join(PSK_CIPHERS, ", "))
    a = variant_plain(t, r)
    pass = a === :pass
    outcome = "skipped"
    if !header_test
        outcome = "skipped (--skip-header-test)"
    elseif a === :connect_info_failed
        outcome = "skipped (variant A did not get past TLS / TlsConnectInfo)"
    else
        say(r, "\n(pausing $(t.pause) s before the second connection)")
        sleep(t.pause)
        outcome = variant_header(t, r)
    end
    say(r, "\n=== Summary ===")
    say(r, "Variant A (no AMS/TCP header): ", pass ? "PASS" :
           a === :connect_info_failed ? "FAIL (TLS connection or TlsConnectInfo exchange)" :
                                        "FAIL (AMS requests)")
    say(r, "Variant B (with AMS/TCP header): ", outcome)
    return pass, outcome
end

# ---------------------------------------------------------------------------
# --selftest: fixed byte vectors, no network
# ---------------------------------------------------------------------------

function selftest()
    nfail = 0
    t(ok, what) = (println(ok ? "  [ok]   " : "  [FAIL] ", what); ok || (nfail += 1))
    println("Self-test of the encoders and decoders")

    # Key derivation, cross-checked with an independent SHA-256 implementation (.NET).
    t(bytes2hex(derive_psk("client1", "secret")) ==
      "29020b9fd837eb455996772d9a7cc730096277f12ff762f6b943fbafff76ad2e",
      "PSK = SHA-256(uppercase(identity) * password)")
    t(parse_psk_hex(repeat("Ab", 32)) == fill(0xab, 32), "hex key parsing")
    t(try derive_psk("clientä", "x"); false catch e; e isa KitError end, "non-ASCII identity rejected")

    nid = parse_netid("192.168.1.20.1.1")
    t(format_netid(nid) == "192.168.1.20.1.1", "NetId round trip")
    t(try parse_netid("1.2.3.4.5"); false catch e; e isa KitError end, "malformed NetId rejected")

    tci = encode_tls_connect_info(; netid = nid, hostname = "TESTHOST")
    expected = hex2bytes("4000" * "0000" * "01" * "00" * "c0a801140101" * "0000" * "00"^18 *
                         bytes2hex(codeunits("TESTHOST")) * "00"^24)
    t(tci == expected, "TlsConnectInfo request bytes")
    d = decode_tls_connect_info(tci)
    t(d.total_length == 64 && d.flags == 0 && d.version == 1 && d.error == 0 &&
      d.netid == nid && d.hostname == "TESTHOST" && all(iszero, d.reserved),
      "TlsConnectInfo decode")
    resp = copy(tci)
    resp[3] = 0x03; resp[6] = 0x04
    d = decode_tls_connect_info(resp)
    t(flag_names(d.flags) == "Response | AmsAllowed" && d.error == 4, "TlsConnectInfo flags/error decode")
    t(flag_names(0x0101) == "Response | unknown bits 0x0100", "unknown flag bits are reported")

    plc = parse_netid("5.12.82.20.1.1")
    req = encode_ams(; target = plc, target_port = 851, source = nid, source_port = 32905,
                     command = CMD_READ_DEVICE_INFO, invoke_id = 0x01020304)
    t(req == hex2bytes("050c52140101" * "5303" * "c0a801140101" * "8980" * "0100" * "0400" *
                       "00000000" * "00000000" * "04030201"),
      "AMS ReadDeviceInfo request bytes")
    t(amstcp_header(32) == hex2bytes("000020000000"), "AMS/TCP header bytes")

    name = vcat(codeunits("Plc30 App"), zeros(UInt8, 7))
    rdata = vcat(le32(0), UInt8[3, 1], le16(4026), name)
    rframe = encode_ams(; target = nid, target_port = 32905, source = plc, source_port = 851,
                        command = CMD_READ_DEVICE_INFO, state_flags = STATE_RESPONSE,
                        data = rdata, invoke_id = 0x01020304)
    h = decode_ams_header(rframe)
    t(h.target == nid && h.source_port == 851 && h.command == 1 && h.state_flags == 0x0005 &&
      h.data_length == 24 && h.invoke_id == 0x01020304, "AMS header decode")
    txt = describe_ams(h, rframe[33:end])
    t(occursin("version 3.1.4026", txt) && occursin("\"Plc30 App\"", txt), "ReadDeviceInfo payload decode")
    sframe = encode_ams(; target = nid, target_port = 32905, source = plc, source_port = 851,
                        command = CMD_READ_STATE, state_flags = STATE_RESPONSE,
                        data = vcat(le32(0), le16(5), le16(0)), invoke_id = 7)
    t(occursin("ADS state 5 (Run)", describe_ams(decode_ams_header(sframe), sframe[33:end])),
      "ReadState payload decode")

    stream = vcat(rframe, amstcp_header(length(sframe)), sframe, rframe[1:10])
    frames, rest, notes = split_frames(stream)
    t(length(frames) == 2 && !frames[1][2] && frames[2][2] && length(rest) == 10 && isempty(notes),
      "frame splitter (plain, with AMS/TCP header, incomplete tail)")

    register_secret!("deadbeefcafe")
    t(redact("x DEADBEEFCAFE y deadbeefcafe") == "x <redacted> y <redacted>", "redaction")
    empty!(SECRETS)

    println(nfail == 0 ? "Self-test PASSED" : "Self-test FAILED ($nfail)")
    return nfail == 0
end

# ---------------------------------------------------------------------------
# --loopback: real TLS-PSK through openssl on 127.0.0.1 against a scripted fake PLC
# ---------------------------------------------------------------------------

include(joinpath(@__DIR__, "loopback_server.jl"))
using .LoopbackServer: LoopbackServer, tls_read, tls_write

"""
Fake PLC: checks the TlsConnectInfo request and answers it, then answers AMS requests
sent without AMS/TCP header. A frame that starts with an AMS/TCP header (00 00) makes it
close the connection. Records protocol violations in `problems`.
"""
function fake_plc(c, plc_netid::Vector{UInt8}, problems::Vector{String})
    req = tls_read(c, 64)
    req === nothing && return
    d = decode_tls_connect_info(req)
    (d.total_length == 64 && d.version == 1 && d.flags == 0 && d.user_length == 0) ||
        push!(problems, "unexpected TlsConnectInfo request: $(bytes2hex(req))")
    tls_write(c, encode_tls_connect_info(; flags = 0x0001, netid = plc_netid, hostname = "FAKEPLC"))
    while true
        hb = tls_read(c, AMS_HEADER_LEN)
        hb === nothing && return
        rd16(hb, 1) == 0x0000 && return   # AMS/TCP header: close like the PLC is said to
        h = decode_ams_header(hb)
        h.state_flags == STATE_REQUEST || push!(problems, "request state flags $(h.state_flags)")
        h.data_length > 0 && tls_read(c, h.data_length)
        data = h.command == CMD_READ_DEVICE_INFO ?
               vcat(le32(0), UInt8[3, 1], le16(4026), codeunits("Fake PLC"), zeros(UInt8, 8)) :
               h.command == CMD_READ_STATE ? vcat(le32(0), le16(5), le16(0)) : le32(0x701)
        tls_write(c, encode_ams(; target = h.source, target_port = h.source_port,
                                source = h.target, source_port = h.target_port,
                                command = h.command, state_flags = STATE_RESPONSE, data,
                                invoke_id = h.invoke_id))
    end
end

function loopback()
    # Test-only key and identity; not secrets.
    key = derive_psk("loopback", "test-password")
    identity = "loopback"
    port = 48016
    plc = parse_netid("10.0.0.1.1.1")
    t = Target(; host = "127.0.0.1", tcp_port = port, identity, key, plc_netid = plc,
               ads_port = 851, local_netid = parse_netid("10.0.0.2.1.1"), local_port = 32905,
               hostname = "LOOPBACK", timeout = 5, pause = 0.5)
    r = Report()
    ok = true
    problems = String[]
    serve() = LoopbackServer.serve(c -> fake_plc(c, plc, problems), port; key, identity)

    task = serve()
    res = variant_plain(t, r)
    err = fetch(task)
    ok &= check!(r, res === :pass && isempty(err), "loopback variant A passes")

    task = serve()
    outcome = variant_header(t, r)
    fetch(task)
    ok &= check!(r, startswith(outcome, "rejected: connection closed"),
                 "loopback variant B reports the closed connection ($outcome)")

    # Wrong key: the TLS handshake must fail and be reported, not hang.
    task = serve()
    fields = (; (f => getfield(t, f) for f in fieldnames(Target))...)
    bad = Target(; merge(fields, (; key = fill(0x11, 32)))...)
    res = variant_plain(bad, r)
    err = fetch(task)
    ok &= check!(r, res === :connect_info_failed && !isempty(err),
                 "loopback with wrong key fails cleanly (server: $err)")

    ok &= check!(r, isempty(problems), "fake PLC saw well-formed requests $(problems)")
    println(ok ? "Loopback test PASSED" : "Loopback test FAILED")
    return ok
end

# ---------------------------------------------------------------------------

function main(args)
    unknown = setdiff(args, ["--selftest", "--loopback", "--skip-header-test"])
    isempty(unknown) || fail("unknown arguments: $(join(unknown, " "))")
    if "--selftest" in args
        selftest() || exit(1)
        return
    end
    if "--loopback" in args
        loopback() || exit(1)
        return
    end
    t = target_from_env()
    r = Report()
    pass, _ = try
        run_probe(t, r; header_test = !("--skip-header-test" in args))
    finally
        path = save(r, joinpath(pwd(), "probe_raw_report.txt"))
        println("\nReport saved to $path")
    end
    pass || exit(1)
    return
end

if abspath(PROGRAM_FILE) == @__FILE__
    run_main(() -> main(ARGS))
end
