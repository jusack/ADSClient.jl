# Step 1: TLS probe of the Secure ADS port with `openssl s_client`.
#
#   julia +lts --project=test/hardware test/hardware/probe_tls.jl              # against the PLC
#   julia +lts --project=test/hardware test/hardware/probe_tls.jl --loopback   # local test
#
# Against the PLC: one TLS 1.2 handshake per PSK cipher TwinCAT is known to use, then
# handshakes without PSK (DHE-RSA-AES256-SHA256; the same with OpenSSL security level 0,
# so that small DH groups or SHA-1 signatures are shown instead of refused; OpenSSL's
# default TLS 1.2 list) to see what the server presents. No application data is sent.
#
# Result: a compact summary on stdout, saved together with the (redacted) raw s_client
# output to probe_report.txt in the current directory.
#
# The key is passed to s_client with `-psk <hex>`; s_client has no other way to receive a
# TLS 1.2 PSK. It is therefore visible in the process list of this machine while each
# handshake runs (about a second), but never printed or written to a file.
#
# Settings (environment): see README.md. Optional: BECKHOFF_ADS_RECONNECT_PAUSE (seconds
# between handshakes, default 5; TwinCAT may refuse PSK connections that follow each other
# quickly), BECKHOFF_ADS_PROBE_TIMEOUT (seconds per handshake, default 15).

include(joinpath(@__DIR__, "common.jl"))
include(joinpath(@__DIR__, "loopback_server.jl"))
using .LoopbackServer: LoopbackServer

const NONPSK_ATTEMPTS = [
    ("DHE-RSA-AES256-SHA256", ["-cipher", "DHE-RSA-AES256-SHA256"]),
    ("DHE-RSA-AES256-SHA256, security level 0", ["-cipher", "DHE-RSA-AES256-SHA256:@SECLEVEL=0"]),
    ("OpenSSL default TLS 1.2 ciphers", String[]),
]

function first_match(re::Regex, s::AbstractString)
    m = match(re, s)
    return m === nothing ? nothing : String(strip(m.captures[1]))
end

"""
    parse_sclient(out) -> NamedTuple

Extract the facts of interest from s_client output. Fields are `nothing` when the output
does not contain them.
"""
function parse_sclient(out::AbstractString)
    cipher = first_match(r"Cipher is (\S+)", out)
    alerts = unique(String[strip(l) for l in split(out, '\n')
                           if occursin(r"alert|errno=|error:|handshake failure|no shared cipher"i, l)])
    # s_client prints the session summary before it has verified the server's Finished
    # message, so a wrong key shows a cipher followed by a "bad record mac" alert. A
    # handshake counts as successful only without any alert or error line.
    return (; handshake = cipher !== nothing && cipher != "(NONE)" && isempty(alerts),
            cipher,
            protocol = first_match(r"Protocol\s*:\s*(\S+)", out),
            renegotiation = first_match(r"Secure Renegotiation (IS(?: NOT)? supported)", out),
            extended_master_secret = first_match(r"Extended master secret:\s*(\S+)", out),
            temp_key = first_match(r"Server Temp Key:\s*([^\r\n]+)", out),
            signature_type = first_match(r"Peer signature type:\s*([^\r\n]+)", out),
            signing_digest = first_match(r"Peer signing digest:\s*([^\r\n]+)", out),
            subject = first_match(r"(?m)^subject=\s*([^\r\n]+)", out),
            issuer = first_match(r"(?m)^issuer=\s*([^\r\n]+)", out),
            public_key = first_match(r"Server public key is ([^\r\n]+)", out),
            client_ca = first_match(r"((?:Acceptable client certificate CA names|No client certificate CA names sent))", out),
            client_cert_types = first_match(r"Client Certificate Types:\s*([^\r\n]+)", out),
            verify = first_match(r"Verify return code:\s*([^\r\n]+)", out),
            psk_hint = first_match(r"PSK identity hint:\s*([^\r\n]+)", out),
            alerts)
end

# Session secrets that s_client prints (master key, session id, ticket) and the PSK
# identity are dropped from the saved raw output; the secrets are of no diagnostic use and
# would allow decrypting the session.
function strip_session_secrets(out::AbstractString)
    keep = String[]
    for l in split(out, '\n')
        occursin(r"Master-Key:|Session-ID:|PSK identity:|^\s+[0-9a-f]{4} - "i, l) && continue
        push!(keep, rstrip(l, '\r'))
    end
    return join(keep, '\n')
end

function attempt(label, args; timeout)
    status, code, out = run_openssl_capture(args; timeout)
    res = parse_sclient(out)
    return (; label, status, code, res, raw = strip_session_secrets(out))
end

psk_args(host, port, identity, key, cipher) =
    ["s_client", "-connect", "$host:$port", "-tls1_2", "-cipher", cipher,
     "-psk_identity", identity, "-psk", bytes2hex(key)]

nonpsk_args(host, port, extra) = ["s_client", "-connect", "$host:$port", "-tls1_2", extra...]

function summarize(r::Report, a)
    x = a.res
    say(r, "\n", a.label)
    say(r, "  handshake          : ", x.handshake ? "SUCCESS" : "FAILED",
        a.status === :timeout ? " (killed after timeout)" : "")
    show_field(name, v) = v === nothing || say(r, "  ", rpad(name, 19), ": ", v)
    show_field("negotiated cipher", x.cipher)
    show_field("protocol", x.protocol)
    show_field("secure renegotiation", x.renegotiation)
    show_field("extended master sec.", x.extended_master_secret)
    show_field("PSK identity hint", x.psk_hint)
    show_field("server temp key", x.temp_key)
    show_field("peer signature type", x.signature_type)
    show_field("peer signing digest", x.signing_digest)
    show_field("certificate subject", x.subject)
    show_field("certificate issuer", x.issuer)
    show_field("server public key", x.public_key)
    show_field("client CA names", x.client_ca)
    show_field("client cert types", x.client_cert_types)
    show_field("verify result", x.verify)
    for al in x.alerts
        say(r, "  message            : ", al)
    end
    return nothing
end

function run_probe(host, port, identity, key; pause, timeout)
    r = Report()
    say(r, "Secure ADS TLS probe")
    say(r, "  openssl     : ", openssl_version())
    say(r, "  server      : $host:$port")
    say(r, "  PSK identity: set ($(length(identity)) characters, not shown)")
    attempts = Any[]
    for (i, c) in enumerate(PSK_CIPHERS)
        i > 1 && sleep(pause)
        push!(attempts, attempt("PSK, cipher $c", psk_args(host, port, identity, key, c); timeout))
        if i == 1 && occursin(r"BIO_connect|connect:errno", attempts[1].raw)
            say(r, "\n", attempts[1].raw)
            fail("cannot open a TCP connection to $host:$port (see the openssl messages above); " *
                 "check host, port and firewall before running the probe again")
        end
    end
    for (label, extra) in NONPSK_ATTEMPTS
        sleep(pause)
        push!(attempts, attempt("No PSK, $label", nonpsk_args(host, port, extra); timeout))
    end
    say(r, "\n=== Summary ===")
    foreach(a -> summarize(r, a), attempts)
    nok = count(a -> a.res.handshake, attempts[1:length(PSK_CIPHERS)])
    say(r, "\nPSK handshakes succeeded: $nok of $(length(PSK_CIPHERS))")
    say(r, "\n=== Raw s_client output (redacted; session secrets removed) ===")
    for a in attempts
        say(r, "\n--- ", a.label, " (exit code ", something(a.code, "killed"), ") ---")
        say(r, a.raw)
    end
    path = save(r, joinpath(pwd(), "probe_report.txt"))
    println("\nReport saved to $path")
    return nok > 0
end

# ---------------------------------------------------------------------------
# --loopback: parse s_client output from real handshakes against a local PSK server
# ---------------------------------------------------------------------------

function loopback()
    identity = "loopback"
    key = derive_psk(identity, "test-password")
    register_secret!(bytes2hex(key))
    port = 48017
    wait_close(c) = while LoopbackServer.tls_read(c, 1) !== nothing end
    function run_against_server(args)
        task = LoopbackServer.serve(wait_close, port; key, identity)
        a = attempt("loopback", args; timeout = 15)
        fetch(task)
        return a
    end
    nfail = 0
    t(ok, what) = (println(ok ? "  [ok]   " : "  [FAIL] ", what); ok || (nfail += 1))

    a = run_against_server(psk_args("127.0.0.1", port, identity, key, "PSK-AES256-CBC-SHA384"))
    t(a.res.handshake && a.res.cipher == "PSK-AES256-CBC-SHA384" && a.res.protocol == "TLSv1.2" &&
      a.res.renegotiation == "IS supported", "matching PSK cipher: success, cipher/protocol/renegotiation parsed")
    t(!occursin(bytes2hex(key), a.raw) && !occursin("Master-Key", a.raw) && !occursin(identity, a.raw),
      "key, master key and identity absent from raw output")

    a = run_against_server(psk_args("127.0.0.1", port, identity, key, "PSK-AES128-CBC-SHA"))
    t(!a.res.handshake && !isempty(a.res.alerts), "cipher not offered by the server: failure with alert")

    a = run_against_server(psk_args("127.0.0.1", port, identity, fill(0x11, 32), "PSK-AES256-CBC-SHA384"))
    t(!a.res.handshake && !isempty(a.res.alerts), "wrong key: failure with alert")

    a = run_against_server(nonpsk_args("127.0.0.1", port, ["-cipher", "DHE-RSA-AES256-SHA256"]))
    t(!a.res.handshake, "non-PSK cipher against a PSK-only server: failure")

    sample = """
    subject=CN = CX-123456
    issuer=CN = CX-123456
    Server public key is 2048 bit
    Peer signing digest: SHA256
    Peer signature type: RSA
    Server Temp Key: DH, 2048 bits
    New, TLSv1.2, Cipher is DHE-RSA-AES256-SHA256
    Secure Renegotiation IS NOT supported
    """
    x = parse_sclient(sample)
    t(x.subject == "CN = CX-123456" && x.temp_key == "DH, 2048 bits" && x.signature_type == "RSA" &&
      x.signing_digest == "SHA256" && x.public_key == "2048 bit" && x.renegotiation == "IS NOT supported",
      "certificate fields parsed from sample output")

    println(nfail == 0 ? "Loopback test PASSED" : "Loopback test FAILED ($nfail)")
    return nfail == 0
end

function main(args)
    unknown = setdiff(args, ["--loopback"])
    isempty(unknown) || fail("unknown arguments: $(join(unknown, " "))")
    if "--loopback" in args
        loopback() || exit(1)
        return
    end
    identity, key = psk_from_env()
    host = env_required("BECKHOFF_ADS_HOST")
    port = env_int("BECKHOFF_ADS_TCP_PORT", 8016)
    run_probe(host, port, identity, key;
              pause = env_float("BECKHOFF_ADS_RECONNECT_PAUSE", 5),
              timeout = env_float("BECKHOFF_ADS_PROBE_TIMEOUT", 15)) || exit(1)
    return
end

if abspath(PROGRAM_FILE) == @__FILE__
    run_main(() -> main(ARGS))
end
