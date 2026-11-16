# Step 3 helper: decode the decrypted Secure ADS payload of a Wireshark capture.
#
#   julia +lts --project=test/hardware test/hardware/parse_capture.jl stream.yaml
#   julia +lts --project=test/hardware test/hardware/parse_capture.jl follow.txt
#   julia +lts --project=test/hardware test/hardware/parse_capture.jl --client c.bin --server s.bin
#   julia +lts --project=test/hardware test/hardware/parse_capture.jl --selftest
#
# Accepted input (see WIRESHARK.md for how to produce each):
#
#   1. YAML from Wireshark: Follow > TLS Stream, "Show data as: YAML", Save as.
#   2. Text output of `tshark -q -z follow,tls,raw,<stream>`: lines of hex, data from the
#      second node indented with a tab.
#   3. One file per direction (--client / --server): hex text (whitespace ignored) or raw
#      binary, e.g. Follow > TLS Stream, select one direction, "Show data as: Raw", Save as.
#
# The server side is the peer on TCP port 8016 (override with --server-port N).
# Expected content per direction: one TlsConnectInfo block (64 bytes, more only with
# credentials), then AMS frames. Frames with a 6-byte AMS/TCP header are recognized and
# flagged. User name and password (only present in self-signed first-time logins) are
# never displayed.

include(joinpath(@__DIR__, "common.jl"))
using Base64: base64decode, base64encode

struct Chunk
    server::Bool          # true: sent by the server (PLC)
    data::Vector{UInt8}
end

ishex(s::AbstractString) = all(c -> isxdigit(c) || isspace(c), s) && iseven(count(isxdigit, s))

# Text files may be UTF-16LE with byte order mark (Windows PowerShell 5.1 writes `>`
# redirections that way) or UTF-8 with or without byte order mark.
function read_text(bytes::Vector{UInt8})
    if length(bytes) >= 2 && bytes[1] == 0xff && bytes[2] == 0xfe
        isodd(length(bytes)) && fail("UTF-16 text file with an odd number of bytes")
        return transcode(String, reinterpret(UInt16, bytes[3:end]))
    end
    length(bytes) >= 3 && bytes[1:3] == [0xef, 0xbb, 0xbf] && return String(bytes[4:end])
    return String(copy(bytes))
end

# --- YAML (Wireshark Follow Stream) ----------------------------------------------------

function parse_yaml(text::AbstractString, server_port::Integer)
    peers = Dict{Int,Int}()            # peer -> port
    packets = Tuple{Int,Vector{UInt8}}[]
    section = :none
    cur_peer = -1
    pkt_peer = -1
    b64 = IOBuffer()
    in_data = false
    data_indent = 0
    function finish_packet!()
        if in_data
            push!(packets, (pkt_peer, base64decode(String(take!(b64)))))
            in_data = false
        end
    end
    for raw in split(text, '\n')
        line = rstrip(raw, '\r')
        indent = length(line) - length(lstrip(line))
        s = strip(line)
        if in_data
            if !isempty(s) && indent >= data_indent && !startswith(s, "- ")
                print(b64, s)
                continue
            end
            finish_packet!()
        end
        (isempty(s) || startswith(s, "#")) && continue
        if s == "peers:"
            section = :peers
        elseif s == "packets:"
            section = :packets
        elseif section === :peers && (m = match(r"^-?\s*peer:\s*(\d+)", s)) !== nothing
            cur_peer = parse(Int, m[1])
        elseif section === :peers && (m = match(r"^port:\s*(\d+)", s)) !== nothing
            peers[cur_peer] = parse(Int, m[1])
        elseif section === :packets && startswith(s, "- packet:")
            pkt_peer = -1
        elseif section === :packets && (m = match(r"^peer:\s*(\d+)", s)) !== nothing
            pkt_peer = parse(Int, m[1])
        elseif section === :packets && startswith(s, "data:")
            occursin("!!binary", s) || fail("unsupported YAML data line: $s")
            in_data = true
            data_indent = indent + 1
        end
    end
    finish_packet!()
    length(peers) == 2 || fail("YAML: expected 2 peers, found $(length(peers))")
    srv = server_peer(peers, server_port)
    return [Chunk(p == srv, d) for (p, d) in packets], peers
end

function server_peer(peers::Dict{Int,Int}, server_port::Integer)
    s = [p for (p, port) in peers if port == server_port]
    length(s) == 1 || fail("cannot tell which peer is the server: ports $(sort(collect(values(peers)))), " *
                           "none or both equal $server_port (use --server-port)")
    return s[1]
end

# --- tshark -z follow,tls,raw ----------------------------------------------------------

function parse_tshark_follow(text::AbstractString, server_port::Integer)
    peers = Dict{Int,Int}()
    chunks = Tuple{Int,Vector{UInt8}}[]
    started = false
    for raw in split(text, '\n')
        line = rstrip(raw, '\r')
        if (m = match(r"^Node (\d+):\s*(.*):(\d+)\s*$", line)) !== nothing
            peers[parse(Int, m[1])] = parse(Int, m[3])
            started = length(peers) == 2
            continue
        end
        (!started || isempty(strip(line)) || startswith(line, "====")) && continue
        node = startswith(line, '\t') ? 1 : 0
        h = strip(line)
        ishex(h) || fail("tshark follow output: unexpected line \"$(first(h, 60))\"")
        push!(chunks, (node, hex2bytes(h)))
    end
    length(peers) == 2 || fail("tshark follow output: \"Node 0:\" / \"Node 1:\" lines not found")
    srv = server_peer(peers, server_port)
    return [Chunk(n == srv, d) for (n, d) in chunks], peers
end

# --- one file per direction ------------------------------------------------------------

function read_direction(path::AbstractString)
    bytes = read(path)
    text = read_text(bytes)
    if isvalid(text) && ishex(text) && !isempty(strip(text))
        return hex2bytes(filter(isxdigit, text)), "hex text"
    end
    return bytes, "binary"
end

# --- decoding --------------------------------------------------------------------------

"""
    decode_direction(r, bytes, who) -> (tci, frames)

Decode one direction: TlsConnectInfo if present, then AMS frames.
"""
function decode_direction(r::Report, bytes::Vector{UInt8}, who::AbstractString)
    say(r, "\n=== $who: $(length(bytes)) bytes ===")
    pos = 1
    tci = nothing
    if looks_like_tls_connect_info(bytes) && length(bytes) >= 64
        tci = decode_tls_connect_info(bytes)
        say(r, "TlsConnectInfo:")
        say(r, describe_tls_connect_info(tci))
        say(r, hexdump(bytes[1:64]))
        if tci.total_length > 64
            ncred = tci.user_length + tci.password_length
            say(r, "  ($(tci.total_length - 64) further bytes: credentials of length $ncred, not shown)")
        end
        pos = tci.total_length + 1
    else
        say(r, "No TlsConnectInfo at the start of the stream (first bytes: ",
            bytes2hex(bytes[1:min(8, end)]), ")")
    end
    frames, rest, notes = split_frames(bytes[pos:end])
    for (i, (off, hastcp, h, data)) in enumerate(frames)
        say(r, "\nAMS frame $i at stream offset $(pos - 1 + off)",
            hastcp ? " (WITH 6-byte AMS/TCP header)" : " (no AMS/TCP header)")
        say(r, describe_ams(h, data))
    end
    foreach(n -> say(r, "note: ", n), notes)
    isempty(rest) || say(r, "\nUndecoded tail ($(length(rest)) bytes):\n", hexdump(rest))
    return tci, frames
end

function analyze(r::Report, client::Vector{UInt8}, server::Vector{UInt8})
    ctci, cframes = decode_direction(r, client, "Client (TwinCAT XAE) -> server (PLC)")
    stci, sframes = decode_direction(r, server, "Server (PLC) -> client")

    say(r, "\n=== Request/answer pairs (by invoke id) ===")
    answers = Dict(h.invoke_id => (h, d) for (_, _, h, d) in sframes if h.state_flags & 0x0001 != 0)
    for (_, _, h, d) in cframes
        h.state_flags & 0x0001 != 0 && continue
        cmd = get(ADS_COMMANDS, h.command, "cmd $(h.command)")
        a = get(answers, h.invoke_id, nothing)
        res = a === nothing ? "no answer in capture" :
              "AMS error $(ads_error_text(a[1].error))" *
              (length(a[2]) >= 4 ? ", result $(ads_error_text(rd32(a[2], 1)))" : "")
        say(r, "  invoke $(lpad(h.invoke_id, 10)): $(rpad(cmd, 22)) ",
            "$(format_netid(h.source)):$(h.source_port) -> $(format_netid(h.target)):$(h.target_port)  ", res)
    end

    say(r, "\n=== Answers to the key questions ===")
    q(text, v) = say(r, "  ", rpad(text, 44), ": ", v)
    q("TlsConnectInfo sent by TwinCAT", ctci === nothing ? "NOT FOUND" :
      "flags 0x$(string(ctci.flags; base = 16, pad = 4)) ($(flag_names(ctci.flags))), NetId $(format_netid(ctci.netid)), host \"$(ctci.hostname)\", length $(ctci.total_length)")
    q("TlsConnectInfo answer of the PLC", stci === nothing ? "NOT FOUND" :
      "flags 0x$(string(stci.flags; base = 16, pad = 4)) ($(flag_names(stci.flags))), error $(stci.error), NetId $(format_netid(stci.netid)), host \"$(stci.hostname)\", length $(stci.total_length)")
    q("client frames with AMS/TCP header", "$(count(f -> f[2], cframes)) of $(length(cframes))")
    q("server frames with AMS/TCP header", "$(count(f -> f[2], sframes)) of $(length(sframes))")
    srcs = unique("$(format_netid(h.source)):$(h.source_port)" for (_, _, h, _) in cframes)
    q("source NetId:port used by TwinCAT", isempty(srcs) ? "none" : join(srcs, ", "))
    tgts = unique("$(format_netid(h.target)):$(h.target_port)" for (_, _, h, _) in cframes)
    q("targets addressed by TwinCAT", isempty(tgts) ? "none" : join(tgts, ", "))
    cmds = unique(get(ADS_COMMANDS, h.command, string(h.command)) for (_, _, h, _) in cframes)
    q("commands sent by TwinCAT", isempty(cmds) ? "none" : join(cmds, ", "))
    q("negotiated cipher", "not in the payload; read it from the Server Hello (see WIRESHARK.md)")
    return nothing
end

# --- self-test ---------------------------------------------------------------------------

function synthetic_streams()
    cnid = parse_netid("192.168.1.20.1.1")
    pnid = parse_netid("5.12.82.20.1.1")
    ctci = encode_tls_connect_info(; netid = cnid, hostname = "XAE-PC")
    stci = encode_tls_connect_info(; flags = 0x0003, netid = pnid, hostname = "CX-PLC")
    req = encode_ams(; target = pnid, target_port = 851, source = cnid, source_port = 32905,
                     command = CMD_READ_STATE, invoke_id = 17)
    resp = encode_ams(; target = cnid, target_port = 32905, source = pnid, source_port = 851,
                      command = CMD_READ_STATE, state_flags = STATE_RESPONSE,
                      data = vcat(le32(0), le16(5), le16(0)), invoke_id = 17)
    return [Chunk(false, ctci), Chunk(true, stci), Chunk(false, req), Chunk(true, resp)]
end

function selftest()
    nfail = 0
    t(ok, what) = (println(ok ? "  [ok]   " : "  [FAIL] ", what); ok || (nfail += 1))
    println("Self-test of the capture parser")
    chunks = synthetic_streams()

    yaml = IOBuffer()
    println(yaml, "peers:\n  - peer: 0\n    host: 192.168.1.20\n    port: 50123\n  - peer: 1\n    host: 192.168.1.50\n    port: 8016\npackets:")
    for (i, c) in enumerate(chunks)
        println(yaml, "  - packet: $(10 + i)\n    peer: $(c.server ? 1 : 0)\n    index: 0\n    timestamp: 1.0\n    data: !!binary |")
        b = base64encode(c.data)
        for k in 1:40:length(b)
            println(yaml, "      ", b[k:min(k + 39, end)])
        end
    end
    got, peers = parse_yaml(String(take!(yaml)), 8016)
    t([c.server for c in got] == [c.server for c in chunks] &&
      all(got[i].data == chunks[i].data for i in eachindex(chunks)), "YAML parse")

    ts = IOBuffer()
    println(ts, "\n===================================================================\nFollow: tls,raw\nFilter: tcp.stream eq 0\nNode 0: 192.168.1.20:50123\nNode 1: 192.168.1.50:8016")
    for c in chunks
        println(ts, c.server ? "\t" : "", bytes2hex(c.data))
    end
    println(ts, "===================================================================")
    tstext = String(take!(ts))
    got, _ = parse_tshark_follow(tstext, 8016)
    t([c.server for c in got] == [c.server for c in chunks] &&
      all(got[i].data == chunks[i].data for i in eachindex(chunks)), "tshark follow parse")
    utf16 = vcat(UInt8[0xff, 0xfe], reinterpret(UInt8, transcode(UInt16, tstext)))
    t(read_text(utf16) == tstext, "UTF-16LE text input (PowerShell redirection)")

    r = Report()
    client = reduce(vcat, (c.data for c in chunks if !c.server))
    server = reduce(vcat, (c.data for c in chunks if c.server))
    redirect_stdout(devnull) do
        analyze(r, client, server)
    end
    out = String(take!(copy(r.buf)))
    t(occursin("NetId 192.168.1.20.1.1, host \"XAE-PC\"", out) &&
      occursin("flags 0x0003 (Response | AmsAllowed)", out) &&
      occursin(r"client frames with AMS/TCP header\s+: 0 of 1", out) &&
      occursin("192.168.1.20.1.1:32905", out) && occursin("ADS state 5 (Run)", out),
      "analysis of a synthetic exchange")

    withhdr = vcat(chunks[1].data, amstcp_header(length(chunks[3].data)), chunks[3].data)
    r2 = Report()
    redirect_stdout(devnull) do
        analyze(r2, withhdr, server)
    end
    t(occursin(r"client frames with AMS/TCP header\s+: 1 of 1", String(take!(copy(r2.buf)))),
      "AMS/TCP header detected")

    t(try parse_yaml("peers:\n  - peer: 0\n    port: 1\n  - peer: 1\n    port: 2\npackets:\n", 8016); false
      catch e; e isa KitError end, "missing server port is an error")

    println(nfail == 0 ? "Self-test PASSED" : "Self-test FAILED ($nfail)")
    return nfail == 0
end

# --- main --------------------------------------------------------------------------------

function main(args)
    if args == ["--selftest"]
        selftest() || exit(1)
        return
    end
    server_port = 8016
    files = String[]
    client = server = nothing
    i = 1
    while i <= length(args)
        a = args[i]
        if a in ("--server-port", "--client", "--server")
            i < length(args) || fail("$a needs a value")
            v = args[i+1]
            if a == "--server-port"
                server_port = something(tryparse(Int, v), -1)
                server_port > 0 || fail("--server-port needs a number")
            elseif a == "--client"
                client = v
            else
                server = v
            end
            i += 2
        elseif startswith(a, "--")
            fail("unknown option $a")
        else
            push!(files, a)
            i += 1
        end
    end
    r = Report()
    if client !== nothing || server !== nothing
        (client !== nothing && server !== nothing && isempty(files)) ||
            fail("use --client FILE and --server FILE together, without other files")
        cb, cf = read_direction(client)
        sb, sf = read_direction(server)
        say(r, "Input: client direction $client ($cf), server direction $server ($sf)")
    else
        length(files) == 1 || fail("give exactly one input file (or --client/--server); see the header of this script")
        text = read_text(read(files[1]))
        if occursin(r"(?m)^packets:", text)
            chunks, peers = parse_yaml(text, server_port)
            fmt = "Wireshark YAML"
        elseif occursin(r"(?m)^Node 0:", text)
            chunks, peers = parse_tshark_follow(text, server_port)
            fmt = "tshark follow (raw)"
        else
            fail("unrecognized input format in $(files[1]); see the header of this script")
        end
        say(r, "Input: $(files[1]) ($fmt), peers by port: $(peers)")
        say(r, "\n=== Timeline ===")
        for (k, c) in enumerate(chunks)
            say(r, "  $(lpad(k, 4)) ", c.server ? "server -> client" : "client -> server",
                "  $(length(c.data)) bytes")
        end
        cb = reduce(vcat, (c.data for c in chunks if !c.server); init = UInt8[])
        sb = reduce(vcat, (c.data for c in chunks if c.server); init = UInt8[])
    end
    analyze(r, cb, sb)
    return
end

if abspath(PROGRAM_FILE) == @__FILE__
    run_main(() -> main(ARGS))
end
