# Shared helpers for the Secure ADS hardware kit (probe_tls.jl, probe_raw.jl,
# parse_capture.jl, psk_clipboard.jl).
#
# Deliberately independent of the BeckhoffADS package: the encoders and decoders here are
# a second, minimal implementation of the wire format so that the probes can diagnose
# problems in the package. Layouts follow the AMS specification and, for TlsConnectInfo,
# the MIT-licensed reverse-engineered description in kevinherron/beckhoff-secure-ads
# (not confirmed by Beckhoff).

using OpenSSL_jll: OpenSSL_jll
using SHA: sha256
using Sockets: Sockets, IPv4

# ---------------------------------------------------------------------------
# Errors, secrets, redaction
# ---------------------------------------------------------------------------

"Error raised by the kit for expected failure conditions (shown without a stack trace)."
struct KitError <: Exception
    msg::String
end
Base.showerror(io::IO, e::KitError) = print(io, e.msg)
fail(msg::AbstractString) = throw(KitError(String(msg)))

# Every string registered here is replaced by `<redacted>` in all output of the kit.
const SECRETS = String[]

function register_secret!(s::AbstractString; minlength::Integer = 1)
    length(s) >= minlength || return nothing
    for v in unique((String(s), lowercase(s), uppercase(s)))
        v in SECRETS || push!(SECRETS, v)
    end
    sort!(SECRETS; by = length, rev = true)   # longest first, so substrings cannot leak
    return nothing
end

function redact(s::AbstractString)
    out = String(s)
    for sec in SECRETS
        out = replace(out, sec => "<redacted>")
    end
    return out
end

"""
    run_main(f)

Run `f()`. Any exception is printed in redacted form and the process exits with status 1.
Exceptions are never shown unredacted because some (for example a failed process spawn)
contain the OpenSSL command line, which carries the key.
"""
function run_main(f)
    try
        f()
    catch e
        msg = e isa KitError ? sprint(showerror, e) :
              sprint(showerror, e, catch_backtrace())
        println(stderr, "\nERROR: ", redact(msg))
        exit(1)
    end
    return nothing
end

# Output that goes to stdout and, in parallel, into a report buffer. Always redacted.
struct Report
    buf::IOBuffer
end
Report() = Report(IOBuffer())
function say(r::Report, args...)
    line = redact(string(args...))
    println(stdout, line)
    println(r.buf, line)
    return nothing
end
function save(r::Report, path::AbstractString)
    write(path, String(take!(copy(r.buf))))
    return path
end

# ---------------------------------------------------------------------------
# Environment
# ---------------------------------------------------------------------------

function env_required(name::AbstractString)
    v = get(ENV, name, "")
    isempty(strip(v)) && fail("environment variable $name is not set (see test/hardware/README.md)")
    return String(strip(v))
end

env_optional(name::AbstractString, default) =
    (v = String(strip(get(ENV, name, ""))); isempty(v) ? default : v)

function env_int(name::AbstractString, default::Integer)
    v = env_optional(name, nothing)
    v === nothing && return Int(default)
    n = tryparse(Int, v)
    n === nothing && fail("environment variable $name must be an integer, got \"$v\"")
    return n
end

function env_float(name::AbstractString, default::Real)
    v = env_optional(name, nothing)
    v === nothing && return Float64(default)
    x = tryparse(Float64, v)
    (x === nothing || !(x >= 0)) && fail("environment variable $name must be a number >= 0, got \"$v\"")
    return x
end

"""
    derive_psk(identity, password) -> Vector{UInt8}

TwinCAT PSK derivation (default `IdentityCaseSensitive="false"`):
`SHA-256(uppercase(identity) * password)`, 32 bytes. Only ASCII input is accepted: for
non-ASCII text the byte encoding TwinCAT uses is unknown, and a wrong guess would yield a
different key without any visible error.
"""
function derive_psk(identity::AbstractString, password::AbstractString)
    (isascii(identity) && isascii(password)) || fail(
        "PSK identity and password must be ASCII for key derivation; for other characters " *
        "set BECKHOFF_ADS_PSK_HEX to the key shown by TwinCAT instead")
    return sha256(codeunits(uppercase(identity) * password))
end

function parse_psk_hex(hex::AbstractString)
    h = replace(hex, r"[\s:]" => "")
    (length(h) == 64 && all(c -> c in "0123456789abcdefABCDEF", h)) ||
        fail("BECKHOFF_ADS_PSK_HEX must be exactly 64 hexadecimal characters (32 bytes)")
    return hex2bytes(h)
end

"""
    psk_from_env() -> (identity, key)

Read the PSK identity and key from the environment and register them for redaction.
Exactly one of `BECKHOFF_ADS_PSK_PASSWORD` and `BECKHOFF_ADS_PSK_HEX` must be set.
"""
function psk_from_env()
    identity = env_required("BECKHOFF_ADS_PSK_IDENTITY")
    register_secret!(identity; minlength = 4)
    pw = get(ENV, "BECKHOFF_ADS_PSK_PASSWORD", "")
    hx = String(strip(get(ENV, "BECKHOFF_ADS_PSK_HEX", "")))
    isempty(pw) == isempty(hx) && fail(
        "set exactly one of BECKHOFF_ADS_PSK_PASSWORD and BECKHOFF_ADS_PSK_HEX")
    if !isempty(pw)
        register_secret!(pw; minlength = 4)
        key = derive_psk(identity, pw)
    else
        register_secret!(hx)
        key = parse_psk_hex(hx)
    end
    register_secret!(bytes2hex(key))
    return identity, key
end

# ---------------------------------------------------------------------------
# OpenSSL command-line tool
# ---------------------------------------------------------------------------

"""
    openssl_exe() -> String

Path of the `openssl` executable: `BECKHOFF_ADS_OPENSSL` if set, otherwise the executable
shipped by OpenSSL_jll. On Julia 1.12 and later OpenSSL_jll is a standard library without
the executable; run the kit with Julia 1.10 or 1.11 (`julia +lts`) or set
`BECKHOFF_ADS_OPENSSL`.
"""
function openssl_exe()
    p = env_optional("BECKHOFF_ADS_OPENSSL", nothing)
    if p !== nothing
        isfile(p) || fail("BECKHOFF_ADS_OPENSSL points to a file that does not exist: $p")
        return p
    end
    isdefined(OpenSSL_jll, :openssl_path) || fail(
        "OpenSSL_jll on this Julia version ($(VERSION)) has no openssl executable. " *
        "Run the kit with `julia +lts` (Julia 1.10) or set BECKHOFF_ADS_OPENSSL to an " *
        "openssl.exe (for example the one shipped with Git for Windows).")
    return OpenSSL_jll.openssl_path
end

openssl_version() = strip(read(Cmd([openssl_exe(), "version"]), String))

# Ciphers TwinCAT offers for PSK (reverse-engineered, see the header of this file).
const PSK_CIPHERS = ["PSK-AES256-CBC-SHA384", "PSK-AES128-CBC-SHA256",
                     "PSK-AES256-CBC-SHA", "PSK-AES128-CBC-SHA"]

# A running openssl process (s_client) with stdin open for writing and stdout
# and stderr collected in the background.
mutable struct OpenSSLProc
    proc::Base.Process
    out::Vector{UInt8}
    err::Vector{UInt8}
    lock::ReentrantLock
    tasks::Vector{Task}
end

"""
    start_openssl(args) -> OpenSSLProc

Start `openssl args...`. The command line is never printed (it may contain the key).
"""
function start_openssl(args::AbstractVector{<:AbstractString})
    cmd = Cmd(String[openssl_exe(); args])
    errpipe = Pipe()
    proc = open(pipeline(cmd; stderr = errpipe), "r+")
    close(errpipe.in)
    p = OpenSSLProc(proc, UInt8[], UInt8[], ReentrantLock(), Task[])
    collect_into!(src, dst) = @async begin
        try
            while !eof(src)
                chunk = readavailable(src)
                lock(() -> append!(dst, chunk), p.lock)
            end
        catch e
            e isa Base.IOError || e isa EOFError || rethrow()
        end
    end
    push!(p.tasks, collect_into!(proc.out, p.out))
    push!(p.tasks, collect_into!(errpipe, p.err))
    return p
end

stdout_bytes(p::OpenSSLProc) = lock(() -> copy(p.out), p.lock)
stderr_text(p::OpenSSLProc) = redact(String(lock(() -> copy(p.err), p.lock)))
Base.process_exited(p::OpenSSLProc) = process_exited(p.proc)

function send!(p::OpenSSLProc, bytes::AbstractVector{UInt8})
    process_exited(p) && fail("cannot send: the openssl process has already exited")
    write(p.proc, bytes)
    flush(p.proc)
    return nothing
end

"""
    await_stdout(p, n, timeout) -> (status, bytes)

Wait until at least `n` bytes have arrived on stdout. `status` is `:ok`, `:exited` (the
process ended first, for example because the peer closed the connection) or `:timeout`.
`bytes` is everything received so far.
"""
function await_stdout(p::OpenSSLProc, n::Integer, timeout::Real)
    t0 = time()
    while true
        got = lock(() -> length(p.out), p.lock)
        got >= n && return :ok, stdout_bytes(p)
        if process_exited(p)
            sleep(0.2)   # let the collector task drain the pipe
            got = lock(() -> length(p.out), p.lock)
            return (got >= n ? :ok : :exited), stdout_bytes(p)
        end
        time() - t0 > timeout && return :timeout, stdout_bytes(p)
        sleep(0.01)
    end
end

"""
    stop!(p; grace = 0) -> exit code or `nothing` if it had to be killed

Close stdin, wait up to `grace` seconds for a normal exit, then kill.
"""
function stop!(p::OpenSSLProc; grace::Real = 0)
    try
        close(p.proc.in)
    catch
    end
    t0 = time()
    while !process_exited(p) && time() - t0 < grace
        sleep(0.05)
    end
    killed = false
    if !process_exited(p)
        kill(p.proc)
        killed = true
    end
    wait(p.proc)
    for t in p.tasks
        timedwait(() -> istaskdone(t), 5.0)
    end
    return killed ? nothing : p.proc.exitcode
end

"""
    run_openssl_capture(args; timeout) -> (status, output)

Run `openssl args...` with stdin closed immediately and return its combined, redacted
stdout and stderr. `status` is `:exited` or `:timeout` (the process was killed).
"""
function run_openssl_capture(args::AbstractVector{<:AbstractString}; timeout::Real = 15)
    p = start_openssl(args)
    close(p.proc.in)
    t0 = time()
    while !process_exited(p) && time() - t0 < timeout
        sleep(0.05)
    end
    status = process_exited(p) ? :exited : :timeout
    code = stop!(p)
    out = redact(String(stdout_bytes(p))) * "\n" * stderr_text(p)
    return status, code, out
end

# ---------------------------------------------------------------------------
# Byte helpers
# ---------------------------------------------------------------------------

le16(v::Integer) = UInt8[v & 0xff, (v >> 8) & 0xff]
le32(v::Integer) = UInt8[v & 0xff, (v >> 8) & 0xff, (v >> 16) & 0xff, (v >> 24) & 0xff]
rd16(b, i) = UInt16(b[i]) | UInt16(b[i+1]) << 8
rd32(b, i) = UInt32(b[i]) | UInt32(b[i+1]) << 8 | UInt32(b[i+2]) << 16 | UInt32(b[i+3]) << 24

"Classic 16-bytes-per-line hex dump with offsets and printable ASCII."
function hexdump(bytes::AbstractVector{UInt8}; indent::AbstractString = "    ")
    Base.require_one_based_indexing(bytes)
    isempty(bytes) && return indent * "(no bytes)"
    io = IOBuffer()
    for off in 0:16:length(bytes)-1
        chunk = bytes[off+1:min(off + 16, length(bytes))]
        hex = join((string(b; base = 16, pad = 2) for b in chunk), " ")
        asc = String(map(b -> 0x20 <= b < 0x7f ? Char(b) : '.', chunk))
        print(io, indent, string(off; base = 16, pad = 4), "  ", rpad(hex, 47), "  ", asc)
        off + 16 < length(bytes) && println(io)
    end
    return String(take!(io))
end

# ---------------------------------------------------------------------------
# AMS NetId
# ---------------------------------------------------------------------------

function parse_netid(s::AbstractString)
    parts = split(strip(s), '.')
    vals = map(p -> tryparse(Int, p), parts)
    (length(parts) == 6 && all(v -> v !== nothing && 0 <= v <= 255, vals)) ||
        fail("invalid AMS NetId \"$s\" (expected six numbers 0-255, e.g. 192.168.1.20.1.1)")
    return UInt8.(vals)
end

format_netid(b::AbstractVector{UInt8}) = join(Int.(b), '.')

"""
    local_netid() -> Vector{UInt8}

`BECKHOFF_ADS_LOCAL_NETID` if set; otherwise the single non-loopback IPv4 address of this
machine followed by `.1.1`. With several IPv4 addresses the choice would be a guess, so
this fails and asks for the variable.
"""
function local_netid()
    s = env_optional("BECKHOFF_ADS_LOCAL_NETID", nothing)
    s !== nothing && return parse_netid(s)
    ips = filter(ip -> ip != Sockets.localhost, Sockets.getipaddrs(IPv4))
    isempty(ips) && fail("no IPv4 address found; set BECKHOFF_ADS_LOCAL_NETID")
    length(ips) == 1 || fail(
        "several IPv4 addresses found ($(join(string.(ips), ", "))); set " *
        "BECKHOFF_ADS_LOCAL_NETID explicitly (see README.md)")
    return parse_netid(string(ips[1]) * ".1.1")
end

"""
    local_hostname() -> String

`BECKHOFF_ADS_LOCAL_HOSTNAME` if set, otherwise `gethostname()`. Must be ASCII and at most
31 bytes so that the 32-byte hostname field of TlsConnectInfo keeps a terminating zero.
"""
function local_hostname()
    h = env_optional("BECKHOFF_ADS_LOCAL_HOSTNAME", gethostname())
    isascii(h) || fail("hostname \"$h\" is not ASCII; set BECKHOFF_ADS_LOCAL_HOSTNAME")
    ncodeunits(h) <= 31 || fail(
        "hostname \"$h\" is longer than 31 bytes; set BECKHOFF_ADS_LOCAL_HOSTNAME")
    return h
end

# ---------------------------------------------------------------------------
# TlsConnectInfo
# ---------------------------------------------------------------------------
#
# Little endian. 0 u16 total length; 2 u16 flags; 4 u8 version (1); 5 u8 error code;
# 6 NetId (request: client, response: server); 12 u8 user name length; 13 u8 password
# length; 14..31 zero; 32..63 host name, zero-padded, Windows-1252; 64.. user name and
# password (only when the lengths are nonzero).

const TCI_FLAGS = [0x0001 => "Response", 0x0002 => "AmsAllowed", 0x0004 => "ServerInfo",
                   0x0008 => "OwnFile", 0x0010 => "SelfSigned", 0x0020 => "IpAddr",
                   0x0040 => "IgnoreCn", 0x0080 => "AddRemote"]

const TCI_ERRORS = Dict(0 => "no error", 1 => "unknown version",
                        2 => "certificate name mismatch", 3 => "certificate unknown",
                        4 => "login failed (unknown user)")

function encode_tls_connect_info(; flags::Integer = 0, netid::AbstractVector{UInt8},
                                 hostname::AbstractString, version::Integer = 1,
                                 error::Integer = 0)
    length(netid) == 6 || fail("NetId must have 6 bytes")
    (isascii(hostname) && ncodeunits(hostname) <= 32) || fail("hostname must be ASCII, at most 32 bytes")
    b = zeros(UInt8, 64)
    b[1:2] = le16(64)
    b[3:4] = le16(flags)
    b[5] = version
    b[6] = error
    b[7:12] = netid
    hb = codeunits(hostname)
    b[33:32+length(hb)] = hb
    return b
end

function flag_names(flags::Integer, table = TCI_FLAGS)
    names = String[name for (bit, name) in table if flags & bit != 0]
    known = reduce(|, first.(table); init = 0)
    rest = flags & ~known
    rest != 0 && push!(names, "unknown bits 0x" * string(rest; base = 16, pad = 4))
    return isempty(names) ? "none" : join(names, " | ")
end

"""
    decode_tls_connect_info(b) -> NamedTuple

Decode a TlsConnectInfo block. User name and password are reported by length only and
never decoded, so that captured credentials are not displayed.
"""
function decode_tls_connect_info(b::AbstractVector{UInt8})
    Base.require_one_based_indexing(b)
    length(b) >= 64 || fail("TlsConnectInfo needs at least 64 bytes, got $(length(b))")
    host = b[33:64]
    z = findfirst(==(0x00), host)
    hostbytes = z === nothing ? host : host[1:z-1]
    return (; total_length = Int(rd16(b, 1)), flags = rd16(b, 3), version = Int(b[5]),
            error = Int(b[6]), netid = b[7:12], user_length = Int(b[13]),
            password_length = Int(b[14]), reserved = b[15:32],
            hostname = String(map(Char, hostbytes)), hostname_field = host)
end

function describe_tls_connect_info(t)
    lines = String[]
    push!(lines, "  total length    : $(t.total_length)")
    push!(lines, "  flags           : 0x$(string(t.flags; base = 16, pad = 4)) ($(flag_names(t.flags)))")
    push!(lines, "  version         : $(t.version)")
    push!(lines, "  error code      : $(t.error) ($(get(TCI_ERRORS, t.error, "unknown code")))")
    push!(lines, "  NetId           : $(format_netid(t.netid))")
    push!(lines, "  user name length: $(t.user_length)")
    push!(lines, "  password length : $(t.password_length)")
    push!(lines, "  reserved 14..31 : " * (all(iszero, t.reserved) ? "all zero" : bytes2hex(t.reserved)))
    push!(lines, "  host name       : \"$(t.hostname)\"")
    return join(lines, "\n")
end

# ---------------------------------------------------------------------------
# AMS header and ADS commands
# ---------------------------------------------------------------------------
#
# 0 target NetId(6) 6 target port u16; 8 source NetId(6) 14 source port u16; 16 command
# u16; 18 state flags u16; 20 data length u32; 24 error code u32; 28 invoke id u32;
# 32.. data.

const AMS_HEADER_LEN = 32

const ADS_COMMANDS = Dict(0 => "Invalid", 1 => "ReadDeviceInfo", 2 => "Read", 3 => "Write",
                          4 => "ReadState", 5 => "WriteControl",
                          6 => "AddDeviceNotification", 7 => "DeleteDeviceNotification",
                          8 => "DeviceNotification", 9 => "ReadWrite")

const AMS_STATE_FLAGS = [0x0001 => "Response", 0x0002 => "NoReturn", 0x0004 => "AdsCommand",
                         0x0008 => "SystemCommand", 0x0010 => "HighPriority",
                         0x0020 => "TimestampAdded", 0x0040 => "Udp", 0x0080 => "InitCommand",
                         0x8000 => "Broadcast"]

const ADS_STATES = Dict(0 => "Invalid", 1 => "Idle", 2 => "Reset", 3 => "Init", 4 => "Start",
                        5 => "Run", 6 => "Stop", 7 => "SaveConfig", 8 => "LoadConfig",
                        9 => "PowerFailure", 10 => "PowerGood", 11 => "Error",
                        12 => "Shutdown", 13 => "Suspend", 14 => "Resume", 15 => "Config",
                        16 => "Reconfig", 17 => "Stopping", 18 => "Incompatible",
                        19 => "Exception")

const ADS_ERRORS = Dict(0x0 => "no error", 0x1 => "internal error",
                        0x6 => "target port not found", 0x7 => "target machine not found",
                        0x12 => "port disabled", 0x13 => "port already connected",
                        0x700 => "general device error", 0x701 => "service not supported",
                        0x702 => "invalid index group", 0x703 => "invalid index offset",
                        0x705 => "invalid parameter size", 0x710 => "symbol not found",
                        0x745 => "timeout")

ads_error_text(code::Integer) =
    "0x" * string(code; base = 16, pad = 4) * " (" *
    get(ADS_ERRORS, Int(code), "see Beckhoff ADS return codes") * ")"

const CMD_READ_DEVICE_INFO = 1
const CMD_READ_STATE = 4
const STATE_REQUEST = 0x0004
const STATE_RESPONSE = 0x0005

function encode_ams(; target::AbstractVector{UInt8}, target_port::Integer,
                    source::AbstractVector{UInt8}, source_port::Integer, command::Integer,
                    state_flags::Integer = STATE_REQUEST, data::AbstractVector{UInt8} = UInt8[],
                    error::Integer = 0, invoke_id::Integer)
    (length(target) == 6 && length(source) == 6) || fail("NetIds must have 6 bytes")
    return vcat(target, le16(target_port), source, le16(source_port), le16(command),
                le16(state_flags), le32(length(data)), le32(error), le32(invoke_id),
                collect(UInt8, data))
end

"6-byte AMS/TCP header (reserved u16 = 0, length u32) for an AMS frame of `n` bytes."
amstcp_header(n::Integer) = vcat(UInt8[0x00, 0x00], le32(n))

function decode_ams_header(b::AbstractVector{UInt8}, i::Integer = 1)
    return (; target = b[i:i+5], target_port = Int(rd16(b, i + 6)), source = b[i+8:i+13],
            source_port = Int(rd16(b, i + 14)), command = Int(rd16(b, i + 16)),
            state_flags = rd16(b, i + 18), data_length = Int(rd32(b, i + 20)),
            error = rd32(b, i + 24), invoke_id = rd32(b, i + 28))
end

function describe_payload(h, data::AbstractVector{UInt8})
    isresp = h.state_flags & 0x0001 != 0
    if isresp && h.command == CMD_READ_DEVICE_INFO && length(data) == 24
        name_raw = data[9:24]
        z = findfirst(==(0x00), name_raw)
        name = String(map(Char, z === nothing ? name_raw : name_raw[1:z-1]))
        return "    result $(ads_error_text(rd32(data, 1))); version $(data[5]).$(data[6]).$(rd16(data, 7)); device name \"$name\""
    elseif isresp && h.command == CMD_READ_STATE && length(data) == 8
        st = Int(rd16(data, 5))
        return "    result $(ads_error_text(rd32(data, 1))); ADS state $st ($(get(ADS_STATES, st, "unknown"))); device state $(rd16(data, 7))"
    elseif isresp && length(data) >= 4
        return "    result $(ads_error_text(rd32(data, 1))) (payload not decoded further)\n" * hexdump(data; indent = "      ")
    elseif isempty(data)
        return "    (no payload)"
    else
        return "    payload:\n" * hexdump(data; indent = "      ")
    end
end

function describe_ams(h, data::AbstractVector{UInt8})
    cmd = get(ADS_COMMANDS, h.command, "unknown")
    lines = [
        "  target          : $(format_netid(h.target)):$(h.target_port)",
        "  source          : $(format_netid(h.source)):$(h.source_port)",
        "  command         : $(h.command) ($cmd)",
        "  state flags     : 0x$(string(h.state_flags; base = 16, pad = 4)) ($(flag_names(h.state_flags, AMS_STATE_FLAGS)))",
        "  data length     : $(h.data_length)",
        "  AMS error code  : $(ads_error_text(h.error))",
        "  invoke id       : $(h.invoke_id)",
        describe_payload(h, data)]
    return join(lines, "\n")
end

"""
    split_frames(bytes) -> (frames, leftover, notes)

Split a byte stream of AMS frames. Each frame may or may not be preceded by a 6-byte
AMS/TCP header; a header is assumed only when it is self-consistent (reserved field zero
and its length equal to 32 + the data length of the AMS header behind it). `frames` holds
`(offset, has_tcp_header, header, data)`; `leftover` is an incomplete tail.
"""
function split_frames(bytes::AbstractVector{UInt8})
    Base.require_one_based_indexing(bytes)
    frames = Any[]
    notes = String[]
    i = 1
    n = length(bytes)
    while i <= n
        has_tcp = false
        j = i
        if n - i + 1 >= 6 + AMS_HEADER_LEN && rd16(bytes, i) == 0
            L = rd32(bytes, i + 2)
            h = decode_ams_header(bytes, i + 6)
            if L == AMS_HEADER_LEN + h.data_length
                has_tcp = true
                j = i + 6
            end
        end
        if n - j + 1 < AMS_HEADER_LEN
            break
        end
        h = decode_ams_header(bytes, j)
        stop = j + AMS_HEADER_LEN + h.data_length - 1
        if h.data_length > 1 << 24
            push!(notes, "implausible AMS data length $(h.data_length) at offset $(j - 1); stopping")
            break
        end
        stop > n && break
        push!(frames, (j - 1 - (has_tcp ? 6 : 0), has_tcp, h, bytes[j+AMS_HEADER_LEN:stop]))
        i = stop + 1
    end
    return frames, bytes[i:end], notes
end

looks_like_tls_connect_info(b::AbstractVector{UInt8}) =
    length(b) >= 6 && rd16(b, 1) >= 64 && rd16(b, 1) <= 64 + 2 * 255 && b[5] == 0x01
