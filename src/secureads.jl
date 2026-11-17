# Secure ADS with a pre-shared key: PSK, TlsConnectInfo and the transport `TLSTransport`.
#
# Beckhoff does not document what Secure ADS sends after the TLS handshake. The layout of
# `TlsConnectInfo` (field offsets, flags, error codes), the PSK derivation
# SHA-256(uppercase(identity) * password), the accepted cipher suites and the AMS packets
# without the AMS/TCP header follow the description in kevinherron/beckhoff-secure-ads
# (commit 4689d41), © Kevin Herron, MIT; the checks of the response (Response and
# AmsAllowed flags, lengths up to 512 bytes) follow jensmaen/libads-client, MIT.
# Tested against TwinCAT 3.1.4026: PSK derivation, cipher negotiation, the
# TlsConnectInfo exchange (the response carries NetId 0.0.0.0.0.0, which is not
# checked) and AMS packets without the AMS/TCP header.

"""
    PSK(identity::AbstractString, password::AbstractString)
    PSK(identity::AbstractString, key::AbstractVector{UInt8})

Pre-shared key for Secure ADS: the identity and key of a PSK entry in the TLS settings
of the PLC (`StaticRoutes.xml`).

The first form derives the key the way TwinCAT does:
`sha256(uppercase(identity) * password)`, 32 bytes, with the identity and password as
UTF-8. The identity must be ASCII in this form (the uppercase rule for other characters
is not known); for other identities pass the key itself. The second form takes the raw
key bytes (1–512 bytes; TwinCAT uses 32).

The identity is sent to the PLC as UTF-8 and must be 1–256 bytes without null
characters. `show` prints the identity but never the key or password.
"""
struct PSK
    identity::String
    key::Vector{UInt8}

    function PSK(identity::AbstractString, key::AbstractVector{UInt8})
        id = _psk_identity(identity)
        1 <= length(key) <= _PSK_MAX_PSK_LEN || throw(ArgumentError(
            "PSK key must have 1–$(_PSK_MAX_PSK_LEN) bytes, got $(length(key))"))
        return new(id, Vector{UInt8}(key))
    end
end

function PSK(identity::AbstractString, password::AbstractString)
    id = _psk_identity(identity)
    isascii(id) || throw(ArgumentError(
        "PSK identity must be ASCII to derive the key from a password; " *
        "pass the key bytes instead: PSK(identity, key)"))
    isempty(password) && throw(ArgumentError("PSK password is empty"))
    isvalid(password) || throw(ArgumentError("PSK password is not valid UTF-8"))
    return PSK(id, sha256(string(uppercase(id), password)))
end

function _psk_identity(identity::AbstractString)
    id = String(identity)
    isvalid(id) || throw(ArgumentError("PSK identity is not valid UTF-8"))
    isempty(id) && throw(ArgumentError("PSK identity is empty"))
    '\0' in id && throw(ArgumentError("PSK identity contains a null character"))
    ncodeunits(id) <= _PSK_MAX_IDENTITY_LEN || throw(ArgumentError(
        "PSK identity longer than $(_PSK_MAX_IDENTITY_LEN) bytes"))
    return id
end

Base.show(io::IO, p::PSK) =
    print(io, "PSK(", repr(p.identity), ", <", length(p.key), "-byte key hidden>)")

# ---------------------------------------------------------------------------
# TlsConnectInfo
# ---------------------------------------------------------------------------

"Size of a `TlsConnectInfo` message without credentials."
const TLS_CONNECT_INFO_SIZE = 64
const _TLS_CONNECT_INFO_MAX = 512
const _TLS_HOSTNAME_SIZE = 32

# Flags of `TlsConnectInfo`.
const TLSFLAG_RESPONSE = 0x0001
const TLSFLAG_AMS_ALLOWED = 0x0002
const TLSFLAG_SERVER_INFO = 0x0004
const TLSFLAG_OWN_FILE = 0x0008
const TLSFLAG_SELF_SIGNED = 0x0010
const TLSFLAG_IP_ADDR = 0x0020
const TLSFLAG_IGNORE_CN = 0x0040
const TLSFLAG_ADD_REMOTE = 0x0080

"""
    TlsConnectInfo(flags, version, error, netid, hostname, user = "", password = "")

Message exchanged once in each direction right after the Secure ADS TLS handshake.
Layout (little-endian): total length (u16), flags (u16), version (u8, 1), error code
(u8), AMS NetId (6 bytes; request: client, response: PLC), user length (u8), password
length (u8), 18 reserved bytes, host name (32 bytes, zero-padded, Windows-1252), then
user and password (Windows-1252). For PSK the request has no flags and no credentials.
`show` never prints the password.
"""
struct TlsConnectInfo
    flags::UInt16
    version::UInt8
    error::UInt8
    netid::AmsNetId
    hostname::String
    user::String
    password::String
end

TlsConnectInfo(flags, version, error, netid, hostname) =
    TlsConnectInfo(flags, version, error, netid, hostname, "", "")

function Base.show(io::IO, m::TlsConnectInfo)
    print(io, "TlsConnectInfo(flags = 0x", string(m.flags; base = 16, pad = 4),
          ", version = ", Int(m.version), ", error = ", Int(m.error), ", ", m.netid, ", ",
          repr(m.hostname))
    isempty(m.user) || print(io, ", user = ", repr(m.user), ", password hidden")
    print(io, ')')
end

"""
    encode_tls_connect_info(m::TlsConnectInfo) -> Vector{UInt8}

Encodes `m`; the length field is computed. `ArgumentError` if the host name does not fit
into 32 bytes of Windows-1252 or user or password exceed 255 bytes.
"""
function encode_tls_connect_info(m::TlsConnectInfo)
    name = _string_bytes(m.hostname, :windows1252)
    length(name) <= _TLS_HOSTNAME_SIZE || throw(ArgumentError(
        "host name for TlsConnectInfo longer than $(_TLS_HOSTNAME_SIZE) bytes: $(repr(m.hostname))"))
    user = _string_bytes(m.user, :windows1252)
    pass = _string_bytes(m.password, :windows1252)
    (length(user) <= 255 && length(pass) <= 255) ||
        throw(ArgumentError("user or password longer than 255 bytes"))
    total = TLS_CONNECT_INFO_SIZE + length(user) + length(pass)
    io = IOBuffer(sizehint = total)
    _put!(io, UInt16(total))
    _put!(io, m.flags)
    _put!(io, m.version)
    _put!(io, m.error)
    write(io, collect(m.netid.b))
    _put!(io, UInt8(length(user)))
    _put!(io, UInt8(length(pass)))
    write(io, zeros(UInt8, 18))
    write(io, name)
    write(io, zeros(UInt8, _TLS_HOSTNAME_SIZE - length(name)))
    write(io, user)
    write(io, pass)
    return take!(io)
end

"""
    decode_tls_connect_info(bytes) -> TlsConnectInfo

Decodes a complete message; its length field must equal `length(bytes)` and lie between
64 and 512, and the credential lengths must account for the bytes after the fixed part.
Otherwise `ProtocolError`.
"""
function decode_tls_connect_info(bytes::_Bytes)
    r = _Reader(bytes, "TlsConnectInfo")
    _need(r, TLS_CONNECT_INFO_SIZE, "fixed part")
    total = _read(r, UInt16, "length")
    TLS_CONNECT_INFO_SIZE <= total <= _TLS_CONNECT_INFO_MAX || throw(ProtocolError(
        "TlsConnectInfo: length field $total outside $(TLS_CONNECT_INFO_SIZE)–$(_TLS_CONNECT_INFO_MAX)"))
    total == length(bytes) || throw(ProtocolError(
        "TlsConnectInfo: length field $total does not match $(length(bytes)) bytes"))
    flags = _read(r, UInt16, "flags")
    version = _read(r, UInt8, "version")
    err = _read(r, UInt8, "error code")
    netid = _read_netid(r, "AMS NetId")
    ulen = _read(r, UInt8, "user length")
    plen = _read(r, UInt8, "password length")
    _skip(r, 18, "reserved bytes")
    name = _readbytes(r, _TLS_HOSTNAME_SIZE, "host name")
    TLS_CONNECT_INFO_SIZE + Int(ulen) + Int(plen) == total || throw(ProtocolError(
        "TlsConnectInfo: user length $ulen and password length $plen do not match length $total"))
    user = _readbytes(r, ulen, "user")
    pass = _readbytes(r, plen, "password")
    z = findfirst(==(0x00), name)
    name = z === nothing ? name : name[1:z-1]
    return TlsConnectInfo(flags, version, err, netid, _cp1252_decode(name),
                          _cp1252_decode(user), _cp1252_decode(pass))
end

# Error of a TlsConnectInfo response with error code `code` ≠ 0.
function _tls_connect_error(code::Integer, where::AbstractString)
    msg, adscode = if code == 1
        "PLC rejected the connection: unknown TlsConnectInfo version (error code 1)", _NOT_CONNECTED
    elseif code == 2
        "PLC rejected the connection: certificate name mismatch (error code 2)", UInt32(0x072F)
    elseif code == 3
        "PLC rejected the connection: certificate unknown (error code 3)", UInt32(0x072F)
    elseif code == 4
        "PLC rejected the connection: login failed (error code 4)", UInt32(0x0723)
    else
        "PLC rejected the connection: unknown TlsConnectInfo error code $code", _NOT_CONNECTED
    end
    return ADSError(adscode, _ctx(where, msg))
end

# Host name sent in TlsConnectInfo by default: the computer name, restricted to letters,
# digits, '-', '_' and '.' (other characters become '-') and to 31 characters.
function _default_tls_hostname()
    name = map(c -> (isascii(c) && (isletter(c) || isdigit(c) || c in "-_.")) ? c : '-',
               gethostname())
    name = first(name, 31)
    return isempty(name) ? "BeckhoffADS" : name
end

# ---------------------------------------------------------------------------
# TLSTransport
# ---------------------------------------------------------------------------

"""
    TLSTransport(host, tcp_port = SECURE_ADS_TCP_PORT; psk::PSK, local_netid = nothing,
                 local_port = rand(30000:32767), connect_timeout = 5,
                 max_frame_size = MAX_FRAME_SIZE, debug = false, tls_hostname = nothing,
                 tls_ciphers = SECURE_ADS_PSK_CIPHERS, tls_security_level = nothing,
                 tls_minimal_hello = false)

Secure ADS connection with a pre-shared key: TLS 1.2 to `host:tcp_port`, then one
[`TlsConnectInfo`](@ref BeckhoffADS.TlsConnectInfo) exchange, then AMS packets without
the AMS/TCP header. Requests, responses, timeouts, notifications and closing behave as
for [`TCPTransport`](@ref).

- `psk`: identity and key, see [`PSK`](@ref).
- `local_netid`, `local_port`, `connect_timeout`, `max_frame_size`, `debug`: as for
  `TCPTransport`. `connect_timeout` covers the TCP connection, the TLS handshake and the
  `TlsConnectInfo` exchange together. Whether the PLC requires a particular local NetId
  with PSK is unverified on hardware.
- `tls_hostname`: name sent in `TlsConnectInfo` (at most 32 bytes of Windows-1252);
  default: the computer name, reduced to letters, digits, `-`, `_` and `.` and to 31
  characters.
- `tls_ciphers`: OpenSSL cipher list (TLS 1.2 names); default the four pure-PSK
  AES-CBC suites. TwinCAT 3.1.4026 negotiates PSK-AES256-CBC-SHA384 or
  PSK-AES128-CBC-SHA256 and rejects the two SHA-1 suites.
- `tls_security_level`: OpenSSL security level (0–5) for this connection only;
  `nothing` keeps OpenSSL's default (2). Levels 0–2 allow the pure-PSK suites; level 3
  and above forbid them (no forward secrecy), and the handshake then fails with
  "no ciphers available".
- `tls_minimal_hello = true`: leaves the extended-master-secret, encrypt-then-MAC and
  session-ticket extensions out of the ClientHello. One of the two reference
  implementations reports that TwinCAT rejects ClientHellos with such extensions;
  TwinCAT 3.1.4026 accepts them and negotiates extended master secret.

Renegotiation is refused. Errors while connecting are `ADSError`s that state the cause:
a failed TLS handshake (with OpenSSL's error text; usually a wrong identity or key),
a PLC that closes the connection before answering `TlsConnectInfo`, a `TlsConnectInfo`
error code (e.g. "PLC rejected the connection: login failed"), or a malformed answer.
TwinCAT is reported to reject PSK connections that arrive in quick succession; keep a
pause between attempts (see `reconnect_delay` of [`ADSConnection`](@ref)).
"""
mutable struct TLSTransport <: _StreamTransport
    const sock::TCPSocket
    const host::String
    const tcp_port::Int
    const local_addr::AmsAddr
    const max_frame_size::Int
    const debug::Bool
    const lock::ReentrantLock
    const pending::Dict{UInt32,_Pending}
    const rxbuf::Vector{UInt8}
    next_invoke::UInt32
    open::Bool
    closereason::String
    dropped::Int
    notification_sink::Any
    reader::Union{Task,Nothing}
    const session::_TLSSession
    const identity::String          # PSK identity
    const protocol::String          # negotiated, e.g. "TLSv1.2"
    const cipher::String            # negotiated, e.g. "PSK-AES256-CBC-SHA384"
    const remote_info::TlsConnectInfo
end

function TLSTransport(host::Union{AbstractString,IPAddr}, tcp_port::Integer = SECURE_ADS_TCP_PORT;
                      psk::PSK,
                      local_netid::Union{Nothing,AmsNetId,AbstractString} = nothing,
                      local_port::Integer = rand(30000:32767),
                      connect_timeout::Union{Real,Dates.FixedPeriod} = 5,
                      max_frame_size::Integer = MAX_FRAME_SIZE,
                      debug::Bool = false,
                      tls_hostname::Union{Nothing,AbstractString} = nothing,
                      tls_ciphers::AbstractString = SECURE_ADS_PSK_CIPHERS,
                      tls_security_level::Union{Nothing,Integer} = nothing,
                      tls_minimal_hello::Bool = false,
                      _cancel::Union{Nothing,_ConnectCancel} = nothing)
    0 < tcp_port <= 65535 || throw(ArgumentError("TCP port outside 1–65535: $tcp_port"))
    AMS_HEADER_SIZE <= max_frame_size <= MAX_FRAME_SIZE ||
        throw(ArgumentError("max_frame_size must be between $AMS_HEADER_SIZE and $MAX_FRAME_SIZE"))
    lport = _port16(local_port)
    ctimeout = _seconds(connect_timeout)
    hostname = tls_hostname === nothing ? _default_tls_hostname() : String(tls_hostname)
    # Checks the host name before connecting.
    encode_tls_connect_info(TlsConnectInfo(0x0000, 0x01, 0x00, netid"0.0.0.0.0.0", hostname))
    hoststr = string(host)
    where = "connect $(hoststr):$(tcp_port) (Secure ADS)"
    options = _SSL_OP_NO_RENEGOTIATION
    tls_minimal_hello && (options |= _SSL_OP_NO_EXTENDED_MASTER_SECRET |
                                     _SSL_OP_NO_ENCRYPT_THEN_MAC | _SSL_OP_NO_TICKET)
    ctx = _ssl_ctx(:client; ciphers = tls_ciphers, security_level = tls_security_level, options)
    pskref = _PSKRef(psk)
    session = try
        _ssl_ctx_use_psk_client!(ctx)
        _TLSSession(ctx, :client, pskref)
    finally
        _ssl_ctx_free(ctx)   # the session holds its own reference
    end
    t0 = time()
    sock = try
        _connect_with_timeout(host, Int(tcp_port), ctimeout, _cancel)
    catch
        _tls_free!(session)
        rethrow()
    end
    ok = false
    local t::TLSTransport
    try
        Sockets.nagle(sock, false)
        laddr = AmsAddr(_local_netid(sock, local_netid), lport)
        rest = ctimeout - (time() - t0)
        rest > 0 || throw(ADSError(_WSA_TIMEDOUT, _ctx(where, "no connection within $(ctimeout) s")))
        request = TlsConnectInfo(0x0000, 0x01, 0x00, laddr.netid, hostname)
        info, extra = _secure_ads_setup(session, sock, pskref, request, rest, ctimeout,
                                        _cancel, where, debug)
        proto, cipher = _tls_negotiated(session)
        t = TLSTransport(sock, hoststr, Int(tcp_port), laddr, Int(max_frame_size), debug,
                         ReentrantLock(), Dict{UInt32,_Pending}(), extra, UInt32(0), true, "",
                         0, nothing, nothing, session, psk.identity, proto, cipher, info)
        ok = true
    finally
        if !ok
            close(sock)
            _tls_free!(session)
        end
    end
    debug && @info "Secure ADS connected" host = hoststr protocol = t.protocol cipher = t.cipher remote = info
    _start_reader!(t)
    return t
end

# TLS handshake and TlsConnectInfo exchange within `secs` seconds. Returns the checked
# response and any plaintext that followed it.
function _secure_ads_setup(session::_TLSSession, sock::TCPSocket, pskref::_PSKRef,
                           request::TlsConnectInfo, secs::Float64, total::Float64,
                           cancel::Union{Nothing,_ConnectCancel}, where::String, debug::Bool)
    _track!(cancel, sock) || throw(_canceled_error(where))
    timedout = Threads.Atomic{Bool}(false)
    timer = Timer(secs) do _
        timedout[] = true
        close(sock)
    end
    stage = :handshake
    local plain::Vector{UInt8}, len::Int
    try
        _tls_handshake!(session, sock)
        stage = :connectinfo
        debug && @info "Secure ADS send" request
        _tls_send(session, sock, encode_tls_connect_info(request))
        plain = UInt8[]
        _tls_read_exact!(plain, session, sock, TLS_CONNECT_INFO_SIZE)
        len = Int(plain[1]) | Int(plain[2]) << 8
        TLS_CONNECT_INFO_SIZE <= len <= _TLS_CONNECT_INFO_MAX || throw(ProtocolError(
            "TlsConnectInfo: length field $len outside $(TLS_CONNECT_INFO_SIZE)–$(_TLS_CONNECT_INFO_MAX)"))
        _tls_read_exact!(plain, session, sock, len)
    catch e
        close(timer)
        _untrack!(cancel) && throw(_canceled_error(where))
        timedout[] && throw(ADSError(_WSA_TIMEDOUT, _ctx(where, string(
            stage === :handshake ? "TLS handshake" : "TlsConnectInfo exchange",
            " not finished within $(total) s of connect_timeout"))))
        if e isa _TLSFailure
            why = isempty(pskref.failure) ? e.msg : pskref.failure
            throw(ADSError(_NOT_CONNECTED, _ctx(where, "TLS handshake failed: " * why *
                " (wrong PSK identity or key, or no cipher suite in common?)")))
        elseif e isa Union{EOFError,Base.IOError} && stage === :handshake
            throw(ADSError(_NOT_CONNECTED, _ctx(where,
                "PLC closed the connection during the TLS handshake (" *
                sprint(showerror, e) * "); is this the PLC's Secure ADS port?")))
        elseif e isa Union{EOFError,Base.IOError}
            throw(ADSError(_NOT_CONNECTED, _ctx(where,
                "PLC closed the connection right after the TLS handshake without answering " *
                "TlsConnectInfo (" * sprint(showerror, e) * "); likely a PSK identity or key " *
                "that the PLC does not accept, or a connection attempt too soon after the " *
                "previous one")))
        elseif e isa ProtocolError
            throw(ADSError(_NOT_CONNECTED, _ctx(where, "malformed TlsConnectInfo response: " * e.msg)))
        end
        rethrow()
    end
    close(timer)
    _untrack!(cancel) && throw(_canceled_error(where))
    info = try
        decode_tls_connect_info(view(plain, 1:len))
    catch e
        e isa ProtocolError || rethrow()
        throw(ADSError(_NOT_CONNECTED, _ctx(where, "malformed TlsConnectInfo response: " * e.msg)))
    end
    debug && @info "Secure ADS receive" info
    info.flags & TLSFLAG_RESPONSE != 0 || throw(ADSError(_NOT_CONNECTED, _ctx(where,
        "malformed TlsConnectInfo response: Response flag not set (flags 0x" *
        string(info.flags; base = 16, pad = 4) * ")")))
    info.error == 0 || throw(_tls_connect_error(info.error, where))
    info.flags & TLSFLAG_AMS_ALLOWED != 0 || throw(ADSError(0x0723, _ctx(where,
        "PLC accepted the connection but does not allow AMS traffic on it " *
        "(AmsAllowed flag not set in the TlsConnectInfo response)")))
    return info, plain[len+1:end]
end

local_address(t::TLSTransport) = t.local_addr

function Base.show(io::IO, t::TLSTransport)
    print(io, "TLSTransport(", t.host, ':', t.tcp_port, ", local ", t.local_addr,
          ", PSK identity ", repr(t.identity), ", ", t.protocol, ' ', t.cipher, ", ",
          isopen(t) ? "open" : "closed", ')')
end

# Framing without the AMS/TCP header: the length comes from the AMS header.
_send_frame(t::TLSTransport, frame::Vector{UInt8}) =
    _tls_send(t.session, t.sock, view(frame, AMS_TCP_HEADER_SIZE+1:lastindex(frame)))
_take_input!(t::TLSTransport, bytes::Vector{UInt8}) = _tls_receive!(t.rxbuf, t.session, t.sock, bytes)
function _frame_extent(t::TLSTransport, buf::Vector{UInt8})
    length(buf) >= AMS_HEADER_SIZE || return nothing
    return 0, decode_ams_length(view(buf, 1:AMS_HEADER_SIZE); max_frame_size = t.max_frame_size)
end
_input_ended(t::TLSTransport) = t.session.peer_closed
_release_wire!(t::TLSTransport) = _tls_free!(t.session)
