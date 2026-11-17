# Minimal binding to libssl/libcrypto (OpenSSL_jll, OpenSSL 3) for TLS 1.2 with
# pre-shared keys, used by the Secure ADS transport (secureads.jl) and the test mock server.
#
# A `_TLSSession` runs OpenSSL on two memory BIOs. Ciphertext read from the TCP socket is
# fed in by `_tls_receive!` / `_tls_handshake!`; ciphertext that OpenSSL produces is taken
# out of the output BIO and written to the socket by this code. OpenSSL therefore never
# blocks and never touches the socket: the socket stays the only object that tasks wait
# on, and plaintext never remains buffered inside OpenSSL, because every feed is followed
# by `SSL_read` until OpenSSL asks for more input.
#
# Every call on a session runs under `s.lock`, including the socket write of the
# ciphertext it produced, so that TLS records reach the socket in the order in which
# OpenSSL numbered them. OpenSSL keeps its error queue per thread: each operation clears
# the queue, makes its OpenSSL calls and reads the queue without a yield point in between,
# so the task cannot move to another thread meanwhile.

const _SSL_ERROR_NONE = Cint(0)
const _SSL_ERROR_SSL = Cint(1)
const _SSL_ERROR_WANT_READ = Cint(2)
const _SSL_ERROR_SYSCALL = Cint(5)
const _SSL_ERROR_ZERO_RETURN = Cint(6)

const _SSL_CTRL_SET_MIN_PROTO_VERSION = Cint(123)
const _SSL_CTRL_SET_MAX_PROTO_VERSION = Cint(124)
const _TLS1_2_VERSION = Clong(0x0303)

const _SSL_OP_NO_EXTENDED_MASTER_SECRET = UInt64(1) << 0
const _SSL_OP_NO_TICKET = UInt64(1) << 14
const _SSL_OP_NO_ENCRYPT_THEN_MAC = UInt64(1) << 19
const _SSL_OP_NO_RENEGOTIATION = UInt64(1) << 30

# Limits of OpenSSL 3 (PSK_MAX_IDENTITY_LEN, PSK_MAX_PSK_LEN).
const _PSK_MAX_IDENTITY_LEN = 256
const _PSK_MAX_PSK_LEN = 512

# A TLS-level failure (handshake rejected, alert received, protocol violation), with the
# text of OpenSSL's error queue.
struct _TLSFailure <: Exception
    msg::String
end

Base.showerror(io::IO, e::_TLSFailure) = print(io, "TLS failure: ", e.msg)

# Takes all entries of this thread's OpenSSL error queue as text ("" if empty).
function _ssl_error_queue()
    msgs = String[]
    buf = Vector{UInt8}(undef, 256)
    while true
        code = ccall((:ERR_get_error, libcrypto), Culong, ())
        code == 0 && break
        ccall((:ERR_error_string_n, libcrypto), Cvoid, (Culong, Ptr{UInt8}, Csize_t),
              code, buf, length(buf))
        push!(msgs, GC.@preserve(buf, unsafe_string(pointer(buf))))
    end
    return join(msgs, "; ")
end

_ssl_clear_errors() = ccall((:ERR_clear_error, libcrypto), Cvoid, ())

function _ssl_error_text(err::Cint)
    q = _ssl_error_queue()
    what = err == _SSL_ERROR_SSL ? "TLS protocol error" :
           err == _SSL_ERROR_SYSCALL ? "TLS I/O error" :
           "SSL_get_error = $err"
    return isempty(q) ? what : string(what, ": ", q)
end

# Holds the PSK of a client session; the PSK callback finds it through the session's
# ex_data slot 0. `failure` records why the callback could not supply the key.
mutable struct _PSKRef
    const psk::Any        # PSK (secureads.jl)
    failure::String
end

_PSKRef(psk) = _PSKRef(psk, "")

# OpenSSL client PSK callback. Runs synchronously inside `SSL_do_handshake`, on the
# calling Julia thread. Returns the key length, 0 to abort the handshake.
function _psk_client_callback(ssl::Ptr{Cvoid}, ::Ptr{UInt8}, identity::Ptr{UInt8},
                              max_identity_len::Cuint, key::Ptr{UInt8}, max_key_len::Cuint)
    p = ccall((:SSL_get_ex_data, libssl), Ptr{Cvoid}, (Ptr{Cvoid}, Cint), ssl, 0)
    p == C_NULL && return Cuint(0)
    ref = unsafe_pointer_to_objref(p)::_PSKRef
    id = Vector{UInt8}(codeunits(ref.psk.identity))
    k = ref.psk.key
    if length(id) + 1 > max_identity_len || length(k) > max_key_len
        ref.failure = "PSK identity ($(length(id)) bytes) or key ($(length(k)) bytes) " *
                      "longer than OpenSSL accepts ($(max_identity_len - 1) / $max_key_len)"
        return Cuint(0)
    end
    GC.@preserve id k begin
        unsafe_copyto!(identity, pointer(id), length(id))
        unsafe_store!(identity, 0x00, length(id) + 1)
        unsafe_copyto!(key, pointer(k), length(k))
    end
    return Cuint(length(k))
end

# New SSL_CTX for TLS 1.2 only (minimum and maximum version), with the given OpenSSL cipher
# list. `mode` is `:client` or `:server`. The caller frees it with `_ssl_ctx_free`.
function _ssl_ctx(mode::Symbol; ciphers::AbstractString, security_level = nothing,
                  options::UInt64 = UInt64(0))
    method = if mode === :client
        ccall((:TLS_client_method, libssl), Ptr{Cvoid}, ())
    elseif mode === :server
        ccall((:TLS_server_method, libssl), Ptr{Cvoid}, ())
    else
        throw(ArgumentError("mode must be :client or :server: $mode"))
    end
    _ssl_clear_errors()
    ctx = ccall((:SSL_CTX_new, libssl), Ptr{Cvoid}, (Ptr{Cvoid},), method)
    ctx == C_NULL && throw(_TLSFailure("SSL_CTX_new failed: " * _ssl_error_queue()))
    try
        for ctrl in (_SSL_CTRL_SET_MIN_PROTO_VERSION, _SSL_CTRL_SET_MAX_PROTO_VERSION)
            r = ccall((:SSL_CTX_ctrl, libssl), Clong, (Ptr{Cvoid}, Cint, Clong, Ptr{Cvoid}),
                      ctx, ctrl, _TLS1_2_VERSION, C_NULL)
            r == 1 || throw(_TLSFailure("cannot restrict the protocol to TLS 1.2: " *
                                        _ssl_error_queue()))
        end
        '\0' in ciphers && throw(ArgumentError("cipher list contains a null character"))
        r = ccall((:SSL_CTX_set_cipher_list, libssl), Cint, (Ptr{Cvoid}, Cstring),
                  ctx, ciphers)
        r == 1 || throw(ArgumentError("OpenSSL accepts none of the cipher suites in " *
                                      "$(repr(ciphers)): " * _ssl_error_queue()))
        if security_level !== nothing
            0 <= security_level <= 5 || throw(ArgumentError(
                "OpenSSL security level must be between 0 and 5: $security_level"))
            ccall((:SSL_CTX_set_security_level, libssl), Cvoid, (Ptr{Cvoid}, Cint),
                  ctx, security_level)
        end
        options == 0 || ccall((:SSL_CTX_set_options, libssl), UInt64, (Ptr{Cvoid}, UInt64),
                              ctx, options)
    catch
        _ssl_ctx_free(ctx)
        rethrow()
    end
    return ctx
end

_ssl_ctx_free(ctx::Ptr{Cvoid}) = ccall((:SSL_CTX_free, libssl), Cvoid, (Ptr{Cvoid},), ctx)

# Installs `_psk_client_callback` on a client context.
function _ssl_ctx_use_psk_client!(ctx::Ptr{Cvoid})
    cb = @cfunction(_psk_client_callback, Cuint,
                    (Ptr{Cvoid}, Ptr{UInt8}, Ptr{UInt8}, Cuint, Ptr{UInt8}, Cuint))
    ccall((:SSL_CTX_set_psk_client_callback, libssl), Cvoid, (Ptr{Cvoid}, Ptr{Cvoid}), ctx, cb)
    return ctx
end

# One TLS connection on memory BIOs (see the file header). `appdata` (mutable, or
# `nothing`) is kept alive by the session and reachable from OpenSSL callbacks through
# ex_data slot 0.
mutable struct _TLSSession
    ssl::Ptr{Cvoid}              # C_NULL once freed
    rbio::Ptr{Cvoid}             # socket -> OpenSSL; owned by `ssl`
    wbio::Ptr{Cvoid}             # OpenSSL -> socket; owned by `ssl`
    const lock::ReentrantLock
    const appdata::Any
    const buf::Vector{UInt8}     # scratch buffer for SSL_read
    peer_closed::Bool            # close_notify received
end

function _TLSSession(ctx::Ptr{Cvoid}, mode::Symbol, appdata = nothing)
    mode in (:client, :server) || throw(ArgumentError("mode must be :client or :server: $mode"))
    _ssl_clear_errors()
    ssl = ccall((:SSL_new, libssl), Ptr{Cvoid}, (Ptr{Cvoid},), ctx)
    ssl == C_NULL && throw(_TLSFailure("SSL_new failed: " * _ssl_error_queue()))
    meth = ccall((:BIO_s_mem, libcrypto), Ptr{Cvoid}, ())
    rbio = ccall((:BIO_new, libcrypto), Ptr{Cvoid}, (Ptr{Cvoid},), meth)
    wbio = ccall((:BIO_new, libcrypto), Ptr{Cvoid}, (Ptr{Cvoid},), meth)
    if rbio == C_NULL || wbio == C_NULL
        msg = _ssl_error_queue()
        rbio == C_NULL || ccall((:BIO_free, libcrypto), Cint, (Ptr{Cvoid},), rbio)
        wbio == C_NULL || ccall((:BIO_free, libcrypto), Cint, (Ptr{Cvoid},), wbio)
        ccall((:SSL_free, libssl), Cvoid, (Ptr{Cvoid},), ssl)
        throw(_TLSFailure("BIO_new failed: " * msg))
    end
    ccall((:SSL_set_bio, libssl), Cvoid, (Ptr{Cvoid}, Ptr{Cvoid}, Ptr{Cvoid}), ssl, rbio, wbio)
    if mode === :client
        ccall((:SSL_set_connect_state, libssl), Cvoid, (Ptr{Cvoid},), ssl)
    else
        ccall((:SSL_set_accept_state, libssl), Cvoid, (Ptr{Cvoid},), ssl)
    end
    s = _TLSSession(ssl, rbio, wbio, ReentrantLock(), appdata, Vector{UInt8}(undef, 16384), false)
    if appdata !== nothing
        ccall((:SSL_set_ex_data, libssl), Cint, (Ptr{Cvoid}, Cint, Ptr{Cvoid}),
              ssl, 0, pointer_from_objref(appdata))
    end
    # Safety net for sessions that are dropped without `_tls_free!`; nothing else can
    # reference the session at that point, so no lock is needed.
    finalizer(s) do s
        s.ssl == C_NULL || ccall((:SSL_free, libssl), Cvoid, (Ptr{Cvoid},), s.ssl)
        s.ssl = C_NULL
    end
    return s
end

# Frees the OpenSSL objects; afterwards every operation throws `IOError`. Idempotent.
function _tls_free!(s::_TLSSession)
    lock(s.lock) do
        s.ssl == C_NULL && return nothing
        ccall((:SSL_free, libssl), Cvoid, (Ptr{Cvoid},), s.ssl)
        s.ssl = C_NULL
        s.rbio = C_NULL
        s.wbio = C_NULL
    end
    return nothing
end

function _check_session(s::_TLSSession)
    s.ssl == C_NULL && throw(Base.IOError("TLS session is closed", 0))
    return nothing
end

# Negotiated protocol and cipher suite, e.g. ("TLSv1.2", "PSK-AES256-CBC-SHA384").
function _tls_negotiated(s::_TLSSession)
    lock(s.lock) do
        _check_session(s)
        v = unsafe_string(ccall((:SSL_get_version, libssl), Cstring, (Ptr{Cvoid},), s.ssl))
        c = ccall((:SSL_get_current_cipher, libssl), Ptr{Cvoid}, (Ptr{Cvoid},), s.ssl)
        name = c == C_NULL ? "" :
               unsafe_string(ccall((:SSL_CIPHER_get_name, libssl), Cstring, (Ptr{Cvoid},), c))
        return v, name
    end
end

# Under s.lock: feeds ciphertext into the input BIO.
function _tls_feed!(s::_TLSSession, bytes::Vector{UInt8})
    isempty(bytes) && return nothing
    n = ccall((:BIO_write, libcrypto), Cint, (Ptr{Cvoid}, Ptr{UInt8}, Cint),
              s.rbio, bytes, length(bytes))
    n == length(bytes) || throw(_TLSFailure("BIO_write took $n of $(length(bytes)) bytes"))
    return nothing
end

# Under s.lock: takes all ciphertext that OpenSSL has produced.
function _tls_take_output!(s::_TLSSession)
    n = ccall((:BIO_ctrl_pending, libcrypto), Csize_t, (Ptr{Cvoid},), s.wbio)
    out = Vector{UInt8}(undef, n)
    n == 0 && return out
    r = ccall((:BIO_read, libcrypto), Cint, (Ptr{Cvoid}, Ptr{UInt8}, Cint), s.wbio, out, n)
    r == n || throw(_TLSFailure("BIO_read returned $r of $n pending bytes"))
    return out
end

# Runs the handshake over `sock`, blocking only the calling task. Throws `_TLSFailure`
# when OpenSSL rejects the handshake (after sending its alert to the peer), `EOFError`
# or `IOError` when the socket ends first.
function _tls_handshake!(s::_TLSSession, sock::TCPSocket)
    while true
        done, err, msg = lock(s.lock) do
            _check_session(s)
            _ssl_clear_errors()
            r = ccall((:SSL_do_handshake, libssl), Cint, (Ptr{Cvoid},), s.ssl)
            e = r == 1 ? _SSL_ERROR_NONE : ccall((:SSL_get_error, libssl), Cint,
                                                 (Ptr{Cvoid}, Cint), s.ssl, r)
            m = e in (_SSL_ERROR_NONE, _SSL_ERROR_WANT_READ) ? "" : _ssl_error_text(e)
            out = _tls_take_output!(s)
            isempty(out) || write(sock, out)
            r == 1, e, m
        end
        done && return nothing
        err == _SSL_ERROR_WANT_READ || throw(_TLSFailure(msg))
        eof(sock) && throw(EOFError())
        bytes = readavailable(sock)
        lock(s.lock) do
            _check_session(s)
            _tls_feed!(s, bytes)
        end
    end
end

# Feeds ciphertext read from `sock` and appends all plaintext it completes to `out`.
# Sets `s.peer_closed` on close_notify. A TLS error throws `IOError` (after the alert
# OpenSSL produced has been sent).
function _tls_receive!(out::Vector{UInt8}, s::_TLSSession, sock::TCPSocket, bytes::Vector{UInt8})
    lock(s.lock) do
        _check_session(s)
        _tls_feed!(s, bytes)
        _ssl_clear_errors()
        failure = ""
        buf = s.buf
        while true
            n = ccall((:SSL_read, libssl), Cint, (Ptr{Cvoid}, Ptr{UInt8}, Cint),
                      s.ssl, buf, length(buf))
            if n > 0
                append!(out, view(buf, 1:n))
                continue
            end
            e = ccall((:SSL_get_error, libssl), Cint, (Ptr{Cvoid}, Cint), s.ssl, n)
            e == _SSL_ERROR_WANT_READ && break
            if e == _SSL_ERROR_ZERO_RETURN
                s.peer_closed = true
                break
            end
            failure = _ssl_error_text(e)
            break
        end
        reply = _tls_take_output!(s)
        isempty(reply) || write(sock, reply)
        isempty(failure) || throw(Base.IOError("TLS: " * failure, 0))
    end
    return out
end

# Reads from `sock` until `out` holds at least `n` bytes of plaintext. `EOFError` if the
# peer ends the connection first.
function _tls_read_exact!(out::Vector{UInt8}, s::_TLSSession, sock::TCPSocket, n::Integer)
    while length(out) < n
        s.peer_closed && throw(EOFError())
        eof(sock) && throw(EOFError())
        _tls_receive!(out, s, sock, readavailable(sock))
    end
    return out
end

# Encrypts `data` and writes the resulting records to `sock`. `IOError` on failure.
function _tls_send(s::_TLSSession, sock::TCPSocket, data::AbstractVector{UInt8})
    isempty(data) && return nothing
    d = data isa Vector{UInt8} ? data : Vector{UInt8}(data)
    lock(s.lock) do
        _check_session(s)
        _ssl_clear_errors()
        n = ccall((:SSL_write, libssl), Cint, (Ptr{Cvoid}, Ptr{UInt8}, Cint), s.ssl, d, length(d))
        if n != length(d)
            e = ccall((:SSL_get_error, libssl), Cint, (Ptr{Cvoid}, Cint), s.ssl, n)
            throw(Base.IOError("TLS: sending failed: " * _ssl_error_text(e), 0))
        end
        write(sock, _tls_take_output!(s))
    end
    return nothing
end
