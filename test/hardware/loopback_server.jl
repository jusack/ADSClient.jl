# Minimal TLS 1.2 PSK server on 127.0.0.1 for the kit's loopback tests, built directly on
# libssl from OpenSSL_jll (memory BIOs over a Julia TCP socket). Used instead of
# `openssl s_server` because on Windows s_server only forwards data received from the
# client after something arrives on its own stdin, which makes it unusable as a scripted
# peer. Test use only: one cipher, one identity, no certificate.

module LoopbackServer

using OpenSSL_jll: libssl, libcrypto
using Sockets

const SSL_ERROR_WANT_READ = 2
const SSL_CTRL_SET_MIN_PROTO_VERSION = 123
const SSL_CTRL_SET_MAX_PROTO_VERSION = 124
const TLS1_2_VERSION = 0x0303
const BIO_CTRL_PENDING = 10

# Key and identity the PSK callback accepts. Set by `serve`; the callback cannot be a
# closure because it is passed to C.
const EXPECTED_KEY = Ref{Vector{UInt8}}(UInt8[])
const EXPECTED_IDENTITY = Ref{String}("")

function psk_server_cb(ssl::Ptr{Cvoid}, identity::Cstring, psk::Ptr{UInt8}, max_len::Cuint)::Cuint
    identity == C_NULL && return Cuint(0)
    unsafe_string(identity) == EXPECTED_IDENTITY[] || return Cuint(0)
    k = EXPECTED_KEY[]
    length(k) <= max_len || return Cuint(0)
    GC.@preserve k unsafe_copyto!(psk, pointer(k), length(k))
    return Cuint(length(k))
end

function ssl_errors()
    msgs = String[]
    while (e = ccall((:ERR_get_error, libcrypto), Culong, ())) != 0
        buf = zeros(UInt8, 256)
        ccall((:ERR_error_string_n, libcrypto), Cvoid, (Culong, Ptr{UInt8}, Csize_t), e, buf, length(buf))
        push!(msgs, unsafe_string(pointer(buf)))
    end
    return join(msgs, "; ")
end

mutable struct Conn
    sock::TCPSocket
    ctx::Ptr{Cvoid}
    ssl::Ptr{Cvoid}
    rbio::Ptr{Cvoid}
    wbio::Ptr{Cvoid}
    plain::Vector{UInt8}
    error::String
end

function new_conn(sock::TCPSocket, cipher::AbstractString)
    ctx = ccall((:SSL_CTX_new, libssl), Ptr{Cvoid}, (Ptr{Cvoid},),
                ccall((:TLS_server_method, libssl), Ptr{Cvoid}, ()))
    ctx == C_NULL && error("SSL_CTX_new failed: $(ssl_errors())")
    for op in (SSL_CTRL_SET_MIN_PROTO_VERSION, SSL_CTRL_SET_MAX_PROTO_VERSION)
        ccall((:SSL_CTX_ctrl, libssl), Clong, (Ptr{Cvoid}, Cint, Clong, Ptr{Cvoid}),
              ctx, op, TLS1_2_VERSION, C_NULL) == 1 || error("setting TLS 1.2 failed")
    end
    ccall((:SSL_CTX_set_cipher_list, libssl), Cint, (Ptr{Cvoid}, Cstring), ctx, cipher) == 1 ||
        error("SSL_CTX_set_cipher_list failed: $(ssl_errors())")
    cb = @cfunction(psk_server_cb, Cuint, (Ptr{Cvoid}, Cstring, Ptr{UInt8}, Cuint))
    ccall((:SSL_CTX_set_psk_server_callback, libssl), Cvoid, (Ptr{Cvoid}, Ptr{Cvoid}), ctx, cb)
    ssl = ccall((:SSL_new, libssl), Ptr{Cvoid}, (Ptr{Cvoid},), ctx)
    mem = ccall((:BIO_s_mem, libcrypto), Ptr{Cvoid}, ())
    rbio = ccall((:BIO_new, libcrypto), Ptr{Cvoid}, (Ptr{Cvoid},), mem)
    wbio = ccall((:BIO_new, libcrypto), Ptr{Cvoid}, (Ptr{Cvoid},), mem)
    ccall((:SSL_set_bio, libssl), Cvoid, (Ptr{Cvoid}, Ptr{Cvoid}, Ptr{Cvoid}), ssl, rbio, wbio)
    ccall((:SSL_set_accept_state, libssl), Cvoid, (Ptr{Cvoid},), ssl)
    return Conn(sock, ctx, ssl, rbio, wbio, UInt8[], "")
end

# Move TLS records produced by libssl to the socket.
function pump_out!(c::Conn)
    while true
        n = ccall((:BIO_ctrl, libcrypto), Clong, (Ptr{Cvoid}, Cint, Clong, Ptr{Cvoid}),
                  c.wbio, BIO_CTRL_PENDING, 0, C_NULL)
        n <= 0 && return
        buf = Vector{UInt8}(undef, n)
        got = ccall((:BIO_read, libcrypto), Cint, (Ptr{Cvoid}, Ptr{UInt8}, Cint), c.wbio, buf, n)
        got > 0 && isopen(c.sock) && write(c.sock, view(buf, 1:got))
    end
end

# Move bytes from the socket into libssl. Returns false at end of stream, including a
# reset by the client (the probe ends s_client by killing it).
function feed_in!(c::Conn)
    data = try
        eof(c.sock) && return false
        readavailable(c.sock)
    catch e
        e isa Base.IOError || rethrow()
        return false
    end
    ccall((:BIO_write, libcrypto), Cint, (Ptr{Cvoid}, Ptr{UInt8}, Cint), c.rbio, data, length(data))
    return true
end

function handshake!(c::Conn)
    while true
        r = ccall((:SSL_do_handshake, libssl), Cint, (Ptr{Cvoid},), c.ssl)
        pump_out!(c)
        r == 1 && return true
        err = ccall((:SSL_get_error, libssl), Cint, (Ptr{Cvoid}, Cint), c.ssl, r)
        if err != SSL_ERROR_WANT_READ || !feed_in!(c)
            c.error = "handshake failed: $(ssl_errors())"
            return false
        end
    end
end

"Read exactly `n` plaintext bytes; `nothing` if the connection ends first."
function tls_read(c::Conn, n::Integer)
    buf = Vector{UInt8}(undef, 16384)
    while length(c.plain) < n
        r = ccall((:SSL_read, libssl), Cint, (Ptr{Cvoid}, Ptr{UInt8}, Cint), c.ssl, buf, length(buf))
        if r > 0
            append!(c.plain, view(buf, 1:r))
            continue
        end
        err = ccall((:SSL_get_error, libssl), Cint, (Ptr{Cvoid}, Cint), c.ssl, r)
        pump_out!(c)
        (err == SSL_ERROR_WANT_READ && feed_in!(c)) || return nothing
    end
    out = c.plain[1:n]
    deleteat!(c.plain, 1:n)
    return out
end

function tls_write(c::Conn, data::AbstractVector{UInt8})
    d = collect(UInt8, data)
    r = ccall((:SSL_write, libssl), Cint, (Ptr{Cvoid}, Ptr{UInt8}, Cint), c.ssl, d, length(d))
    r == length(d) || error("SSL_write failed: $(ssl_errors())")
    pump_out!(c)
    return nothing
end

function free!(c::Conn)
    close(c.sock)
    ccall((:SSL_free, libssl), Cvoid, (Ptr{Cvoid},), c.ssl)   # also frees both BIOs
    ccall((:SSL_CTX_free, libssl), Cvoid, (Ptr{Cvoid},), c.ctx)
    return nothing
end

"""
    serve(handler, port; key, identity, cipher) -> Task

Accept one connection on 127.0.0.1:`port`, complete the TLS handshake and call
`handler(conn)` (use `tls_read` / `tls_write`). The socket is closed when the handler
returns. The task returns the handshake error message, or "" on success.
"""
function serve(handler, port::Integer; key::Vector{UInt8}, identity::String,
               cipher::String = "PSK-AES256-CBC-SHA384")
    EXPECTED_KEY[] = key
    EXPECTED_IDENTITY[] = identity
    server = listen(Sockets.localhost, port)
    return @async begin
        sock = accept(server)
        close(server)
        c = new_conn(sock, cipher)
        try
            handshake!(c) && handler(c)
        finally
            free!(c)
        end
        c.error
    end
end

end # module
