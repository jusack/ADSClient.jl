# Gemeinsamer Testcode: lädt den Mockserver und stellt Hilfsfunktionen bereit.

@testmodule MockSetup begin
    include(joinpath(@__DIR__, "mockserver", "MockServer.jl"))

    using Sockets
    using BeckhoffADS
    using BeckhoffADS: AMS_TCP_HEADER_SIZE, decode_tcp_header, decode_frame, encode_frame,
                       AMS_REQUEST

    "Feste Client-NetId für die Tests."
    const CLIENT_NETID = netid"10.0.0.1.1.1"

    "Verbindung zum Mockserver (Zeitgrenze 2 s, sofern nicht anders angegeben)."
    connect(server; timeout = 2, kw...) =
        ADSConnection(server.netid, server.port; host = "127.0.0.1",
                      tcp_port = server.tcp_port, local_netid = CLIENT_NETID, timeout, kw...)

    "Transport zum Mockserver."
    transport(server; kw...) =
        BeckhoffADS.TCPTransport("127.0.0.1", server.tcp_port; local_netid = CLIENT_NETID, kw...)

    "Zieladresse des Mockservers."
    target(server) = AmsAddr(server.netid, server.port)

    "Liest einen vollständigen Frame von einem rohen Socket."
    function read_frame(sock)
        hdr = read(sock, AMS_TCP_HEADER_SIZE)
        length(hdr) == AMS_TCP_HEADER_SIZE || throw(EOFError())
        len = decode_tcp_header(hdr)
        body = read(sock, len)
        length(body) == len || throw(EOFError())
        return decode_frame(vcat(hdr, body))
    end

    "Rohe Anfrage über einen Socket: sendet und liest die Antwort (Kopf, Nutzdaten)."
    function raw_request(sock, target::AmsAddr, cmd, payload; invokeid = 1,
                         source = AmsAddr(CLIENT_NETID, 30000))
        write(sock, encode_frame(target, source, cmd, AMS_REQUEST, invokeid, payload))
        return read_frame(sock)
    end

    "Wartet höchstens `secs` Sekunden, bis `f()` wahr ist; liefert das Ergebnis von `f()`."
    function waitfor(f, secs = 5.0)
        timedwait(f, secs; pollint = 0.005)
        return f()
    end
end
