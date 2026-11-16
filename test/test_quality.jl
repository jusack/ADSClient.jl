@testitem "Aqua" tags = [:quality] begin
    using Aqua
    Aqua.test_all(BeckhoffADS)
end

@testitem "Generic axes: offset arrays and views" tags = [:unit] begin
    using OffsetArrays
    using BeckhoffADS: decode, encode, PLCArray, PLCPrim, PLCRaw, PLCString, SymbolInfo,
                       parse_symbol_entry, encode_symbol_entry, decode_frame, encode_frame,
                       encode_write_request, decode_write_request, encode_readwrite_request,
                       decode_readwrite_request, decode_read_response, encode_read_response

    # The same bytes behind shifted axes, a view and both.
    wraps(b) = (OffsetArray(b, -3), view(vcat(0xAA, b, 0xBB), 2:length(b)+1),
                OffsetArray(view(vcat(0xAA, b, 0xBB), 2:length(b)+1), 10))

    bytes = encode(Int32(-123456))
    for b in wraps(bytes)
        @test decode(Int32, b) == -123456
        @test decode(PLCPrim{Int32}(), b) == -123456
        @test decode(PLCRaw(4), b) == bytes
    end
    for b in wraps(encode(PLCString(5), "abc"))
        @test decode(PLCString(5), b) == "abc"
        @test decode(PLCString(5), b; encoding = :utf8) == "abc"
    end
    for b in wraps(encode(PLCString(3; wide = true), "añ€"))
        @test decode(PLCString(3; wide = true), b) == "añ€"
    end

    # Arrays: values in any array type give the same bytes; decoding ignores the axes of
    # the byte vector.
    pt = PLCArray(PLCPrim{Int16}(), 4)
    x = Int16[1, 2, 3, 4]
    ref = encode(pt, x)
    @test encode(pt, OffsetArray(x, -1)) == ref
    @test encode(pt, view(Int16[0, 1, 2, 3, 4, 9], 2:5)) == ref
    @test encode(pt, 1:4) == ref
    @test all(b -> decode(pt, b) == x, wraps(ref))
    pt2 = PLCArray(PLCPrim{Float32}(), (2, 3))
    m = Float32[1 2 3; 4 5 6]
    ref2 = encode(pt2, m)
    @test encode(pt2, OffsetArray(m, -1, 2)) == ref2
    @test encode(pt2, view(m, :, :)) == ref2
    @test encode(pt2, PermutedDimsArray(permutedims(m), (2, 1))) == ref2
    @test all(b -> decode(pt2, b) == m, wraps(ref2))
    @test all(b -> encode(PLCRaw(4), b) == bytes, wraps(bytes))

    # Protocol encoders and decoders
    data = UInt8[1, 2, 3]
    wreq = encode_write_request(0x4020, 7, data)
    rwreq = encode_readwrite_request(0x4020, 7, 10, data)
    rresp = encode_read_response(0, data)
    for d in wraps(data)
        @test encode_write_request(0x4020, 7, d) == wreq
        @test encode_readwrite_request(0x4020, 7, 10, d) == rwreq
        @test encode_read_response(0, d) == rresp
    end
    @test all(b -> decode_write_request(b) == decode_write_request(wreq), wraps(wreq))
    @test all(b -> decode_readwrite_request(b) == decode_readwrite_request(rwreq), wraps(rwreq))
    @test all(b -> decode_read_response(b) == decode_read_response(rresp), wraps(rresp))
    a, s = AmsAddr("5.1.2.3.1.1", 851), AmsAddr("10.0.0.2.1.1", 30000)
    frame = encode_frame(a, s, 3, 0x0004, 9, wreq)
    @test all(d -> encode_frame(a, s, 3, 0x0004, 9, d) == frame, wraps(wreq))
    @test all(b -> decode_frame(b) == decode_frame(frame), wraps(frame))
    info = SymbolInfo("MAIN.x", "INT", 2, 0x4020, 0, 2, 0, "comment")
    @test all(b -> parse_symbol_entry(b) == info, wraps(encode_symbol_entry(info)))
end

@testitem "Generic axes: access through a connection" tags = [:integration] setup = [MockSetup] begin
    using OffsetArrays
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    MockServer.add_typed_symbol!(server, "GVL.a", "DINT", 1)
    MockServer.add_typed_symbol!(server, "GVL.b", "DINT", 2)
    MockServer.add_typed_symbol!(server, "GVL.arr", "ARRAY [0..3] OF INT", Int16[1, 2, 3, 4])
    plc = MockSetup.connect(server)
    try
        # Raw data and array values in any array type
        write(plc, 0x4020, 0, OffsetArray(UInt8[1, 2, 3, 4], -2))
        @test read(plc, 0x4020, 0, 4) == UInt8[1, 2, 3, 4]
        write(plc, 0x4020, 0, view(UInt8[0, 9, 8, 7, 6, 0], 2:5))
        buf = OffsetArray(zeros(UInt8, 4), 5)
        @test read!(plc, 0x4020, 0, buf) === buf
        @test collect(buf) == UInt8[9, 8, 7, 6] && axes(buf) == (6:9,)
        vbuf = view(zeros(UInt8, 6), 2:5)
        @test read!(plc, 0x4020, 0, vbuf) == UInt8[9, 8, 7, 6]
        @test BeckhoffADS.readwrite(plc, 0xF080, 1, 8, OffsetArray(vcat(BeckhoffADS.encode(UInt32(0x4020)),
                        BeckhoffADS.encode(UInt32(0)), BeckhoffADS.encode(UInt32(4))), 3))[5:8] == UInt8[9, 8, 7, 6]
        write(plc, "GVL.arr", OffsetArray(Int16[5, 6, 7, 8], -1))
        @test read(plc, "GVL.arr") == Int16[5, 6, 7, 8]
        write(plc, "GVL.arr", view(Int16[0, 4, 3, 2, 1], 2:5))
        @test read(plc, "GVL.arr") == Int16[4, 3, 2, 1]

        # Lists of names are 1-based by declaration
        names = ["GVL.a", "GVL.b"]
        @test read(plc, view(["x", "GVL.a", "GVL.b"], 2:3)) == Any[1, 2]
        msg = "offset arrays are not supported"
        @test_throws msg read(plc, OffsetArray(names, -1))
        @test_throws msg write(plc, OffsetArray(["GVL.a" => 1, "GVL.b" => 2], 3))
        @test_throws msg SymbolGroup(plc, OffsetArray(names, 1))
        g = SymbolGroup(plc, names)
        @test_throws msg read!(g, OffsetArray(Vector{Any}(undef, 2), -1))
        @test read!(g, view(Vector{Any}(undef, 4), 2:3)) == Any[1, 2]
    finally
        close(plc)
        close(server)
    end
end

@testitem "Error messages for wrong arguments" tags = [:integration] setup = [MockSetup] begin
    using Dates
    using BeckhoffADS: encode, decode, PLCString, PLCArray, PLCPrim, parse_plctype, symbol,
                       timeout!, sum_read
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    MockServer.add_typed_symbol!(server, "GVL.n", "INT", 5)
    MockServer.add_typed_symbol!(server, "GVL.s", "STRING(4)", "ab")
    plc = MockSetup.connect(server)
    try
        @test_throws "AmsNetId needs exactly 6 dot-separated numbers" AmsNetId("1.2.3")
        @test_throws "is greater than 255" AmsNetId("1.2.3.4.5.256")
        @test_throws "TCP port outside 1–65535" BeckhoffADS.TCPTransport("127.0.0.1", 0)
        @test_throws "duration must be finite and > 0" timeout!(plc, 0)
        @test_throws "duration must be finite and > 0" timeout!(plc, Millisecond(-5))
        @test_throws "unknown string encoding :latin1" encode(PLCString(4), "a"; encoding = :latin1)
        @test_throws "text does not fit into STRING(4)" write(plc, "GVL.s", "abcde")
        @test_throws "cannot be represented in Windows-1252" write(plc, "GVL.s", "aλ")
        @test_throws "string contains a null character" encode(PLCString(4), "a\0b")
        @test_throws "array has size (3,), the PLC variable (4,)" encode(PLCArray(PLCPrim{Int16}(), 4), Int16[1, 2, 3])
        @test_throws "expected 2 bytes, got 3" decode(Int16, UInt8[1, 2, 3])
        @test_throws "has 2 bytes, the PLC reports 4 bytes" parse_plctype("INT", 4)
        @test_throws "GVL.n is INT (Julia: Int16) and cannot be read as String" read(plc, "GVL.n", String)
        @test_throws "Int32 has 4 bytes, the PLC variable (INT) 2 bytes" symbol(plc, "GVL.n", Int32)
        @test_throws "value of type String cannot be encoded as PLCPrim(Int16)" write(plc, "GVL.n", "x")
        @test_throws "onerror must be :throw or :return, not :ignore" read(plc, ["GVL.n"]; onerror = :ignore)
        @test_throws "values has 1 entries, the group 2" read!(SymbolGroup(plc, ["GVL.n", "GVL.s"]), Any[0])
        @test_throws "max_entries must be ≥ 1" sum_read(plc, [(0x4020, 0, 1)]; max_entries = 0)
        @test_throws "negative read length" read(plc, 0x4020, 0, -1)
        @test_throws "0x0710" read(plc, "GVL.missing")
        @test_throws "1 entries failed" read(plc, ["GVL.n", "GVL.missing"])
    finally
        close(plc)
        close(server)
    end
end
