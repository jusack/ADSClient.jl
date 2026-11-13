@testitem "Codec: Grundtypen" tags = [:unit] begin
    using BeckhoffADS: plc_sizeof, decode, encode, PLCPrimitive

    @test plc_sizeof(Bool) == 1
    @test plc_sizeof(Int16) == 2
    @test plc_sizeof(Float64) == 8

    # Feste Bytefolgen (Little-Endian).
    @test encode(Int16(-2)) == [0xfe, 0xff]
    @test encode(0x12345678) == [0x78, 0x56, 0x34, 0x12]
    @test encode(1.0f0) == [0x00, 0x00, 0x80, 0x3f]
    @test encode(1.0) == [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x3f]
    @test encode(true) == [0x01]
    @test encode(false) == [0x00]
    @test decode(Int32, [0xff, 0xff, 0xff, 0xff]) === Int32(-1)
    @test decode(UInt64, UInt8[1, 0, 0, 0, 0, 0, 0, 0x80]) === 0x8000000000000001
    @test decode(Float32, [0x00, 0x00, 0x80, 0x3f]) === 1.0f0
    @test decode(Bool, [0x02]) === true
    @test decode(Bool, [0x00]) === false
    @test decode(Int16, view(UInt8[9, 0xfe, 0xff, 9], 2:3)) === Int16(-2)

    for T in (Bool, Int8, Int16, Int32, Int64, UInt8, UInt16, UInt32, UInt64, Float32, Float64)
        @test T <: PLCPrimitive
        for x in (T === Bool ? (true, false) : (typemin(T), typemax(T), zero(T), one(T)))
            b = encode(x)
            @test length(b) == plc_sizeof(T)
            @test decode(T, b) === x
        end
        @test_throws ArgumentError decode(T, zeros(UInt8, plc_sizeof(T) + 1))
        @test_throws ArgumentError decode(T, UInt8[])
    end
    @test isnan(decode(Float64, encode(NaN)))
end
