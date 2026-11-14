@testitem "Codec: primitive types" tags = [:unit] begin
    using BeckhoffADS: plc_sizeof, decode, encode, PLCPrimitive

    @test plc_sizeof(Bool) == 1
    @test plc_sizeof(Int16) == 2
    @test plc_sizeof(Float64) == 8

    # Fixed byte sequences (little-endian).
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

@testitem "Codec: STRING (Windows-1252, UTF-8)" tags = [:unit] begin
    using BeckhoffADS: PLCString, decode, encode, plc_sizeof, juliatype

    s5 = PLCString(5)
    @test plc_sizeof(s5) == 6
    @test juliatype(s5) === String
    # Windows-1252 (default): ä = 0xE4, € = 0x80
    @test encode(s5, "Hä€") == [0x48, 0xe4, 0x80, 0x00, 0x00, 0x00]
    @test decode(s5, [0x48, 0xe4, 0x80, 0x00, 0x00, 0x00]) == "Hä€"
    # Garbage after the null byte is ignored
    @test decode(s5, [0x48, 0xe4, 0x80, 0x00, 0x41, 0x42]) == "Hä€"
    # No null byte in the buffer: the whole buffer is used
    @test decode(s5, [0x41, 0x42, 0x43, 0x44, 0x45, 0x46]) == "ABCDEF"
    @test decode(s5, zeros(UInt8, 6)) == ""
    # Exactly n bytes fit, n + 1 do not
    @test encode(s5, "ABCDE") == [0x41, 0x42, 0x43, 0x44, 0x45, 0x00]
    e = try encode(s5, "ABCDEF") catch ex ex end
    @test e isa ArgumentError && occursin("STRING(5)", e.msg)
    # Characters that cannot be represented, null character
    @test_throws ArgumentError encode(s5, "😀")
    @test_throws ArgumentError encode(s5, "\u0080")      # C1 character without a Windows-1252 code point
    @test_throws ArgumentError encode(s5, "a\0b")
    # Bytes 0x80–0xFF in both directions
    @test decode(PLCString(1), [0x8a, 0x00]) == "Š"
    @test decode(PLCString(1), [0x9f, 0x00]) == "Ÿ"
    @test decode(PLCString(2), [0xdf, 0xfc, 0x00]) == "ßü"
    for b in 0x80:0xff
        @test encode(PLCString(1), decode(PLCString(1), [b, 0x00])) == [b, 0x00]
    end
    # UTF-8
    @test encode(PLCString(6), "Hä€"; encoding = :utf8) ==
          [0x48, 0xc3, 0xa4, 0xe2, 0x82, 0xac, 0x00]
    @test decode(PLCString(6), [0x48, 0xc3, 0xa4, 0xe2, 0x82, 0xac, 0x00]; encoding = :utf8) == "Hä€"
    @test_throws ArgumentError encode(s5, "Hä€"; encoding = :utf8)       # 6 bytes > 5
    @test encode(PLCString(4), "😀"; encoding = :utf8) == [0xf0, 0x9f, 0x98, 0x80, 0x00]
    # STRING(0), wrong buffer size, unknown encoding
    @test encode(PLCString(0), "") == [0x00]
    @test decode(PLCString(0), [0x00]) == ""
    @test_throws ArgumentError decode(s5, zeros(UInt8, 5))
    @test_throws ArgumentError decode(s5, zeros(UInt8, 6); encoding = :latin1)
    @test_throws ArgumentError encode(s5, "a"; encoding = :ascii)
    @test_throws ArgumentError encode(s5, 42)
    @test_throws ArgumentError PLCString(-1)
end

@testitem "Codec: WSTRING (UTF-16LE)" tags = [:unit] begin
    using BeckhoffADS: PLCString, decode, encode, plc_sizeof

    w3 = PLCString(3; wide = true)
    @test plc_sizeof(w3) == 8
    # 😀 = U+1F600 = surrogate pair D83D DE00
    @test encode(w3, "a😀") == [0x61, 0x00, 0x3d, 0xd8, 0x00, 0xde, 0x00, 0x00]
    @test decode(w3, [0x61, 0x00, 0x3d, 0xd8, 0x00, 0xde, 0x00, 0x00]) == "a😀"
    @test encode(w3, "€ä") == [0xac, 0x20, 0xe4, 0x00, 0x00, 0x00, 0x00, 0x00]
    @test decode(w3, [0x41, 0x00, 0x00, 0x00, 0x42, 0x00, 0x43, 0x00]) == "A"     # garbage after it
    @test decode(PLCString(1; wide = true), [0x41, 0x00, 0x42, 0x00]) == "AB"     # without null
    @test encode(w3, "abc") == [0x61, 0x00, 0x62, 0x00, 0x63, 0x00, 0x00, 0x00]
    @test_throws ArgumentError encode(w3, "abcd")
    @test_throws ArgumentError encode(w3, "ab😀")       # 4 code units
    @test_throws ArgumentError encode(w3, "a\0")
    @test_throws ArgumentError decode(w3, zeros(UInt8, 7))
end

@testitem "Codec: time types" tags = [:unit] begin
    using Dates
    using BeckhoffADS: PLCTime, decode, encode, plc_sizeof, juliatype, plctype

    T = PLCTime(Millisecond)
    @test plc_sizeof(T) == 4 && juliatype(T) === Millisecond
    @test encode(T, Millisecond(0)) == [0, 0, 0, 0]
    @test encode(T, Millisecond(typemax(UInt32))) == [0xff, 0xff, 0xff, 0xff]
    @test decode(T, [0xff, 0xff, 0xff, 0xff]) == Millisecond(4294967295)
    @test encode(T, Second(5)) == [0x88, 0x13, 0x00, 0x00]
    @test_throws ArgumentError encode(T, Millisecond(-1))
    @test_throws ArgumentError encode(T, Millisecond(2^32))
    @test_throws InexactError encode(T, Microsecond(1500))
    @test encode(Millisecond(5000)) == [0x88, 0x13, 0x00, 0x00]
    @test decode(Millisecond, [0x88, 0x13, 0x00, 0x00]) == Millisecond(5000)

    TOD = PLCTime(Time)
    @test encode(TOD, Time(0)) == [0, 0, 0, 0]
    @test encode(TOD, Time(23, 59, 59, 999)) == [0xff, 0x5b, 0x26, 0x05]   # 86399999 ms
    @test decode(TOD, [0xff, 0x5b, 0x26, 0x05]) == Time(23, 59, 59, 999)
    @test_throws ArgumentError decode(TOD, [0x00, 0x5c, 0x26, 0x05])        # 24:00:00
    @test_throws ArgumentError encode(TOD, Time(1, 2, 3, 4, 5))             # µs
    @test decode(Time, [0x10, 0x27, 0x00, 0x00]) == Time(0, 0, 10)

    D = PLCTime(Date)
    @test encode(D, Date(1970, 1, 1)) == [0, 0, 0, 0]
    @test encode(D, Date(2000, 1, 1)) == [0x80, 0x43, 0x6d, 0x38]           # 946684800 s
    @test decode(D, [0x80, 0x43, 0x6d, 0x38]) == Date(2000, 1, 1)
    @test decode(D, [0x90, 0x51, 0x6d, 0x38]) == Date(2000, 1, 1)           # +3600 s: start of day
    @test decode(D, [0xff, 0xff, 0xff, 0xff]) == Date(2106, 2, 7)
    @test_throws ArgumentError encode(D, Date(1969, 12, 31))
    @test_throws ArgumentError encode(D, Date(2106, 2, 8))

    DT = PLCTime(DateTime)
    @test encode(DT, DateTime(2000, 1, 1)) == [0x80, 0x43, 0x6d, 0x38]
    @test encode(DT, DateTime(2106, 2, 7, 6, 28, 15)) == [0xff, 0xff, 0xff, 0xff]
    @test decode(DT, [0xff, 0xff, 0xff, 0xff]) == DateTime(2106, 2, 7, 6, 28, 15)
    @test decode(DT, [0x81, 0x43, 0x6d, 0x38]) == DateTime(2000, 1, 1, 0, 0, 1)
    @test encode(DT, Date(2000, 1, 1)) == [0x80, 0x43, 0x6d, 0x38]
    @test_throws ArgumentError encode(DT, DateTime(2106, 2, 7, 6, 28, 16))
    @test_throws ArgumentError encode(DT, DateTime(1969, 12, 31, 23, 59, 59))
    @test_throws ArgumentError encode(DT, DateTime(2000, 1, 1, 0, 0, 0, 1))

    L = PLCTime(Nanosecond)
    @test plc_sizeof(L) == 8
    @test encode(L, Nanosecond(1)) == [1, 0, 0, 0, 0, 0, 0, 0]
    @test encode(L, Millisecond(1)) == [0x40, 0x42, 0x0f, 0, 0, 0, 0, 0]
    @test encode(L, Nanosecond(typemax(Int64))) == [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f]
    @test decode(L, UInt8[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f]) == Nanosecond(typemax(Int64))
    @test_throws ArgumentError decode(L, UInt8[0, 0, 0, 0, 0, 0, 0, 0x80])
    @test_throws ArgumentError encode(L, Nanosecond(-1))

    @test plctype(Date) === PLCTime(Date)
    @test plc_sizeof(Nanosecond) == 8 && plc_sizeof(DateTime) == 4
    @test_throws ArgumentError encode(D, DateTime(2000, 1, 1))
    @test_throws ArgumentError plctype(String)
end

@testitem "Codec: arrays (order 1D/2D/3D, strings)" tags = [:unit] begin
    using Dates
    using BeckhoffADS: PLCArray, PLCPrim, PLCString, PLCTime, decode, encode, plc_sizeof, juliatype

    a1 = PLCArray(PLCPrim(Int16), 3)
    @test plc_sizeof(a1) == 6 && juliatype(a1) === Vector{Int16}
    @test encode(a1, [1, -2, 3]) == [0x01, 0x00, 0xfe, 0xff, 0x03, 0x00]
    @test decode(a1, [0x01, 0x00, 0xfe, 0xff, 0x03, 0x00]) == Int16[1, -2, 3]
    @test_throws ArgumentError encode(a1, [1, 2])
    @test_throws InexactError encode(a1, [1, 2, 70000])

    # ARRAY [1..2, 0..2] OF INT: in the PLC the last index varies fastest,
    # memory = [1,0] [1,1] [1,2] [2,0] [2,1] [2,2].
    a2 = PLCArray(PLCPrim(Int16), (2, 3); lower = (1, 0))
    @test a2.lower == (1, 0)
    @test juliatype(a2) === Matrix{Int16}
    bytes = UInt8[1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0]
    m = decode(a2, bytes)
    @test m == Int16[1 2 3; 4 5 6]
    @test m[2, 1] == 4                 # PLC element [2, 0]
    @test encode(a2, Int16[1 2 3; 4 5 6]) == bytes
    @test_throws ArgumentError encode(a2, Int16[1 2; 3 4; 5 6])

    # 3D: ARRAY [0..1, 0..2, 0..3] OF BYTE, byte k = i*12 + j*4 + l
    a3 = PLCArray(PLCPrim(UInt8), (2, 3, 4))
    raw = UInt8.(0:23)
    A = decode(a3, raw)
    @test size(A) == (2, 3, 4)
    @test all(A[i+1, j+1, l+1] == i * 12 + j * 4 + l for i in 0:1, j in 0:2, l in 0:3)
    @test encode(a3, A) == raw

    # Arrays of strings, time, WSTRING
    as = PLCArray(PLCString(3), 2)
    @test encode(as, ["ab", "€"]) == [0x61, 0x62, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00]
    @test decode(as, [0x61, 0x62, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00]) == ["ab", "€"]
    @test juliatype(as) === Vector{String}
    @test_throws ArgumentError encode(as, ["abcd", ""])
    at = PLCArray(PLCTime(Millisecond), 2)
    @test decode(at, UInt8[0x01, 0, 0, 0, 0x02, 0, 0, 0]) == [Millisecond(1), Millisecond(2)]
    aw = PLCArray(PLCString(1; wide = true), (1, 2))
    @test decode(aw, UInt8[0x41, 0, 0, 0, 0x42, 0, 0, 0]) == ["A" "B"]
    # Array of arrays
    aa = PLCArray(PLCArray(PLCPrim(UInt8), 2), 2)
    @test decode(aa, UInt8[1, 2, 3, 4]) == [UInt8[1, 2], UInt8[3, 4]]
    @test_throws ArgumentError PLCArray(PLCPrim(Int16), (0,))
end

@testitem "Codec: parse_plctype" tags = [:unit] begin
    using Dates
    using BeckhoffADS: parse_plctype, PLCPrim, PLCString, PLCTime, PLCArray, PLCRaw, juliatype

    for (name, T) in (("BOOL", Bool), ("BYTE", UInt8), ("USINT", UInt8), ("SINT", Int8),
                      ("WORD", UInt16), ("UINT", UInt16), ("INT", Int16), ("DWORD", UInt32),
                      ("UDINT", UInt32), ("DINT", Int32), ("LWORD", UInt64), ("ULINT", UInt64),
                      ("LINT", Int64), ("REAL", Float32), ("LREAL", Float64))
        @test parse_plctype(name, sizeof(T)) === PLCPrim{T}()
    end
    for (name, T, n) in (("TIME", Millisecond, 4), ("TOD", Time, 4), ("TIME_OF_DAY", Time, 4),
                         ("DATE", Date, 4), ("DT", DateTime, 4), ("DATE_AND_TIME", DateTime, 4),
                         ("LTIME", Nanosecond, 8))
        @test parse_plctype(name, n) === PLCTime{T}()
    end
    @test parse_plctype(" int ", 2) === PLCPrim{Int16}()
    @test parse_plctype("Time_Of_Day", 4) === PLCTime{Time}()
    @test parse_plctype("STRING(80)", 81) == PLCString(80)
    @test parse_plctype("STRING", 81) == PLCString(80)
    @test parse_plctype("string( 20 )", 21) == PLCString(20)
    @test parse_plctype("STRING[20]", 21) == PLCString(20)
    @test parse_plctype("WSTRING", 162) == PLCString(80; wide = true)
    @test parse_plctype("WSTRING(10)", 22) == PLCString(10; wide = true)

    a = parse_plctype("ARRAY [0..9] OF INT", 20)
    @test a == PLCArray(PLCPrim(Int16), (10,); lower = (0,))
    @test juliatype(a) === Vector{Int16}
    b = parse_plctype("array[1..2 , 0..3] of real", 32)
    @test b.dims == (2, 4) && b.lower == (1, 0) && juliatype(b) === Matrix{Float32}
    c = parse_plctype("ARRAY [0..4] OF STRING(20)", 105)
    @test c.elem == PLCString(20) && c.dims == (5,)
    d = parse_plctype("ARRAY [-5..5] OF DINT", 44)
    @test d.lower == (-5,) && d.dims == (11,)
    n = parse_plctype("ARRAY [0..1] OF ARRAY [0..2] OF INT", 12)
    @test n.elem isa PLCArray && juliatype(n) === Vector{Vector{Int16}}
    @test parse_plctype("ARRAY [0..1, 0..2, 0..3] OF BYTE", 24).dims == (2, 3, 4)

    # Unknown types: raw bytes
    @test parse_plctype("ST_Motor", 12) == PLCRaw(12)
    @test parse_plctype("E_State", 2) == PLCRaw(2)
    @test parse_plctype("POINTER TO INT", 8) == PLCRaw(8)
    @test parse_plctype("ARRAY [0..N] OF INT", 20) == PLCRaw(20)
    @test parse_plctype("ARRAY [0..9] OF ST_Foo", 70) == PLCRaw(70)
    @test parse_plctype("LDATE", 8) == PLCRaw(8)

    # Errors: size does not match, invalid specifications
    e = try parse_plctype("INT", 4) catch ex ex end
    @test e isa ArgumentError && occursin("2 bytes", e.msg) && occursin("4 bytes", e.msg)
    @test_throws ArgumentError parse_plctype("STRING(80)", 80)
    @test_throws ArgumentError parse_plctype("ARRAY [0..9] OF INT", 18)
    @test_throws ArgumentError parse_plctype("ARRAY [5..2] OF INT", 8)
    @test_throws ArgumentError parse_plctype("STRING(abc)", 4)
    @test_throws ArgumentError parse_plctype("INT", -1)
end

@testitem "Codec: PLCRaw, PLCPrim conversion, plctype" tags = [:unit] begin
    using BeckhoffADS: PLCRaw, PLCPrim, decode, encode, juliatype, plctype, plc_sizeof

    r = PLCRaw(3)
    @test juliatype(r) === Vector{UInt8} && plc_sizeof(r) == 3
    @test decode(r, view(UInt8[9, 1, 2, 3], 2:4)) == UInt8[1, 2, 3]
    @test encode(r, UInt8[1, 2, 3]) == UInt8[1, 2, 3]
    @test_throws ArgumentError encode(r, UInt8[1, 2])
    @test encode(PLCRaw(2), Int16(-2)) == [0xfe, 0xff]       # fixed-size value into an alias
    @test_throws ArgumentError encode(PLCRaw(2), Int32(1))

    p = PLCPrim(Int16)
    @test plctype(Int16) === p
    @test encode(p, 5) == [0x05, 0x00]
    @test encode(p, 3.0) == [0x03, 0x00]
    @test_throws InexactError encode(p, 70000)
    @test_throws InexactError encode(p, 2.5)
    @test_throws InexactError encode(PLCPrim(UInt8), -1)
    @test_throws InexactError encode(PLCPrim(Bool), 2)
    @test encode(PLCPrim(Bool), 1) == [0x01]
    @test encode(PLCPrim(Float32), 0.5) == [0x00, 0x00, 0x00, 0x3f]
    @test_throws ArgumentError encode(p, "1")
    @test decode(p, [0xfe, 0xff]) === Int16(-2)
    @test sprint(show, p) == "PLCPrim(Int16)"
end
