# STRUCT support: AdsDatatypeEntry, PLCStruct, type resolution, access by name.

@testitem "AdsDatatypeEntry: fixed byte sequence" tags = [:unit] begin
    using BeckhoffADS: DataTypeInfo, parse_datatype_entry, encode_datatype_entry,
                       DATATYPE_ENTRY_HEADER_SIZE

    u32(x) = reinterpret(UInt8, [htol(UInt32(x))])
    u16(x) = reinterpret(UInt8, [htol(UInt16(x))])
    # Member "x" : INT at offset 2: header (42 bytes), "x\0", "INT\0", "\0" = 49 bytes
    sub = vcat(u32(49), u32(1), u32(0xaabbccdd), u32(0), u32(2), u32(2), u32(2), u32(2),
               u16(1), u16(3), u16(0), u16(0), u16(0),
               codeunits("x"), 0x00, codeunits("INT"), 0x00, 0x00)
    @test length(sub) == 49
    # Type "ST_P", 4 bytes, comment "c", one member, 2 extra bytes: 42 + 8 + 49 + 2 = 101
    top = vcat(u32(101), u32(1), u32(0x11223344), u32(0), u32(4), u32(0), u32(65), u32(1),
               u16(4), u16(0), u16(1), u16(0), u16(1),
               codeunits("ST_P"), 0x00, 0x00, codeunits("c"), 0x00,
               sub, 0xde, 0xad)
    @test length(top) == 101 && DATATYPE_ENTRY_HEADER_SIZE == 42
    dt = parse_datatype_entry(top)
    @test dt.name == "ST_P" && dt.typename == "" && dt.comment == "c" && dt.size == 4
    @test dt.datatype == 65 && dt.flags == 1 && dt.hash == 0x11223344 && isempty(dt.arraydims)
    @test only(dt.subitems) == DataTypeInfo("x", "INT", 2; offset = 2, datatype = 2, flags = 2,
                                            hash = 0xaabbccdd)
    @test parse_datatype_entry(vcat(top, 0x01, 0x02)) == dt        # bytes after entryLength
    @test encode_datatype_entry(dt; extra = [0xde, 0xad]) == top
    @test occursin("ST_P", sprint(show, dt)) && occursin("1 members", sprint(show, dt))

    # Array type: ARRAY [-1..1] OF INT, lower bound as a signed 32-bit number
    arr = vcat(u32(59), u32(1), u32(0), u32(0), u32(6), u32(0), u32(2), u32(1),
               u16(3), u16(3), u16(0), u16(1), u16(0),
               codeunits("ARR"), 0x00, codeunits("INT"), 0x00, 0x00,
               u32(0xffffffff), u32(3))
    @test length(arr) == 59
    a = parse_datatype_entry(arr)
    @test a.arraydims == [(Int32(-1), UInt32(3))] && a.typename == "INT"
    @test encode_datatype_entry(a) == arr
    @test occursin("1-dim array", sprint(show, a))

    # Round trip of a nested entry with non-ASCII text
    n = DataTypeInfo("ST_Ä", "", 16; comment = "Größe", subitems = [
        DataTypeInfo("a", "ARRAY [0..1] OF ST_P", 8; arraydims = [(0, 2)]),
        DataTypeInfo("b", "LREAL", 8; offset = 8)])
    @test parse_datatype_entry(encode_datatype_entry(n)) == n
    @test hash(parse_datatype_entry(encode_datatype_entry(n))) == hash(n)
end

@testitem "AdsDatatypeEntry: broken lengths" tags = [:unit] begin
    using BeckhoffADS: DataTypeInfo, parse_datatype_entry, encode_datatype_entry, ProtocolError

    good = encode_datatype_entry(DataTypeInfo("ST_P", "", 4;
                                              subitems = [DataTypeInfo("x", "INT", 2)]))
    @test length(good) == 42 + 5 + 1 + 1 + (42 + 2 + 4 + 1)
    setu32(b, pos, n) = (c = copy(b); c[pos:pos+3] = reinterpret(UInt8, [htol(UInt32(n))]); c)
    setu16(b, pos, n) = (c = copy(b); c[pos:pos+1] = reinterpret(UInt8, [htol(UInt16(n))]); c)
    err(b) = try parse_datatype_entry(b); nothing catch e e end
    @test err(UInt8[]) isa ProtocolError
    @test err(good[1:30]) isa ProtocolError                     # header incomplete
    @test err(good[1:end-1]) isa ProtocolError                  # entryLength > data
    @test err(setu32(good, 1, 41)) isa ProtocolError            # smaller than the header
    @test err(setu32(good, 1, 0xffffffff)) isa ProtocolError
    @test err(setu32(good, 1, 50)) isa ProtocolError            # sub-item outside entryLength
    @test err(setu16(good, 33, 0xffff)) isa ProtocolError       # nameLength 65535
    @test err(setu16(good, 41, 2)) isa ProtocolError            # two sub-items, one present
    @test err(setu16(good, 39, 1)) isa ProtocolError            # array info missing
    nonull = copy(good); nonull[43 + 4] = 0x41                  # name without null
    @test err(nonull) isa ProtocolError
    # Sub-item with an entryLength beyond its parent
    e = err(setu32(good, 50, 200))
    @test e isa ProtocolError && occursin("member 1", e.msg)
    # Sub-items nested without bound
    deep = foldl((d, _) -> DataTypeInfo("s", "", 2; subitems = [d]), 1:40;
                 init = DataTypeInfo("x", "INT", 2))
    e = err(encode_datatype_entry(deep))
    @test e isa ProtocolError && occursin("nested deeper", e.msg)
end

@testitem "PLCStruct: layout, padding, errors" tags = [:unit] begin
    using BeckhoffADS: PLCStruct, PLCPrim, PLCString, PLCArray, PLCTime, PLCRaw, decode,
                       encode, juliatype, plc_sizeof
    using Dates

    pt = PLCStruct([(:b, 0, PLCPrim(Bool)), (:n, 4, PLCPrim(Int32)),
                    (:t, 8, PLCTime(Millisecond)), (:s, 12, PLCString(2))], 16; name = "ST_A")
    @test plc_sizeof(pt) == 16
    @test juliatype(pt) == @NamedTuple{b::Bool, n::Int32, t::Millisecond, s::String}
    @test sprint(show, pt) == "PLCStruct(ST_A: 4 members, 16 bytes)"
    # Padding bytes hold arbitrary values: ignored when reading, zero when writing
    raw = UInt8[0x01, 0xee, 0xee, 0xee, 0x02, 0x00, 0x00, 0x00, 0xe8, 0x03, 0x00, 0x00,
                0x61, 0x00, 0xee, 0xee]
    v = decode(pt, raw)
    @test v === (b = true, n = Int32(2), t = Millisecond(1000), s = "a")
    @test encode(pt, v) == replace(raw, 0xee => 0x00)
    @test encode(pt, (s = "a", t = Second(1), n = 2, b = true)) == encode(pt, v)  # any order
    @test pt == PLCStruct([(:b, 0, PLCPrim(Bool)), (:n, 4, PLCPrim(Int32)),
                           (:t, 8, PLCTime(Millisecond)), (:s, 12, PLCString(2))], 16;
                          name = "ST_A")
    @test hash(pt) == hash(PLCStruct([(:b, 0, PLCPrim(Bool)), (:n, 4, PLCPrim(Int32)),
                                      (:t, 8, PLCTime(Millisecond)), (:s, 12, PLCString(2))],
                                     16; name = "ST_A"))

    # Field mismatches name the field
    @test_throws "lacks member s" encode(pt, (b = true, n = 2, t = Second(1)))
    @test_throws "has no member x" encode(pt, (b = true, n = 2, t = Second(1), s = "", x = 1))
    @test_throws "member s: text does not fit" encode(pt, (b = true, n = 2, t = Second(1), s = "abc"))
    @test_throws InexactError encode(pt, (b = true, n = 2^40, t = Second(1), s = ""))
    @test_throws ArgumentError encode(pt, [1, 2, 3, 4])

    # Nested struct and array of structs; errors carry the path
    pnt = PLCStruct([(:x, 0, PLCPrim(Int16)), (:y, 2, PLCPrim(Int16))], 4; name = "ST_Pt")
    outer = PLCStruct([(:p, 0, pnt), (:a, 4, PLCArray(pnt, 2; lower = 1))], 12; name = "ST_O")
    val = (p = (x = Int16(1), y = Int16(2)), a = [(x = Int16(3), y = Int16(4)), (x = Int16(5), y = Int16(6))])
    @test decode(outer, encode(outer, val)) == val
    @test encode(outer, val) == UInt8[1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0]
    @test_throws "member p: value for ST_Pt lacks member y" encode(outer, (p = (x = 1,), a = val.a))
    @test_throws "member a: array has size" encode(outer, (p = val.p, a = val.a[1:1]))

    # Invalid descriptions
    @test_throws "duplicate member name" PLCStruct([(:a, 0, PLCPrim(Int8)), (:a, 1, PLCPrim(Int8))], 2)
    @test_throws "lies outside" PLCStruct([(:a, 1, PLCPrim(Int16))], 2)
    @test_throws "lies outside" PLCStruct([(:a, -1, PLCPrim(Int8))], 2)
    @test_throws "no type description" PLCStruct([(:a, 0, Int8)], 2)
    @test_throws ArgumentError PLCStruct((), -1)

    # UNION: readable, not writable
    u = PLCStruct([(:i, 0, PLCPrim(Int32)), (:f, 0, PLCPrim(Float32))], 4; name = "U_X")
    @test decode(u, encode(1.0f0)) === (i = reinterpret(Int32, 1.0f0), f = 1.0f0)
    @test_throws "overlapping members" encode(u, (i = 1, f = 1.0))
    # A gap that cannot be padding (8 bytes before a 4-byte member): not writable
    fb = PLCStruct([(:n, 8, PLCPrim(Int32))], 16; name = "FB_X")
    @test decode(fb, [fill(0xaa, 8); 0x05; zeros(UInt8, 7)]) === (n = Int32(5),)
    @test_throws "8 bytes at offset 0 that no member describes" encode(fb, (n = 1,))
    trailing = PLCStruct([(:n, 0, PLCPrim(Int16))], 8; name = "ST_T")       # 6 bytes at the end
    @test_throws "6 bytes at offset 2" encode(trailing, (n = 1,))
    nested = PLCStruct([(:f, 0, fb)], 16; name = "ST_N")
    @test_throws "member f: FB_X has 8 bytes" encode(nested, (f = (n = 1,),))
    # Alignment padding is accepted: 1 byte before INT, 7 bytes before LREAL, 7 at the end
    ok = PLCStruct([(:a, 0, PLCPrim(UInt8)), (:b, 2, PLCPrim(Int16)), (:c, 8, PLCPrim(Float64)),
                    (:d, 16, PLCPrim(UInt8))], 24)
    @test length(encode(ok, (a = 1, b = 2, c = 3.0, d = 4))) == 24
    @test PLCStruct((), 0) |> juliatype == NamedTuple{(),Tuple{}}
    @test decode(PLCStruct((), 0), UInt8[]) === NamedTuple()
end

@testitem "PLCBit: BIT members" tags = [:unit] begin
    using BeckhoffADS: PLCStruct, PLCPrim, PLCBit, decode, encode, juliatype, plc_sizeof

    @test juliatype(PLCBit(3)) == Bool && plc_sizeof(PLCBit(3)) == 1
    @test sprint(show, PLCBit(3)) == "PLCBit(3)"
    @test decode(PLCBit(3), [0x08]) === true
    @test decode(PLCBit(3), [0xf7]) === false
    @test encode(PLCBit(7), true) == [0x80]
    @test_throws "bit number out of range" PLCBit(8)
    @test_throws "bit number out of range" PLCBit(-1)
    @test_throws InexactError encode(PLCBit(0), 2)

    # Several bits share a byte; writing one bit leaves the others as given
    pt = PLCStruct([(:a, 0, PLCBit(0)), (:b, 0, PLCBit(5)), (:n, 1, PLCPrim(UInt8))], 2)
    @test !pt.overlapping
    @test encode(pt, (a = true, b = true, n = 3)) == [0x21, 0x03]
    @test encode(pt, (a = false, b = true, n = 3)) == [0x20, 0x03]
    @test decode(pt, [0xde, 0x03]) === (a = false, b = false, n = 0x03)   # other bits ignored
    # Same bit twice, or a bit inside another member: overlapping, not writable
    @test PLCStruct([(:a, 0, PLCBit(1)), (:b, 0, PLCBit(1))], 1).overlapping
    u = PLCStruct([(:a, 0, PLCBit(1)), (:n, 0, PLCPrim(UInt8))], 1)
    @test u.overlapping
    @test_throws "overlapping members" encode(u, (a = true, n = 0))
end

@testitem "PLCStruct: generic axes" tags = [:unit] begin
    using OffsetArrays
    using BeckhoffADS: PLCStruct, PLCPrim, PLCArray, decode, encode

    pnt = PLCStruct([(:x, 0, PLCPrim(Int16)), (:y, 2, PLCPrim(Int16))], 4; name = "ST_Pt")
    pt = PLCStruct([(:n, 0, PLCPrim(UInt8)), (:a, 2, PLCArray(PLCPrim(Int16), 3)),
                    (:p, 8, PLCArray(pnt, 2))], 16)
    val = (n = 0x07, a = Int16[1, 2, 3], p = [(x = Int16(4), y = Int16(5)), (x = Int16(6), y = Int16(7))])
    bytes = encode(pt, val)
    wraps(b) = (OffsetArray(b, -3), view(vcat(0xAA, b, 0xBB), 2:length(b)+1),
                OffsetArray(view(vcat(0xAA, b, 0xBB), 2:length(b)+1), 10))
    for b in wraps(bytes)
        @test decode(pt, b) == val
    end
    # Array members given with shifted axes or as views encode like plain vectors
    @test encode(pt, (n = 7, a = OffsetArray(Int16[1, 2, 3], -1), p = val.p)) == bytes
    @test encode(pt, (n = 7, a = view(Int16[0, 1, 2, 3], 2:4), p = OffsetArray(val.p, 5))) == bytes
    arr = PLCArray(pnt, (2, 2))
    m = [(x = Int16(i), y = Int16(j)) for i in 1:2, j in 1:2]
    @test encode(arr, OffsetArray(m, 0:1, -1:0)) == encode(arr, m)
    @test decode(arr, view(vcat(0x00, encode(arr, m)), 2:17)) == m
end

@testitem "Type resolution from data type information" tags = [:unit] begin
    using BeckhoffADS: DataTypeInfo, PLCStruct, PLCPrim, PLCArray, PLCRaw, PLCString, PLCBit,
                       _build_type, juliatype, decode, encode

    T(name, typename, size; kw...) = DataTypeInfo(name, typename, size; kw...)
    M(name, typename, size, offset; kw...) = DataTypeInfo(name, typename, size; offset, kw...)
    table = Dict(
        "st_pt" => T("ST_Pt", "", 4; subitems = [M("x", "INT", 2, 0), M("y", "INT", 2, 2)]),
        "e_mode" => T("E_Mode", "INT", 2),                       # enum: base type
        "t_count" => T("T_Count", "DINT", 4),                    # alias
        "t_pt" => T("T_Pt", "ST_Pt", 4),                         # alias of a struct
        "array [0..gvl.n] of st_pt" => T("ARRAY [0..GVL.N] OF ST_Pt", "ST_Pt", 12;
                                         arraydims = [(0, 3)]),
        "st_data" => T("ST_Data", "", 32; subitems = [
            M("eMode", "E_Mode", 2, 0), M("nCount", "T_Count", 4, 4),
            M("aPts", "ARRAY [1..2] OF ST_Pt", 8, 8),
            M("aSym", "ARRAY [0..GVL.N] OF ST_Pt", 12, 16),
            M("pt", "T_Pt", 4, 28),
            M("nStatic", "INT", 2, 0; flags = 0x0002_0000),       # static: not in the instance
            M("Prop", "INT", 2, 0; flags = 0x0000_0040)]),        # property: not in the instance
        "st_empty" => T("ST_Empty", "", 0),
        "st_ptr" => T("ST_Ptr", "", 8; subitems = [M("p", "POINTER TO INT", 8, 0)]),
        "st_ref" => T("ST_Ref", "", 8; subitems = [M("r", "T_Ref", 8, 0)]),
        "t_ref" => T("T_Ref", "INT", 8; flags = 0x0000_0004),
        "st_bit" => T("ST_Bit", "", 1; subitems = [M("b0", "BIT", 1, 0)]),
        "st_bitflag" => T("ST_BitFlag", "", 1; subitems = [M("b0", "BOOL", 1, 0; flags = 0x20)]),
        # As TwinCAT 3.1.4026 reports a struct of three BITs, an INT and a BIT: BIT offsets
        # in bits, flag 0x20
        "st_bits" => T("ST_Bits", "", 6; subitems = [
            M("bA", "BIT", 1, 0; flags = 0xa2), M("bB", "BIT", 1, 1; flags = 0xa2),
            M("bC", "BIT", 1, 2; flags = 0xa2), M("n", "INT", 2, 2; flags = 0x82),
            M("bD", "BIT", 1, 32; flags = 0xa2)]),
        "st_bitout" => T("ST_BitOut", "", 2; subitems = [M("b", "BIT", 1, 16; flags = 0x20)]),
        # TwinCAT sets 0x0080_0000 on a type that contains a pointer, not only on pointers
        "st_withptr" => T("ST_WithPtr", "", 16; flags = 0x0880_0081, subitems = [
            M("p", "POINTER TO INT", 8, 0; flags = 0x0888_0082), M("n", "INT", 2, 8)]),
        "st_holder" => T("ST_Holder", "", 4; flags = 0x0880_0081, subitems = [M("x", "ST_Pt", 4, 0)]),
        "st_unknown" => T("ST_Unknown", "", 4; subitems = [M("u", "ST_Gone", 4, 0)]),
        "st_wrongsize" => T("ST_WrongSize", "", 4; subitems = [M("x", "INT", 4, 0)]),
        "st_outside" => T("ST_Outside", "", 4; subitems = [M("x", "DINT", 4, 2)]),
        "st_noname" => T("ST_NoName", "", 2; subitems = [M("", "INT", 2, 0)]),
        "t_loop" => T("T_Loop", "T_Loop", 2),
        "t_opaque" => T("T_Opaque", "", 4),
        "st_zero" => T("ST_Zero", "", 4; subitems = [M("x", "INT", 2, 0)], arraydims = [(0, 0)]),
    )
    lookup(n) = get(table, lowercase(n), nothing)
    build(n, sz; kw...) = _build_type(lookup, n, sz, "MAIN.v"; kw...)

    pnt = PLCStruct([(:x, 0, PLCPrim(Int16)), (:y, 2, PLCPrim(Int16))], 4; name = "ST_Pt")
    @test build("ST_Pt", 4) == pnt
    @test build("E_Mode", 2) == PLCPrim(Int16)
    @test build("T_Count", 4) == PLCPrim(Int32)
    @test build("INT", 2) == PLCPrim(Int16)                          # codec type, no query
    @test build("ARRAY [-1..1] OF ST_Pt", 12) == PLCArray(pnt, 3; lower = -1)
    @test build("ARRAY [0..1, 1..2] OF ST_Pt", 16) == PLCArray(pnt, (2, 2); lower = (0, 1))
    @test build("ARRAY [0..GVL.N] OF ST_Pt", 12) == PLCArray(pnt, 3)
    d = build("ST_Data", 32)
    @test d isa PLCStruct && fieldnames(juliatype(d)) == (:eMode, :nCount, :aPts, :aSym, :pt)
    @test d.offsets == [0, 4, 8, 16, 28]
    @test d.types == [PLCPrim(Int16), PLCPrim(Int32), PLCArray(pnt, 2; lower = 1),
                      PLCArray(pnt, 3), pnt]
    @test build("ST_Empty", 0) == PLCStruct((), 0; name = "ST_Empty")

    # BIT members: bit offset -> byte and bit; bytes and values as read from TwinCAT 3.1.4026
    bits = build("ST_Bits", 6)
    @test bits == PLCStruct([(:bA, 0, PLCBit(0)), (:bB, 0, PLCBit(1)), (:bC, 0, PLCBit(2)),
                             (:n, 2, PLCPrim(Int16)), (:bD, 4, PLCBit(0))], 6; name = "ST_Bits")
    hw = UInt8[0x05, 0x00, 0x05, 0x00, 0x01, 0x00]
    @test decode(bits, hw) === (bA = true, bB = false, bC = true, n = Int16(5), bD = true)
    @test encode(bits, decode(bits, hw)) == hw
    # A BIT variable addressed by name is one byte, 0 or 1
    @test build("BIT", 1; toplevel = true) == PLCPrim(Bool)
    @test_throws "no data type information for \"BIT\"" build("BIT", 1)
    # Top level: pointers and types without information fall back to raw bytes
    @test build("POINTER TO INT", 8; toplevel = true) == PLCRaw(8)
    @test build("ST_Nowhere", 6; toplevel = true) == PLCRaw(6)
    @test build("T_Ref", 8; toplevel = true) == PLCRaw(8)
    # Everything else is an ArgumentError naming the member path and the type
    @test_throws "MAIN.v.p: type \"POINTER TO INT\": pointers and references" build("ST_Ptr", 8)
    @test_throws "MAIN.v.r: type \"T_Ref\": pointers and references" build("ST_Ref", 8)
    @test_throws "MAIN.v.b0: type \"BIT\", size 1, flags 0x0: a bit member must be" build("ST_Bit", 1)
    @test_throws "MAIN.v.b0: type \"BOOL\", size 1, flags 0x20: a bit member must be" build("ST_BitFlag", 1)
    @test_throws "MAIN.v.b: BIT member at bit offset 16 lies outside" build("ST_BitOut", 2)
    # Flag 0x0080_0000 alone is no pointer: the pointer member is named, a plain member is fine
    @test_throws "MAIN.v.p: type \"POINTER TO INT\": pointers and references" build("ST_WithPtr", 16; toplevel = true)
    @test build("ST_Holder", 4; toplevel = true) == PLCStruct([(:x, 0, pnt)], 4; name = "ST_Holder")
    @test_throws "MAIN.v.u: the PLC has no data type information for \"ST_Gone\"" build("ST_Unknown", 4)
    @test_throws "MAIN.v: the PLC has no data type information" build("ST_Nowhere", 6)
    @test_throws "MAIN.v.x: type \"INT\" has 2 bytes, the PLC reports 4" build("ST_WrongSize", 4)
    @test_throws "MAIN.v.x: member (4 bytes at offset 2) lies outside" build("ST_Outside", 4)
    @test_throws "member without a name" build("ST_NoName", 2)
    @test_throws "has 4 bytes according to its data type information, the PLC reports 8" build("ST_Pt", 8)
    @test_throws "nests more than" build("T_Loop", 2)
    @test_throws "neither members, array dimensions nor a base type" build("T_Opaque", 4)
    @test_throws "dimension without elements" build("ST_Zero", 4)
    @test_throws "not a multiple of 3 elements" build("ARRAY [0..2] OF ST_Pt", 10)
    @test_throws "MAIN.v[]: the PLC has no data type information" build("ARRAY [0..1] OF ST_Gone", 8)
end

@testitem "Structs: read/write by name, hand-derived bytes" tags = [:integration] setup = [MockSetup] begin
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    MockServer.add_enum_type!(server, "E_Mode", "INT", ["Off" => 0, "Auto" => 2])
    MockServer.add_struct_type!(server, "ST_Inner", ["x" => "INT", "r" => "LREAL"])
    MockServer.add_struct_type!(server, "ST_Pt", ["a" => "BYTE", "b" => "WORD"])
    MockServer.add_struct_type!(server, "ST_Data", ["bOk" => "BOOL", "nCount" => "DINT",
                                                    "eMode" => "E_Mode", "stIn" => "ST_Inner",
                                                    "aPts" => "ARRAY [1..2] OF ST_Pt",
                                                    "sName" => "STRING(3)"])
    # The mock lays out like TwinCAT 3 (natural alignment)
    info = MockServer.get_datatype(server, "ST_Data")
    @test [Int(m.offset) for m in info.subitems] == [0, 4, 8, 16, 32, 40] && info.size == 48
    # Padding filled with 0xEE
    raw = UInt8[0x01, 0xee, 0xee, 0xee, 0x78, 0x56, 0x34, 0x12,       # bOk, nCount
                0x02, 0x00, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee,       # eMode
                0xfe, 0xff, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee,       # stIn.x
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf8, 0x3f,       # stIn.r = 1.5
                0x0a, 0xee, 0x02, 0x01, 0x0b, 0xee, 0x04, 0x03,       # aPts[1], aPts[2]
                0x61, 0x62, 0x00, 0x00, 0xee, 0xee, 0xee, 0xee]       # sName, padding
    MockServer.add_struct_symbol!(server, "MAIN.stData", "ST_Data", raw)
    MockServer.add_struct_symbol!(server, "MAIN.stOther", "ST_Data", raw)
    expected = (bOk = true, nCount = Int32(0x12345678), eMode = Int16(2),
                stIn = (x = Int16(-2), r = 1.5),
                aPts = [(a = 0x0a, b = 0x0102), (a = 0x0b, b = 0x0304)], sName = "ab")
    plc = MockSetup.connect(server)
    group_of(f) = reinterpret(UInt32, f[39:42])[1]
    try
        n0 = server.request_count
        v = read(plc, "MAIN.stData")
        @test v == expected && typeof(v) == typeof(expected)
        # symbol version, info, handle, ST_Data, E_Mode, ST_Inner, ST_Pt, value
        @test server.request_count - n0 == 8
        @test count(f -> group_of(f) == 0xF011, MockServer.received_frames(server)[end-6:end]) == 4
        # Same type for another variable: no further data type queries
        n0 = server.request_count
        @test read(plc, "MAIN.stOther") == expected
        @test server.request_count - n0 == 3
        @test datatypeinfo(plc, "st_data") == info                   # from the cache
        @test server.request_count - n0 == 3

        T = typeof(expected)
        @test (@inferred read(plc, "MAIN.stData", T)) == expected
        @test plc["MAIN.stData"][] == expected
        @test eltype(symbol(plc, "MAIN.stData", T)) == T
        @test read(plc, "MAIN.stData", Vector{UInt8}) == raw
        @test_throws ArgumentError read(plc, "MAIN.stData", @NamedTuple{bOk::Bool})

        # Writing the read value back: same bytes, padding zero
        write(plc, "MAIN.stData", expected)
        @test MockServer.symbol_value(server, "MAIN.stData") == replace(raw, 0xee => 0x00)
        new = merge(expected, (nCount = 7, stIn = (r = -0.5, x = 3), sName = "xyz"))
        write(plc, "MAIN.stData", new)
        @test read(plc, "MAIN.stData") == merge(new, (nCount = Int32(7),
                                                      stIn = (x = Int16(3), r = -0.5)))
        sym = plc["MAIN.stData"]
        sym[] = expected
        @test read(plc, "MAIN.stData") == expected

        # Field mismatches: ArgumentError naming the field, nothing written
        before = MockServer.symbol_value(server, "MAIN.stData")
        nt = Base.structdiff(expected, NamedTuple{(:eMode,)})
        @test_throws "lacks member eMode" write(plc, "MAIN.stData", nt)
        @test_throws "has no member bExtra" write(plc, "MAIN.stData", merge(expected, (bExtra = true,)))
        @test_throws "member stIn: value for ST_Inner lacks member r" write(plc, "MAIN.stData",
                                                                           merge(expected, (stIn = (x = 1,),)))
        @test_throws "member aPts: array has size" write(plc, "MAIN.stData",
                                                         merge(expected, (aPts = expected.aPts[1:1],)))
        @test_throws "member sName: text does not fit" write(plc, "MAIN.stData",
                                                             merge(expected, (sName = "abcd",)))
        @test_throws InexactError write(plc, "MAIN.stData", merge(expected, (eMode = 70000,)))
        @test_throws ArgumentError write(plc, "MAIN.stData", 5)
        @test MockServer.symbol_value(server, "MAIN.stData") == before
        write(plc, "MAIN.stData", raw)                              # raw bytes of matching size
        @test MockServer.symbol_value(server, "MAIN.stData") == raw

        # datatypeinfo for a type not in the cache, unknown type
        @test datatypeinfo(plc, "E_Mode").typename == "INT"
        e = try datatypeinfo(plc, "ST_Nope") catch ex ex end
        @test e isa ADSError && BeckhoffADS.isnotfound(e)
    finally
        close(plc)
        close(server)
    end
end

@testitem "Structs: enum, alias, arrays of structs" tags = [:integration] setup = [MockSetup] begin
    using OffsetArrays
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    MockServer.add_enum_type!(server, "E_Mode", "UDINT", ["A" => 1, "B" => 4000000000])
    MockServer.add_alias_type!(server, "T_Name", "STRING(10)")
    MockServer.add_struct_type!(server, "ST_Pt", ["x" => "REAL", "e" => "E_Mode"])
    MockServer.add_array_type!(server, "ARRAY [0..GVL.N] OF ST_Pt", "ST_Pt", [(0, 2)])
    MockServer.add_struct_symbol!(server, "MAIN.eMode", "E_Mode", 4000000000)
    MockServer.add_struct_symbol!(server, "MAIN.sName", "T_Name", "Größe")
    p(x, e) = (x = Float32(x), e = UInt32(e))
    pts = [p(1, 1), p(2, 4000000000), p(3, 1)]
    MockServer.add_symbol!(server, "MAIN.aPts", "ARRAY [-1..1] OF ST_Pt", 24;
                           value = BeckhoffADS.encode(BeckhoffADS.PLCArray(
                               MockServer.mock_plctype(server, "ST_Pt"), 3), pts))
    grid = [p(i, j) for i in 1:2, j in 1:3]
    MockServer.add_symbol!(server, "MAIN.aGrid", "ARRAY [0..1, 0..2] OF ST_Pt", 48;
                           value = BeckhoffADS.encode(BeckhoffADS.PLCArray(
                               MockServer.mock_plctype(server, "ST_Pt"), (2, 3)), grid))
    MockServer.add_struct_symbol!(server, "MAIN.aSym", "ARRAY [0..GVL.N] OF ST_Pt", pts[1:2])
    plc = MockSetup.connect(server)
    try
        @test read(plc, "MAIN.eMode") === UInt32(4000000000)
        @test read(plc, "MAIN.sName") == "Größe"
        write(plc, "MAIN.eMode", 1)
        @test read(plc, "MAIN.eMode") === UInt32(1)
        @test read(plc, "MAIN.aPts") == pts
        @test read(plc, "MAIN.aPts") isa Vector{@NamedTuple{x::Float32, e::UInt32}}
        @test read(plc, "MAIN.aGrid") == grid && size(read(plc, "MAIN.aGrid")) == (2, 3)
        @test read(plc, "MAIN.aSym") == pts[1:2]
        # Values with shifted axes and views (element order as for plain arrays)
        rev = reverse(pts)
        write(plc, "MAIN.aPts", OffsetArray(rev, -1:1))
        @test read(plc, "MAIN.aPts") == rev
        write(plc, "MAIN.aPts", view(vcat(pts, pts), 2:4))
        @test read(plc, "MAIN.aPts") == pts[[2, 3, 1]]
        write(plc, "MAIN.aGrid", OffsetArray(permutedims(grid, (1, 2)), 0:1, 0:2))
        @test read(plc, "MAIN.aGrid") == grid
        @test_throws ArgumentError write(plc, "MAIN.aPts", pts[1:2])
    finally
        close(plc)
        close(server)
    end
end

@testitem "Structs: unsupported members, broken type information" tags = [:integration] setup = [MockSetup] begin
    using BeckhoffADS: DataTypeInfo, ADSIGRP_SYM_DT_INFOBYNAMEEX
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    M(name, typename, size, offset) = DataTypeInfo(name, typename, size; offset)
    MockServer.add_datatype!(server, DataTypeInfo("ST_Bad", "", 16; subitems = [
        M("n", "INT", 2, 0), M("pData", "POINTER TO INT", 8, 8)]))
    MockServer.add_datatype!(server, DataTypeInfo("ST_Gap", "", 4; subitems = [
        M("x", "ST_Missing", 4, 0)]))
    MockServer.add_datatype!(server, DataTypeInfo("U_Val", "", 4; subitems = [
        M("i", "DINT", 4, 0), M("r", "REAL", 4, 0)]))
    MockServer.add_datatype!(server, DataTypeInfo("FB_Count", "", 16; subitems = [
        M("nCount", "DINT", 4, 8), M("bDone", "BOOL", 1, 12)]))
    MockServer.add_struct_type!(server, "ST_Ok", ["n" => "INT"])
    MockServer.add_symbol!(server, "MAIN.stBad", "ST_Bad", 16; value = UInt8.(1:16))
    MockServer.add_symbol!(server, "MAIN.stGap", "ST_Gap", 4)
    MockServer.add_symbol!(server, "MAIN.stSize", "ST_Ok", 4)          # PLC reports 4, type has 2
    MockServer.add_symbol!(server, "MAIN.pInt", "POINTER TO INT", 8; value = UInt8.(1:8))
    MockServer.add_symbol!(server, "MAIN.uVal", "U_Val", 4; value = BeckhoffADS.encode(1.5f0))
    MockServer.add_symbol!(server, "MAIN.fbCount", "FB_Count", 16;
                           value = vcat(fill(0xaa, 8), BeckhoffADS.encode(Int32(9)), 0x01, zeros(UInt8, 3)))
    MockServer.add_symbol!(server, "MAIN.stBroken", "ST_Broken", 2)
    MockServer.add_datatype!(server, DataTypeInfo("ST_Broken", "", 2; subitems = [M("x", "INT", 2, 0)]))
    plc = MockSetup.connect(server)
    try
        @test_throws "MAIN.stBad.pData: type \"POINTER TO INT\": pointers and references are not supported" read(plc, "MAIN.stBad")
        @test read(plc, "MAIN.stBad", Vector{UInt8}) == UInt8.(1:16)  # raw is always possible
        @test_throws "MAIN.stGap.x: the PLC has no data type information for \"ST_Missing\"" read(plc, "MAIN.stGap")
        @test_throws "MAIN.stSize: type \"ST_Ok\" has 2 bytes according to its data type information, the PLC reports 4 bytes" read(plc, "MAIN.stSize")
        @test read(plc, "MAIN.pInt") == UInt8.(1:8)                   # top-level pointer: raw
        @test read(plc, "MAIN.uVal") === (i = reinterpret(Int32, 1.5f0), r = 1.5f0)
        @test_throws "overlapping members" write(plc, "MAIN.uVal", (i = 1, r = 1.0))
        @test read(plc, "MAIN.fbCount") === (nCount = Int32(9), bDone = true)
        @test_throws "8 bytes at offset 0 that no member describes" write(plc, "MAIN.fbCount", (nCount = 1, bDone = false))
        @test MockServer.symbol_value(server, "MAIN.fbCount")[1:8] == fill(0xaa, 8)
        # Unsupported types are also reported per entry in bulk reads
        v = read(plc, ["MAIN.stBad", "MAIN.uVal"]; onerror = :return)
        @test v[1] isa ADSError && occursin("pData", v[1].context) && v[2] isa NamedTuple

        # Data type entry cut short by the PLC: ArgumentError naming the variable
        server.readwrite_hook = (g, o, r, d) -> g == ADSIGRP_SYM_DT_INFOBYNAMEEX ? (r, d[1:end-3]) : (r, d)
        @test_throws "MAIN.stBroken: data type information not decodable" read(plc, "MAIN.stBroken")
        @test read(plc, "MAIN.stBroken", Vector{UInt8}) == [0x00, 0x00]
        # Other device errors on the data type query are thrown
        server.readwrite_hook = (g, o, r, d) -> g == ADSIGRP_SYM_DT_INFOBYNAMEEX ? (UInt32(0x0706), UInt8[]) : (r, d)
        MockServer.add_struct_type!(server, "ST_New", ["n" => "INT"])
        MockServer.add_symbol!(server, "MAIN.stNew", "ST_New", 2)
        nh = MockServer.handle_count(server)
        e = try read(plc, "MAIN.stNew") catch ex ex end
        @test e isa ADSError && e.code == 0x0706 && occursin("datatypeinfo ST_New", e.context)
        @test !haskey(plc.symcache, "main.stnew")
        @test MockServer.handle_count(server) == nh                  # the handle was released
        server.readwrite_hook = nothing
        @test read(plc, "MAIN.stNew") === (n = Int16(0),)
    finally
        close(plc)
        close(server)
    end
end

@testitem "Structs: BIT members and BIT variables" tags = [:integration] setup = [MockSetup] begin
    using BeckhoffADS: DataTypeInfo
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    M(name, typename, size, offset, flags) = DataTypeInfo(name, typename, size; offset, flags)
    # Layout and bytes as TwinCAT 3.1.4026 reports them for a struct of three BITs, an INT
    # and a BIT (values TRUE, FALSE, TRUE, 5, TRUE)
    MockServer.add_datatype!(server, DataTypeInfo("ST_Bits", "", 6; subitems = [
        M("bA", "BIT", 1, 0, 0xa2), M("bB", "BIT", 1, 1, 0xa2), M("bC", "BIT", 1, 2, 0xa2),
        M("n", "INT", 2, 2, 0x82), M("bD", "BIT", 1, 32, 0xa2)]))
    MockServer.add_symbol!(server, "MAIN.stBits", "ST_Bits", 6;
                           value = UInt8[0x05, 0x00, 0x05, 0x00, 0x01, 0x00])
    MockServer.add_symbol!(server, "MAIN.stBits.bA", "BIT", 1; value = [0x01])
    plc = MockSetup.connect(server)
    try
        v = read(plc, "MAIN.stBits")
        @test v === (bA = true, bB = false, bC = true, n = Int16(5), bD = true)
        write(plc, "MAIN.stBits", merge(v, (bA = false, bB = true)))
        @test MockServer.symbol_value(server, "MAIN.stBits") == UInt8[0x06, 0x00, 0x05, 0x00, 0x01, 0x00]
        @test read(plc, "MAIN.stBits.bA") === true
        @test read(plc, "MAIN.stBits.bA", Bool) === true
        write(plc, "MAIN.stBits.bA", false)
        @test MockServer.symbol_value(server, "MAIN.stBits.bA") == [0x00]
    finally
        close(plc)
        close(server)
    end
end

@testitem "Structs: bulk access and SymbolGroup" tags = [:integration] setup = [MockSetup] begin
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    MockServer.add_struct_type!(server, "ST_Pt", ["x" => "INT", "y" => "LREAL"])
    MockServer.add_struct_type!(server, "ST_Line", ["a" => "ST_Pt", "b" => "ST_Pt"])
    p1 = (x = Int16(1), y = 0.5)
    p2 = (x = Int16(2), y = -0.5)
    MockServer.add_struct_symbol!(server, "MAIN.stP", "ST_Pt", p1)
    MockServer.add_struct_symbol!(server, "MAIN.stL", "ST_Line", (a = p1, b = p2))
    MockServer.add_typed_symbol!(server, "MAIN.n", "INT", 5)
    plc = MockSetup.connect(server)
    try
        n0 = server.request_count
        v = read(plc, ["MAIN.stP", "MAIN.stL", "MAIN.n"])
        @test v == Any[p1, (a = p1, b = p2), Int16(5)]
        @test server.request_count - n0 == 5               # symbol version, resolve, ST_Pt, ST_Line, read
        write(plc, ["MAIN.stP" => p2, "MAIN.stL" => (b = p1, a = p2), "MAIN.n" => 6])
        @test read(plc, (p = "MAIN.stP", l = "MAIN.stL", n = "MAIN.n")) ==
              (p = p2, l = (a = p2, b = p1), n = Int16(6))
        e = try write(plc, ["MAIN.stP" => (x = 1,), "MAIN.n" => 7]) catch ex ex end
        @test e isa ArgumentError && occursin("lacks member y", e.msg)
        @test read(plc, "MAIN.n") === Int16(6)               # nothing written
        g = SymbolGroup(plc, (p = "MAIN.stP", l = "MAIN.stL"))
        n0 = server.request_count
        @test read(g) == (p = p2, l = (a = p2, b = p1))
        @test server.request_count - n0 == 1
    finally
        close(plc)
        close(server)
    end
end

@testitem "Structs: data type cache, reconnect, program change" tags = [:integration] setup = [MockSetup] begin
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    MockServer.add_struct_type!(server, "ST_V", ["n" => "INT"])
    MockServer.add_struct_symbol!(server, "MAIN.st", "ST_V", (n = 3,))
    MockServer.add_struct_symbol!(server, "MAIN.st2", "ST_V", (n = 4,))
    plc = MockSetup.connect(server; reconnect_delay = 0.1)
    dtqueries() = count(f -> reinterpret(UInt32, f[39:42])[1] == 0xF011,
                        MockServer.received_frames(server))
    try
        @test read(plc, "MAIN.st") === (n = Int16(3),)
        @test haskey(plc.dtcache, "st_v")
        q = dtqueries()
        @test read(plc, "MAIN.st2") === (n = Int16(4),)            # same type: from the cache
        @test dtqueries() == q

        # Reconnect discards the data type cache
        MockServer.disconnect_clients!(server)
        @test MockSetup.waitfor(() -> !isconnected(plc))
        @test read(plc, "MAIN.st") === (n = Int16(3),)
        @test BeckhoffADS.reconnects(plc) == 1
        @test dtqueries() == q + 1

        # New PLC program with a different layout of ST_V: the connection closes
        MockServer.add_struct_type!(server, "ST_V", ["n" => "INT", "r" => "LREAL"])
        MockServer.add_struct_symbol!(server, "MAIN.st", "ST_V", (n = 5, r = 2.5))
        MockServer.bump_symbol_version!(server)
        @test MockSetup.isprogramchange(MockSetup.quietcatch(() -> read(plc, "MAIN.st")))
        @test isempty(plc.dtcache) && isempty(plc.symcache)
        # close empties it as well
        close(plc)
        @test isempty(plc.dtcache) && isempty(plc.symcache)
    finally
        close(plc)
        close(server)
    end
end

@testitem "Structs: Secure ADS" tags = [:integration] setup = [MockSetup] begin
    MockServer = MockSetup.MockServer
    server = MockServer.start(; psk = MockSetup.TEST_PSK)
    MockServer.add_struct_type!(server, "ST_Pt", ["b" => "BOOL", "y" => "LREAL"])
    MockServer.add_struct_symbol!(server, "MAIN.stP", "ST_Pt", (b = true, y = 1.25))
    plc = MockSetup.connect_tls(server)
    try
        @test read(plc, "MAIN.stP") === (b = true, y = 1.25)
        write(plc, "MAIN.stP", (b = false, y = -2.0))
        @test read(plc, "MAIN.stP") === (b = false, y = -2.0)
        @test MockServer.symbol_value(server, "MAIN.stP") ==
              vcat(zeros(UInt8, 8), BeckhoffADS.encode(-2.0))
    finally
        close(plc)
        close(server)
    end
end
