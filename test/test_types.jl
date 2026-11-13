@testitem "AmsNetId: Konstruktion und Parsen" tags = [:unit] begin
    using Sockets: @ip_str

    id = AmsNetId("192.168.0.2.1.1")
    @test id.b == (0xc0, 0xa8, 0x00, 0x02, 0x01, 0x01)
    @test AmsNetId(192, 168, 0, 2, 1, 1) == id
    @test AmsNetId(ip"192.168.0.2") == id
    @test AmsNetId(ip"10.1.2.3") == AmsNetId(10, 1, 2, 3, 1, 1)
    @test parse(AmsNetId, "0.0.0.0.0.0") == AmsNetId(0, 0, 0, 0, 0, 0)
    @test parse(AmsNetId, "255.255.255.255.255.255").b == ntuple(_ -> 0xff, 6)
    @test tryparse(AmsNetId, "5.12.82.20.1.1") == AmsNetId(5, 12, 82, 20, 1, 1)
    @test netid"192.168.0.2.1.1" === id
    @test AmsNetId(SubString("x1.2.3.4.5.6", 2)) == AmsNetId(1, 2, 3, 4, 5, 6)

    for bad in ("", "1.2.3.4", "1.2.3.4.5", "1.2.3.4.5.6.7", "1.2.3.4.5.256", "1..3.4.5.6",
                "a.b.c.d.e.f", "1.2.3.4.5.-1", "1.2.3.4.5.+1", " 1.2.3.4.5.6", "1.2.3.4.5.6 ",
                "1.2.3.4.5.0001", "1,2,3,4,5,6")
        @test_throws ArgumentError AmsNetId(bad)
        @test_throws ArgumentError parse(AmsNetId, bad)
        @test tryparse(AmsNetId, bad) === nothing
    end
    @test_throws ArgumentError AmsNetId(1, 2, 3, 4, 5, 256)
    @test_throws ArgumentError AmsNetId(-1, 2, 3, 4, 5, 6)
end

@testitem "AmsNetId: Ausgabe, Gleichheit, Hash, Makro" tags = [:unit] begin
    id = AmsNetId("192.168.0.2.1.1")
    @test string(id) == "192.168.0.2.1.1"
    @test sprint(show, id) == "netid\"192.168.0.2.1.1\""
    @test repr(id) == "netid\"192.168.0.2.1.1\""
    @test eval(Meta.parse(repr(id))) == id
    @test isbitstype(AmsNetId)
    @test sizeof(AmsNetId) == 6

    a = AmsNetId("1.2.3.4.1.1")
    b = parse(AmsNetId, "1.2.3.4.1.1")
    c = AmsNetId("1.2.3.4.1.2")
    @test a == b
    @test a != c
    @test hash(a) == hash(b)
    @test length(Set([a, b, c])) == 2
    @test Dict(a => 1)[b] == 1

    # Ungültige Literale fallen schon beim Einlesen auf.
    @test_throws Exception eval(Meta.parse("netid\"1.2.3\""))
end

@testitem "AmsAddr" tags = [:unit] begin
    a = AmsAddr("1.2.3.4.1.1", 851)
    @test a.netid == AmsNetId(1, 2, 3, 4, 1, 1)
    @test a.port === UInt16(851)
    @test AmsAddr(netid"1.2.3.4.1.1", 851) == a
    @test AmsAddr(netid"1.2.3.4.1.1", UInt16(851)) == a
    @test AmsAddr(netid"1.2.3.4.1.1", 852) != a
    @test hash(AmsAddr("1.2.3.4.1.1", 851)) == hash(a)
    @test string(a) == "1.2.3.4.1.1:851"
    @test repr(a) == "AmsAddr(\"1.2.3.4.1.1\", 851)"
    @test eval(Meta.parse(repr(a))) == a
    @test_throws ArgumentError AmsAddr("1.2.3.4.1.1", 65536)
    @test_throws ArgumentError AmsAddr("1.2.3.4.1.1", -1)
    @test_throws ArgumentError AmsAddr("1.2.3", 851)
end

@testitem "AdsState" tags = [:unit] begin
    @test ADSSTATE_INVALID == AdsState(0)
    @test ADSSTATE_RUN == AdsState(5)
    @test ADSSTATE_STOP == AdsState(6)
    @test ADSSTATE_RECONFIG == AdsState(16)
    @test ADSSTATE_STOPPING == AdsState(17)
    @test ADSSTATE_INCOMPATIBLE == AdsState(18)
    @test ADSSTATE_EXCEPTION == AdsState(19)
    @test UInt16(ADSSTATE_RUN) === 0x0005
    @test repr(ADSSTATE_RUN) == "ADSSTATE_RUN"
    @test repr(ADSSTATE_INVALID) == "ADSSTATE_INVALID"
    @test repr(ADSSTATE_EXCEPTION) == "ADSSTATE_EXCEPTION"
    # Unbekannte Werte werfen nicht.
    s = AdsState(0x1234)
    @test s.value == 0x1234
    @test repr(s) == "AdsState(0x1234)"
    @test repr(AdsState(20)) == "AdsState(0x0014)"
    # Alle 20 Zustände haben einen eigenen Namen.
    names = Set(repr(AdsState(i)) for i in 0:19)
    @test length(names) == 20
    @test all(startswith("ADSSTATE_"), names)
end

@testitem "Ports" tags = [:unit] begin
    @test Ports.PLC_TC3 === UInt16(851)
    @test Ports.PLC_TC3_2 == 852
    @test Ports.PLC_TC3_3 == 853
    @test Ports.PLC_TC3_4 == 854
    @test Ports.SYSTEM_SERVICE == 10000
    @test Ports.NC == 500
    @test Ports.LOGGER == 100
    @test Ports.R0_RTIME == 200
    @test Ports.R0_TRACE == 290
    @test Ports.R0_IO == 300
    # Keine TwinCAT-2-SPS-Ports.
    vals = [getfield(Ports, n) for n in names(Ports; all = true)
            if isdefined(Ports, n) && getfield(Ports, n) isa UInt16]
    @test !isempty(vals)
    @test all(v -> !(801 <= v <= 831), vals)
end

@testitem "DeviceInfo" tags = [:unit] begin
    using BeckhoffADS: DeviceInfo
    d = DeviceInfo("Plc30 App", v"3.1.4024")
    @test d.name == "Plc30 App"
    @test d.version == v"3.1.4024"
end
