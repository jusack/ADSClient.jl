@testitem "Fehlertabelle" tags = [:unit] begin
    using BeckhoffADS: ERRORS, ERROR_ALIASES, error_name, error_description, error_code

    @test error_name(0x6) == "ERR_TARGETPORTNOTFOUND"
    @test error_name(0x7) == "ERR_TARGETMACHINENOTFOUND"
    @test error_name(0x506) == "ROUTERERR_PORTALREADYINUSE"
    @test error_name(0x710) == "ADSERR_DEVICE_SYMBOLNOTFOUND"
    @test error_name(0x711) == "ADSERR_DEVICE_SYMBOLVERSIONINVALID"
    @test error_name(0x745) == "ADSERR_CLIENT_SYNCTIMEOUT"
    @test error_name(0x1000) == "RTERR_INTERNAL"
    @test error_name(0x99999) == "UNKNOWN"
    @test error_name(-1) == "UNKNOWN"
    @test error_description(0x99999) == "unbekannter Fehlercode"
    @test !isempty(error_description(0x710))

    # Gruppen laut Infosys: global 0x0–0x1E, Router 0x500–0x50D, ADS 0x700–0x739,
    # 0x740–0x749, 0x750–0x756, RTime 16 Codes.
    @test all(c -> haskey(ERRORS, c), 0x0000:0x001E)
    @test all(c -> haskey(ERRORS, c), 0x0500:0x050D)
    @test all(c -> haskey(ERRORS, c), 0x0700:0x0739)
    @test all(c -> haskey(ERRORS, c), 0x0740:0x0749)
    @test all(c -> haskey(ERRORS, c), 0x0750:0x0756)
    @test count(c -> 0x1000 <= c < 0x2000, keys(ERRORS)) == 16
    @test count(c -> c < 0x2000, keys(ERRORS)) == 136

    # Namen eindeutig, Präfix passt zur Gruppe, Beschreibungen nicht leer.
    names = [n for (n, _) in values(ERRORS)]
    @test allunique(names)
    @test all(!isempty(d) for (_, d) in values(ERRORS))
    for (c, (n, _)) in ERRORS
        if c < 0x500
            @test startswith(n, "ERR_")
        elseif c < 0x700
            @test startswith(n, "ROUTERERR_")
        elseif c < 0x1000
            @test startswith(n, "ADSERR_")
        elseif c < 0x2000
            @test startswith(n, "RTERR_")
        end
    end

    # Zusätzliche Namen aus AdsDef.h.
    @test "GLOBALERR_MISSING_ROUTE" in ERROR_ALIASES[0x7]
    @test error_code("GLOBALERR_MISSING_ROUTE") == 0x7
    @test error_code("ADSERR_DEVICE_SYMBOLNOTFOUND") == 0x710
    @test error_code("GIBTS_NICHT") === nothing
    @test all(haskey(ERRORS, c) for c in keys(ERROR_ALIASES))
end

@testitem "ADSError, showerror, check" tags = [:unit] begin
    using BeckhoffADS: check

    e = ADSError(0x710, "read MAIN.x")
    @test e isa Exception
    @test e.code === UInt32(0x710)
    @test ADSError(0x745).context == ""

    msg = sprint(showerror, e)
    @test occursin("0x0710", msg)
    @test occursin("ADSERR_DEVICE_SYMBOLNOTFOUND", msg)
    @test occursin("Symbol nicht gefunden", msg)
    @test occursin("read MAIN.x", msg)
    @test occursin("Hinweis", msg)

    for c in (0x6, 0x7, 0x745, 0x710, 0x711)
        @test occursin("Hinweis", sprint(showerror, ADSError(c)))
    end
    @test occursin("Route", sprint(showerror, ADSError(0x7)))
    @test !occursin("Hinweis", sprint(showerror, ADSError(0x702)))

    unknown = sprint(showerror, ADSError(0xdeadbeef, "x"))
    @test occursin("0xdeadbeef", unknown)
    @test occursin("UNKNOWN", unknown)

    @test check(0) === nothing
    @test check(0, "ok") === nothing
    @test_throws ADSError check(0x745, "read")
    err = try
        check(0x710, "read MAIN.y")
    catch ex
        ex
    end
    @test err == ADSError(0x710, "read MAIN.y")
    @test_throws ArgumentError check(-1)
end

@testitem "istimeout, isnotfound" tags = [:unit] begin
    using BeckhoffADS: istimeout, isnotfound
    @test istimeout(ADSError(0x745))
    @test istimeout(ADSError(0x719))
    @test !istimeout(ADSError(0x710))
    @test !istimeout(ErrorException("x"))
    @test isnotfound(ADSError(0x710))
    @test isnotfound(ADSError(0x70C))
    @test !isnotfound(ADSError(0x745))
    @test !isnotfound(KeyError(1))
end

@testitem "isdisconnected" tags = [:unit] begin
    using BeckhoffADS: isdisconnected
    for c in (0x0D, 0x1A, 0x748, 0x274C, 0x274D, 0x2751)
        @test isdisconnected(ADSError(c))
    end
    @test !isdisconnected(ADSError(0x745))
    @test !isdisconnected(ADSError(0x710))
    @test !isdisconnected(EOFError())
    @test occursin("Hinweis", sprint(showerror, ADSError(0x748)))
end

@testitem "ProtocolError" tags = [:unit] begin
    using BeckhoffADS: ProtocolError
    e = ProtocolError("kaputt")
    @test e isa Exception
    @test sprint(showerror, e) == "ProtocolError: kaputt"
end
