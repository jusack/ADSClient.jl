# Step 3: smoke test of BeckhoffADS over Secure ADS (TLS with pre-shared key).
#
#   julia --project=. test/hardware/smoke_secure.jl        (from the repository root)
#
# Uses the package environment (not test/hardware/Project.toml) and requires a version of
# BeckhoffADS with Secure ADS support:
#
#   psk = PSK(identity, password)            # or PSK(identity, key::Vector{UInt8})
#   plc = ADSConnection(netid, port; host, psk)   # tcp_port defaults to 8016 with psk
#
# Steps: connect, deviceinfo, state, optional symbol reads (BECKHOFF_ADS_SYMBOLS,
# comma-separated, e.g. "MAIN.x,MAIN.y"), a sum read of those symbols, a timed loop with
# latency statistics, and a forced reconnect. Every step is reported as PASS or FAIL; the
# exit code is 1 if any step failed. The key, password and identity are never printed.
#
# Settings (environment): see README.md. Optional: BECKHOFF_ADS_SYMBOLS,
# BECKHOFF_ADS_LOCAL_NETID, BECKHOFF_ADS_TCP_PORT (only passed on when set, so that the
# default port is exercised otherwise), BECKHOFF_ADS_SMOKE_CYCLES (default 20),
# BECKHOFF_ADS_SMOKE_HZ (default 2), BECKHOFF_ADS_RECONNECT_PAUSE (seconds before the
# forced reconnect, default 5), BECKHOFF_ADS_DEBUG=1 (print stack traces).

using BeckhoffADS

const SECRETS = String[]

function redact(s::AbstractString)
    out = String(s)
    for sec in sort(SECRETS; by = length, rev = true)
        out = replace(out, sec => "<redacted>")
    end
    return out
end

function addsecret!(s::AbstractString; minlength = 1)
    length(s) >= minlength || return
    append!(SECRETS, unique([String(s), lowercase(s), uppercase(s)]))
    return
end

function env_required(name)
    v = strip(get(ENV, name, ""))
    isempty(v) && error("environment variable $name is not set (see test/hardware/README.md)")
    return String(v)
end

env_optional(name) = (v = strip(get(ENV, name, "")); isempty(v) ? nothing : String(v))

function env_number(name, default)
    v = env_optional(name)
    v === nothing && return default
    x = tryparse(Float64, v)
    (x === nothing || x <= 0) && error("environment variable $name must be a positive number, got \"$v\"")
    return x
end

const RESULTS = Tuple{String,Bool,String}[]
const DEBUG = get(ENV, "BECKHOFF_ADS_DEBUG", "") == "1"

"""
    step(f, name) -> result of `f()` or `nothing` on failure

Run one step, record PASS/FAIL with a redacted message, and keep going.
"""
function step(f, name)
    print(rpad(name, 34), " ... ")
    t0 = time()
    try
        res, detail = f()
        ms = round((time() - t0) * 1000; digits = 1)
        msg = redact("$detail ($ms ms)")
        println("PASS  ", msg)
        push!(RESULTS, (name, true, msg))
        return res
    catch e
        msg = redact(DEBUG ? sprint(showerror, e, catch_backtrace()) : sprint(showerror, e))
        println("FAIL  ", msg)
        push!(RESULTS, (name, false, msg))
        return nothing
    end
end

short(x) = (s = repr(x); length(s) > 120 ? first(s, 117) * "..." : s)

function latency_stats(ms::Vector{Float64})
    isempty(ms) && return "no successful cycles"
    s = sort(ms)
    q(p) = s[clamp(ceil(Int, p * length(s)), 1, length(s))]
    r(x) = round(x; digits = 1)
    return "n=$(length(s)) min=$(r(s[1])) median=$(r(q(0.5))) mean=$(r(sum(s) / length(s))) " *
           "p95=$(r(q(0.95))) max=$(r(s[end])) ms"
end

function main()
    isdefined(BeckhoffADS, :PSK) || error(
        "this version of BeckhoffADS ($(pkgdir(BeckhoffADS))) has no PSK type; " *
        "check out a version with Secure ADS support")
    PSKT = getfield(BeckhoffADS, :PSK)

    identity = env_required("BECKHOFF_ADS_PSK_IDENTITY")
    addsecret!(identity; minlength = 4)
    pw = get(ENV, "BECKHOFF_ADS_PSK_PASSWORD", "")
    hx = strip(get(ENV, "BECKHOFF_ADS_PSK_HEX", ""))
    isempty(pw) == isempty(hx) && error("set exactly one of BECKHOFF_ADS_PSK_PASSWORD and BECKHOFF_ADS_PSK_HEX")
    isempty(pw) || addsecret!(pw; minlength = 4)
    isempty(hx) || addsecret!(hx)
    psk = isempty(pw) ? PSKT(identity, hex2bytes(hx)) : PSKT(identity, pw)

    host = env_required("BECKHOFF_ADS_HOST")
    netid = env_required("BECKHOFF_ADS_NETID")
    port = parse(Int, something(env_optional("BECKHOFF_ADS_PORT"), "851"))
    kw = Dict{Symbol,Any}(:host => host, :psk => psk)
    tcp = env_optional("BECKHOFF_ADS_TCP_PORT")
    tcp === nothing || (kw[:tcp_port] = parse(Int, tcp))
    lnid = env_optional("BECKHOFF_ADS_LOCAL_NETID")
    lnid === nothing || (kw[:local_netid] = lnid)
    symbols = filter(!isempty, strip.(split(something(env_optional("BECKHOFF_ADS_SYMBOLS"), ""), ',')))
    cycles = round(Int, env_number("BECKHOFF_ADS_SMOKE_CYCLES", 20))
    hz = env_number("BECKHOFF_ADS_SMOKE_HZ", 2)
    pause = env_number("BECKHOFF_ADS_RECONNECT_PAUSE", 5)

    println("BeckhoffADS Secure ADS smoke test")
    println("  package     : ", pkgdir(BeckhoffADS), " (version ", pkgversion(BeckhoffADS), ")")
    println("  Julia       : ", VERSION)
    println("  target      : $netid:$port on $host, TCP port ", tcp === nothing ? "default (expected 8016)" : tcp)
    println("  local NetId : ", something(lnid, "derived by the package"))
    println("  symbols     : ", isempty(symbols) ? "none" : join(symbols, ", "))
    println("  PSK         : ", isempty(pw) ? "from BECKHOFF_ADS_PSK_HEX" : "from identity and password", " (not shown)")
    println()

    plc = step("connect") do
        c = ADSConnection(netid, port; kw...)
        c, "connected"
    end
    plc === nothing && return summary()
    try
        step("deviceinfo") do
            d = deviceinfo(plc)
            d, "name \"$(d.name)\", version $(d.version)"
        end
        step("state") do
            s = state(plc)
            s, "ADS state $(s.ads), device state $(s.device)"
        end
        for name in symbols
            step("read $name") do
                v = read(plc, name)
                v, "$(short(v)) :: $(typeof(v))"
            end
        end
        if !isempty(symbols)
            step("sum read ($(length(symbols)) symbols)") do
                v = read(plc, symbols)
                v, short(v)
            end
        end
        step("loop: $cycles cycles at $hz Hz") do
            lat = Float64[]
            errors = String[]
            period = 1 / hz
            next = time()
            for _ in 1:cycles
                t0 = time()
                try
                    isempty(symbols) ? state(plc) : read(plc, symbols)
                    push!(lat, (time() - t0) * 1000)
                catch e
                    push!(errors, sprint(showerror, e))
                end
                next += period
                sleep(max(0.0, next - time()))
            end
            isempty(errors) || error("$(length(errors)) of $cycles cycles failed; first: $(errors[1]); " *
                                     latency_stats(lat))
            lat, latency_stats(lat)
        end
        step("forced reconnect") do
            sleep(pause)
            reconnect!(plc)
            s = state(plc)
            n = isdefined(BeckhoffADS, :reconnects) ? getfield(BeckhoffADS, :reconnects)(plc) : "n/a"
            s, "state after reconnect: ADS state $(s.ads); reconnects = $n"
        end
    finally
        step("close") do
            close(plc)
            nothing, "closed"
        end
    end
    return summary()
end

function summary()
    println("\n=== Summary ===")
    for (name, ok, msg) in RESULTS
        println(ok ? "PASS  " : "FAIL  ", rpad(name, 34), " ", msg)
    end
    nfail = count(r -> !r[2], RESULTS)
    println(nfail == 0 ? "\nOVERALL: PASS" : "\nOVERALL: FAIL ($nfail of $(length(RESULTS)) steps failed)")
    return nfail == 0
end

if abspath(PROGRAM_FILE) == @__FILE__
    ok = try
        main()
    catch e
        println(stderr, "\nERROR: ", redact(sprint(showerror, e)))
        false
    end
    exit(ok ? 0 : 1)
end
