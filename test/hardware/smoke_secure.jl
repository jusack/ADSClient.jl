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
# comma-separated, e.g. "MAIN.x,MAIN.y"), a sum read of those symbols, optional struct
# reads (BECKHOFF_ADS_STRUCT_SYMBOLS, variables of a STRUCT type, e.g. "MAIN.stData") with
# an optional unchanged write-back (BECKHOFF_ADS_STRUCT_WRITE=1), a timed loop with
# latency statistics, a forced reconnect and optionally device notifications
# (BECKHOFF_ADS_NOTIFY_SYMBOL). Every step is reported as PASS or FAIL; the exit code is 1
# if any step failed. The key, password and identity are never printed.
#
# Settings (environment): see README.md. Optional: BECKHOFF_ADS_SYMBOLS,
# BECKHOFF_ADS_STRUCT_SYMBOLS, BECKHOFF_ADS_STRUCT_WRITE,
# BECKHOFF_ADS_LOCAL_NETID, BECKHOFF_ADS_TCP_PORT (only passed on when set, so that the
# default port is exercised otherwise), BECKHOFF_ADS_SMOKE_CYCLES (default 20),
# BECKHOFF_ADS_SMOKE_HZ (default 2), BECKHOFF_ADS_RECONNECT_PAUSE (seconds before the
# forced reconnect, default 5), BECKHOFF_ADS_DEBUG=1 (print stack traces),
# BECKHOFF_ADS_NOTIFY_SYMBOL (symbol to subscribe to), BECKHOFF_ADS_NOTIFY_SECONDS
# (observation time, default 5), BECKHOFF_ADS_NOTIFY_MODE (onchange or cyclic, default
# onchange), BECKHOFF_ADS_NOTIFY_CYCLE_MS (cycle time, default 100).
#
# Notification step: subscribes, counts the samples within the observation time and
# reports the delay between the PLC's timestamp and the arrival here (this includes the
# clock offset between the PLC and this machine), then forces a reconnect and waits for
# the subscription to deliver again, then closes it.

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
    structs = filter(!isempty, strip.(split(something(env_optional("BECKHOFF_ADS_STRUCT_SYMBOLS"), ""), ',')))
    struct_write = get(ENV, "BECKHOFF_ADS_STRUCT_WRITE", "") == "1"
    isempty(structs) || isdefined(BeckhoffADS, :datatypeinfo) || error(
        "BECKHOFF_ADS_STRUCT_SYMBOLS is set, but this version of BeckhoffADS has no struct support")
    cycles = round(Int, env_number("BECKHOFF_ADS_SMOKE_CYCLES", 20))
    hz = env_number("BECKHOFF_ADS_SMOKE_HZ", 2)
    pause = env_number("BECKHOFF_ADS_RECONNECT_PAUSE", 5)

    println("BeckhoffADS Secure ADS smoke test")
    println("  package     : ", pkgdir(BeckhoffADS), " (version ", pkgversion(BeckhoffADS), ")")
    println("  Julia       : ", VERSION)
    println("  target      : $netid:$port on $host, TCP port ", tcp === nothing ? "default (expected 8016)" : tcp)
    println("  local NetId : ", something(lnid, "derived by the package"))
    println("  symbols     : ", isempty(symbols) ? "none" : join(symbols, ", "))
    println("  structs     : ", isempty(structs) ? "none" : join(structs, ", "),
            struct_write ? " (with write-back)" : "")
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
        for name in structs
            struct_step(plc, name, struct_write)
        end
        if length(structs) > 1
            step("sum read ($(length(structs)) structs)") do
                v = read(plc, structs)
                v == [read(plc, n) for n in structs] || error("sum read differs from single reads")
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
        notify_symbol = env_optional("BECKHOFF_ADS_NOTIFY_SYMBOL")
        notify_symbol === nothing || notification_steps(plc, notify_symbol, pause)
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

# Arrival time as FILETIME (100 ns steps since 1601-01-01 UTC), like the PLC's timestamps.
filetime_now() = round(UInt64, (time() + 11644473600.0) * 1e7)

function notification_steps(plc, name, pause)
    isdefined(BeckhoffADS, :subscribe) || error(
        "this version of BeckhoffADS has no `subscribe`; check out a version with notifications")
    secs = env_number("BECKHOFF_ADS_NOTIFY_SECONDS", 5)
    cycle_ms = env_number("BECKHOFF_ADS_NOTIFY_CYCLE_MS", 100)
    mode = Symbol(something(env_optional("BECKHOFF_ADS_NOTIFY_MODE"), "onchange"))
    mode in (:onchange, :cyclic) || error("BECKHOFF_ADS_NOTIFY_MODE must be onchange or cyclic")
    lk = ReentrantLock()
    delays = Float64[]           # ms between the PLC's timestamp and the arrival
    values = Any[]
    sub = step("subscribe $name ($mode, $(cycle_ms) ms)") do
        s = subscribe(plc, name; mode, cycle_time = cycle_ms / 1000,
                      timestamp = UInt64) do v, ft
            arrival = filetime_now()
            lock(lk) do
                push!(delays, (Float64(arrival) - Float64(ft)) / 1e4)
                push!(values, v)
            end
        end
        s, "subscribed"
    end
    sub === nothing && return
    try
        step("notifications for $secs s") do
            sleep(secs)
            n, d, first_v, last_v = lock(lk) do
                length(values), copy(delays), get(values, 1, nothing), get(values, length(values), nothing)
            end
            n == 0 && error("no sample arrived (the PLC sends the current value right after subscribing)")
            dropped = getfield(BeckhoffADS, :dropped_samples)(sub)
            n, "$n samples, first $(short(first_v)), last $(short(last_v)), dropped $dropped; " *
               "PLC timestamp to arrival: " * latency_stats(d)
        end
        step("notifications after reconnect") do
            sleep(pause)
            n0 = lock(() -> length(values), lk)
            reconnect!(plc)
            t0 = time()
            while lock(() -> length(values), lk) == n0 && time() - t0 < 10
                sleep(0.05)
            end
            n1 = lock(() -> length(values), lk)
            n1 > n0 || error("no sample within 10 s after the reconnect")
            n1, "first sample after $(round((time() - t0) * 1000; digits = 1)) ms"
        end
    finally
        step("close subscription") do
            close(sub)
            nothing, "closed"
        end
    end
    return
end

# Struct steps: the type information, a read that must yield a NamedTuple (or an array of
# them) and agree with the raw bytes in size, and optionally writing the value back
# unchanged. The write-back puts the value read a moment earlier back into the PLC; run it
# only on a variable the PLC program does not change in the meantime.
function struct_step(plc, name, write_back)
    info = step("symbolinfo $name") do
        si = symbolinfo(plc, name)
        si, "type $(si.typename), $(Int(si.size)) bytes"
    end
    info === nothing && return
    step("datatypeinfo $(info.typename)") do
        dt = getfield(BeckhoffADS, :datatypeinfo)(plc, info.typename)
        dt, short(dt)
    end
    v = step("read struct $name") do
        x = read(plc, name)
        isnt = x isa NamedTuple || (x isa AbstractArray && eltype(x) <: NamedTuple)
        isnt || error("expected a NamedTuple, got $(typeof(x)): $(short(x))")
        raw = read(plc, name, Vector{UInt8})
        length(raw) == info.size || error("raw read has $(length(raw)) bytes, symbol $(Int(info.size))")
        x, "$(short(x)) :: $(typeof(x))"
    end
    v === nothing && return
    write_back || return
    step("write back $name") do
        write(plc, name, v)
        w = read(plc, name)
        w == v || error("value after writing back differs: $(short(w))")
        w, "unchanged after write-back"
    end
    return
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
