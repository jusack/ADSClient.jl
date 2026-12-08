# Smoke test of BeckhoffADS against a real controller over Secure ADS (TLS with a
# pre-shared key). Not part of the automated test suite.
#
#   julia --project=. test/hardware/smoke_secure.jl        (from the repository root)
#
# Steps: connect, deviceinfo, state, optional symbol reads (BECKHOFF_ADS_SYMBOLS,
# comma-separated, e.g. "MAIN.x,MAIN.y"), a sum read of those symbols, optional struct
# reads (BECKHOFF_ADS_STRUCT_SYMBOLS, variables of a STRUCT type, e.g. "MAIN.stData") with
# an optional unchanged write-back (BECKHOFF_ADS_STRUCT_WRITE=1), a timed loop with
# latency statistics, a forced reconnect and optionally device notifications
# (BECKHOFF_ADS_NOTIFY_SYMBOL) and optionally a check of the data consistency between ADS
# accesses and PLC cycles (BECKHOFF_ADS_CONSISTENCY=1, see `consistency_steps`). Every step is reported as PASS or FAIL; the exit code is 1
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
# onchange), BECKHOFF_ADS_NOTIFY_CYCLE_MS (cycle time, default 100),
# BECKHOFF_ADS_CONSISTENCY=1 (consistency steps), BECKHOFF_ADS_CONSISTENCY_PREFIX (default
# PRG_AdsSmoke, see plc/), BECKHOFF_ADS_CONSISTENCY_CYCLES (default 1000).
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
    identity = env_required("BECKHOFF_ADS_PSK_IDENTITY")
    addsecret!(identity; minlength = 4)
    pw = get(ENV, "BECKHOFF_ADS_PSK_PASSWORD", "")
    hx = strip(get(ENV, "BECKHOFF_ADS_PSK_HEX", ""))
    isempty(pw) == isempty(hx) && error("set exactly one of BECKHOFF_ADS_PSK_PASSWORD and BECKHOFF_ADS_PSK_HEX")
    isempty(pw) || addsecret!(pw; minlength = 4)
    isempty(hx) || addsecret!(hx)
    psk = isempty(pw) ? PSK(identity, hex2bytes(hx)) : PSK(identity, pw)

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
        if get(ENV, "BECKHOFF_ADS_CONSISTENCY", "") == "1"
            prefix = something(env_optional("BECKHOFF_ADS_CONSISTENCY_PREFIX"), "PRG_AdsSmoke")
            n = round(Int, env_number("BECKHOFF_ADS_CONSISTENCY_CYCLES", 1000))
            consistency_steps(plc, prefix, n)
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
            n = BeckhoffADS.reconnects(plc)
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
            dropped = BeckhoffADS.dropped_samples(sub)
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

# Consistency steps: whether one ADS read or write of a block, and the entries of one sum
# write, fall between two PLC cycles. They need the PLC variables listed in README.md
# ("Consistency"), under `prefix`:
# - `aCycle` (ARRAY[0..255] OF UDINT): the PLC writes the cycle counter to element 0 at
#   the start of each cycle and to elements 1..255 at its end. A read with unequal
#   elements overlapped a PLC cycle.
# - `aWrite` (same type): written here with equal elements in one write; the PLC counts
#   cycles in which it sees unequal elements (`nTornWrite`).
# - `nWriteA`, `nWriteB` (UDINT): written here with the same, increasing value in one sum
#   write, A before B. The PLC counts cycles with A new and B old (`nSplitSum`: the sum
#   write spans two cycles, order kept) and with B new and A old (`nOrderSum`: order not
#   kept).
# Fails on torn reads, torn writes and order violations; split sum writes are reported.
function consistency_steps(plc, prefix, n)
    sym(s) = "$prefix.$s"
    counters = [sym("nTornWrite"), sym("nSplitSum"), sym("nOrderSum")]
    before = step("consistency: counters") do
        c = read(plc, counters)
        c, "nTornWrite $(c[1]), nSplitSum $(c[2]), nOrderSum $(c[3])"
    end
    before === nothing && return
    step("consistency: $n block reads") do
        torn = 0
        for _ in 1:n
            a = read(plc, sym("aCycle"))
            all(==(first(a)), a) || (torn += 1)
        end
        torn == 0 || error("$torn of $n reads of $(sym("aCycle")) mixed two PLC cycles")
        torn, "every read within one PLC cycle"
    end
    step("consistency: $n block and sum writes") do
        k = UInt32(read(plc, sym("nWriteA")))
        for _ in 1:n
            k += one(k)
            write(plc, sym("aWrite"), fill(k, 256))
            write(plc, [sym("nWriteA") => k, sym("nWriteB") => k])
        end
        sleep(0.1)   # the PLC checks the last write in its next cycle
        after = read(plc, counters)
        torn, split, order = Int.(after) .- Int.(before)
        problems = String[]
        torn == 0 || push!(problems, "$torn cycles saw a partly written $(sym("aWrite"))")
        order == 0 || push!(problems, "$order cycles saw B of a sum write before A")
        isempty(problems) || error(join(problems, "; "))
        (torn, split, order), "no torn block write, order of sum writes kept; " *
                              "$split cycles saw a sum write spanning two cycles"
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
        dt = datatypeinfo(plc, info.typename)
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
