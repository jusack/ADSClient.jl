# Smoke test of BeckhoffADS against a real controller over Secure ADS (TLS with a
# pre-shared key). Not part of the automated test suite.
#
#   julia --project=. test/hardware/smoke_secure.jl        (from the repository root)
#
# The PLC needs the objects in test/hardware/plc (program PRG_AdsSmoke). The script asks
# for the connection; Enter keeps the value of the environment variable (see README.md).
# Steps: connect, deviceinfo, state, reads of a counter and a struct and a sum read of
# both, the struct's type information and an unchanged write-back, the symbol and data
# type tables, the data consistency between ADS accesses and PLC cycles, a timed loop
# with latency statistics, device notifications (including delivery after a reconnect),
# notifications on several variables registered and deleted with sum commands, and a
# forced reconnect. Every step is reported as PASS or FAIL; the exit code is 1 if any
# step failed. The key, password and identity are never printed.

using BeckhoffADS
using Logging

# Symbols of PRG_AdsSmoke (test/hardware/plc)
const PRG = "PRG_AdsSmoke"
const COUNTER = "$PRG.nCount"        # +1 per PLC cycle
const STRUCT = "$PRG.stData"         # constant, so writing it back changes nothing

const PORT = 851                     # AMS port of PLC runtime 1
const LOOP_CYCLES = 20               # timed loop: reads ...
const LOOP_HZ = 2                    # ... per second
const RECONNECT_PAUSE = 5            # s before each forced reconnect: TwinCAT may refuse
                                     # PSK connections that follow each other quickly
const NOTIFY_SECONDS = 5             # how long to collect notification samples
const NOTIFY_CYCLE = 0.1             # s, cycle time of the notification
const CONSISTENCY_CYCLES = 1000      # reads and writes per consistency step
# Variables of the sum notification steps (changing and constant ones)
const SUM_NOTIFY = [COUNTER, STRUCT, "$PRG.nCycle", "$PRG.aCycle", "$PRG.aWrite",
                    "$PRG.nWriteA", "$PRG.nWriteB", "$PRG.nTornWrite", "$PRG.nSplitSum",
                    "$PRG.nOrderSum"]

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

# Asks for a setting on the terminal; Enter keeps the value of the environment variable
# `var`. A secret is read without echo and its value is never shown. Without a terminal
# (e.g. input from a pipe) the environment variable is used without asking.
function ask(label, var; secret = false)
    default = String(strip(get(ENV, var, "")))
    stdin isa Base.TTY || return default
    hint = isempty(default) ? "" : secret ? " [Enter: from $var]" : " [Enter: $default]"
    v = if secret
        buf = Base.getpass(label * hint)
        s = read(buf, String)
        Base.shred!(buf)
        s
    else
        print(label, hint, ": ")
        readline()
    end
    v = String(strip(v))
    return isempty(v) ? default : v
end

function required(label, value)
    isempty(value) && error("$label is required (see test/hardware/README.md)")
    return value
end

const RESULTS = Tuple{String,Bool,String}[]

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
        msg = redact(sprint(showerror, e))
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
    host = required("PLC address", ask("PLC address (IP or name)", "BECKHOFF_ADS_HOST"))
    netid = required("PLC AMS NetId", ask("PLC AMS NetId", "BECKHOFF_ADS_NETID"))
    lnid = ask("Local AMS NetId (empty: random)", "BECKHOFF_ADS_LOCAL_NETID")
    identity = required("PSK identity", ask("PSK identity", "BECKHOFF_ADS_PSK_IDENTITY"; secret = true))
    addsecret!(identity; minlength = 4)
    pw = ask("PSK password (empty: enter the key as hex instead)", "BECKHOFF_ADS_PSK_PASSWORD";
             secret = true)
    hx = isempty(pw) ? ask("PSK key, 64 hex characters", "BECKHOFF_ADS_PSK_HEX"; secret = true) : ""
    isempty(pw) && isempty(hx) && error("a PSK password or key is required (see test/hardware/README.md)")
    isempty(pw) || addsecret!(pw; minlength = 4)
    isempty(hx) || addsecret!(hx)
    psk = isempty(pw) ? PSK(identity, hex2bytes(hx)) : PSK(identity, pw)

    kw = Dict{Symbol,Any}(:host => host, :psk => psk)
    isempty(lnid) || (kw[:local_netid] = lnid)
    symbols = [COUNTER, STRUCT]

    println("BeckhoffADS Secure ADS smoke test")
    println("  package     : ", pkgdir(BeckhoffADS), " (version ", pkgversion(BeckhoffADS), ")")
    println("  Julia       : ", VERSION)
    println("  target      : $netid:$PORT on $host, TCP port 8016 (default with a PSK)")
    println("  local NetId : ", isempty(lnid) ? "random, chosen by the package" : lnid)
    println("  PSK         : ", isempty(pw) ? "key given as hex" : "from identity and password", " (not shown)")
    println()

    plc = step("connect") do
        c = ADSConnection(netid, PORT; kw...)
        c, "connected"
    end
    plc === nothing && return summary()
    subs = nothing
    try
        step("deviceinfo") do
            d = deviceinfo(plc)
            d, "name \"$(d.name)\", version $(d.version)"
        end
        step("state") do
            s = state(plc)
            s, "ADS state $(s.ads), device state $(s.device)"
        end
        step("read $COUNTER") do
            v = read(plc, COUNTER)
            v, "$(short(v)) :: $(typeof(v))"
        end
        step("sum read ($(length(symbols)) symbols)") do
            v = read(plc, symbols)
            v, short(v)
        end
        struct_steps(plc, STRUCT)
        table_steps(plc)
        consistency_steps(plc, PRG, CONSISTENCY_CYCLES)
        step("loop: $LOOP_CYCLES cycles at $LOOP_HZ Hz") do
            lat = Float64[]
            errors = String[]
            period = 1 / LOOP_HZ
            next = time()
            for _ in 1:LOOP_CYCLES
                t0 = time()
                try
                    read(plc, symbols)
                    push!(lat, (time() - t0) * 1000)
                catch e
                    push!(errors, sprint(showerror, e))
                end
                next += period
                sleep(max(0.0, next - time()))
            end
            isempty(errors) || error("$(length(errors)) of $LOOP_CYCLES cycles failed; first: $(errors[1]); " *
                                     latency_stats(lat))
            lat, latency_stats(lat)
        end
        notification_steps(plc, COUNTER)
        subs = sum_notification_steps(plc, SUM_NOTIFY)
        step("forced reconnect") do
            sleep(RECONNECT_PAUSE)
            reconnect!(plc)
            s = state(plc)
            n = BeckhoffADS.reconnects(plc)
            s, "state after reconnect: ADS state $(s.ads); reconnects = $n"
        end
    finally
        step("close") do
            # With subscriptions open, close(plc) deletes them in one sum command and logs
            # a warning if that fails.
            warns = collect_warnings(() -> close(plc))
            isempty(warns) || error("warnings on close: " * join(warns, "; "))
            subs === nothing && return nothing, "closed"
            any(isopen, subs) && error("subscriptions still open after close")
            nothing, "closed; $(length(subs)) notifications deleted without warnings"
        end
    end
    return summary()
end

# Collects the messages of warnings and errors logged by `f()` in this task.
struct WarnCollector <: Logging.AbstractLogger
    msgs::Vector{String}
end
Logging.min_enabled_level(::WarnCollector) = Logging.Warn
Logging.shouldlog(::WarnCollector, _...) = true
Logging.catch_exceptions(::WarnCollector) = false
function Logging.handle_message(l::WarnCollector, level, msg, _...; exception = nothing, kw...)
    e = exception isa Tuple ? exception[1] : exception
    push!(l.msgs, e === nothing ? string(msg) : string(msg, ": ", sprint(showerror, e)))
    return nothing
end

function collect_warnings(f)
    l = WarnCollector(String[])
    with_logger(f, l)
    return l.msgs
end

# Arrival time as FILETIME (100 ns steps since 1601-01-01 UTC), like the PLC's timestamps.
filetime_now() = round(UInt64, (time() + 11644473600.0) * 1e7)

# Notification steps: subscribes on change, counts the samples within NOTIFY_SECONDS and
# reports the delay between the PLC's timestamp and the arrival here (this includes the
# clock offset between the PLC and this machine), then forces a reconnect and waits for
# the subscription to deliver again, then closes it.
function notification_steps(plc, name)
    lk = ReentrantLock()
    delays = Float64[]           # ms between the PLC's timestamp and the arrival
    values = Any[]
    sub = step("subscribe $name") do
        s = subscribe(plc, name; cycle_time = NOTIFY_CYCLE, timestamp = UInt64) do v, ft
            arrival = filetime_now()
            lock(lk) do
                push!(delays, (Float64(arrival) - Float64(ft)) / 1e4)
                push!(values, v)
            end
        end
        s, "subscribed (on change, $(NOTIFY_CYCLE * 1000) ms)"
    end
    sub === nothing && return
    try
        step("notifications for $NOTIFY_SECONDS s") do
            sleep(NOTIFY_SECONDS)
            n, d, first_v, last_v = lock(lk) do
                length(values), copy(delays), get(values, 1, nothing), get(values, length(values), nothing)
            end
            n == 0 && error("no sample arrived (the PLC sends the current value right after subscribing)")
            dropped = BeckhoffADS.dropped_samples(sub)
            n, "$n samples, first $(short(first_v)), last $(short(last_v)), dropped $dropped; " *
               "PLC timestamp to arrival: " * latency_stats(d)
        end
        step("notifications after reconnect") do
            sleep(RECONNECT_PAUSE)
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

# Next sample of a subscription within `secs`, or `nothing`.
function wait_sample(sub, secs)
    timedwait(() -> isready(sub), secs; pollint = 0.01) === :ok || return nothing
    return take!(sub)
end

# Sum notification steps: subscribes to `names` with sum commands (symbol information and
# AddDeviceNotification), checks that every subscription delivers its first sample, that an
# unknown name fails the whole request with only that name in the ADSBulkError, and that
# every subscription delivers again after a reconnect (registered again in one sum
# command). Returns the subscriptions, which `close(plc)` deletes in one sum command.
function sum_notification_steps(plc, names)
    subs = step("sum subscribe ($(length(names)) symbols)") do
        s = subscribe(plc, names; cycle_time = NOTIFY_CYCLE)
        s, "registered"
    end
    subs === nothing && return nothing
    step("sum notifications: first samples") do
        got = [wait_sample(s, 5) for s in subs]
        bad = [n for (n, v) in zip(names, got) if v === nothing]
        isempty(bad) || error("no sample within 5 s from: $(join(bad, ", "))")
        got, "all $(length(subs)) delivered; $(names[1]) = $(short(got[1][1]))"
    end
    step("sum subscribe, one unknown name") do
        unknown = "$PRG.nDoesNotExist"
        e = try
            subscribe(plc, [names[1], unknown, names[2]])
            nothing
        catch err
            err
        end
        e isa BeckhoffADS.ADSBulkError ||
            error("expected an ADSBulkError, got " * (e === nothing ? "no error" : sprint(showerror, e)))
        first.(e.errors) == [unknown] || error("unexpected failed entries: $(first.(e.errors))")
        code = string(e.errors[1].second.code; base = 16, pad = 4)
        e, "ADSBulkError for $unknown only (0x$code)"
    end
    step("sum notifications after reconnect") do
        sleep(RECONNECT_PAUSE)
        foreach(s -> while isready(s); take!(s); end, subs)
        reconnect!(plc)
        t0 = time()
        # Every notification sends the current value when it is registered again, also
        # those on variables that do not change.
        got = [wait_sample(s, max(10 - (time() - t0), 0.1)) for s in subs]
        bad = [n for (n, v) in zip(names, got) if v === nothing]
        isempty(bad) || error("no sample within 10 s after the reconnect from: $(join(bad, ", "))")
        all(BeckhoffADS.isregistered, subs) || error("not all subscriptions registered again")
        got, "all $(length(subs)) delivering again after $(round((time() - t0) * 1000; digits = 1)) ms"
    end
    return subs
end

# Consistency steps: whether one ADS read or write of a block, and the entries of one sum
# write, fall between two PLC cycles. Variables of PRG_AdsSmoke under `prefix`:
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

# Table steps: the symbol and data type tables must contain the counter, the struct and
# its type, with the same information as the queries by name.
function table_steps(plc)
    step("symbol table") do
        t = symbols(plc)
        for name in (COUNTER, STRUCT)
            i = findfirst(s -> lowercase(s.name) == lowercase(name), t)
            i === nothing && error("$name missing")
            a, b = t[i], symbolinfo(plc, name)
            (a.typename, a.size, a.group, a.offset) == (b.typename, b.size, b.group, b.offset) ||
                error("$name differs: table $a, by name $b")
        end
        t, "$(length(t)) symbols, $COUNTER and $STRUCT as by name"
    end
    step("data type table") do
        t = datatypes(plc)
        tn = symbolinfo(plc, STRUCT).typename
        i = findfirst(d -> lowercase(d.name) == lowercase(tn), t)
        i === nothing && error("$tn missing")
        t[i] == datatypeinfo(plc, tn) || error("$tn differs from datatypeinfo")
        t, "$(length(t)) data types, $tn as by name"
    end
    return
end

# Struct steps: the type information, a read that must yield a NamedTuple and agree with
# the raw bytes in size, and writing the value back unchanged (PRG_AdsSmoke never changes
# the struct, so the write-back puts the same value in place).
function struct_steps(plc, name)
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
        x isa NamedTuple || error("expected a NamedTuple, got $(typeof(x)): $(short(x))")
        raw = read(plc, name, Vector{UInt8})
        length(raw) == info.size || error("raw read has $(length(raw)) bytes, symbol $(Int(info.size))")
        x, "$(short(x)) :: $(typeof(x))"
    end
    v === nothing && return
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
