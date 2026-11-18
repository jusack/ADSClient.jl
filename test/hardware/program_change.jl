# Step 4: notifications across a PLC program change (online change or download), over
# Secure ADS. Interactive: the script waits until the program on the PLC is changed in XAE.
#
#   julia --project=. test/hardware/program_change.jl        (from the repository root)
#
# Uses the same connection settings as smoke_secure.jl (see README.md) and additionally:
# BECKHOFF_ADS_NOTIFY_SYMBOL (required; a value that changes in every PLC cycle, e.g. a
# counter), BECKHOFF_ADS_NOTIFY_MODE (onchange or cyclic, default cyclic),
# BECKHOFF_ADS_NOTIFY_CYCLE_MS (default 100), BECKHOFF_ADS_CHANGE_WAIT (seconds to wait for
# the program change, default 300), BECKHOFF_ADS_CHANGE_OBSERVE (seconds to observe after
# it, default 10), BECKHOFF_ADS_CHANGE_EXPECT (`kept`: the symbol still exists after the
# change, default; `removed`: the symbol was removed or renamed).
#
# Steps: connect, read the symbol version (ADSIGRP_SYM_VERSION), subscribe, collect samples,
# wait until the symbol version read from the device changes, check that the package's
# symbol version watch has seen the same version, then either check that samples keep
# arriving and follow the value that reads return (`kept`), or that the subscription ends
# with an error (`removed`). The exit code is 1 if any step failed.

include(joinpath(@__DIR__, "smoke_secure.jl"))

using BeckhoffADS: subscription_error, isregistered, reconnects, ADSIGRP_SYM_VERSION

symbol_version(plc) = Int(first(read(plc, ADSIGRP_SYM_VERSION, 0, 1)))

function largest_gap_ms(times::Vector{Float64})
    length(times) < 2 && return 0.0
    return round(1000 * maximum(diff(times)); digits = 1)
end

function program_change_steps(plc, name; mode = :cyclic, cycle_ms = 100, wait_s = 300,
                              observe_s = 10, expect = :kept, instructions = true)
    lk = ReentrantLock()
    times = Float64[]            # arrival times (time())
    values = Any[]
    v0 = step("symbol version") do
        v = symbol_version(plc)
        v, "$v"
    end
    v0 === nothing && return
    sub = step("subscribe $name ($mode, $(cycle_ms) ms)") do
        s = subscribe(plc, name; mode, cycle_time = cycle_ms / 1000) do v, _
            t = time()
            lock(lk) do
                push!(times, t)
                push!(values, v)
            end
        end
        s, "subscribed"
    end
    sub === nothing && return
    try
        step("samples before the change") do
            sleep(2)
            n, last_v = lock(() -> (length(values), get(values, length(values), nothing)), lk)
            n == 0 && error("no sample arrived (the PLC sends the current value right after subscribing)")
            n, "$n samples, last $(short(last_v))"
        end
        r0 = reconnects(plc)
        if instructions
            println()
            println(">>> Now change the PLC program in XAE (online change or download, see",
                    " test/hardware/README.md).")
            println(">>> Waiting up to $(round(Int, wait_s)) s for the symbol version to change.")
            println()
            flush(stdout)
        end
        change = step("wait for program change") do
            t0 = time()
            failed = 0
            lasterr = ""
            while time() - t0 < wait_s
                v = try
                    symbol_version(plc)
                catch e
                    failed += 1
                    lasterr = sprint(showerror, e)
                    nothing
                end
                if v !== nothing && v != v0
                    detail = "symbol version $v0 -> $v after $(round(time() - t0; digits = 1)) s"
                    failed > 0 && (detail *= "; $failed reads of the version failed meanwhile, last: $(short(lasterr))")
                    return (time(), v), detail
                end
                sleep(0.25)
            end
            error("symbol version still $v0 after $wait_s s")
        end
        change === nothing && return
        tchange, v1 = change
        step("symbol version watch") do
            hub = BeckhoffADS._hub(plc)
            t0 = time()
            while (@lock hub.lock hub.version) == v0 && time() - t0 < 5
                sleep(0.05)
            end
            hv = @lock hub.lock hub.version
            hv == v0 && error("the package's symbol version watch still reports $v0, the device $v1")
            hv, "the package's watch reports version $hv"
        end
        if expect === :removed
            step("subscription ends with an error") do
                t0 = time()
                while isopen(sub) && time() - t0 < observe_s
                    sleep(0.1)
                end
                isopen(sub) && error("still open $observe_s s after the change " *
                                     "(registered on the device: $(isregistered(sub)))")
                e = subscription_error(sub)
                e === nothing && error("closed without an error")
                e, "ended with: " * first(split(sprint(showerror, e), '\n'))
            end
        else
            step("samples after the change") do
                reads = Any[]
                readerrs = String[]
                t0 = time()
                while time() - t0 < observe_s
                    try
                        push!(reads, read(plc, name))
                    catch e
                        push!(readerrs, sprint(showerror, e))
                    end
                    sleep(0.5)
                end
                e = subscription_error(sub)
                e === nothing || error("the subscription ended with: $(sprint(showerror, e))")
                ts, vs = lock(() -> (copy(times), copy(values)), lk)
                after = findall(>(tchange), ts)
                rinfo = isempty(readerrs) ? "" : "; $(length(readerrs)) of $(length(reads) + length(readerrs)) reads failed, first: $(short(readerrs[1]))"
                isempty(after) && error("no sample within $observe_s s after the change$rinfo")
                va = vs[after]
                if length(unique(reads)) > 1 && length(unique(va)) == 1
                    error("all $(length(va)) samples after the change show $(short(va[1])) while " *
                          "reads changed (last read $(short(last(reads)))): the notification " *
                          "still delivers the old memory location$rinfo")
                end
                detail = "$(length(va)) samples, first $(round(Int, 1000 * (ts[after[1]] - tchange))) ms " *
                         "after the change was seen; last sample $(short(last(va)))"
                isempty(reads) || (detail *= ", last read $(short(last(reads)))")
                mode === :cyclic && (detail *= "; largest gap between samples $(largest_gap_ms(ts)) ms")
                detail *= "; reconnects meanwhile $(reconnects(plc) - r0)$rinfo"
                length(va), detail
            end
            step("read $name after the change") do
                v = read(plc, name)
                v, "$(short(v)) :: $(typeof(v))"
            end
        end
    finally
        step("close subscription") do
            close(sub)
            nothing, "closed"
        end
    end
    return
end

function program_change_main()
    (; netid, port, kw, header) = connection_from_env()
    isdefined(BeckhoffADS, :subscribe) || error(
        "this version of BeckhoffADS has no `subscribe`; check out a version with notifications")
    name = env_required("BECKHOFF_ADS_NOTIFY_SYMBOL")
    mode = Symbol(something(env_optional("BECKHOFF_ADS_NOTIFY_MODE"), "cyclic"))
    mode in (:onchange, :cyclic) || error("BECKHOFF_ADS_NOTIFY_MODE must be onchange or cyclic")
    cycle_ms = env_number("BECKHOFF_ADS_NOTIFY_CYCLE_MS", 100)
    wait_s = env_number("BECKHOFF_ADS_CHANGE_WAIT", 300)
    observe_s = env_number("BECKHOFF_ADS_CHANGE_OBSERVE", 10)
    expect = Symbol(something(env_optional("BECKHOFF_ADS_CHANGE_EXPECT"), "kept"))
    expect in (:kept, :removed) || error("BECKHOFF_ADS_CHANGE_EXPECT must be kept or removed")
    push!(header, ("symbol", "$name ($mode, $(cycle_ms) ms), expected after the change: $expect"))
    print_header("BeckhoffADS program change test", header)

    plc = step("connect") do
        c = ADSConnection(netid, port; kw...)
        c, "connected"
    end
    plc === nothing && return summary()
    try
        program_change_steps(plc, name; mode, cycle_ms, wait_s, observe_s, expect)
    finally
        step("close") do
            close(plc)
            nothing, "closed"
        end
    end
    return summary()
end

if abspath(PROGRAM_FILE) == @__FILE__
    ok = try
        program_change_main()
    catch e
        println(stderr, "\nERROR: ", redact(sprint(showerror, e)))
        false
    end
    exit(ok ? 0 : 1)
end
