# Device notifications: `subscribe`, delivery, overflow, callback errors, close, reconnect,
# symbol version changes, Secure ADS, load.

@testmodule NoteSetup begin
    using Dates
    using BeckhoffADS

    "Callback that collects `(value, timestamp)` in a channel, and that channel."
    function collector()
        ch = Channel{Any}(Inf)
        return ch, (v, t) -> put!(ch, (v, t))
    end

    "Next item of `ch` (a Channel or a Subscription) within `secs`, otherwise `:timeout`."
    function next(ch; secs = 5.0)
        timedwait(() -> isready(ch), secs; pollint = 0.005) === :ok || return :timeout
        return take!(ch)
    end

    "Items of `ch` until one has value `v` (within `secs`); the last item or `:timeout`."
    function until_value(ch, v; secs = 5.0)
        t0 = time()
        while time() - t0 < secs
            x = next(ch; secs = max(secs - (time() - t0), 0.01))
            x === :timeout && return x
            x[1] == v && return x
        end
        return :timeout
    end

    "Everything currently buffered in `ch`."
    function drain(ch)
        out = Any[]
        while isready(ch)
            push!(out, take!(ch))
        end
        return out
    end

    "Builds a notification frame from the server `server` to the client of `plc`."
    function note_frame(plc, server, stamps; source = AmsAddr(server.netid, server.port))
        stream = BeckhoffADS.encode_notification_stream(stamps)
        return BeckhoffADS.encode_frame(BeckhoffADS.local_address(plc.transport), source,
                                        8, BeckhoffADS.AMS_REQUEST, 0, stream)
    end
end

@testitem "Notifications: arguments and request bytes" tags = [:unit] begin
    using BeckhoffADS: _units100ns, _transmode, ADSTRANS_SERVERONCHA, ADSTRANS_SERVERCYCLE
    using Dates
    @test _units100ns(0, "x") === UInt32(0)
    @test _units100ns(0.1, "x") === UInt32(1_000_000)
    @test _units100ns(Millisecond(100), "x") === UInt32(1_000_000)
    @test _units100ns(Microsecond(1), "x") === UInt32(10)
    @test _units100ns(Nanosecond(150), "x") === UInt32(2)
    @test _units100ns(429, "x") === UInt32(4_290_000_000)
    @test_throws "cycle_time must be finite and ≥ 0" _units100ns(-1, "cycle_time")
    @test_throws "cycle_time must be finite and ≥ 0" _units100ns(Inf, "cycle_time")
    @test_throws "max_delay too long" _units100ns(430, "max_delay")
    @test _transmode(:onchange) == ADSTRANS_SERVERONCHA
    @test _transmode(:cyclic) == ADSTRANS_SERVERCYCLE
    @test_throws "mode must be :onchange or :cyclic, got :sometimes" _transmode(:sometimes)
end

@testitem "Notifications: on change and cyclic, callback and iteration" tags = [:integration] setup = [MockSetup, NoteSetup] begin
    using Dates
    using BeckhoffADS: isregistered, received_samples, dropped_samples, decode_frame,
                       decode_add_notification_request, ADSTRANS_SERVERONCHA,
                       ADSTRANS_SERVERCYCLE, CMD_ADD_NOTIFICATION, filetime_to_datetime
    MockServer = MockSetup.MockServer
    next, until_value = NoteSetup.next, NoteSetup.until_value
    server = MockServer.start()
    MockServer.add_typed_symbol!(server, "MAIN.nCount", "DINT", 5)
    MockServer.add_typed_symbol!(server, "GVL.sName", "STRING(20)", "Start")
    MockServer.add_typed_symbol!(server, "GVL.aInt", "ARRAY [0..2] OF INT", Int16[1, 2, 3])
    plc = MockSetup.connect(server)
    try
        # On change with callback: initial value, then every change; nothing while unchanged
        ch, f = NoteSetup.collector()
        t0 = now(UTC)
        sub = subscribe(f, plc, "MAIN.nCount"; cycle_time = Millisecond(10))
        @test sub isa Subscription{Any,DateTime}
        v, t = next(ch)
        @test v === Int32(5)
        @test t isa DateTime && t0 - Second(2) <= t <= now(UTC) + Second(2)
        @test isopen(sub) && isregistered(sub)
        sleep(0.2)
        @test !isready(ch)
        for k in 1:5
            MockServer.set_value!(server, "MAIN.nCount", 100 + k)
            @test next(ch)[1] === Int32(100 + k)
        end
        write(plc, "MAIN.nCount", 7)              # writes through the client count as well
        @test next(ch)[1] === Int32(7)
        @test received_samples(sub) == 7 && dropped_samples(sub) == 0
        @test occursin("MAIN.nCount", sprint(show, sub)) && occursin("registered", sprint(show, sub))

        # Request bytes: memory location of the symbol, mode, times in 100 ns
        adds = [decode_frame(f)[2] for f in MockServer.received_frames(server)
                if decode_frame(f)[1].command == CMD_ADD_NOTIFICATION]
        reqs = [decode_add_notification_request(p) for p in adds]
        r = only(filter(r -> r.group == MockServer.SYMBOL_AREA, reqs))
        @test r.len == 4 && r.mode == ADSTRANS_SERVERONCHA && r.cycletime == 100_000 && r.maxdelay == 0
        info = symbolinfo(plc, "MAIN.nCount")
        @test r.offset == info.offset
        # No notification on the symbol version (it is polled on request, `watch_program`)
        @test !any(r -> r.group == BeckhoffADS.ADSIGRP_SYM_VERSION, reqs)

        # Without callback, typed, raw FILETIME timestamps, cyclic
        s2 = subscribe(plc, "GVL.sName", String; mode = :cyclic, cycle_time = 0.02, timestamp = UInt64)
        @test s2 isa Subscription{String,UInt64}
        @test eltype(s2) == Tuple{String,UInt64}
        items = Tuple{String,UInt64}[]
        for x in s2
            push!(items, x)
            length(items) == 5 && break
        end
        @test all(x -> x[1] == "Start", items)
        @test issorted(last.(items)) && allunique(last.(items))
        @test abs(filetime_to_datetime(items[end][2]) - now(UTC)) < Second(5)
        MockServer.set_value!(server, "GVL.sName", "Next")
        @test until_value(s2, "Next") !== :timeout

        # Arrays decode as in `read`
        s3 = subscribe(plc, "GVL.aInt")
        @test next(s3)[1] == Int16[1, 2, 3]
        MockServer.set_value!(server, "GVL.aInt", Int16[4, 5, 6])
        @test next(s3)[1] == Int16[4, 5, 6]

        # Same errors as `read`
        e = MockSetup.catcherr(() -> subscribe(plc, "MAIN.missing"))
        @test e isa ADSError && e.code == 0x710
        @test_throws ArgumentError subscribe(plc, "MAIN.nCount", String)
        @test_throws "mode must be :onchange or :cyclic" subscribe(plc, "MAIN.nCount"; mode = :often)
        @test_throws "timestamp must be DateTime or UInt64" subscribe(plc, "MAIN.nCount"; timestamp = Float64)
        @test_throws "buffer must be ≥ 1" subscribe(plc, "MAIN.nCount"; buffer = 0)
        @test MockServer.notification_count(server) == 3   # three subscriptions

        # close: deletes on the device, idempotent, iteration ends after the buffered samples
        d0 = MockServer.notification_stats(server).deletes
        close(sub)
        close(sub)
        @test !isopen(sub) && !isregistered(sub)
        @test MockServer.notification_stats(server).deletes == d0 + 1
        MockServer.set_value!(server, "MAIN.nCount", 1)
        @test next(ch; secs = 0.3) === :timeout
        @test occursin("closed", sprint(show, sub))
        close(s2)
        NoteSetup.drain(s2)
        @test iterate(s2) === nothing
        @test_throws InvalidStateException take!(s2)
        close(s3)
        # All notifications are deleted
        @test MockSetup.waitfor(() -> MockServer.notification_count(server) == 0)
    finally
        close(plc)
        close(server)
    end
end

@testitem "Notifications: by IndexGroup/IndexOffset" tags = [:integration] setup = [MockSetup, NoteSetup] begin
    using BeckhoffADS: PLCString, encode
    MockServer = MockSetup.MockServer
    next = NoteSetup.next
    server = MockServer.start()
    plc = MockSetup.connect(server)
    try
        raw = subscribe(plc, 0x4020, 16, 4)
        @test raw isa Subscription{Vector{UInt8}}
        @test next(raw)[1] == zeros(UInt8, 4)
        write(plc, 0x4020, 16, UInt8[1, 2, 3, 4])
        @test next(raw)[1] == UInt8[1, 2, 3, 4]
        write(plc, 0x4020, 18, UInt8[9])
        @test next(raw)[1] == UInt8[1, 2, 9, 4]

        ch, f = NoteSetup.collector()
        typed = subscribe(f, plc, 0x4020, 16, Int16)
        @test next(ch)[1] === Int16(0x0201)
        str = subscribe(plc, 0x4020, 32, PLCString(10))
        @test next(str)[1] == ""
        write(plc, 0x4020, 32, encode(PLCString(10), "hello"))
        @test next(str)[1] == "hello"

        # Three subscriptions, three notifications
        @test MockServer.notification_count(server) == 3
        e = MockSetup.catcherr(() -> subscribe(plc, 0x4020, 70000, 4))
        @test e isa ADSError && e.code == 0x703
        @test_throws "notification length must be > 0" subscribe(plc, 0x4020, 0, 0)
        close(plc)
        @test !isopen(raw) && !isopen(typed) && !isopen(str)
        @test MockSetup.waitfor(() -> MockServer.notification_count(server) == 0)
        @test MockServer.notification_stats(server).deletes == 3
        close(raw)                                  # idempotent after close(plc)
        e = MockSetup.catcherr(() -> subscribe(plc, 0x4020, 16, 4))
        @test e isa ADSError && e.code == 0x748
    finally
        close(plc)
        close(server)
    end
end

@testitem "Notifications: batching, early samples, unknown handles, broken samples" tags = [:integration, :robustness] setup = [MockSetup, NoteSetup] begin
    using BeckhoffADS: unknown_notifications, subscription_error, ProtocolError, received_samples
    MockServer = MockSetup.MockServer
    next = NoteSetup.next
    server = MockServer.start()
    MockServer.add_typed_symbol!(server, "MAIN.n", "DINT", 1)
    plc = MockSetup.connect(server)
    try
        # max_delay: the server collects samples, several timestamps per packet
        st0 = MockServer.notification_stats(server)
        sub = subscribe(plc, "MAIN.n"; mode = :cyclic, cycle_time = 0.01, max_delay = 0.2)
        @test MockSetup.waitfor(() -> received_samples(sub) >= 30, 10)
        st = MockServer.notification_stats(server)
        @test st.samples - st0.samples >= 30
        @test st.packets - st0.packets < (st.samples - st0.samples) ÷ 3
        items = NoteSetup.drain(sub)
        @test issorted(last.(items))
        close(sub)

        # Responses delayed: the first samples arrive before the Add response
        server.delay = 0.1
        sub = subscribe(plc, "MAIN.n")
        @test next(sub)[1] == 1
        server.delay = 0.0

        # Unknown handle and foreign source: counted, nothing else happens. Samples of the
        # closed subscription may still arrive first.
        sleep(0.5)
        u0 = unknown_notifications(plc)
        MockServer.send_raw!(server, NoteSetup.note_frame(plc, server, [(0x01, [(0x9999, UInt8[1])])]))
        @test MockSetup.waitfor(() -> unknown_notifications(plc) == u0 + 1)
        MockServer.send_raw!(server, NoteSetup.note_frame(plc, server, [(0x01, [(sub.handle, UInt8[1, 0, 0, 0])])];
                                                         source = AmsAddr(server.netid, 852)))
        @test MockSetup.waitfor(() -> unknown_notifications(plc) == u0 + 2)
        @test !isready(sub) && isopen(sub)

        # A sample of the wrong length ends the subscription with that error
        MockServer.send_raw!(server, NoteSetup.note_frame(plc, server, [(0x01, [(sub.handle, UInt8[1, 2])])]))
        @test MockSetup.waitfor(() -> isready(sub))
        e = MockSetup.catcherr(() -> take!(sub))
        @test e isa ProtocolError && occursin("expected 4 bytes, got 2", e.msg)
        @test !isopen(sub) && subscription_error(sub) === e
        @test_throws ProtocolError iterate(sub)
        @test occursin("failed", sprint(show, sub))
        @test MockSetup.waitfor(() -> MockServer.notification_count(server) == 0)
        @test state(plc).ads == ADSSTATE_RUN
    finally
        close(plc)
        close(server)
    end
end

@testitem "Notifications: callback errors, slow consumers, overflow" tags = [:integration, :robustness] setup = [MockSetup, NoteSetup] begin
    using BeckhoffADS: callback_errors, dropped_samples, received_samples
    using Logging
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    MockServer.add_typed_symbol!(server, "MAIN.a", "DINT", 1)
    MockServer.add_typed_symbol!(server, "MAIN.b", "DINT", 2)
    # Created under the test logger, so that the tasks of the connection log into it.
    logger = Test.TestLogger(min_level = Logging.Warn)
    plc = with_logger(() -> MockSetup.connect(server), logger)
    logs(pat) = filter(r -> occursin(pat, r.message), logger.logs)
    try
        with_logger(logger) do
            # A throwing callback: logged, counted, its subscription continues, others too
            calls = Threads.Atomic{Int}(0)
            ch, f = NoteSetup.collector()
            bad = subscribe(plc, "MAIN.a"; mode = :cyclic, cycle_time = 0.01) do v, t
                Threads.atomic_add!(calls, 1)
                error("callback broken")
            end
            good = subscribe(f, plc, "MAIN.b"; mode = :cyclic, cycle_time = 0.01)
            @test MockSetup.waitfor(() -> callback_errors(bad) >= 10)
            @test isopen(bad) && calls[] >= 10
            @test MockSetup.waitfor(() -> received_samples(good) >= 10)
            # Logged with backtrace, but not once per error
            errs = logs("callback of subscription MAIN.a")
            @test length(errs) == 1
            @test errs[1].kwargs[:exception][1] isa ErrorException
            @test errs[1].kwargs[:exception][2] isa Vector
            close(bad)
            close(good)

            # A slow callback: samples beyond the buffer are dropped and counted; requests
            # and the other subscription are served meanwhile
            release = Base.Event()
            ch2, f2 = NoteSetup.collector()
            slow = subscribe(plc, "MAIN.a"; mode = :cyclic, cycle_time = 0.005, buffer = 3) do v, t
                wait(release)
            end
            other = subscribe(f2, plc, "MAIN.b"; mode = :cyclic, cycle_time = 0.01)
            @test MockSetup.waitfor(() -> dropped_samples(slow) >= 20, 10)
            @test MockSetup.waitfor(() -> received_samples(other) >= 20, 10)
            @test state(plc).ads == ADSSTATE_RUN
            @test received_samples(slow) <= 4          # three buffered, one in the callback
            @test dropped_samples(other) == 0
            # The warning is rate-limited (logged from its own task)
            @test MockSetup.waitfor(() -> !isempty(logs("MAIN.a: buffer full")))
            sleep(0.2)
            @test length(logs("MAIN.a: buffer full")) == 1
            notify(release)
            close(slow)
            close(other)

            # An iterated subscription that nobody consumes behaves the same
            s = subscribe(plc, "MAIN.b"; mode = :cyclic, cycle_time = 0.005, buffer = 4)
            @test MockSetup.waitfor(() -> dropped_samples(s) >= 10, 10)
            @test received_samples(s) == 4
            close(s)                    # keeps the buffered samples; no new ones arrive
            @test length(NoteSetup.drain(s)) == 4

            # close from within the callback
            n = Threads.Atomic{Int}(0)
            local selfclosing
            selfclosing = subscribe(plc, "MAIN.a"; mode = :cyclic, cycle_time = 0.01) do v, t
                Threads.atomic_add!(n, 1)
                close(selfclosing)
            end
            @test MockSetup.waitfor(() -> !isopen(selfclosing))
            sleep(0.2)
            @test n[] == 1
            @test MockSetup.waitfor(() -> MockServer.notification_count(server) == 0)
        end
    finally
        close(plc)
        close(server)
    end
end

@testitem "Notifications: reconnect and symbol version" tags = [:integration, :robustness] setup = [MockSetup, NoteSetup] begin
    using BeckhoffADS: isregistered, subscription_error, reconnects
    using Logging
    MockServer = MockSetup.MockServer
    next, until_value = NoteSetup.next, NoteSetup.until_value
    server = MockServer.start()
    MockServer.add_typed_symbol!(server, "MAIN.n", "DINT", 1)
    MockServer.add_typed_symbol!(server, "MAIN.gone", "INT", 3)
    plc = MockSetup.connect(server; reconnect_delay = 0.2, connect_timeout = 1)
    logger = Test.TestLogger(min_level = Logging.Info)
    try
        with_logger(logger) do
            ch, f = NoteSetup.collector()
            sub = subscribe(f, plc, "MAIN.n"; watch_program = true)
            raw = subscribe(plc, 0x4020, 0, 2)
            gone = subscribe(plc, "MAIN.gone", Int16)
            @test next(ch)[1] == 1 && next(raw)[1] == UInt8[0, 0] && next(gone)[1] == 3

            # Connection dropped by the server: reconnects by itself without other calls,
            # registers everything again; the current values arrive again
            MockServer.disconnect_clients!(server)
            @test next(ch)[1] == 1
            @test next(raw)[1] == UInt8[0, 0]
            @test reconnects(plc) == 1
            @test MockSetup.waitfor(() -> isregistered(sub) && isregistered(raw) && isregistered(gone))
            MockServer.set_value!(server, "MAIN.n", 2)
            @test next(ch)[1] == 2
            @test MockSetup.waitfor(() -> MockServer.notification_count(server) == 3)

            # Controller restart: handle numbers start over
            MockServer.stop!(server)
            @test MockSetup.waitfor(() -> !isregistered(sub))
            sleep(0.5)                                # failed reconnect attempts meanwhile
            MockServer.restart!(server)
            @test until_value(ch, 2; secs = 10) !== :timeout
            MockServer.set_value!(server, "MAIN.n", 3)
            @test next(ch)[1] == 3
            write(plc, 0x4020, 0, UInt8[5, 6])
            @test until_value(raw, UInt8[5, 6]) !== :timeout

            # reconnect!
            reconnect!(plc)
            @test next(ch)[1] == 3
            @test MockSetup.waitfor(() -> isregistered(sub) && isregistered(raw))

            # New PLC program: polling the symbol version (watch_program) notices it and closes the
            # connection; every subscription, the raw one included, ends with its error
            MockServer.bump_symbol_version!(server)
            @test MockSetup.waitfor(() -> !isopen(plc) && !isopen(sub) && !isopen(gone) && !isopen(raw))
            @test MockSetup.isprogramchange(subscription_error(sub))
            @test MockSetup.isprogramchange(subscription_error(raw))
            NoteSetup.drain(gone)
            @test_throws "PLC program has changed" iterate(gone)
            @test MockSetup.waitfor(() -> MockServer.notification_count(server) == 0)
            @test MockSetup.isprogramchange(MockSetup.catcherr(() -> subscribe(plc, "MAIN.n")))
        end
        msgs = [r.message for r in logger.logs]
        @test any(m -> occursin("lost", m), msgs)
        @test any(m -> occursin("re-established", m), msgs)
        @test count(r -> r.level == Logging.Error && occursin("PLC program", r.message), logger.logs) == 1
        @test !any(r -> occursin("ended with an error", r.message), logger.logs)
    finally
        close(plc)
        close(server)
    end
end

@testitem "Notifications: program change while disconnected" tags = [:integration, :robustness] setup = [MockSetup, NoteSetup] begin
    using BeckhoffADS: isregistered, subscription_error
    using Logging
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    MockServer.add_typed_symbol!(server, "MAIN.n", "DINT", 1)
    plc = MockSetup.connect(server; reconnect_delay = 0.1, connect_timeout = 1)
    try
        with_logger(NullLogger()) do
            sub = subscribe(plc, "MAIN.n")
            @test NoteSetup.next(sub)[1] == 1
            MockServer.stop!(server)
            @test MockSetup.waitfor(() -> !isregistered(sub))
            MockServer.bump_symbol_version!(server)
            MockServer.restart!(server)
            # Noticed when the subscription is registered on the new connection
            @test MockSetup.waitfor(() -> !isopen(plc) && !isopen(sub), 10)
            @test MockSetup.isprogramchange(subscription_error(sub))
        end
    finally
        close(plc)
        close(server)
    end
end

@testitem "Notifications: program change with and without watch_program" tags = [:integration, :robustness] setup = [MockSetup, NoteSetup] begin
    using BeckhoffADS: subscription_error
    using Logging
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    MockServer.add_typed_symbol!(server, "MAIN.n", "DINT", 1)
    try
        with_logger(NullLogger()) do
            # Without watch_program: nothing polls; the next access through a cached
            # handle notices the change and ends the subscription
            plc = MockSetup.connect(server)
            sub = subscribe(plc, "MAIN.n")
            @test NoteSetup.next(sub)[1] == 1
            @test read(plc, "MAIN.n") == 1                  # caches the handle
            MockServer.bump_symbol_version!(server)
            sleep(1.5)
            @test isopen(plc) && isopen(sub)
            @test MockSetup.isprogramchange(MockSetup.catcherr(() -> read(plc, "MAIN.n")))
            @test !isopen(plc) && MockSetup.isprogramchange(subscription_error(sub))
            close(plc)

            # watch_program on a subscription by IndexGroup/IndexOffset: polled as well
            plc = MockSetup.connect(server)
            raw = subscribe(plc, 0x4020, 0, 1; watch_program = true)
            @test NoteSetup.next(raw)[1] == UInt8[0]
            MockServer.bump_symbol_version!(server)
            @test MockSetup.waitfor(() -> !isopen(plc) && !isopen(raw), 5)
            @test MockSetup.isprogramchange(subscription_error(raw))
            close(plc)

            # During a download TwinCAT answers 0x710 for the symbol version: counts as a
            # program change and ends every subscription, also those without watch_program
            plc = MockSetup.connect(server)
            sub = subscribe(plc, "MAIN.n"; watch_program = true)
            raw = subscribe(plc, 0x4020, 0, 1)
            @test NoteSetup.next(sub)[1] == 1 && NoteSetup.next(raw)[1] == UInt8[0]
            server.symversion_error = 0x710
            @test MockSetup.waitfor(() -> !isopen(plc) && !isopen(sub) && !isopen(raw), 5)
            @test MockSetup.isprogramchange(subscription_error(sub))
            @test MockSetup.isprogramchange(subscription_error(raw))
            @test occursin("reading the symbol version failed with 0x0710",
                           subscription_error(raw).context)
            server.symversion_error = 0
            close(plc)
        end
    finally
        close(server)
    end
end

@testitem "Online change: deleted and moved variables" tags = [:integration, :robustness] setup = [MockSetup, NoteSetup] begin
    using BeckhoffADS: subscription_error
    using Logging
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    for (n, v) in (("MAIN.a", Int32(1)), ("MAIN.b", Int32(2)), ("MAIN.c", Int32(3)),
                   ("MAIN.d", Int32(4)), ("MAIN.e", Int32(5)))
        MockServer.add_typed_symbol!(server, n, "DINT", v)
    end
    plc = MockSetup.connect(server)
    try
        with_logger(NullLogger()) do
            # One subscription with watch_program covers the connection
            watch = subscribe(plc, 0x4020, 0, 1; watch_program = true)
            sa = subscribe(plc, "MAIN.a")
            sb = subscribe(plc, "MAIN.b")
            @test NoteSetup.next(sa)[1] == 1 && NoteSetup.next(sb)[1] == 2

            # Deleted by an online change: that subscription ends with 0x710, the rest go on
            MockServer.delete_online!(server, "MAIN.a")
            @test MockSetup.waitfor(() -> !isopen(sa), 5)
            e = subscription_error(sa)
            @test e isa ADSError && e.code == 0x710 && occursin("no longer exists", e.context)
            @test isopen(plc) && isopen(sb) && isopen(watch)

            # Moved (new address): ends with 0x711 naming both addresses
            MockServer.remove_symbol!(server, "MAIN.b")
            MockServer.add_typed_symbol!(server, "MAIN.b", "DINT", Int32(2))
            @test MockSetup.waitfor(() -> !isopen(sb), 5)
            e = subscription_error(sb)
            @test e isa ADSError && e.code == 0x711 && occursin("has changed", e.context)
            @test isopen(plc) && isopen(watch)
            close(watch)

            # Without watch_program a deleted variable goes unnoticed by its subscription
            sc = subscribe(plc, "MAIN.c")
            @test NoteSetup.next(sc)[1] == 3
            MockServer.delete_online!(server, "MAIN.c")
            sleep(1.5)
            @test isopen(sc) && subscription_error(sc) === nothing
            close(sc)
        end

        # Access through a cached handle of a deleted variable (0x703): 0x710, the cache
        # entry is dropped, the connection stays open
        @test read(plc, "MAIN.d") == 4
        MockServer.delete_online!(server, "MAIN.d")
        e = MockSetup.catcherr(() -> read(plc, "MAIN.d"))
        @test e isa ADSError && e.code == 0x710 && occursin("0x0703", e.context)
        e = MockSetup.catcherr(() -> read(plc, "MAIN.d"))        # resolved anew
        @test e isa ADSError && e.code == 0x710 && !occursin("0x0703", e.context)
        @test isopen(plc)
        # The same in a bulk read and a bulk write
        MockServer.add_typed_symbol!(server, "MAIN.f", "DINT", Int32(6))
        @test read(plc, ["MAIN.e", "MAIN.f"]) == [5, 6]
        MockServer.delete_online!(server, "MAIN.f")
        v = read(plc, ["MAIN.e", "MAIN.f"]; onerror = :return)
        @test v[1] == 5 && v[2] isa ADSError && v[2].code == 0x710 && occursin("0x0703", v[2].context)
        MockServer.add_typed_symbol!(server, "MAIN.g", "DINT", Int32(7))
        @test read(plc, "MAIN.g") == 7
        MockServer.delete_online!(server, "MAIN.g")
        w = write(plc, ["MAIN.e" => 8, "MAIN.g" => 9]; onerror = :return)
        @test w[1] === nothing && w[2] isa ADSError && w[2].code == 0x710
        @test read(plc, "MAIN.e") == 8 && isopen(plc)
    finally
        close(plc)
        close(server)
    end
end

@testitem "Notifications: reconnect = false" tags = [:integration, :robustness] setup = [MockSetup, NoteSetup] begin
    using BeckhoffADS: isregistered
    using Logging
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    MockServer.add_typed_symbol!(server, "MAIN.n", "DINT", 1)
    plc = MockSetup.connect(server; reconnect = false)
    try
        sub = subscribe(plc, "MAIN.n")
        @test NoteSetup.next(sub)[1] == 1
        with_logger(NullLogger()) do
            MockServer.disconnect_clients!(server)
            @test MockSetup.waitfor(() -> !isregistered(sub))
            sleep(0.5)
            @test !isconnected(plc) && isopen(sub)    # suspended, not reconnected
            reconnect!(plc)
            @test NoteSetup.next(sub)[1] == 1
        end
        @test isregistered(sub)
    finally
        close(plc)
        close(server)
    end
end

@testitem "Notifications: many subscriptions, load" tags = [:integration] setup = [MockSetup, NoteSetup] begin
    using BeckhoffADS: received_samples, dropped_samples, unknown_notifications
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    n = 40
    for i in 1:n
        MockServer.add_typed_symbol!(server, "GVL.v$i", "DINT", i)
    end
    plc = MockSetup.connect(server)
    try
        # 40 on-change subscriptions, every value changed several times
        chs = [Channel{Any}(Inf) for _ in 1:n]
        subs = [subscribe((v, t) -> put!(chs[i], (v, t)), plc, "GVL.v$i"; cycle_time = 0.005) for i in 1:n]
        @test all(i -> NoteSetup.next(chs[i])[1] == i, 1:n)
        for k in 1:3, i in 1:n
            MockServer.set_value!(server, "GVL.v$i", 1000k + i)
        end
        @test all(i -> NoteSetup.until_value(chs[i], 3000 + i; secs = 10) !== :timeout, 1:n)
        foreach(close, subs)
        @test MockSetup.waitfor(() -> MockServer.notification_count(server) == 0)

        # A few thousand samples from 20 cyclic subscriptions; nothing lost or reordered
        subs = [subscribe(plc, "GVL.v$i"; mode = :cyclic, cycle_time = 0, buffer = 100_000,
                          timestamp = UInt64) for i in 1:20]
        @test MockSetup.waitfor(() -> sum(received_samples, subs) >= 4000, 60)
        foreach(close, subs)
        for s in subs
            items = NoteSetup.drain(s)
            @test length(items) == received_samples(s)
            @test issorted(last.(items))
            @test dropped_samples(s) == 0
        end
        @test state(plc).ads == ADSSTATE_RUN
    finally
        close(plc)
        close(server)
    end
end

@testitem "Notifications: Secure ADS" tags = [:integration] setup = [MockSetup, NoteSetup] begin
    using BeckhoffADS: isregistered, subscription_error
    using Logging
    MockServer = MockSetup.MockServer
    next = NoteSetup.next
    server = MockServer.start(; psk = MockSetup.TEST_PSK)
    MockServer.add_typed_symbol!(server, "MAIN.n", "DINT", 1)
    plc = MockSetup.connect_tls(server; reconnect_delay = 0.2)
    try
        ch, f = NoteSetup.collector()
        sub = subscribe(f, plc, "MAIN.n"; cycle_time = 0.01, watch_program = true)
        raw = subscribe(plc, 0x4020, 0, 1; mode = :cyclic, cycle_time = 0.02)
        @test next(ch)[1] == 1
        @test next(raw)[1] == UInt8[0]
        MockServer.set_value!(server, "MAIN.n", 2)
        @test NoteSetup.until_value(ch, 2) !== :timeout
        with_logger(NullLogger()) do
            MockServer.disconnect_clients!(server)
            @test NoteSetup.until_value(ch, 2; secs = 10) !== :timeout
            MockServer.bump_symbol_version!(server)
            @test MockSetup.waitfor(() -> !isopen(plc) && !isopen(sub) && !isopen(raw))
        end
        @test MockSetup.isprogramchange(subscription_error(sub))
        @test MockSetup.waitfor(() -> MockServer.notification_count(server) == 0)
    finally
        close(plc)
        close(server)
    end
end

@testitem "Notifications: struct by symbol name" tags = [:integration] setup = [MockSetup, NoteSetup] begin
    MockServer = MockSetup.MockServer
    server = MockServer.start()
    MockServer.add_struct_type!(server, "ST_Pt", ["a" => "BYTE", "n" => "DINT"])
    MockServer.add_struct_symbol!(server, "MAIN.stPt", "ST_Pt",
                                  UInt8[0x01, 0, 0, 0, 0x05, 0, 0, 0])
    plc = MockSetup.connect(server)
    try
        ch, f = NoteSetup.collector()
        sub = subscribe(f, plc, "MAIN.stPt")
        @test NoteSetup.next(ch)[1] == (a = 0x01, n = Int32(5))
        MockServer.set_symbol_value!(server, "MAIN.stPt", UInt8[0x02, 0, 0, 0, 0x07, 0, 0, 0])
        @test NoteSetup.until_value(ch, (a = 0x02, n = Int32(7))) !== :timeout
        T = typeof((a = 0x01, n = Int32(5)))
        typed = subscribe(plc, "MAIN.stPt", T)
        @test typed isa Subscription{T}
        @test first(take!(typed)) == (a = 0x02, n = Int32(7))
        close(typed)
        close(sub)
    finally
        close(plc)
        close(server)
    end
end

@testitem "Notifications: sum commands" tags = [:integration] setup = [MockSetup, NoteSetup] begin
    using BeckhoffADS: isregistered, subscription_error, Subscription, ADSBulkError
    using Dates
    using Logging
    MockServer = MockSetup.MockServer
    next = NoteSetup.next
    server = MockServer.start()
    n = 520                                       # more than one sum command (500)
    for i in 1:n
        MockServer.add_typed_symbol!(server, "GVL.v$i", "DINT", i)
    end
    MockServer.add_typed_symbol!(server, "GVL.s", "STRING(10)", "abc")
    stats() = MockServer.notification_stats(server)
    try
        with_logger(NullLogger()) do
            plc = MockSetup.connect(server; reconnect_delay = 0.1, connect_timeout = 1)
            @test subscribe(plc, String[]) == Subscription{Any,DateTime}[]

            # By name: two sum commands for 520 notifications, values decoded as by `read`
            names = ["GVL.v$i" for i in 1:n]
            subs = subscribe(plc, names; cycle_time = 0.05, timestamp = UInt64)
            @test subs isa Vector{Subscription{Any,UInt64}}
            @test stats().sumadds == 2 && stats().adds == n
            @test all(i -> next(subs[i])[1] === Int32(i), 1:n)
            MockServer.set_value!(server, "GVL.v7", 70)
            @test NoteSetup.until_value(subs[7], 70) !== :timeout

            # Reconnect: registered again with sum commands
            MockServer.disconnect_clients!(server)
            @test MockSetup.waitfor(() -> all(isregistered, subs), 10)
            @test stats().sumadds == 4 && stats().adds == 2n
            @test NoteSetup.until_value(subs[7], 70) !== :timeout

            # close(plc): one sum command per 500 handles
            close(plc)
            @test stats().sumdeletes == 2
            @test MockSetup.waitfor(() -> MockServer.notification_count(server) == 0)
            @test all(s -> !isopen(s), subs)

            # name => callback
            plc = MockSetup.connect(server)
            ch, f = NoteSetup.collector()
            a, b = subscribe(plc, ["GVL.s" => f, "GVL.v2" => nothing])
            @test next(ch)[1] == "abc" && next(b)[1] === Int32(2)
            @test a.callback === f && b.callback === nothing
            @test_throws "delivers its samples to its callback" take!(a)

            # One unknown name: ADSBulkError with that name, nothing stays registered
            before = MockServer.notification_count(server)
            e = MockSetup.catcherr(() -> subscribe(plc, ["GVL.v1", "GVL.nope", "GVL.v3"]))
            @test e isa ADSBulkError && e.op == "subscribe"
            @test only(e.errors).first == "GVL.nope" && only(e.errors).second.code == 0x710
            @test MockServer.notification_count(server) == before
            @test isopen(plc) && isopen(a) && isopen(b)
            @test_throws "timestamp must be DateTime or UInt64" subscribe(plc, ["GVL.v1"];
                                                                          timestamp = Int)

            # close(sub) of one entry: a single DeleteDeviceNotification
            close(b)
            @test MockServer.notification_count(server) == before - 1
            @test stats().sumdeletes == 2
            close(plc)
        end
    finally
        close(server)
    end
end
