# Device notifications of the mock server: AddDeviceNotification, DeleteDeviceNotification
# and the DeviceNotification stream (command 8). Included by MockServer.jl.
#
# One task per server ("engine", running while notifications exist) checks every
# `NOTE_TICK` seconds each notification: by reading its range through `handle_read`, so a
# change made by any means (Write, `set_value!`, `bump_symbol_version!`) is noticed.
# On-change notifications send when the value differs from the last one sent (the first
# check always sends), cyclic ones on every cycle. Samples of one round that go to the same
# client share one timestamp and one packet; with MaxDelay > 0 a notification's samples are
# held back for up to MaxDelay, so a packet can carry several timestamps. A notification
# whose range cannot be read sends nothing. Notifications end with DeleteDeviceNotification
# or when their client connection is gone.
#
# The state lives in a table keyed by the server rather than in `Server` fields.

const ADSERR_DEVICE_NOTIFYHNDINVALID = 0x0714

"Interval in seconds at which the mock server checks its notifications."
const NOTE_TICK = 0.005

mutable struct _NoteSub
    const handle::UInt32
    const conn::Any                     # _PlainConn or _TLSConn
    const wlock::ReentrantLock          # write lock of the client connection
    const client::AmsAddr
    const server::AmsAddr
    const group::UInt32
    const offset::UInt32
    const len::UInt32
    const cyclic::Bool
    const cycle::Float64                # seconds
    const maxdelay::Float64             # seconds
    last::Union{Nothing,Vector{UInt8}}
    next_check::Float64
    const held::Vector{Tuple{UInt64,Vector{UInt8}}}   # samples waiting for MaxDelay
    held_since::Float64
end

mutable struct _NoteState
    const subs::Dict{UInt32,_NoteSub}
    next_handle::UInt32
    task::Union{Nothing,Task}
    paused::Bool
    samples::Int
    packets::Int
    adds::Int
    deletes::Int
end

const _NOTE_LOCK = ReentrantLock()      # protects _NOTE_STATES and every _NoteState
const _NOTE_STATES = IdDict{Server,_NoteState}()

_note_state(s::Server) =
    get!(() -> _NoteState(Dict{UInt32,_NoteSub}(), UInt32(0x100), nothing, false, 0, 0, 0, 0),
         _NOTE_STATES, s)

_filetime_now() = round(UInt64, (time() + 11644473600.0) * 1e7)

"""
    notification_count(server) -> Int

Number of notifications currently registered at the server (all clients).
"""
notification_count(s::Server) = @lock _NOTE_LOCK length(_note_state(s).subs)

"""
    notification_stats(server) -> NamedTuple

Counters: `adds` and `deletes` (successful requests), `samples` and `packets` sent.
"""
function notification_stats(s::Server)
    lock(_NOTE_LOCK) do
        st = _note_state(s)
        (; adds = st.adds, deletes = st.deletes, samples = st.samples, packets = st.packets)
    end
end

"""
    pause_notifications!(server, paused::Bool = true)

Stops (or resumes) sending notification samples; values are still checked, so on-change
notifications send the value current at resumption if it differs from the last one sent.
"""
function pause_notifications!(s::Server, paused::Bool = true)
    @lock _NOTE_LOCK _note_state(s).paused = paused
    return s
end

# Handles commands 6 and 7 addressed to this server; `nothing` for everything else.
function _note_request(s::Server, conn, wlock::ReentrantLock, h::AmsHeader, payload::Vector{UInt8})
    h.command in (CMD_ADD_NOTIFICATION, CMD_DELETE_NOTIFICATION) || return nothing
    (h.target.netid == s.netid && h.target.port == s.port) || return nothing
    out = try
        h.command == CMD_ADD_NOTIFICATION ? _note_add(s, conn, wlock, h, payload) :
                                            _note_delete(s, conn, payload)
    catch e
        e isa ProtocolError || rethrow()
        encode_write_response(ADSERR_DEVICE_INVALIDSIZE)
    end
    return encode_frame(h.source, h.target, h.command, AMS_RESPONSE, h.invokeid, out)
end

function _note_add(s::Server, conn, wlock::ReentrantLock, h::AmsHeader, payload::Vector{UInt8})
    req = decode_add_notification_request(payload)
    req.mode in (BeckhoffADS.ADSTRANS_SERVERCYCLE, BeckhoffADS.ADSTRANS_SERVERONCHA) ||
        return encode_add_notification_response(ADSERR_DEVICE_INVALIDPARM, 0)
    req.len >= 1 || return encode_add_notification_response(ADSERR_DEVICE_INVALIDSIZE, 0)
    r, _ = handle_read(s, req.group, req.offset, req.len)
    r == 0 || return encode_add_notification_response(r, 0)
    handle = lock(_NOTE_LOCK) do
        st = _note_state(s)
        st.next_handle += UInt32(1)
        st.subs[st.next_handle] = _NoteSub(st.next_handle, conn, wlock, h.source, h.target,
                                           req.group, req.offset, req.len,
                                           req.mode == BeckhoffADS.ADSTRANS_SERVERCYCLE,
                                           req.cycletime / 1e7, req.maxdelay / 1e7, nothing,
                                           time(), Tuple{UInt64,Vector{UInt8}}[], 0.0)
        st.adds += 1
        if st.task === nothing
            st.task = Threads.@spawn _note_engine(s)
            @lock s.lock (filter!(!istaskdone, s.tasks); push!(s.tasks, st.task))
        end
        st.next_handle
    end
    return encode_add_notification_response(0, handle)
end

function _note_delete(s::Server, conn, payload::Vector{UInt8})
    handle = decode_delete_notification_request(payload)
    ok = lock(_NOTE_LOCK) do
        st = _note_state(s)
        sub = get(st.subs, handle, nothing)
        (sub === nothing || sub.conn.sock !== conn.sock) && return false
        delete!(st.subs, handle)
        st.deletes += 1
        true
    end
    return encode_delete_notification_response(ok ? 0 : ADSERR_DEVICE_NOTIFYHNDINVALID)
end

function _note_engine(s::Server)
    try
        while true
            done = lock(_NOTE_LOCK) do
                st = _note_state(s)
                running = @lock s.lock s.running
                running || empty!(st.subs)
                filter!(kv -> isopen(last(kv).conn.sock), st.subs)
                if isempty(st.subs)
                    st.task = nothing
                    return true
                end
                false
            end
            done && break
            _note_round(s)
            sleep(NOTE_TICK)
        end
    catch e
        @error "MockServer: error in the notification task" exception = (e, catch_backtrace())
    end
    return nothing
end

# One round: collect due samples per client connection and send them.
function _note_round(s::Server)
    now = time()
    ft = _filetime_now()
    out = Dict{Any,Tuple{_NoteSub,Dict{UInt64,Vector{Tuple{UInt32,Vector{UInt8}}}}}}()
    lock(_NOTE_LOCK) do
        st = _note_state(s)
        for sub in values(st.subs)
            if now >= sub.next_check
                nxt = sub.next_check + sub.cycle
                sub.next_check = nxt > now ? nxt : now + sub.cycle
                r, data = handle_read(s, sub.group, sub.offset, sub.len)
                if r == 0 && !st.paused && (sub.cyclic || sub.last != data)
                    sub.last = data
                    isempty(sub.held) && (sub.held_since = now)
                    push!(sub.held, (ft, data))
                end
            end
            (isempty(sub.held) || now - sub.held_since < sub.maxdelay) && continue
            _, stamps = get!(() -> (sub, Dict{UInt64,Vector{Tuple{UInt32,Vector{UInt8}}}}()),
                             out, sub.conn.sock)
            for (t, d) in sub.held
                push!(get!(() -> Tuple{UInt32,Vector{UInt8}}[], stamps, t), (sub.handle, d))
            end
            empty!(sub.held)
        end
    end
    for (sock, (sub, stamps)) in out
        stream = BeckhoffADS.encode_notification_stream(sort!([(t, v) for (t, v) in stamps]; by = first))
        frame = encode_frame(sub.client, sub.server, BeckhoffADS.CMD_NOTIFICATION,
                             BeckhoffADS.AMS_REQUEST, 0, stream)
        ok = try
            lock(sub.wlock) do
                _wire_write(sub.conn, _wire_frame(sub.conn, frame))
            end
            true
        catch e
            e isa Union{Base.IOError,ArgumentError} || rethrow()
            false
        end
        lock(_NOTE_LOCK) do
            st = _note_state(s)
            if ok
                st.packets += 1
                st.samples += sum(length, values(stamps))
            else
                filter!(kv -> last(kv).conn.sock !== sock, st.subs)
            end
        end
    end
    return nothing
end
