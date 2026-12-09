# Notifications

```@meta
CurrentModule = BeckhoffADS
```

Instead of polling, the controller can send values itself, on change or cyclically.
[`subscribe`](@ref) registers an ADS device notification and returns a
[`Subscription`](@ref).

```julia
using BeckhoffADS, Dates

# Callback: runs in its own task for every sample
sub = subscribe(plc, "MAIN.nCount"; cycle_time = Millisecond(50)) do value, timestamp
    @info "MAIN.nCount" value timestamp
end

# Without callback: iterate over (value, timestamp)
temps = subscribe(plc, "GVL.rTemp", Float32; mode = :cyclic, cycle_time = Second(1))
for (t, ts) in temps
    t > 80 && break
end

close(temps)
close(sub)       # close(plc) closes all subscriptions of the connection
```

## Several variables

A vector of names, or of `name => callback` pairs (`nothing` for no callback), registers
all notifications with one sum command (`ADSIGRP_SUMUP_ADDDEVNOTE`, at most 500 per
command) and returns a vector of subscriptions; the keywords apply to every entry:

```julia
subs = subscribe(plc, ["GVL.nState", "GVL.nError", "GVL.rTemp"]; cycle_time = 0.1)
subs = subscribe(plc, ["GVL.nState" => on_state, "GVL.rTemp" => nothing])
```

If one entry fails, all are closed and an [`ADSBulkError`](@ref) names the failed ones.
Registering several subscriptions again after a reconnect and deleting them in
`close(plc)` use sum commands as well.

## Modes and timing

- `mode = :onchange` (default): the controller checks the value every `cycle_time` and
  sends it when it has changed.
- `mode = :cyclic`: the controller sends the value every `cycle_time`.
- `max_delay > 0` lets the controller collect samples and send them together.

The controller sends the current value right after registering, in both modes.

## Values and timestamps

Values are decoded like `read(plc, name)`; `subscribe(plc, group, offset, n)` delivers
raw bytes. Timestamps are the controller's sample time in UTC as `DateTime` (millisecond
resolution); `timestamp = UInt64` gives the raw FILETIME (see
[`filetime_to_datetime`](@ref)).

## Buffering and callbacks

Callbacks never run in the task that reads the socket: every subscription with a callback
has its own task. Each subscription buffers up to `buffer` samples (default
[`SUBSCRIPTION_BUFFER`](@ref)); if its consumer falls behind, further samples are dropped,
counted ([`dropped_samples`](@ref)) and reported in the log. An exception in a callback is
logged and counted ([`callback_errors`](@ref)); the subscription continues.

## Reconnects and program changes

While subscriptions are open, the connection reconnects by itself when it is lost, and
registers all subscriptions again; samples during the interruption are lost. A
subscription that cannot be registered again ends with the error, which is logged,
returned by [`subscription_error`](@ref) and thrown when iterating.

A changed PLC program closes the connection, and every subscription ends with that error
(see [Program changes](@ref)), once the connection notices it. On a download TwinCAT drops
all notifications: the subscriptions receive no further samples and report no error. With
`watch_program = true` on any subscription, the connection reads the symbol version every
second and notices the change on its own; otherwise only the next access through a cached
handle notices it.

An online change keeps the symbol version, and a notification on a variable it deleted
keeps delivering the last value without an error. With `watch_program = true`, the
connection also checks the symbol information of every subscription by name every second:
a deleted variable ends its subscription with `ADSError(0x710)`, a moved or retyped one
with `ADSError(0x711)`; the connection and the other subscriptions continue.

```julia
sub = subscribe(plc, "MAIN.stStatus"; watch_program = true)
```

On-change and cyclic delivery, registration again after a reconnect, and the silent end
of all notifications on a download have been tested against TwinCAT 3.1.4026 over Secure
ADS, as has `watch_program` (a download ends the subscriptions within a second; an online
change that adds a variable leaves them intact; after an online change that deleted a
subscribed variable, its subscription ended with 0x710). So have the sum commands for
adding and deleting notifications: ten variables registered together, registered again
together after a reconnect, and deleted together in `close(plc)`.
