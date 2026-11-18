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
(see [Program changes](@ref)). While subscriptions by symbol name are open, the
connection watches the controller's symbol version, so this happens without any other
access.

On-change and cyclic delivery and registration again after a reconnect have been tested
against TwinCAT 3.1.4026 over Secure ADS. Registering many notifications in one request
(sum command 0xF085) is not implemented.
