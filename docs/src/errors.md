# Errors

```@meta
CurrentModule = BeckhoffADS
DocTestSetup = :(using BeckhoffADS)
```

Errors reported by the device or the connection are thrown as [`ADSError`](@ref) with the
ADS error code and the context of the call. Their message includes the name of the code,
a description and, for common codes, a hint:

```jldoctest
julia> e = ADSError(0x710, "read MAIN.x");

julia> BeckhoffADS.error_name(e.code)
"ADSERR_DEVICE_SYMBOLNOTFOUND"
```

Predicates classify errors without memorizing codes:

| Predicate | Meaning | Typical reaction |
|---|---|---|
| [`isdisconnected`](@ref) | no connection, or it dropped during the call | retry in the next cycle; the connection reconnects |
| [`istimeout`](@ref) | no response within `timeout` | retry; after repeated timeouts the connection reconnects |
| [`isnotfound`](@ref) | unknown symbol | fix the name |

`ADSError(0x711)` after a program change is none of these: the connection has closed
itself and a new one is needed (see [Program changes](@ref)).

Bulk accesses throw an [`ADSBulkError`](@ref) listing every failed entry. A malformed
frame from the device is a [`ProtocolError`](@ref).
