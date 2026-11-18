# Bulk access

```@meta
CurrentModule = BeckhoffADS
```

Reading or writing many variables one by one costs one network round trip each. Bulk
access combines them into ADS sum commands: up to 500 entries per request (see
[`SUM_MAX_ENTRIES`](@ref) and [`SUM_MAX_BYTES`](@ref)); larger requests are split.

## Reading several variables

```julia
vals = read(plc, ["MAIN.a", "MAIN.b", "GVL.c"])           # Vector{Any}
nt = read(plc, (a = "MAIN.a", c = "GVL.c"))               # NamedTuple
nt = read(plc, (:a => "MAIN.a", :c => "GVL.c"))
```

The first call fetches the missing symbol information and handles in bulk; after that
each call is exactly one round trip.

## Writing several variables

```julia
write(plc, ["MAIN.a" => 1, "MAIN.b" => 2.0])
```

Values are converted before anything is sent; a conversion error means that nothing is
written.

## Errors of individual entries

If some entries fail (for example an unknown symbol), the default `onerror = :throw`
throws an [`ADSBulkError`](@ref) that lists all failed names; the other entries
succeeded. With `onerror = :return`, the `ADSError` takes the place of the value:

```julia
vals = read(plc, ["MAIN.a", "MAIN.missing"]; onerror = :return)
vals[2] isa ADSError     # true
```

Errors of the whole request (connection, timeout) are always thrown.

## SymbolGroup

For cyclic reading, a [`SymbolGroup`](@ref) prepares the handles once; every `read(group)`
is a single sum read without name resolution:

```julia
grp = SymbolGroup(plc, (count = "MAIN.nCount", temp = "GVL.rTemp", name = "GVL.sName"))
v = read(grp)            # NamedTuple (count = ..., temp = ..., name = ...)

vals = Vector{Any}(undef, 3)
g2 = SymbolGroup(plc, ["MAIN.nCount", "GVL.rTemp", "GVL.sName"])
read!(g2, vals)          # fills an existing vector
```

After a reconnect the group fetches its handles again on the next read. A cycle during
which the connection drops throws the connection error and is not repeated. Several tasks
may read the same group; their calls run one after another.

## Low-level sum commands

[`sum_read`](@ref), [`sum_write`](@ref) and [`sum_readwrite`](@ref) send sum commands for
raw IndexGroup/IndexOffset entries and return a [`SumResult`](@ref) per entry.
