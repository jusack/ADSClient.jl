# Reading and writing

```@meta
CurrentModule = BeckhoffADS
DocTestSetup = :(using BeckhoffADS)
```

## By symbol name

`read(plc, name)` reads a PLC variable by its symbol name (case-insensitive). The type
comes from the controller's symbol information:

```julia
n = read(plc, "MAIN.nCount")          # Int16 for an INT
s = read(plc, "GVL.sName")            # String for a STRING(n)
a = read(plc, "GVL.aValues")          # Vector{Int32} for ARRAY [0..9] OF DINT
```

With a type argument the call is type-stable; the type must match the PLC type:

```julia
t = read(plc, "GVL.rTemp", Float32)
raw = read(plc, "MAIN.stAxis", Vector{UInt8})   # the raw bytes, for any variable
```

`write(plc, name, x)` converts `x` to the PLC type: numbers via `convert` (an
`InexactError` if out of range), strings with length and character checks, arrays with
size checks.

```julia
write(plc, "MAIN.rSetpoint", 12.5)
write(plc, "GVL.sName", "Pump 1")
```

The connection caches symbol information and handles, so repeated accesses take one
round trip each.

## ADSSymbol

An [`ADSSymbol`](@ref) behaves like a `Ref` to a PLC variable:

```julia
sym = symbol(plc, "MAIN.nCount", Int16)   # type-stable
sym[] += 1
x = plc["GVL.rTemp"]                      # type from the symbol information
x[]
```

## Type mapping

| PLC type | Julia type |
|---|---|
| BOOL | `Bool` |
| BYTE, USINT / SINT | `UInt8` / `Int8` |
| WORD, UINT / INT | `UInt16` / `Int16` |
| DWORD, UDINT / DINT | `UInt32` / `Int32` |
| LWORD, ULINT / LINT | `UInt64` / `Int64` |
| REAL / LREAL | `Float32` / `Float64` |
| TIME / LTIME | `Dates.Millisecond` / `Dates.Nanosecond` |
| TOD, DATE, DT | `Dates.Time`, `Dates.Date`, `Dates.DateTime` |
| STRING(n), WSTRING(n) | `String` |
| ARRAY | `Array` of the element type (one dimension per index range) |
| STRUCT, function block | `NamedTuple` (see [Structs, enums and aliases](@ref)) |
| ENUM, alias | the base type |

STRING variables use Windows-1252 by default; pass `string_encoding = :utf8` to
`ADSConnection` if the PLC is set up for UTF-8.

The type descriptions are available directly:

```jldoctest
julia> pt = BeckhoffADS.parse_plctype("ARRAY [0..2] OF INT", 6)
PLCArray(PLCPrim(Int16), (3,); lower = (0,))

julia> BeckhoffADS.juliatype(pt)
Vector{Int16} (alias for Array{Int16, 1})

julia> BeckhoffADS.encode(Int16(-2))
2-element Vector{UInt8}:
 0xfe
 0xff

julia> BeckhoffADS.decode(Int16, UInt8[0xfe, 0xff])
-2
```

## By IndexGroup and IndexOffset

Raw access addresses memory directly:

```julia
bytes = read(plc, 0x4020, 0, 4)            # 4 bytes from %MB0
v = read(plc, 0x4020, 0, UInt32)           # decoded
write(plc, 0x4020, 0, UInt32(7))
```

[`readwrite`](@ref) performs an ADS ReadWrite, [`state`](@ref) and [`deviceinfo`](@ref)
read the device state and name, [`setstate!`](@ref) changes the ADS state.

## Listing symbols and data types

[`symbols`](@ref) returns the PLC's whole symbol table, [`datatypes`](@ref) its data type
table, each in two requests:

```julia
for s in symbols(plc)
    println(s.name, " :: ", s.typename)    # e.g. "MAIN.nCount :: INT"
end
relays = filter(s -> s.typename == "FB_Relay", symbols(plc))
```

The symbol table lists the variables of programs and GVLs by their full names; members
of structs and function blocks are described by the data types. Tested against TwinCAT
3.1.4026: the entries of both tables match what `symbolinfo` and `datatypeinfo` return
by name.
