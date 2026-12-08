# Structs, enums and aliases

```@meta
CurrentModule = BeckhoffADS
```

Variables whose type is a STRUCT, function block, alias, ENUM or an array of these are
described by the controller's own data type information; no layout has to be given:

```julia
st = read(plc, "MAIN.stAxis")
# (bEnable = true, rPos = 12.5f0, stLimits = (rMin = 0.0f0, rMax = 100.0f0), eMode = 2)

write(plc, "MAIN.stAxis", merge(st, (bEnable = false,)))
datatypeinfo(plc, "ST_Axis")      # the controller's description of the type
```

- A struct is a `NamedTuple` with the member names as keys; nested structs are nested
  `NamedTuple`s, arrays of structs are arrays of `NamedTuple`s. Member offsets come from
  the controller, so padding and `pack_mode` need no attention.
- An enum is read as the integer value of its base type (`Int16` for the default INT), an
  alias as its base type.
- Writing replaces the whole struct and requires exactly its members; a missing or
  surplus field is an `ArgumentError` naming it. To change one member, write it directly,
  e.g. `write(plc, "MAIN.stAxis.bEnable", false)`. Padding is written as zero.
- UNIONs, and structs with bytes their members do not describe (as in some function
  blocks), can be read but not written as a whole.
- Bulk reads and writes and `SymbolGroup` handle structs like any other variable.
- BIT members are `Bool` ([`PLCBit`](@ref)); several BIT members can share a byte. A BIT
  member read by its own name (`"MAIN.stFlags.bA"`) is a `Bool` as well.
- Members that are pointers, references or interfaces, or whose type the controller does
  not describe, are an `ArgumentError` naming the member; `read(plc, name, Vector{UInt8})`
  still returns the raw bytes.
- Static members (VAR_STAT) and properties are not part of the value; a property with
  `{attribute 'monitoring' := 'call'}` can be read by its own name.

For a type-stable read, pass the concrete `NamedTuple` type, which
[`juliatype`](@ref) returns for the struct's type description.

The type information is fetched once per type, by name ([`datatypeinfo`](@ref)), and
cached in the connection until it reconnects or is closed.

Tested against TwinCAT 3.1.4026: reading and writing structs with elementary, STRING,
WSTRING, time and ARRAY members, nested structs, arrays of structs, multi-dimensional
arrays, enums (INT and UDINT base, negative values), aliases (also of aliases), members of
function blocks, and BIT members (within a struct and by their own name). Not supported
yet: pointers and references as members, enum values by
name, and the 64-bit time types LDATE, LDT and LTOD.
