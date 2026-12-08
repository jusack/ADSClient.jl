# Smoke test against a real controller

`smoke_secure.jl` checks BeckhoffADS against a real TwinCAT 3 controller over Secure ADS
(TLS 1.2 with a pre-shared key, TCP port 8016). It is not part of the automated test
suite. Every step is reported as PASS or FAIL; the exit code is 1 if any step failed.

Steps: connect, device info, state, optional symbol reads and a sum read of them,
optional struct reads with an optional unchanged write-back, a timed loop with latency
statistics, optional device notifications (including delivery after a reconnect), and a
forced reconnect.

## PLC program

[`plc/`](plc) contains the PLC objects the optional steps need, as TwinCAT object files
without a project: the program `PRG_AdsSmoke` and its struct type `ST_AdsSmoke`. To use
them, add both to any PLC project ("Add" → "Existing Item..."), call
`PRG_AdsSmoke.Begin();` as the first and `PRG_AdsSmoke.Finish();` as the last statement of
`MAIN` (or of another program in one task), build and download. Then set:

```powershell
$env:BECKHOFF_ADS_SYMBOLS = "PRG_AdsSmoke.nCount"
$env:BECKHOFF_ADS_STRUCT_SYMBOLS = "PRG_AdsSmoke.stData"
$env:BECKHOFF_ADS_STRUCT_WRITE = "1"          # the program never changes stData
$env:BECKHOFF_ADS_NOTIFY_SYMBOL = "PRG_AdsSmoke.nCount"
$env:BECKHOFF_ADS_CONSISTENCY = "1"
```

## Settings

All settings are environment variables. In PowerShell, the identity and password can be
read with `Read-Host`, so they are neither shown on screen nor stored in the history:

```powershell
$env:BECKHOFF_ADS_HOST  = "192.168.0.10"       # PLC IP address or name
$env:BECKHOFF_ADS_NETID = "5.12.82.20.1.1"     # AMS NetId of the PLC
$env:BECKHOFF_ADS_LOCAL_NETID = "192.168.0.20.1.2"
$env:BECKHOFF_ADS_PSK_IDENTITY = Read-Host "PSK identity"
$s = Read-Host "PSK password" -AsSecureString
$env:BECKHOFF_ADS_PSK_PASSWORD = [Runtime.InteropServices.Marshal]::PtrToStringBSTR(
    [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))
Remove-Variable s
```

If TwinCAT shows the key itself (64 hexadecimal characters) instead of a password, set
`BECKHOFF_ADS_PSK_HEX` instead of `BECKHOFF_ADS_PSK_PASSWORD` (exactly one of the two must
be set). Key derivation from identity and password accepts ASCII only; for other
characters use `BECKHOFF_ADS_PSK_HEX`.

| Variable | Default | Meaning |
|---|---|---|
| `BECKHOFF_ADS_HOST` | required | PLC address |
| `BECKHOFF_ADS_NETID` | required | AMS NetId of the PLC |
| `BECKHOFF_ADS_PSK_IDENTITY` | required | PSK identity as configured on the PLC |
| `BECKHOFF_ADS_PSK_PASSWORD` / `BECKHOFF_ADS_PSK_HEX` | one required | password, or the 32-byte key as hex |
| `BECKHOFF_ADS_PORT` | 851 | AMS port of the PLC runtime |
| `BECKHOFF_ADS_TCP_PORT` | 8016 | TCP port of Secure ADS |
| `BECKHOFF_ADS_LOCAL_NETID` | local IPv4 + `.1.1` | AMS NetId of this machine (see below) |
| `BECKHOFF_ADS_SYMBOLS` | none | comma-separated PLC symbols, e.g. `MAIN.x,MAIN.y` |
| `BECKHOFF_ADS_STRUCT_SYMBOLS` | none | comma-separated variables of a STRUCT type, e.g. `MAIN.stData` |
| `BECKHOFF_ADS_STRUCT_WRITE` | unset | `1`: write each struct back unchanged and read it again |
| `BECKHOFF_ADS_SMOKE_CYCLES`, `BECKHOFF_ADS_SMOKE_HZ` | 20, 2 | timed loop |
| `BECKHOFF_ADS_RECONNECT_PAUSE` | 5 | seconds before each forced reconnect (TwinCAT may refuse PSK connections that follow each other quickly) |
| `BECKHOFF_ADS_NOTIFY_SYMBOL` | unset | symbol for the notification steps (skipped if unset) |
| `BECKHOFF_ADS_NOTIFY_SECONDS` | 5 | how long to collect notification samples |
| `BECKHOFF_ADS_NOTIFY_MODE` | `onchange` | `onchange` or `cyclic` |
| `BECKHOFF_ADS_NOTIFY_CYCLE_MS` | 100 | cycle time of the notification in ms |
| `BECKHOFF_ADS_CONSISTENCY` | unset | `1`: consistency steps (see below) |
| `BECKHOFF_ADS_CONSISTENCY_PREFIX` | `PRG_AdsSmoke` | program or GVL that holds the variables of the consistency steps |
| `BECKHOFF_ADS_CONSISTENCY_CYCLES` | 1000 | reads and writes per consistency step |
| `BECKHOFF_ADS_DEBUG` | unset | `1`: print stack traces |

**Local NetId.** With a pre-shared key the PLC needs no route for this machine, and
`BECKHOFF_ADS_LOCAL_NETID` can be any NetId. It must differ from the NetId of TwinCAT/XAE
on this machine: if both use the same NetId, XAE can no longer connect to the PLC until
the PLC's TwinCAT runtime is restarted. The default, the local IPv4 address plus `.1.1`,
is usually that NetId, so set the variable, e.g. to the local address plus `.1.2`.

## Running

From the repository root:

```powershell
julia --project=. test/hardware/smoke_secure.jl
```

The script never prints the key, the password or the identity. Its output contains IP
addresses, AMS NetIds, host names and device names.

**Notifications.** With `BECKHOFF_ADS_NOTIFY_SYMBOL` set, the script subscribes to that
symbol and reports the number of samples, the dropped samples and the delay between the
PLC's timestamp and the arrival on this machine. This delay includes the offset between
the two clocks, so only its spread is meaningful unless both are synchronized. It then
forces a reconnect and checks that samples arrive again. A symbol whose value changes in
every PLC cycle (e.g. a counter) gives the most informative result; with `onchange` and a
constant value, only the initial sample arrives.

**Structs.** With `BECKHOFF_ADS_STRUCT_SYMBOLS`, the script reads the symbol information
and the data type information of each listed variable, reads it (the result must be a
`NamedTuple` or an array of them, with raw bytes matching the symbol size) and, with
`BECKHOFF_ADS_STRUCT_WRITE=1`, writes it back unchanged. Use the write-back only for
variables the PLC program does not change while the script runs.

**Consistency.** With `BECKHOFF_ADS_CONSISTENCY=1`, the script checks whether a single
ADS read or write of a block, and the entries of one sum write, fall between two PLC
cycles. It uses the variables `nCycle`, `aCycle`, `aWrite`, `nWriteA`, `nWriteB`,
`nTornWrite`, `nSplitSum` and `nOrderSum` of the program or GVL named by
`BECKHOFF_ADS_CONSISTENCY_PREFIX`, as declared in [`PRG_AdsSmoke`](plc/PRG_AdsSmoke.TcPOU):
its action `Begin` writes the cycle counter to `aCycle[0]` at the start of each cycle,
its action `Finish` checks `aWrite`, `nWriteA` and `nWriteB` and writes the counter to
`aCycle[1..255]` at the end.

The script reads `aCycle` repeatedly (unequal elements: the read overlapped a cycle),
writes `aWrite` with equal elements (the PLC counts cycles that see a partly written
array) and writes `nWriteA` and `nWriteB` with the same value in one sum write, A before
B. It fails on a torn read, a torn write or a sum write whose B arrived before A. A sum
write that spans two cycles with its order kept is reported, not failed.

Remove the secrets when done (or close the window):

```powershell
Remove-Item Env:BECKHOFF_ADS_PSK_PASSWORD, Env:BECKHOFF_ADS_PSK_IDENTITY -ErrorAction SilentlyContinue
```
