# Smoke test against a real controller

`smoke_secure.jl` checks BeckhoffADS against a real TwinCAT 3 controller over Secure ADS
(TLS 1.2 with a pre-shared key, TCP port 8016, AMS port 851). It is not part of the
automated test suite. Every step is reported as PASS or FAIL; the exit code is 1 if any
step failed.

Steps: connect, device info, state, reads of a counter and a struct and a sum read of
both, the struct's symbol and data type information and an unchanged write-back, the
symbol and data type tables, the data consistency between ADS accesses and PLC cycles,
a timed loop with latency statistics, device notifications (including delivery after a
reconnect), notifications on ten variables of `PRG_AdsSmoke` registered with sum commands
(first samples, an unknown name failing the whole request, registering again after a
reconnect, deleting in `close`), and a forced reconnect.

## PLC program

[`plc/`](plc) contains the PLC objects the test needs, as TwinCAT object files without a
project: the program `PRG_AdsSmoke` and its struct type `ST_AdsSmoke`. Add both to any
PLC project ("Add" → "Existing Item..."), call `PRG_AdsSmoke.Begin();` as the first and
`PRG_AdsSmoke.Finish();` as the last statement of `MAIN` (or of another program in one
task), build and download.

## Connection

The script asks for the connection on start. Pressing Enter keeps the value of the
environment variable named in the prompt, so settings that are used often can be set
once; the identity, the password and the key are read without echo, and their values are
never shown. Without a terminal (e.g. input from a pipe) the script uses the environment
variables without asking.

| Setting | Environment variable | Meaning |
|---|---|---|
| PLC address | `BECKHOFF_ADS_HOST` | IP address or name, required |
| PLC AMS NetId | `BECKHOFF_ADS_NETID` | required |
| Local AMS NetId | `BECKHOFF_ADS_LOCAL_NETID` | optional, see below |
| PSK identity | `BECKHOFF_ADS_PSK_IDENTITY` | as configured on the PLC, required |
| PSK password | `BECKHOFF_ADS_PSK_PASSWORD` | the key is derived from identity and password |
| PSK key | `BECKHOFF_ADS_PSK_HEX` | asked only if the password is empty: the 32-byte key as 64 hex characters |

If TwinCAT shows the key itself instead of a password, leave the password empty and enter
the key. Key derivation from identity and password accepts ASCII only; for other
characters enter the key.

**Local NetId.** Left empty, the package chooses a random local NetId (the local IPv4
address plus two random bytes). A NetId given here must differ from the NetId of
TwinCAT/XAE on this machine, usually the local address plus `.1.1`: with the same NetId,
XAE can no longer connect to the PLC until the PLC's TwinCAT runtime is restarted.

## Running

From the repository root:

```powershell
julia --project=. test/hardware/smoke_secure.jl
```

The script never prints the key, the password or the identity. Its output contains IP
addresses, AMS NetIds, host names and device names.

**Structs.** The script reads the symbol and data type information of
`PRG_AdsSmoke.stData`, reads it (the result must be a `NamedTuple` whose raw bytes match
the symbol size) and writes it back unchanged; `PRG_AdsSmoke` never changes it.

**Consistency.** The script checks whether a single ADS read or write of a block, and the
entries of one sum write, fall between two PLC cycles. `PRG_AdsSmoke.Begin` writes the
cycle counter to `aCycle[0]` at the start of each cycle; `PRG_AdsSmoke.Finish` checks
`aWrite`, `nWriteA` and `nWriteB` and writes the counter to `aCycle[1..255]` at the end.
The script reads `aCycle` 1000 times (unequal elements: the read overlapped a cycle),
writes `aWrite` with equal elements (the PLC counts cycles that see a partly written
array) and writes `nWriteA` and `nWriteB` with the same value in one sum write, A before
B. It fails on a torn read, a torn write or a sum write whose B arrived before A. A sum
write that spans two cycles with its order kept is reported, not failed.

**Notifications.** The script subscribes on change to `PRG_AdsSmoke.nCount`, which counts
PLC cycles, and reports the number of samples within 5 s, the dropped samples and the
delay between the PLC's timestamp and the arrival on this machine. This delay includes
the offset between the two clocks, so only its spread is meaningful unless both are
synchronized. It then forces a reconnect and checks that samples arrive again.
