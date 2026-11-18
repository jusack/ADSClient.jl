# Secure ADS hardware test kit

Scripts for checking Secure ADS (ADS over TLS 1.2 with a pre-shared key, TCP port 8016)
against a real TwinCAT 3 PLC, and for checking BeckhoffADS against the same PLC. They run
on a Windows machine that can reach the PLC; results are pasted into
[`RESULTS_TEMPLATE.md`](RESULTS_TEMPLATE.md).

What happens after the TLS handshake is not documented by Beckhoff. The kit assumes the
reverse-engineered description in the MIT-licensed projects
[kevinherron/beckhoff-secure-ads](https://github.com/kevinherron/beckhoff-secure-ads) and
[jensmaen/libads-client](https://github.com/jensmaen/libads-client):

1. TLS 1.2 with one of `PSK-AES256-CBC-SHA384`, `PSK-AES128-CBC-SHA256`,
   `PSK-AES256-CBC-SHA`, `PSK-AES128-CBC-SHA`. Key = SHA-256(uppercase(identity) *
   password).
2. The client sends a 64-byte `TlsConnectInfo` block; the PLC answers with 64 bytes.
3. Then ordinary AMS frames (32-byte AMS header + data) *without* the 6-byte AMS/TCP header.

The kit tests exactly these assumptions. Steps 1 and 2 do not use the BeckhoffADS package at
all, so they can tell a problem in the package from a problem in the assumptions.

None of the files here is part of the package's automated test suite.

## Steps

| Step | What | Script | Needs |
|---|---|---|---|
| 1 | TLS handshake per PSK cipher; what the server offers without PSK | `probe_tls.jl` | kit environment |
| 2 | Raw Secure ADS exchange: TlsConnectInfo, ReadDeviceInfo, ReadState; frame with AMS/TCP header | `probe_raw.jl` | kit environment |
| 3 | BeckhoffADS smoke test over Secure ADS | `smoke_secure.jl` | package environment, a BeckhoffADS version with Secure ADS support |
| 4 | Notifications across a PLC program change (interactive) | `program_change.jl` | as step 3, plus `subscribe`; XAE with the PLC project |

Run them in this order. If step 1 fails, steps 2 to 4 cannot work.

Step 3 is written against the following API, which must exist in the checked-out
BeckhoffADS version: `PSK(identity, password)` or `PSK(identity, key::Vector{UInt8})`, and
`ADSConnection(netid, port; host, psk)` with `tcp_port` defaulting to 8016 when `psk` is
given. The optional notification steps also need `subscribe`. Without these, the script
stops with a message saying so.

## Prerequisites on the test machine

- **Julia** via juliaup (`winget install --id Julialang.Juliaup -e`), then
  `juliaup add lts`. Steps 1 and 2 need **Julia 1.10 or 1.11** (`julia +lts`): from
  Julia 1.12 on, OpenSSL_jll is a standard library that no longer contains the `openssl`
  executable. With a newer Julia, set `BECKHOFF_ADS_OPENSSL` to an existing `openssl.exe`
  (for example `C:\Program Files\Git\mingw64\bin\openssl.exe` from Git for Windows).
  Step 3 works with any supported Julia version.
- **This repository** on the test machine (clone or copy). All commands below are run in
  PowerShell from the repository root.
- **Internet access once**, to install the packages:

  ```powershell
  julia +lts --project=test/hardware -e "using Pkg; Pkg.instantiate()"
  julia +lts --project=. -e "using Pkg; Pkg.instantiate()"
  ```

- **TwinCAT XAE** on the same machine, to look up the NetIds.

Check the kit itself (no PLC needed; takes about a minute):

```powershell
julia +lts --project=test/hardware test/hardware/probe_raw.jl --selftest
julia +lts --project=test/hardware test/hardware/probe_raw.jl --loopback
julia +lts --project=test/hardware test/hardware/probe_tls.jl --loopback
```

Each prints `PASSED` at the end. The loopback tests run real TLS-PSK handshakes against a
small test server on 127.0.0.1 (ports 48016 and 48017).

## Settings

All settings are environment variables. Set them in the PowerShell window that runs the
scripts; they disappear when the window is closed. The identity and password are read with
`Read-Host`, so they are neither shown on screen nor stored in the PowerShell history.

```powershell
$env:BECKHOFF_ADS_HOST  = "192.168.0.10"       # PLC IP address or name
$env:BECKHOFF_ADS_NETID = "5.12.82.20.1.1"     # AMS NetId of the PLC
$env:BECKHOFF_ADS_PSK_IDENTITY = Read-Host "PSK identity"
$s = Read-Host "PSK password" -AsSecureString
$env:BECKHOFF_ADS_PSK_PASSWORD = [Runtime.InteropServices.Marshal]::PtrToStringBSTR(
    [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))
Remove-Variable s
```

If TwinCAT shows the key itself (64 hexadecimal characters) instead of a password, set
`BECKHOFF_ADS_PSK_HEX` the same way instead of `BECKHOFF_ADS_PSK_PASSWORD` (exactly one of
the two must be set). Key derivation from identity and password accepts ASCII only; for
other characters use `BECKHOFF_ADS_PSK_HEX`.

| Variable | Default | Meaning |
|---|---|---|
| `BECKHOFF_ADS_HOST` | required | PLC address |
| `BECKHOFF_ADS_NETID` | required | AMS NetId of the PLC (XAE: SYSTEM > Routes) |
| `BECKHOFF_ADS_PSK_IDENTITY` | required | PSK identity as configured on the PLC |
| `BECKHOFF_ADS_PSK_PASSWORD` / `BECKHOFF_ADS_PSK_HEX` | one required | password, or the 32-byte key as hex |
| `BECKHOFF_ADS_PORT` | 851 | AMS port of the PLC runtime |
| `BECKHOFF_ADS_TCP_PORT` | 8016 | TCP port of Secure ADS |
| `BECKHOFF_ADS_LOCAL_NETID` | local IPv4 + `.1.1` | AMS NetId this machine uses; any NetId works, but it must differ from the NetId of TwinCAT/XAE on this machine (the default usually equals it); required if the machine has several IPv4 addresses |
| `BECKHOFF_ADS_LOCAL_PORT` | 32905 | source AMS port (step 2) |
| `BECKHOFF_ADS_LOCAL_HOSTNAME` | computer name | host name sent in TlsConnectInfo (step 2) |
| `BECKHOFF_ADS_SYMBOLS` | none | comma-separated PLC symbols for step 3, e.g. `MAIN.x,MAIN.y` |
| `BECKHOFF_ADS_RECONNECT_PAUSE` | 5 | seconds between connections (TwinCAT may refuse PSK connections that follow each other quickly) |
| `BECKHOFF_ADS_PROBE_TIMEOUT` | 15 (step 1), 10 (step 2) | seconds per handshake / per answer |
| `BECKHOFF_ADS_SMOKE_CYCLES`, `BECKHOFF_ADS_SMOKE_HZ` | 20, 2 | timed loop in step 3 |
| `BECKHOFF_ADS_OPENSSL` | OpenSSL_jll | path of an `openssl.exe` to use instead |
| `BECKHOFF_ADS_DEBUG` | unset | `1`: stack traces in step 3 |
| `BECKHOFF_ADS_NOTIFY_SYMBOL` | unset | step 3: symbol for the notification steps (skipped if unset); step 4: required |
| `BECKHOFF_ADS_NOTIFY_SECONDS` | 5 | step 3: how long to collect notification samples |
| `BECKHOFF_ADS_NOTIFY_MODE` | `onchange` (step 3), `cyclic` (step 4) | `onchange` or `cyclic` |
| `BECKHOFF_ADS_NOTIFY_CYCLE_MS` | 100 | steps 3 and 4: cycle time of the notification in ms |
| `BECKHOFF_ADS_CHANGE_WAIT` | 300 | step 4: seconds to wait for the program change |
| `BECKHOFF_ADS_CHANGE_OBSERVE` | 10 | step 4: seconds to observe after the change |
| `BECKHOFF_ADS_CHANGE_EXPECT` | `kept` | step 4: `kept` (the symbol still exists after the change) or `removed` (it was removed or renamed) |

**Local NetId.** Use the AMS NetId of the test machine as TwinCAT knows it (tray icon or
XAE: SYSTEM > Routes > NetId Management), because the PLC's route for this machine was
created for it. TwinCAT on this machine may already hold its own Secure ADS connection to
the PLC with the same NetId; if steps 2 or 3 fail after a successful step 1, repeat them
with XAE closed and note the difference (see the results template).

Remove the secrets when done (or close the window):

```powershell
Remove-Item Env:BECKHOFF_ADS_PSK_PASSWORD, Env:BECKHOFF_ADS_PSK_IDENTITY -ErrorAction SilentlyContinue
```

## Running

```powershell
# Step 1: writes probe_report.txt in the current directory
julia +lts --project=test/hardware test/hardware/probe_tls.jl

# Step 2: writes probe_raw_report.txt
julia +lts --project=test/hardware test/hardware/probe_raw.jl

# Step 3
julia --project=. test/hardware/smoke_secure.jl > smoke_report.txt
```

With `BECKHOFF_ADS_NOTIFY_SYMBOL` set, step 3 also subscribes to that symbol, reports the
number of samples within `BECKHOFF_ADS_NOTIFY_SECONDS`, the dropped samples and the delay
between the PLC's timestamp and the arrival on this machine (this delay includes the
offset between the two clocks, so only its spread is meaningful unless both are
synchronized), forces a reconnect, checks that samples arrive again, and closes the
subscription. A symbol whose value changes in every PLC cycle (e.g. a counter) gives the
most informative result; with `onchange` and a constant value, only the initial sample
arrives.

### Step 4: program change

Step 4 subscribes to `BECKHOFF_ADS_NOTIFY_SYMBOL`, then waits until the PLC program is
changed in XAE and checks how the subscription behaves. Run it without redirecting the
output, because it prints when to make the change:

```powershell
julia --project=. test/hardware/program_change.jl
```

When `>>> Now change the PLC program in XAE` appears, make one of the changes below in
XAE and copy the complete output afterwards. One change per run; run the script once for
each case:

1. **Online change, variable moves.** In the declaration of the POU that contains the
   symbol (e.g. `MAIN`), insert a new variable *before* it, for example
   `aPad : ARRAY[0..99] OF BYTE;`, then *Login* and choose *Login with online change*.
   This moves the symbol to a new address. Expected: samples continue and follow the
   values that reads return.
2. **Download.** Make any change, then *Login* and choose *Login with download*, and
   start the PLC again (*Start*). Expected: as case 1; the output shows how long no
   samples arrived (largest gap).
3. **Symbol removed.** Rename the symbol (e.g. `count` to `count2`), log in with online
   change, and run the script with `$env:BECKHOFF_ADS_CHANGE_EXPECT = "removed"`.
   Expected: the subscription ends with "symbol not found". Set the variable back to
   `kept` and rename the symbol back afterwards.

The script reads the symbol version (`ADSIGRP_SYM_VERSION`) every 0.25 s; TwinCAT
increases it when a changed program is loaded. If it does not change within
`BECKHOFF_ADS_CHANGE_WAIT` seconds, the step fails.

`probe_raw.jl --skip-header-test` leaves out the second connection (the frame with
AMS/TCP header). All scripts exit with status 1 on failure and print the reason.

## What to send back

Safe to share (the scripts never print or save the key, the password or the identity):

- `probe_report.txt` (step 1)
- `probe_raw_report.txt` (step 2)
- the output of `smoke_secure.jl` (step 3)
- the output of `program_change.jl` for each case (step 4)
- the filled-in [`RESULTS_TEMPLATE.md`](RESULTS_TEMPLATE.md)

These contain IP addresses, AMS NetIds, host names and device names.

Never share:

- the key (hex), the password, the identity

The key is visible in the local process list while `openssl s_client` runs (steps 1
and 2, about a second per connection): s_client accepts a TLS 1.2 PSK only as a command
line argument. Run the kit on a machine where no untrusted users are logged in.
