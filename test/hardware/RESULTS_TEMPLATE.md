# Secure ADS hardware test results

Copy this file, fill it in, and send it back together with the reports listed in
README.md ("What to send back"). Never paste the key, the password or the identity.

## Environment

| Item | Value |
|---|---|
| Date | |
| PLC hardware (model) | |
| PLC operating system (TwinCAT/BSD, Windows CE, Windows 10/11 IoT, ...) | |
| TwinCAT version and build on the PLC (e.g. 3.1.4026.12) | |
| TwinCAT XAE version and build on the test machine | |
| Test machine OS | |
| Julia version used for steps 1 and 2 (`julia +lts --version`) | |
| Julia version used for step 3 (`julia --version`) | |
| BeckhoffADS commit for step 3 (`git rev-parse --short HEAD`) | |
| PSK configured on the PLC as password or as hex key? | |
| Is the identity case-sensitive in the PLC's route configuration (`IdentityCaseSensitive`)? | |
| Local AMS NetId used (`BECKHOFF_ADS_LOCAL_NETID`) and how it relates to the test machine's TwinCAT NetId | |
| Was TwinCAT XAE/router connected to the PLC while steps 1 to 3 ran? | |

## Kit self-checks

Output of `probe_raw.jl --selftest`, `probe_raw.jl --loopback` and `probe_tls.jl --loopback`
(last line of each is enough if all passed):

```
```

## Step 1: TLS probe

Paste the "Summary" part of `probe_report.txt` (or attach the whole file):

```
```

## Step 2: raw Secure ADS exchange

Paste `probe_raw_report.txt` (or attach it):

```
```

Optional experiment, if step 2 failed after step 1 succeeded, or to learn whether the PLC
checks the NetId in `TlsConnectInfo`: run step 2 again with XAE closed, and once with
`BECKHOFF_ADS_LOCAL_NETID` set to a NetId the PLC does not know (e.g. `10.99.99.99.1.1`).
Note the result of each run:

| Run | Local NetId | XAE running? | TlsConnectInfo error code / flags | AMS answers? |
|---|---|---|---|---|
| | | | | |

## Step 3: BeckhoffADS smoke test

Symbols used (`BECKHOFF_ADS_SYMBOLS`) and their PLC data types:

Notification symbol (`BECKHOFF_ADS_NOTIFY_SYMBOL`), its PLC data type, how often its value
changes, mode and cycle time; are the clocks of the PLC and this machine synchronized?

Paste the output of `smoke_secure.jl`:

```
```

## Optional: plain ADS port 48898

`Test-NetConnection` result:

## Notes

Anything unexpected, error messages from TwinCAT (PLC event log, XAE output window), etc.:
