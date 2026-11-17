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
| Julia version used for steps 1-3 (`julia +lts --version`) | |
| Julia version used for step 4 (`julia --version`) | |
| BeckhoffADS commit for step 4 (`git rev-parse --short HEAD`) | |
| Wireshark version | |
| PSK configured on the PLC as password or as hex key? | |
| Is the identity case-sensitive in the PLC's route configuration (`IdentityCaseSensitive`)? | |
| Local AMS NetId used (`BECKHOFF_ADS_LOCAL_NETID`) and how it relates to the test machine's TwinCAT NetId | |
| Was TwinCAT XAE/router connected to the PLC while steps 1, 2 and 4 ran? | |

## Kit self-checks

Output of `probe_raw.jl --selftest`, `probe_raw.jl --loopback`, `probe_tls.jl --loopback`,
`parse_capture.jl --selftest` (last line of each is enough if all passed):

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

## Step 3: Wireshark capture of TwinCAT XAE

| Item | Value |
|---|---|
| Negotiated cipher suite (Server Hello) | |
| TLS version in Server Hello | |
| `renegotiation_info` in Client Hello / Server Hello | |
| `extended_master_secret` in Client Hello / Server Hello | |
| Did the "Decrypted TLS" tab appear? | |
| Export format used (YAML / per direction / tshark) | |

Paste the output of `parse_capture.jl` (at least the last two sections; or attach it):

```
```

## Step 4: BeckhoffADS smoke test

Symbols used (`BECKHOFF_ADS_SYMBOLS`) and their PLC data types:

Notification symbol (`BECKHOFF_ADS_NOTIFY_SYMBOL`), its PLC data type, how often its value
changes, mode and cycle time; are the clocks of the PLC and this machine synchronized?

Paste the output of `smoke_secure.jl`:

```
```

## Optional: plain ADS port 48898

`Test-NetConnection` result and what the capture showed (RST / no answer / SYN-ACK then
close):

## Notes

Anything unexpected, error messages from TwinCAT (PLC event log, XAE output window), etc.:
