# Testing against a controller

The repository contains a smoke test, `test/hardware/smoke_secure.jl`, that checks the
package against a real TwinCAT 3 controller over Secure ADS. It is not part of the
automated test suite, which runs against a mock server.

It connects, reads device information and state, reads the symbols you list (one by one
and as a sum read), optionally reads structs and writes them back unchanged, runs a timed
polling loop with latency statistics, optionally subscribes to a symbol, and forces a
reconnect. Every step is reported as PASS or FAIL.

Settings are passed as environment variables, at least:

```powershell
$env:BECKHOFF_ADS_HOST  = "192.168.0.10"
$env:BECKHOFF_ADS_NETID = "5.12.82.20.1.1"
$env:BECKHOFF_ADS_LOCAL_NETID = "192.168.0.20.1.2"
$env:BECKHOFF_ADS_PSK_IDENTITY = Read-Host "PSK identity"
$s = Read-Host "PSK password" -AsSecureString
$env:BECKHOFF_ADS_PSK_PASSWORD = [Runtime.InteropServices.Marshal]::PtrToStringBSTR(
    [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))
$env:BECKHOFF_ADS_SYMBOLS = "MAIN.nCount,GVL.rTemp"
```

Then, from the repository root:

```powershell
julia --project=. test/hardware/smoke_secure.jl
```

All settings are listed in `test/hardware/README.md` in the repository. The script never
prints the key, the password or the identity.
