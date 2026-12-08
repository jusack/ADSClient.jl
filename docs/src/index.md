```@raw html
---
layout: home

hero:
  name: BeckhoffADS.jl
  text: ADS for TwinCAT 3 in pure Julia
  tagline: Read, write and subscribe to PLC variables of remote TwinCAT 3 controllers, over plain AMS/TCP or Secure ADS, without binary dependencies.
  actions:
    - theme: brand
      text: Getting started
      link: /getting_started
    - theme: alt
      text: API reference
      link: /api
    - theme: alt
      text: View on GitHub
      link: https://github.com/jusack/BeckhoffADS.jl

features:
  - title: Access by symbol name
    details: Types come from the PLC's symbol and data type information, including STRUCTs, function blocks, enums, aliases and arrays.
  - title: One round trip per cycle
    details: Sum commands and SymbolGroup read many variables with a single request.
  - title: Secure ADS
    details: TLS 1.2 with a pre-shared key on TCP port 8016; no route on the controller needed.
  - title: Notifications
    details: The controller sends values on change or cyclically; callbacks or iteration, with reconnects handled.
---
```

BeckhoffADS.jl is a native Julia implementation of the ADS protocol (Automation Device
Specification) for communicating with remote TwinCAT 3 controllers. It runs wherever Julia
runs and needs no TwinCAT installation on the client.

```julia
using BeckhoffADS

psk = PSK(ENV["PSK_IDENTITY"], ENV["PSK_PASSWORD"])
plc = ADSConnection("5.12.82.20.1.1", 851; host = "192.168.0.10", psk,
                    local_netid = "192.168.0.20.1.2")

n = read(plc, "MAIN.nCount")
write(plc, "MAIN.rSetpoint", 12.5)
close(plc)
```

!!! warning "Status"
    The package is under development. Secure ADS with a pre-shared key, reading by symbol
    name, sum commands, reading and writing structs, enums, aliases and time types, and
    notifications have been tested against TwinCAT 3.1.4026. Everything else has only been tested against the mock server
    of the test suite.

BeckhoffADS.jl is not a product of Beckhoff Automation GmbH & Co. KG. "Beckhoff",
"TwinCAT" and "ADS" are trademarks or product names of their respective owners.
