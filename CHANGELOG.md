# Changelog

## Unreleased

First release: a native Julia implementation of the ADS protocol for TwinCAT 3, without
binary dependencies. It connects over plain AMS/TCP or Secure ADS with a pre-shared key,
reconnects by itself, reads and writes variables by name (including structs, function
block members, enums, aliases, arrays and BIT members, described by the controller's own
data type information) or by IndexGroup/IndexOffset, bundles accesses in sum commands
and `SymbolGroup`, lists the symbol and data type tables (`symbols`, `datatypes`), and
delivers device notifications (`subscribe`, also for many variables in one request). See
the README for what has been tested against TwinCAT 3.1.4026.
