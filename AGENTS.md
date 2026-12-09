# AGENTS.md

Notes for AI coding agents (and humans) working on BeckhoffADS.jl.

## What this is

A native Julia client for the ADS protocol of Beckhoff TwinCAT 3: plain AMS/TCP
(port 48898) and Secure ADS with a pre-shared key (TLS 1.2, port 8016). Pure Julia apart
from OpenSSL through `OpenSSL_jll`; no other binary dependencies. Supports Julia ≥ 1.10.

## Layout

| Path | Content |
|---|---|
| `src/types.jl`, `constants.jl`, `errors.jl` | AMS addresses, index groups and error codes, `ADSError` |
| `src/protocol.jl` | Encoding and decoding of AMS/ADS frames (no I/O) |
| `src/transport.jl`, `openssl.jl`, `secureads.jl` | TCP transport, TLS via OpenSSL, Secure ADS handshake and `PSK` |
| `src/connection.jl`, `io.jl` | `ADSConnection` (reconnect, program change detection), raw reads and writes |
| `src/codec.jl` | PLC types (`PLCType`) and their binary encoding |
| `src/symbolinfo.jl`, `datatypeinfo.jl` | Parsing of symbol and data type entries |
| `src/symbols.jl`, `datatypes.jl` | Access by symbol name, struct/enum/alias types from the controller |
| `src/bulk.jl` | Sum commands, bulk reads and writes, `SymbolGroup` |
| `src/notifications.jl` | Device notifications (`subscribe`) |
| `src/upload.jl` | Symbol and data type tables (`symbols`, `datatypes`) |
| `test/mockserver/` | In-process ADS server used by the tests (plain and TLS) |
| `test/test_*.jl` | `@testitem`s; shared setup in `test/test_setup.jl` |
| `test/hardware/` | Smoke test against a real controller and the PLC objects it needs |
| `docs/` | Documenter.jl with DocumenterVitepress.jl |

## Tests

```bash
julia --project -e "using Pkg; Pkg.test()"
```

- Tests are `@testitem`s (TestItemRunner.jl), tagged `:unit`, `:integration`,
  `:robustness` or `:quality` (Aqua). To run a subset from a session, activate the test
  environment (e.g. with TestEnv.jl) and call
  `TestItemRunner.run_tests(pwd(); filter = ti -> ...)`.
- The integration tests run against `test/mockserver`. A new protocol feature needs mock
  server support and tests there; tests with timing use generous timeouts because CI
  machines are slow.
- `test/hardware/smoke_secure.jl` needs a real controller and is run by hand
  (`julia --project=. test/hardware/smoke_secure.jl`); see `test/hardware/README.md`.
  Never commit connection data or keys

## Hardware status

Behavior checked against a real controller (TwinCAT 3.1.4026) is stated as such in the
docstrings and docs; everything else is marked "unverified on hardware". Keep these
statements accurate when changing behavior, and do not describe untested behavior as
tested.

## Conventions

- Fail fast: unexpected responses raise `ProtocolError` or `ADSError` with context; no
  silent fallbacks.
- Comments, docstrings and commit messages describe what the code does now, not its
  history or the plan it came from.
- Text is in English. Keep the public API documented in `docs/src/api.md`;
  the docs build checks that every public name has a docstring.
- User-visible changes go into `CHANGELOG.md` under `## Unreleased`.
- Protocol details taken from other projects are credited in `THIRD_PARTY_NOTICES.md`
  and in the header of the affected file. Do not copy code from projects with
  incompatible licenses; Beckhoff's own documentation may be used for interface facts
  only.
- The repository contains no data about specific installations (host names, NetIds,
  keys, plant names); examples use made-up addresses.
