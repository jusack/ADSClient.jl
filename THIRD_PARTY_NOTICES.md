# Third-Party Notices

BeckhoffADS.jl is not a product of Beckhoff Automation GmbH & Co. KG.
"Beckhoff", "TwinCAT" and "ADS" are trademarks or product names of their respective owners.

## Beckhoff ADS library

Source: <https://github.com/Beckhoff/ADS>

Constants (index groups, error codes, states, ports) and parts of the protocol logic
follow this library. Files containing logic derived from it carry a corresponding
note in their file header.

```
The MIT License (MIT)

Copyright (c) 2015 Beckhoff Automation GmbH & Co. KG

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## beckhoff-secure-ads

Source: <https://github.com/kevinherron/beckhoff-secure-ads> (commit `4689d41`)

The description of the Secure ADS exchange after the TLS handshake (layout, flags and
error codes of `TlsConnectInfo`, AMS packets without the AMS/TCP header), the PSK key
derivation and the list of accepted cipher suites follow this project. No code was
copied. `src/secureads.jl` carries a corresponding note in its file header.

```
MIT License

Copyright (c) 2026 Kevin Herron

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## libads-client

Source: <https://github.com/jensmaen/libads-client>

The checks of the `TlsConnectInfo` response (Response and AmsAllowed flags, lengths up
to 512 bytes) and the restriction of the default host name to letters, digits, `-`, `_`
and `.` with at most 31 characters follow this project. No code was copied.

```
The MIT License (MIT)

Copyright (c) 2026 Jens Fresenborg
Copyright (c) 2015 Beckhoff Automation GmbH & Co. KG

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## ads-client

Source: <https://github.com/jisotalo/ads-client> (commit `31b8404`)

The layout of the `AdsDatatypeEntry` (header fields, texts, array dimensions, nested
sub-item entries), the values of the data type flags, the index group
`ADSIGRP_SYM_DT_INFOBYNAMEEX` (0xF011), and the facts that a query by type name returns
only the direct members and that enums carry their base type in the type field follow
this project. No code was copied. `src/datatypeinfo.jl` carries a corresponding note in
its file header.

For device notifications, addressing a symbol through the IndexGroup/IndexOffset of its
symbol information, watching the symbol version (`ADSIGRP_SYM_VERSION`) with an on-change
notification to detect a new PLC program, and registering all subscriptions again after
a reconnect follow this project. No code was copied. `src/notifications.jl` carries a
corresponding note in its file header.

```
MIT License

Copyright (c) Jussi Isotalo <j.isotalo91@gmail.com>

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## OpenSSL

Secure ADS uses OpenSSL (Apache License 2.0) through the Julia package OpenSSL_jll;
OpenSSL is not distributed with this package.

## Beckhoff Infosys

Only interface facts (numbers, identifiers, field lengths) were taken from the
documentation. All descriptive texts are original.
