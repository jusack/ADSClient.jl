# Step 3: capture TwinCAT's own Secure ADS connection

TwinCAT XAE already talks to the PLC over Secure ADS. A capture of that connection,
decrypted with the PSK, shows the exact bytes TwinCAT sends and is the reference for
everything else in this kit.

Decryption with a pre-shared key works only for plain PSK cipher suites (the four
`PSK-AES...` suites TwinCAT is known to use). It does not work for `DHE-PSK` or
`ECDHE-PSK` suites, whose session keys also depend on an ephemeral key exchange. It also
needs the complete handshake (Client Hello to Finished) in the capture: a connection that
was already open when the capture started cannot be decrypted.

## Questions the capture must answer

1. The exact `TlsConnectInfo` bytes TwinCAT sends: flags, AMS NetId, host name, length.
2. The PLC's `TlsConnectInfo` answer: flags, error code, NetId, host name.
3. Whether the AMS frames inside TLS really have no 6-byte AMS/TCP header (both
   directions).
4. Which source AMS NetId and port TwinCAT uses, and which targets it addresses.
5. Which cipher suite is negotiated.

## 1. Capture

1. Start Wireshark as a user allowed to capture (Npcap installed).
2. Select the network interface that leads to the PLC. Capture filter:

   ```
   tcp port 8016
   ```

3. Start the capture.
4. Make TwinCAT open a **new** Secure ADS connection. TwinCAT's router keeps the
   connection open, so it has to be restarted:
   - Restart the TwinCAT router/system service on this machine (tray icon > Router >
     Stop, then Start; or in `services.msc`, restart the TwinCAT System Service). Note
     that this also stops a local TwinCAT runtime on this machine, if one is running.
   - Then in XAE use the connection: select the PLC as target system ("Choose Target
     System"), open the online view, or log in to the PLC project.
   - Alternatively, unplug the network cable of this machine for about 30 seconds and
     plug it back in, or restart the PLC.
5. Wait a few seconds after XAE shows the PLC as online, then stop the capture.
6. Check: the packet list must contain a `Client Hello` from this machine to port 8016
   followed by `Server Hello`. If port 8016 is shown as plain TCP, use
   Analyze > Decode As... > TCP port 8016 > TLS.
7. Save the capture (File > Save As, `.pcapng`). Keep it on this machine.

## 2. Enter the key in Wireshark

Edit > Preferences > Protocols > TLS > **Pre-Shared Key**: paste the key as 64
hexadecimal characters, no spaces. To get it onto the clipboard without displaying it
(environment variables set as in README.md):

```powershell
julia +lts --project=test/hardware test/hardware/psk_clipboard.jl
```

After pasting, empty the clipboard:

```powershell
julia +lts --project=test/hardware test/hardware/psk_clipboard.jl --clear
```

If TwinCAT shows the key itself as hex, it can also be typed into the field directly.

Wireshark stores this preference in plain text in its profile (`preferences` file). Clear
the field when done.

After OK, the TLS records of port 8016 should show as `Application Data` with a
**Decrypted TLS** tab in the packet bytes pane. If not: check that the handshake is in the
capture (step 1.6), that the cipher is a plain PSK suite (below), and the key.

## 3. Read the negotiated cipher

Select the `Server Hello` packet; in the details pane, Transport Layer Security > Handshake
Protocol: Server Hello > **Cipher Suite**. Expected one of:

| Value | Name |
|---|---|
| 0x00AF | TLS_PSK_WITH_AES_256_CBC_SHA384 |
| 0x00AE | TLS_PSK_WITH_AES_128_CBC_SHA256 |
| 0x008D | TLS_PSK_WITH_AES_256_CBC_SHA |
| 0x008C | TLS_PSK_WITH_AES_128_CBC_SHA |

Also note the TLS version of the Server Hello and whether the Client Hello and Server
Hello contain the `renegotiation_info` and `extended_master_secret` extensions.

## 4. Export the decrypted data

Right-click a decrypted packet of the connection > Follow > **TLS Stream**.

**Preferred: YAML.** At "Show data as" choose **YAML**, then Save as... `stream.yaml`. The
YAML export keeps the direction of every chunk.

**Alternative: one file per direction.** In the direction drop-down at the bottom select
only the traffic from this machine to the PLC, "Show data as: **Raw**", Save as...
`client.bin`; then select only the PLC's direction and save `server.bin`.

**Alternative: tshark** (installed with Wireshark). With the key entered in the Wireshark
preferences as above, tshark uses it from the same profile. Find the TCP stream number of
the connection, then export it:

```powershell
$tshark = "C:\Program Files\Wireshark\tshark.exe"
& $tshark -r capture.pcapng -Y "tls.handshake.type == 1 && tcp.port == 8016" -T fields -e tcp.stream
& $tshark -r capture.pcapng -q -z follow,tls,raw,0 > follow.txt      # 0 = stream number
& $tshark -r capture.pcapng -Y "tls.handshake.type == 2" -T fields -e tls.handshake.ciphersuite
```

tshark also accepts the key as `-o tls.psk:<hex>`, but that puts it into the command line
and the PowerShell history; prefer the preferences.

## 5. Decode

```powershell
julia +lts --project=test/hardware test/hardware/parse_capture.jl stream.yaml > capture_report.txt
julia +lts --project=test/hardware test/hardware/parse_capture.jl follow.txt > capture_report.txt
julia +lts --project=test/hardware test/hardware/parse_capture.jl --client client.bin --server server.bin > capture_report.txt
```

The server is recognized by TCP port 8016 (`--server-port N` otherwise). The report lists
the chunks in order, decodes `TlsConnectInfo` and every AMS frame of both directions
(NetIds, ports, command, state flags, lengths, error codes, invoke ids), pairs requests
with answers, and ends with a section that answers questions 1 to 4. User name and password
fields of `TlsConnectInfo` (only present in a first-time login with self-signed
certificates) are reported by length only.

Accepted formats: Wireshark YAML (`peers:` / `packets:` with `!!binary` data), tshark
`follow,tls,raw` text (data lines of the second node start with a tab), and per-direction
files with either raw bytes or hex text. UTF-16 text files written by Windows PowerShell
redirection are accepted. The parser has been checked with synthetic input only; if a real
export is rejected, send the first lines of the file (they contain no key).

## Optional: the refused plain ADS port 48898

To tell a firewall from a disabled service, capture with filter `tcp port 48898` and run:

```powershell
Test-NetConnection -ComputerName $env:BECKHOFF_ADS_HOST -Port 48898
```

Typical patterns in the capture:

- SYN, then RST from the PLC: the host is reachable but nothing accepts connections on
  48898 (service disabled or bound elsewhere).
- SYN repeated without any answer: packets are dropped, usually by a firewall (on the PLC
  or in between). Compare with port 8016, which answers.
- SYN/ACK, then the PLC closes the connection after the first AMS packet: the router
  accepts TCP but refuses unsecured ADS from this machine (for example no matching route,
  or unsecured ADS turned off).
