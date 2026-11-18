# Protocol constants: index groups, transmission modes, command ids, state flags, TCP/UDP ports.
#
# Constants after AdsDef.h from Beckhoff/ADS, © 2015 Beckhoff Automation GmbH & Co. KG, MIT
# (ADSIGRP_*, ADSIOFFS_*, ADSTRANS_*, ADSSRVID_*, ADS_TCP_SERVER_PORT) and AmsHeader.h
# (state flags). Exceptions are noted at the entry: the %M area (0x4020/0x4021/0x4025)
# and UDP port 48899 are interface facts from Beckhoff Infosys.

# ---------------------------------------------------------------------------
# IndexGroups
# ---------------------------------------------------------------------------

"IndexGroup symbol table."
const ADSIGRP_SYMTAB = UInt32(0xF000)
"IndexGroup symbol name."
const ADSIGRP_SYMNAME = UInt32(0xF001)
"IndexGroup symbol value."
const ADSIGRP_SYMVAL = UInt32(0xF002)
"IndexGroup: get a handle for a symbol name (ReadWrite, name as write data)."
const ADSIGRP_SYM_HNDBYNAME = UInt32(0xF003)
"IndexGroup: read/write a value by symbol name."
const ADSIGRP_SYM_VALBYNAME = UInt32(0xF004)
"IndexGroup: read/write a value by handle (handle as IndexOffset)."
const ADSIGRP_SYM_VALBYHND = UInt32(0xF005)
"IndexGroup: release a handle."
const ADSIGRP_SYM_RELEASEHND = UInt32(0xF006)
"IndexGroup: symbol information by name."
const ADSIGRP_SYM_INFOBYNAME = UInt32(0xF007)
"IndexGroup: symbol table version (changes e.g. on online change)."
const ADSIGRP_SYM_VERSION = UInt32(0xF008)
"IndexGroup: extended symbol information by name."
const ADSIGRP_SYM_INFOBYNAMEEX = UInt32(0xF009)
"IndexGroup: symbol download."
const ADSIGRP_SYM_DOWNLOAD = UInt32(0xF00A)
"IndexGroup: symbol upload."
const ADSIGRP_SYM_UPLOAD = UInt32(0xF00B)
"IndexGroup: size information for the symbol upload."
const ADSIGRP_SYM_UPLOADINFO = UInt32(0xF00C)
"IndexGroup: symbol download, variant 2."
const ADSIGRP_SYM_DOWNLOAD2 = UInt32(0xF00D)
"IndexGroup: data type upload."
const ADSIGRP_SYM_DT_UPLOAD = UInt32(0xF00E)
"IndexGroup: extended size information for the symbol upload."
const ADSIGRP_SYM_UPLOADINFO2 = UInt32(0xF00F)
"IndexGroup: notification on a named handle."
const ADSIGRP_SYMNOTE = UInt32(0xF010)
"""
IndexGroup: data type information by name (ReadWrite, type name as write data). Not in
AdsDef.h; value from jisotalo/ads-client (MIT).
"""
const ADSIGRP_SYM_DT_INFOBYNAMEEX = UInt32(0xF011)

"Sum command: several reads in one ReadWrite."
const ADSIGRP_SUMUP_READ = UInt32(0xF080)
"Sum command: several writes in one ReadWrite."
const ADSIGRP_SUMUP_WRITE = UInt32(0xF081)
"Sum command: several ReadWrite accesses in one ReadWrite."
const ADSIGRP_SUMUP_READWRITE = UInt32(0xF082)
"Sum command: several reads (extended)."
const ADSIGRP_SUMUP_READEX = UInt32(0xF083)
"Sum command: several reads with the lengths actually returned."
const ADSIGRP_SUMUP_READEX2 = UInt32(0xF084)
"Sum command: add several notifications."
const ADSIGRP_SUMUP_ADDDEVNOTE = UInt32(0xF085)
"Sum command: delete several notifications."
const ADSIGRP_SUMUP_DELDEVNOTE = UInt32(0xF086)

"Input process image, byte-wise."
const ADSIGRP_IOIMAGE_RWIB = UInt32(0xF020)
"Input process image, bit-wise."
const ADSIGRP_IOIMAGE_RWIX = UInt32(0xF021)
"Size of the input image in bytes."
const ADSIGRP_IOIMAGE_RISIZE = UInt32(0xF025)
"Output process image, byte-wise."
const ADSIGRP_IOIMAGE_RWOB = UInt32(0xF030)
"Output process image, bit-wise."
const ADSIGRP_IOIMAGE_RWOX = UInt32(0xF031)
"Size of the output image in bytes."
const ADSIGRP_IOIMAGE_ROSIZE = UInt32(0xF035)
"Set inputs to zero."
const ADSIGRP_IOIMAGE_CLEARI = UInt32(0xF040)
"Set outputs to zero."
const ADSIGRP_IOIMAGE_CLEARO = UInt32(0xF050)
"Read inputs and write outputs, byte-wise."
const ADSIGRP_IOIMAGE_RWIOB = UInt32(0xF060)

"IndexGroup device data (state, name, etc.)."
const ADSIGRP_DEVICE_DATA = UInt32(0xF100)
"IndexOffset in `ADSIGRP_DEVICE_DATA`: ADS state."
const ADSIOFFS_DEVDATA_ADSSTATE = UInt32(0x0000)
"IndexOffset in `ADSIGRP_DEVICE_DATA`: device state."
const ADSIOFFS_DEVDATA_DEVSTATE = UInt32(0x0002)

# %M area of the PLC. Not in AdsDef.h; numbers from Infosys (PLC services). Infosys names
# 0x4020 "READ_M/WRITE_M", 0x4021 "READ_MX/WRITE_MX" and 0x4025 "PLCADS_IGR_RMSIZE";
# the Julia names here are our own short forms.
"PLC flag area %M, byte-wise (IndexOffset = byte offset)."
const ADSIGRP_M_RW = UInt32(0x4020)
"PLC flag area %MX, bit-wise (IndexOffset = byte * 8 + bit)."
const ADSIGRP_MX_RW = UInt32(0x4021)
"Size of the PLC flag area in bytes."
const ADSIGRP_M_SIZE = UInt32(0x4025)

# ---------------------------------------------------------------------------
# Transmission modes for notifications
# ---------------------------------------------------------------------------

"Transmission mode 0: no transmission."
const ADSTRANS_NOTRANS = UInt32(0)
"Transmission mode 1: cyclic, client-driven."
const ADSTRANS_CLIENTCYCLE = UInt32(1)
"Transmission mode 2: on change, client-driven."
const ADSTRANS_CLIENTONCHA = UInt32(2)
"Transmission mode 3: cyclic, sent by the server."
const ADSTRANS_SERVERCYCLE = UInt32(3)
"Transmission mode 4: on change, sent by the server."
const ADSTRANS_SERVERONCHA = UInt32(4)
"Transmission mode 5: cyclic, sent by the server (variant 2)."
const ADSTRANS_SERVERCYCLE2 = UInt32(5)
"Transmission mode 6: on change, sent by the server (variant 2)."
const ADSTRANS_SERVERONCHA2 = UInt32(6)
"Transmission mode 10: one-time client request."
const ADSTRANS_CLIENT1REQ = UInt32(10)

# ---------------------------------------------------------------------------
# Command ids (AMS header, field `command`)
# ---------------------------------------------------------------------------

"Command 0: invalid."
const CMD_INVALID = UInt16(0)
"Command 1: read device information."
const CMD_READ_DEVICE_INFO = UInt16(1)
"Command 2: read."
const CMD_READ = UInt16(2)
"Command 3: write."
const CMD_WRITE = UInt16(3)
"Command 4: read ADS and device state."
const CMD_READ_STATE = UInt16(4)
"Command 5: set ADS and device state."
const CMD_WRITE_CONTROL = UInt16(5)
"Command 6: add notification."
const CMD_ADD_NOTIFICATION = UInt16(6)
"Command 7: delete notification."
const CMD_DELETE_NOTIFICATION = UInt16(7)
"Command 8: notification data stream (from the device, unsolicited)."
const CMD_NOTIFICATION = UInt16(8)
"Command 9: read and write in one call."
const CMD_READ_WRITE = UInt16(9)

# ---------------------------------------------------------------------------
# State flags (AMS header, field `stateflags`)
# ---------------------------------------------------------------------------

"State flag for an ADS request (TCP)."
const AMS_REQUEST = UInt16(0x0004)
"State flag for an ADS response (TCP)."
const AMS_RESPONSE = UInt16(0x0005)
"Additional bit for AMS over UDP."
const AMS_UDP = UInt16(0x0040)

# ---------------------------------------------------------------------------
# Network ports
# ---------------------------------------------------------------------------

"TCP port for ADS (AMS/TCP), `ADS_TCP_SERVER_PORT` = 0xBF02."
const ADS_TCP_PORT = 48898
"UDP port for device discovery and route creation (according to Infosys, firewall page)."
const ADS_UDP_PORT = 48899
"TCP port for Secure ADS (TLS 1.2), according to Infosys \"Secure ADS\"."
const SECURE_ADS_TCP_PORT = 8016

"""
OpenSSL cipher list used for Secure ADS with a pre-shared key: the two pure-PSK AES-CBC
suites of TLS 1.2 with SHA-2 that TwinCAT 3.1.4026 negotiates. It rejects the SHA-1
variants.
"""
const SECURE_ADS_PSK_CIPHERS = "PSK-AES256-CBC-SHA384:PSK-AES128-CBC-SHA256"

"""
Default `reconnect_delay` of an `ADSConnection` with Secure ADS (PSK): TwinCAT is reported
to reject PSK connections that arrive in quick succession.
"""
const SECURE_ADS_RECONNECT_DELAY = Dates.Second(5)
