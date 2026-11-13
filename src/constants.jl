# Protokollkonstanten: IndexGroups, Transmodi, Kommando-Ids, Statusflags, TCP/UDP-Ports.
#
# Konstanten nach AdsDef.h aus Beckhoff/ADS, © 2015 Beckhoff Automation GmbH & Co. KG, MIT
# (ADSIGRP_*, ADSIOFFS_*, ADSTRANS_*, ADSSRVID_*, ADS_TCP_SERVER_PORT) und AmsHeader.h
# (Statusflags). Ausnahmen sind am Eintrag vermerkt: der %M-Bereich (0x4020/0x4021/0x4025)
# und der UDP-Port 48899 stammen als Schnittstellen-Fakten aus Beckhoff Infosys.

# ---------------------------------------------------------------------------
# IndexGroups
# ---------------------------------------------------------------------------

"IndexGroup Symboltabelle."
const ADSIGRP_SYMTAB = UInt32(0xF000)
"IndexGroup Symbolname."
const ADSIGRP_SYMNAME = UInt32(0xF001)
"IndexGroup Symbolwert."
const ADSIGRP_SYMVAL = UInt32(0xF002)
"IndexGroup: Handle zu einem Symbolnamen holen (ReadWrite, Name als Schreibdaten)."
const ADSIGRP_SYM_HNDBYNAME = UInt32(0xF003)
"IndexGroup: Wert über den Symbolnamen lesen/schreiben."
const ADSIGRP_SYM_VALBYNAME = UInt32(0xF004)
"IndexGroup: Wert über ein Handle lesen/schreiben (Handle als IndexOffset)."
const ADSIGRP_SYM_VALBYHND = UInt32(0xF005)
"IndexGroup: Handle freigeben."
const ADSIGRP_SYM_RELEASEHND = UInt32(0xF006)
"IndexGroup: Symbolinformation über den Namen."
const ADSIGRP_SYM_INFOBYNAME = UInt32(0xF007)
"IndexGroup: Version der Symboltabelle (ändert sich z. B. beim Online-Change)."
const ADSIGRP_SYM_VERSION = UInt32(0xF008)
"IndexGroup: erweiterte Symbolinformation über den Namen."
const ADSIGRP_SYM_INFOBYNAMEEX = UInt32(0xF009)
"IndexGroup: Symbol-Download."
const ADSIGRP_SYM_DOWNLOAD = UInt32(0xF00A)
"IndexGroup: Symbol-Upload."
const ADSIGRP_SYM_UPLOAD = UInt32(0xF00B)
"IndexGroup: Größeninformation für den Symbol-Upload."
const ADSIGRP_SYM_UPLOADINFO = UInt32(0xF00C)
"IndexGroup: Symbol-Download, Variante 2."
const ADSIGRP_SYM_DOWNLOAD2 = UInt32(0xF00D)
"IndexGroup: Datentyp-Upload."
const ADSIGRP_SYM_DT_UPLOAD = UInt32(0xF00E)
"IndexGroup: erweiterte Größeninformation für den Symbol-Upload."
const ADSIGRP_SYM_UPLOADINFO2 = UInt32(0xF00F)
"IndexGroup: Notification auf ein benanntes Handle."
const ADSIGRP_SYMNOTE = UInt32(0xF010)

"Sum-Kommando: mehrere Lesezugriffe in einem ReadWrite."
const ADSIGRP_SUMUP_READ = UInt32(0xF080)
"Sum-Kommando: mehrere Schreibzugriffe in einem ReadWrite."
const ADSIGRP_SUMUP_WRITE = UInt32(0xF081)
"Sum-Kommando: mehrere ReadWrite-Zugriffe in einem ReadWrite."
const ADSIGRP_SUMUP_READWRITE = UInt32(0xF082)
"Sum-Kommando: mehrere Lesezugriffe (erweitert)."
const ADSIGRP_SUMUP_READEX = UInt32(0xF083)
"Sum-Kommando: mehrere Lesezugriffe mit tatsächlich gelieferten Längen."
const ADSIGRP_SUMUP_READEX2 = UInt32(0xF084)
"Sum-Kommando: mehrere Notifications anlegen."
const ADSIGRP_SUMUP_ADDDEVNOTE = UInt32(0xF085)
"Sum-Kommando: mehrere Notifications löschen."
const ADSIGRP_SUMUP_DELDEVNOTE = UInt32(0xF086)

"Prozessabbild der Eingänge, byteweise."
const ADSIGRP_IOIMAGE_RWIB = UInt32(0xF020)
"Prozessabbild der Eingänge, bitweise."
const ADSIGRP_IOIMAGE_RWIX = UInt32(0xF021)
"Größe des Eingangsabbilds in Byte."
const ADSIGRP_IOIMAGE_RISIZE = UInt32(0xF025)
"Prozessabbild der Ausgänge, byteweise."
const ADSIGRP_IOIMAGE_RWOB = UInt32(0xF030)
"Prozessabbild der Ausgänge, bitweise."
const ADSIGRP_IOIMAGE_RWOX = UInt32(0xF031)
"Größe des Ausgangsabbilds in Byte."
const ADSIGRP_IOIMAGE_ROSIZE = UInt32(0xF035)
"Eingänge auf null setzen."
const ADSIGRP_IOIMAGE_CLEARI = UInt32(0xF040)
"Ausgänge auf null setzen."
const ADSIGRP_IOIMAGE_CLEARO = UInt32(0xF050)
"Eingänge lesen und Ausgänge schreiben, byteweise."
const ADSIGRP_IOIMAGE_RWIOB = UInt32(0xF060)

"IndexGroup Gerätedaten (Zustand, Name usw.)."
const ADSIGRP_DEVICE_DATA = UInt32(0xF100)
"IndexOffset in `ADSIGRP_DEVICE_DATA`: ADS-Zustand."
const ADSIOFFS_DEVDATA_ADSSTATE = UInt32(0x0000)
"IndexOffset in `ADSIGRP_DEVICE_DATA`: Gerätezustand."
const ADSIOFFS_DEVDATA_DEVSTATE = UInt32(0x0002)

# %M-Bereich der SPS. Nicht in AdsDef.h; Nummern aus Infosys (SPS-Dienste). Infosys nennt
# 0x4020 „READ_M/WRITE_M", 0x4021 „READ_MX/WRITE_MX" und 0x4025 „PLCADS_IGR_RMSIZE";
# die Julia-Namen hier sind eigene Kurzformen.
"SPS-Merkerbereich %M, byteweise (IndexOffset = Byte-Offset)."
const ADSIGRP_M_RW = UInt32(0x4020)
"SPS-Merkerbereich %MX, bitweise (IndexOffset = Byte * 8 + Bit)."
const ADSIGRP_MX_RW = UInt32(0x4021)
"Größe des SPS-Merkerbereichs in Byte."
const ADSIGRP_M_SIZE = UInt32(0x4025)

# ---------------------------------------------------------------------------
# Transmodi für Notifications
# ---------------------------------------------------------------------------

"Transmodus 0: keine Übertragung."
const ADSTRANS_NOTRANS = UInt32(0)
"Transmodus 1: zyklisch, vom Client gesteuert."
const ADSTRANS_CLIENTCYCLE = UInt32(1)
"Transmodus 2: bei Änderung, vom Client gesteuert."
const ADSTRANS_CLIENTONCHA = UInt32(2)
"Transmodus 3: zyklisch, vom Server gesendet."
const ADSTRANS_SERVERCYCLE = UInt32(3)
"Transmodus 4: bei Änderung, vom Server gesendet."
const ADSTRANS_SERVERONCHA = UInt32(4)
"Transmodus 5: zyklisch, vom Server gesendet (Variante 2)."
const ADSTRANS_SERVERCYCLE2 = UInt32(5)
"Transmodus 6: bei Änderung, vom Server gesendet (Variante 2)."
const ADSTRANS_SERVERONCHA2 = UInt32(6)
"Transmodus 10: einmalige Anfrage des Clients."
const ADSTRANS_CLIENT1REQ = UInt32(10)

# ---------------------------------------------------------------------------
# Kommando-Ids (AMS-Kopf, Feld `command`)
# ---------------------------------------------------------------------------

"Kommando 0: ungültig."
const CMD_INVALID = UInt16(0)
"Kommando 1: Geräteinformation lesen."
const CMD_READ_DEVICE_INFO = UInt16(1)
"Kommando 2: Lesen."
const CMD_READ = UInt16(2)
"Kommando 3: Schreiben."
const CMD_WRITE = UInt16(3)
"Kommando 4: ADS- und Gerätezustand lesen."
const CMD_READ_STATE = UInt16(4)
"Kommando 5: ADS- und Gerätezustand setzen."
const CMD_WRITE_CONTROL = UInt16(5)
"Kommando 6: Notification anlegen."
const CMD_ADD_NOTIFICATION = UInt16(6)
"Kommando 7: Notification löschen."
const CMD_DELETE_NOTIFICATION = UInt16(7)
"Kommando 8: Notification-Datenstrom (vom Gerät, unaufgefordert)."
const CMD_NOTIFICATION = UInt16(8)
"Kommando 9: Lesen und Schreiben in einem Aufruf."
const CMD_READ_WRITE = UInt16(9)

# ---------------------------------------------------------------------------
# Statusflags (AMS-Kopf, Feld `stateflags`)
# ---------------------------------------------------------------------------

"Statusflag für eine ADS-Anfrage (TCP)."
const AMS_REQUEST = UInt16(0x0004)
"Statusflag für eine ADS-Antwort (TCP)."
const AMS_RESPONSE = UInt16(0x0005)
"Zusatzbit für AMS über UDP."
const AMS_UDP = UInt16(0x0040)

# ---------------------------------------------------------------------------
# Netzwerkports
# ---------------------------------------------------------------------------

"TCP-Port für ADS (AMS/TCP), `ADS_TCP_SERVER_PORT` = 0xBF02."
const ADS_TCP_PORT = 48898
"UDP-Port für Gerätesuche und Routen-Anlage (laut Infosys, Firewall-Seite)."
const ADS_UDP_PORT = 48899
