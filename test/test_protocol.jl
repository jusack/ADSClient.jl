# The byte sequences in these tests are derived by hand from the layout
# (little-endian, AMS/TCP header 6 bytes, AMS header 32 bytes), not produced by the encoder.

@testitem "Frame: fixed byte sequence" tags = [:unit] begin
    using BeckhoffADS: encode_frame, decode_frame, decode_tcp_header, decode_ams_header,
                       decode_ams_packet, encode_ams_header, AmsHeader, AMS_HEADER_SIZE,
                       AMS_TCP_HEADER_SIZE, CMD_READ, AMS_REQUEST

    # Read request from 10.0.0.5.1.1:32905 to 192.168.0.2.1.1:851, invoke id 0x01020304,
    # group 0xF005, offset 0x12345678, length 4.
    frame = hex2bytes(
        "0000" * "2c000000" *                       # AMS/TCP: reserved, length 44
        "c0a800020101" * "5303" *                   # target NetId, port 851
        "0a0000050101" * "8980" *                   # source NetId, port 0x8089
        "0200" * "0400" *                           # command 2, flags 0x0004
        "0c000000" * "00000000" * "04030201" *      # length 12, error 0, invoke id
        "05f00000" * "78563412" * "04000000")       # group, offset, length
    target = AmsAddr("192.168.0.2.1.1", 851)
    source = AmsAddr("10.0.0.5.1.1", 0x8089)
    payload = hex2bytes("05f00000" * "78563412" * "04000000")

    @test AMS_TCP_HEADER_SIZE == 6
    @test AMS_HEADER_SIZE == 32
    @test encode_frame(target, source, CMD_READ, AMS_REQUEST, 0x01020304, payload) == frame

    @test decode_tcp_header(frame) === UInt32(44)
    h, p = decode_frame(frame)
    @test h == AmsHeader(target, source, 0x0002, 0x0004, 12, 0, 0x01020304)
    @test p == payload
    @test p isa Vector{UInt8}

    h2 = decode_ams_header(frame[7:end])
    @test h2 == h
    @test decode_ams_packet(frame[7:end]) == (h, payload)
    @test encode_ams_header(h) == frame[7:38]
    # Header only, without length check:
    @test decode_ams_header(frame[7:38]; check_length = false) == h

    # Form with AmsHeader: the length is taken from the payload, h.length is ignored.
    hx = AmsHeader(target, source, 0x0002, 0x0004, 999, 0, 0x01020304)
    @test encode_frame(hx, payload) == frame

    # Response with an error code in the AMS header.
    resp = encode_frame(source, target, CMD_READ, 0x0005, 7, UInt8[]; errorcode = 0x745)
    @test resp == hex2bytes("0000" * "20000000" * "0a0000050101" * "8980" *
                            "c0a800020101" * "5303" * "0200" * "0500" *
                            "00000000" * "45070000" * "07000000")
    hr, pr = decode_frame(resp)
    @test hr.errorcode == 0x745
    @test hr.stateflags == 0x0005
    @test isempty(pr)
end

@testitem "Frame: negative tests" tags = [:unit] begin
    using BeckhoffADS: decode_tcp_header, decode_ams_header, decode_frame, ProtocolError,
                       MAX_FRAME_SIZE, encode_frame

    @test MAX_FRAME_SIZE == 16 * 1024 * 1024
    @test_throws ProtocolError decode_tcp_header(UInt8[])
    @test_throws ProtocolError decode_tcp_header(hex2bytes("0000"))
    @test_throws ProtocolError decode_tcp_header(hex2bytes("00002c0000"))       # 5 bytes
    @test_throws ProtocolError decode_tcp_header(hex2bytes("01002c000000"))     # reserved ≠ 0
    @test_throws ProtocolError decode_tcp_header(hex2bytes("00102c000000"))     # reserved ≠ 0
    @test_throws ProtocolError decode_tcp_header(hex2bytes("0000ffffffff"))     # huge
    @test_throws ProtocolError decode_tcp_header(hex2bytes("000001000001"))     # 16 MiB + 1
    @test decode_tcp_header(hex2bytes("000000000001")) == MAX_FRAME_SIZE        # exactly 16 MiB
    @test_throws ProtocolError decode_tcp_header(hex2bytes("00001f000000"))     # < 32
    @test_throws ProtocolError decode_tcp_header(hex2bytes("00002c000000"); max_frame_size = 40)

    good = hex2bytes("0000" * "2c000000" * "c0a800020101" * "5303" * "0a0000050101" *
                     "8980" * "0200" * "0400" * "0c000000" * "00000000" * "04030201" *
                     "05f00000" * "78563412" * "04000000")
    @test_throws ProtocolError decode_ams_header(good[7:37])            # 31 bytes
    @test_throws ProtocolError decode_ams_header(good[7:end-1])         # payload too short
    @test_throws ProtocolError decode_ams_header(vcat(good[7:end], 0x00))  # too long
    @test_throws ProtocolError decode_frame(good[1:end-1])              # TCP length does not match
    @test_throws ProtocolError decode_frame(vcat(good, 0x00))

    # AMS length contradicts the TCP length (AMS says 13, 12 are present).
    bad = copy(good)
    bad[6+21] = 0x0d
    @test_throws ProtocolError decode_frame(bad)
    # Huge AMS length.
    bad2 = copy(good)
    bad2[6+21:6+24] .= 0xff
    @test_throws ProtocolError decode_frame(bad2)

    a = AmsAddr("1.2.3.4.1.1", 851)
    @test_throws ArgumentError encode_frame(a, a, 70000, 4, 1, UInt8[])
    @test_throws ArgumentError encode_frame(a, a, 2, 4, -1, UInt8[])
end

@testitem "ReadDeviceInfo" tags = [:unit] begin
    using BeckhoffADS: encode_read_device_info_request, decode_read_device_info_request,
                       encode_read_device_info_response, decode_read_device_info_response,
                       DeviceInfo, ProtocolError

    @test encode_read_device_info_request() == UInt8[]
    @test decode_read_device_info_request(UInt8[]) === nothing
    @test_throws ProtocolError decode_read_device_info_request(UInt8[0x00])

    # Result 0, version 3.1, build 4024 (0x0FB8), name "Plc30 App".
    bytes = hex2bytes("00000000" * "03" * "01" * "b80f" *
                      "506c63333020417070" * "00000000000000")
    @test length(bytes) == 24
    info = DeviceInfo("Plc30 App", v"3.1.4024")
    @test encode_read_device_info_response(0, info) == bytes
    @test decode_read_device_info_response(bytes) == (0x00000000, info)

    # Name with the full 16 characters and no null byte.
    full = DeviceInfo("ABCDEFGHIJKLMNOP", v"1.2.3")
    enc = encode_read_device_info_response(0, full)
    @test enc[9:24] == codeunits("ABCDEFGHIJKLMNOP")
    @test decode_read_device_info_response(enc) == (0x00000000, full)
    # Latin-1 name with a non-ASCII character.
    lat = DeviceInfo("Café", v"1.0.0")
    @test decode_read_device_info_response(encode_read_device_info_response(0, lat))[2] == lat

    @test_throws ArgumentError encode_read_device_info_response(0, DeviceInfo("A"^17, v"1.0.0"))
    @test_throws ArgumentError encode_read_device_info_response(0, DeviceInfo("€", v"1.0.0"))
    @test_throws ArgumentError encode_read_device_info_response(0, DeviceInfo("x", v"256.0.0"))
    @test_throws ArgumentError encode_read_device_info_response(0, DeviceInfo("x", v"1.0.65536"))

    # Short error response, responses that are too short.
    @test decode_read_device_info_response(hex2bytes("01070000")) == (0x00000701, nothing)
    @test_throws ProtocolError decode_read_device_info_response(hex2bytes("00000000"))
    @test_throws ProtocolError decode_read_device_info_response(bytes[1:23])
    @test_throws ProtocolError decode_read_device_info_response(UInt8[0x00, 0x00])
end

@testitem "Read" tags = [:unit] begin
    using BeckhoffADS: encode_read_request, decode_read_request, encode_read_response,
                       decode_read_response, ProtocolError

    req = hex2bytes("05f00000" * "78563412" * "04000000")
    @test encode_read_request(0xF005, 0x12345678, 4) == req
    @test decode_read_request(req) === (0x0000f005, 0x12345678, 0x00000004)
    @test_throws ProtocolError decode_read_request(req[1:11])
    @test_throws ProtocolError decode_read_request(vcat(req, 0x00))
    @test_throws ArgumentError encode_read_request(-1, 0, 4)
    @test_throws ArgumentError encode_read_request(0, 0, 2^32)

    resp = hex2bytes("00000000" * "04000000" * "01020304")
    @test encode_read_response(0, UInt8[1, 2, 3, 4]) == resp
    @test decode_read_response(resp) == (0x00000000, UInt8[1, 2, 3, 4])
    @test decode_read_response(hex2bytes("00000000" * "00000000")) == (0x00000000, UInt8[])
    # Error with the full layout
    @test decode_read_response(hex2bytes("05070000" * "00000000")) == (0x00000705, UInt8[])
    # Short error response: result only.
    @test decode_read_response(hex2bytes("10070000")) == (0x00000710, UInt8[])
    # Result 0 without a length is invalid.
    @test_throws ProtocolError decode_read_response(hex2bytes("00000000"))
    @test_throws ProtocolError decode_read_response(UInt8[])
    @test_throws ProtocolError decode_read_response(hex2bytes("000000"))
    # Length field larger than the data / huge.
    @test_throws ProtocolError decode_read_response(hex2bytes("00000000" * "05000000" * "01020304"))
    @test_throws ProtocolError decode_read_response(hex2bytes("00000000" * "ffffffff" * "01"))
    # Surplus bytes at the end of a response are ignored.
    @test decode_read_response(vcat(resp, 0xee)) == (0x00000000, UInt8[1, 2, 3, 4])
    # Views work.
    @test decode_read_response(view(vcat(0xaa, resp), 2:13)) == (0x00000000, UInt8[1, 2, 3, 4])
end

@testitem "Write" tags = [:unit] begin
    using BeckhoffADS: encode_write_request, decode_write_request, encode_write_response,
                       decode_write_response, ProtocolError

    req = hex2bytes("20400000" * "0a000000" * "02000000" * "aabb")
    @test encode_write_request(0x4020, 10, UInt8[0xaa, 0xbb]) == req
    @test decode_write_request(req) == (0x00004020, 0x0000000a, UInt8[0xaa, 0xbb])
    @test decode_write_request(hex2bytes("20400000" * "0a000000" * "00000000")) ==
          (0x00004020, 0x0000000a, UInt8[])
    @test_throws ProtocolError decode_write_request(req[1:end-1])        # data too short
    @test_throws ProtocolError decode_write_request(vcat(req, 0x00))     # data too long
    @test_throws ProtocolError decode_write_request(req[1:11])
    @test_throws ProtocolError decode_write_request(hex2bytes("20400000" * "0a000000" * "ffffffff"))

    @test encode_write_response(0) == hex2bytes("00000000")
    @test encode_write_response(0x704) == hex2bytes("04070000")
    @test decode_write_response(hex2bytes("04070000")) === UInt32(0x704)
    @test_throws ProtocolError decode_write_response(hex2bytes("000000"))
end

@testitem "ReadState" tags = [:unit] begin
    using BeckhoffADS: encode_read_state_request, decode_read_state_request,
                       encode_read_state_response, decode_read_state_response, ProtocolError

    @test encode_read_state_request() == UInt8[]
    @test decode_read_state_request(UInt8[]) === nothing
    @test_throws ProtocolError decode_read_state_request(UInt8[0x01])

    resp = hex2bytes("00000000" * "0500" * "0000")
    @test encode_read_state_response(0, ADSSTATE_RUN, 0) == resp
    @test encode_read_state_response(0, 5, 0) == resp
    @test decode_read_state_response(resp) == (0x00000000, ADSSTATE_RUN, 0x0000)
    @test decode_read_state_response(hex2bytes("00000000" * "3412" * "0100")) ==
          (0x00000000, AdsState(0x1234), 0x0001)
    @test decode_read_state_response(hex2bytes("07000000")) == (0x00000007, ADSSTATE_INVALID, 0x0000)
    @test_throws ProtocolError decode_read_state_response(hex2bytes("00000000" * "0500"))
    @test_throws ProtocolError decode_read_state_response(hex2bytes("00000000"))
end

@testitem "WriteControl" tags = [:unit] begin
    using BeckhoffADS: encode_write_control_request, decode_write_control_request,
                       encode_write_control_response, decode_write_control_response,
                       ProtocolError

    req = hex2bytes("0600" * "0000" * "00000000")
    @test encode_write_control_request(ADSSTATE_STOP, 0) == req
    @test decode_write_control_request(req) == (ADSSTATE_STOP, 0x0000, UInt8[])
    req2 = hex2bytes("0500" * "0100" * "03000000" * "616263")
    @test encode_write_control_request(5, 1, codeunits("abc")) == req2
    @test decode_write_control_request(req2) == (ADSSTATE_RUN, 0x0001, UInt8[0x61, 0x62, 0x63])
    @test_throws ProtocolError decode_write_control_request(req2[1:end-1])
    @test_throws ProtocolError decode_write_control_request(vcat(req2, 0x00))
    @test_throws ProtocolError decode_write_control_request(req[1:7])
    @test_throws ArgumentError encode_write_control_request(70000, 0)

    @test encode_write_control_response(0) == hex2bytes("00000000")
    @test decode_write_control_response(hex2bytes("12070000")) == 0x712
end

@testitem "AddDeviceNotification" tags = [:unit] begin
    using BeckhoffADS: encode_add_notification_request, decode_add_notification_request,
                       encode_add_notification_response, decode_add_notification_response,
                       ProtocolError, ADSTRANS_SERVERONCHA, ADSTRANS_SERVERCYCLE

    @test ADSTRANS_SERVERCYCLE == 3
    @test ADSTRANS_SERVERONCHA == 4
    # Group 0xF005, offset 0x1234, length 2, mode 4, MaxDelay 0, CycleTime 1 000 000.
    req = hex2bytes("05f00000" * "34120000" * "02000000" * "04000000" * "00000000" *
                    "40420f00" * "00"^16)
    @test length(req) == 40
    @test encode_add_notification_request(0xF005, 0x1234, 2, ADSTRANS_SERVERONCHA, 0, 1_000_000) == req
    d = decode_add_notification_request(req)
    @test d == (group = 0x0000f005, offset = 0x00001234, len = 0x00000002,
                mode = 0x00000004, maxdelay = 0x00000000, cycletime = 0x000f4240)
    @test_throws ProtocolError decode_add_notification_request(req[1:39])
    @test_throws ProtocolError decode_add_notification_request(req[1:24])
    @test_throws ProtocolError decode_add_notification_request(vcat(req, 0x00))

    resp = hex2bytes("00000000" * "07000000")
    @test encode_add_notification_response(0, 7) == resp
    @test decode_add_notification_response(resp) == (0x00000000, 0x00000007)
    @test decode_add_notification_response(hex2bytes("16070000")) == (0x00000716, 0x00000000)
    @test_throws ProtocolError decode_add_notification_response(hex2bytes("00000000"))
    @test_throws ProtocolError decode_add_notification_response(hex2bytes("00000000" * "0700"))
end

@testitem "DeleteDeviceNotification" tags = [:unit] begin
    using BeckhoffADS: encode_delete_notification_request, decode_delete_notification_request,
                       encode_delete_notification_response, decode_delete_notification_response,
                       ProtocolError

    @test encode_delete_notification_request(7) == hex2bytes("07000000")
    @test decode_delete_notification_request(hex2bytes("07000000")) === UInt32(7)
    @test decode_delete_notification_request(hex2bytes("78563412")) === 0x12345678
    @test_throws ProtocolError decode_delete_notification_request(hex2bytes("070000"))
    @test_throws ProtocolError decode_delete_notification_request(hex2bytes("0700000000"))
    @test encode_delete_notification_response(0x714) == hex2bytes("14070000")
    @test decode_delete_notification_response(hex2bytes("00000000")) == 0
    @test_throws ProtocolError decode_delete_notification_response(UInt8[])
end

@testitem "ReadWrite" tags = [:unit] begin
    using BeckhoffADS: encode_readwrite_request, decode_readwrite_request,
                       encode_readwrite_response, decode_readwrite_response, ProtocolError,
                       ADSIGRP_SYM_HNDBYNAME

    # Get a handle for "MAIN.x": group 0xF003, offset 0, read length 4, name with null byte.
    name = UInt8[codeunits("MAIN.x")..., 0x00]
    req = hex2bytes("03f00000" * "00000000" * "04000000" * "07000000" * "4d41494e2e7800")
    @test encode_readwrite_request(ADSIGRP_SYM_HNDBYNAME, 0, 4, name) == req
    @test decode_readwrite_request(req) == (0x0000f003, 0x00000000, 0x00000004, name)
    @test_throws ProtocolError decode_readwrite_request(req[1:end-1])
    @test_throws ProtocolError decode_readwrite_request(vcat(req, 0x00))
    @test_throws ProtocolError decode_readwrite_request(req[1:15])
    @test_throws ProtocolError decode_readwrite_request(
        hex2bytes("03f00000" * "00000000" * "04000000" * "ffffffff" * "00"))

    resp = hex2bytes("00000000" * "04000000" * "78563412")
    @test encode_readwrite_response(0, hex2bytes("78563412")) == resp
    @test decode_readwrite_response(resp) == (0x00000000, hex2bytes("78563412"))
    @test decode_readwrite_response(hex2bytes("10070000")) == (0x00000710, UInt8[])
    @test_throws ProtocolError decode_readwrite_response(hex2bytes("00000000" * "08000000" * "78563412"))
    @test_throws ProtocolError decode_readwrite_response(hex2bytes("00000000"))
end

@testitem "Notification data stream" tags = [:unit] begin
    using BeckhoffADS: encode_notification_stream, decode_notification_stream, ProtocolError,
                       filetime_to_datetime
    using Dates

    # One timestamp (1970-01-01 = 0x019DB1DED53E8000), two samples:
    # handle 1 with 0x01 0x02, handle 2 with 0xFF. Length of the rest: 35 = 0x23.
    bytes = hex2bytes("23000000" * "01000000" *
                      "00803ed5deb19d01" * "02000000" *
                      "01000000" * "02000000" * "0102" *
                      "02000000" * "01000000" * "ff")
    stamps = [(0x019DB1DED53E8000, [(0x00000001, UInt8[1, 2]), (0x00000002, UInt8[0xff])])]
    @test encode_notification_stream(stamps) == bytes

    dec = decode_notification_stream(bytes)
    @test length(dec) == 1
    @test dec[1].timestamp === 0x019DB1DED53E8000
    @test filetime_to_datetime(dec[1].timestamp) == DateTime(1970, 1, 1)
    @test dec[1].samples == [(handle = 0x00000001, data = UInt8[1, 2]),
                             (handle = 0x00000002, data = UInt8[0xff])]
    ts, samples = dec[1]          # destructures like a tuple
    @test ts == 0x019DB1DED53E8000
    @test samples[2].data == UInt8[0xff]

    # Empty stream
    empty = hex2bytes("04000000" * "00000000")
    @test encode_notification_stream([]) == empty
    @test decode_notification_stream(empty) == []

    # Round trip with several timestamps and empty data
    many = [(UInt64(i), [(UInt32(j), rand(UInt8, j)) for j in 0:i]) for i in 0:5]
    back = decode_notification_stream(encode_notification_stream(many))
    @test [(s.timestamp, [(x.handle, x.data) for x in s.samples]) for s in back] == many

    # Negative tests
    @test_throws ProtocolError decode_notification_stream(UInt8[])
    @test_throws ProtocolError decode_notification_stream(hex2bytes("040000"))
    @test_throws ProtocolError decode_notification_stream(bytes[1:end-1])          # length does not match
    @test_throws ProtocolError decode_notification_stream(vcat(bytes, 0x00))      # length does not match
    let b = copy(bytes); b[1] = 0xff; @test_throws ProtocolError decode_notification_stream(b); end
    # Huge number of timestamps
    @test_throws ProtocolError decode_notification_stream(hex2bytes("04000000" * "ffffffff"))
    # Huge number of samples
    @test_throws ProtocolError decode_notification_stream(
        hex2bytes("10000000" * "01000000" * "0000000000000000" * "ffffffff"))
    # Sample size larger than the rest
    @test_throws ProtocolError decode_notification_stream(
        hex2bytes("19000000" * "01000000" * "0000000000000000" * "01000000" *
                  "01000000" * "ffffffff" * "00"))
    # Too few timestamps delivered (count 2, only one present, length matches)
    @test_throws ProtocolError decode_notification_stream(
        hex2bytes("18000000" * "02000000" * "0000000000000000" * "00000000" *
                  "0000000000000000" ))
    # Surplus bytes after the last timestamp (length matches)
    @test_throws ProtocolError decode_notification_stream(
        hex2bytes("11000000" * "01000000" * "0000000000000000" * "00000000" * "ee"))
end

@testitem "FILETIME" tags = [:unit] begin
    using BeckhoffADS: filetime_to_datetime, datetime_to_filetime
    using Dates

    @test filetime_to_datetime(0) == DateTime(1601, 1, 1)
    @test filetime_to_datetime(0x019DB1DED53E8000) == DateTime(1970, 1, 1)
    @test datetime_to_filetime(DateTime(1970, 1, 1)) === 0x019DB1DED53E8000
    @test datetime_to_filetime(DateTime(1601, 1, 1)) === UInt64(0)
    # 100 ns fractions below 1 ms are truncated.
    @test filetime_to_datetime(0x019DB1DED53E8000 + 9_999) == DateTime(1970, 1, 1)
    @test filetime_to_datetime(0x019DB1DED53E8000 + 10_000) == DateTime(1970, 1, 1, 0, 0, 0, 1)
    dt = DateTime(2026, 11, 13, 12, 34, 56, 789)
    @test filetime_to_datetime(datetime_to_filetime(dt)) == dt
    @test_throws ArgumentError datetime_to_filetime(DateTime(1600, 12, 31))
    @test_throws ArgumentError filetime_to_datetime(-1)
end

@testitem "Constants" tags = [:unit] begin
    using BeckhoffADS: ADSIGRP_SYM_HNDBYNAME, ADSIGRP_SYM_VALBYHND, ADSIGRP_SYM_RELEASEHND,
                       ADSIGRP_SYM_VERSION, ADSIGRP_SYM_INFOBYNAMEEX, ADSIGRP_SYM_UPLOAD,
                       ADSIGRP_SYM_UPLOADINFO2, ADSIGRP_SUMUP_READ, ADSIGRP_SUMUP_WRITE,
                       ADSIGRP_SUMUP_READWRITE, ADSIGRP_SUMUP_ADDDEVNOTE,
                       ADSIGRP_SUMUP_DELDEVNOTE, ADSIGRP_M_RW, ADSIGRP_MX_RW, ADSIGRP_M_SIZE,
                       CMD_READ_DEVICE_INFO, CMD_READ_WRITE, CMD_NOTIFICATION, AMS_REQUEST,
                       AMS_RESPONSE, ADS_TCP_PORT, ADS_UDP_PORT
    @test ADSIGRP_SYM_HNDBYNAME === UInt32(0xF003)
    @test ADSIGRP_SYM_VALBYHND === UInt32(0xF005)
    @test ADSIGRP_SYM_RELEASEHND === UInt32(0xF006)
    @test ADSIGRP_SYM_VERSION === UInt32(0xF008)
    @test ADSIGRP_SYM_INFOBYNAMEEX === UInt32(0xF009)
    @test ADSIGRP_SYM_UPLOAD === UInt32(0xF00B)
    @test ADSIGRP_SYM_UPLOADINFO2 === UInt32(0xF00F)
    @test (ADSIGRP_SUMUP_READ, ADSIGRP_SUMUP_WRITE, ADSIGRP_SUMUP_READWRITE) ==
          (0xF080, 0xF081, 0xF082)
    @test (ADSIGRP_SUMUP_ADDDEVNOTE, ADSIGRP_SUMUP_DELDEVNOTE) == (0xF085, 0xF086)
    @test (ADSIGRP_M_RW, ADSIGRP_MX_RW, ADSIGRP_M_SIZE) == (0x4020, 0x4021, 0x4025)
    @test CMD_READ_DEVICE_INFO === UInt16(1)
    @test CMD_NOTIFICATION === UInt16(8)
    @test CMD_READ_WRITE === UInt16(9)
    @test AMS_REQUEST === UInt16(4)
    @test AMS_RESPONSE === UInt16(5)
    @test ADS_TCP_PORT == 48898
    @test ADS_UDP_PORT == 48899
end
