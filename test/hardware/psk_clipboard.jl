# Copy the Secure ADS PSK as hex to the clipboard, for pasting into Wireshark's TLS
# "Pre-Shared Key" preference. The key is not printed.
#
#   julia +lts --project=test/hardware test/hardware/psk_clipboard.jl           # copy
#   julia +lts --project=test/hardware test/hardware/psk_clipboard.jl --clear   # empty clipboard
#
# Reads BECKHOFF_ADS_PSK_IDENTITY and BECKHOFF_ADS_PSK_PASSWORD (or BECKHOFF_ADS_PSK_HEX)
# like the other scripts of the kit.

include(joinpath(@__DIR__, "common.jl"))
using InteractiveUtils: clipboard

function main(args)
    if args == ["--clear"]
        clipboard("")
        println("Clipboard cleared.")
        return
    end
    isempty(args) || fail("unknown arguments: $(join(args, " "))")
    _, key = psk_from_env()
    clipboard(bytes2hex(key))
    println("PSK copied to the clipboard as 64 hex characters (not shown).")
    println("Paste it into Wireshark, then run this script with --clear.")
    return
end

if abspath(PROGRAM_FILE) == @__FILE__
    run_main(() -> main(ARGS))
end
