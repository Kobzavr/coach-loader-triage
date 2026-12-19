rule Win64_Loader_Coach_ResilientClient
{
    meta:
        description = "Detects 'coach' / ResilientClient x64 C++ TLS C2 loader masquerading via SuperOptimizer dropper"
        author      = "Andrei Kazantsev (@Kobzavr)"
        date        = "2026-12-19"
        sha256      = "97e6203463756a2b3f0f456ab91bceaf63bca081ee6626c6b29f07f7cb37b6f0"
        tlp         = "CLEAR"

    strings:
        $rtti_class  = "ResilientClient" ascii
        $pdb_path    = "\\Sources\\Add\\coach\\x64\\Release\\coach.pdb" ascii
        $cmd_auth    = "AUTH_SUCCESS" ascii
        $cmd_ping    = "ping_client_https" ascii
        $cmd_dl      = "download_file" ascii
        $cmd_launch  = "launch_ok" ascii
        $cmd_del     = "\\delete_me.bat" ascii
        $json_log_id = "\",\"log_id\":" ascii
        $mbedtls     = "mbedtls_ssl_handshake" ascii

    condition:
        uint16(0) == 0x5A4D and
        filesize < 3MB and
        (
            ($pdb_path) or
            ($rtti_class and 3 of ($cmd_*)) or
            ($mbedtls and $json_log_id and 4 of ($cmd_*))
        )
}
