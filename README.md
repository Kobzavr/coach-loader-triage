# Static Triage & C2 Takedown: "Coach" (`ResilientClient`) TLS Loader

> **TLP:CLEAR** · **Safety Notice:** This repository contains **only** static analysis documentation, defanged Indicators of Compromise (IoCs), and defensive detection rules. **No malware samples or live payloads are hosted here.**

## Executive Summary

During a routine audit of Windows startup persistence on a personal host in November 2026, an unauthorized executable (`Network.exe`) was discovered staged inside three randomly named directories under `%LOCALAPPDATA%` (`feuq`, `ukco`, `zea`).

Static binary triage (Detect It Easy, PE header inspection, PRNG verification, and string/artifact extraction) combined with VirusTotal behavioral cross-checking identified a two-stage delivery chain:

1. **Stage 1 — "SuperOptimizer v3.14" Decoy Dropper:** Generates 15 KB of deterministic decoy files (`config_0.dat`–`config_4.dat` via unseeded C `rand()`), stalls for ~15 seconds, writes a French-language decoy log (`optimization_log.txt`), drops the payload into `downloads\Network.exe`, and registers Windows startup persistence.
2. **Stage 2 — "Coach" (`ResilientClient`) C++ TLS Loader:** An unpacked 64-bit MSVC Windows GUI binary statically linked with **mbedTLS 3.6.5** that communicates with a hardcoded C2 IP (`31.77.168[.]10`) over TLS using a custom pipe/JSON tasking protocol supporting secondary payload download, execution, file deletion, and batch-script self-removal.

Developer OPSEC lapses left an unstripped PDB path (`C:\Users\danar\OneDrive\...\Sources\Add\coach\x64\Release\coach.pdb`) and MSVC C++ RTTI (`ResilientClient`) embedded in the binary. Following host eradication (clean OS reinstall), IP attribution traced the C2 server to `qwins[.]co`; a structured abuse report with verified IoCs resulted in **confirmed provider suspension of the C2 VPS within 20 hours**.

```mermaid
flowchart TD
    A["Stage-1 Dropper (SuperOptimizer v3.14)"] --> B["Decoy Staging (~15s): config_0..4.dat (unseeded rand) + optimization_log.txt"]
    B --> C["Persistence + Payload: %LOCALAPPDATA%/[rand]/downloads/Network.exe"]
    C --> D["Stage-2 Loader (x64 MSVC): ResilientClient + mbedTLS 3.6.5"]
    D <-->|"TLS C2 (31.77.168[.]10): AUTH, PING, JSON tasks"| E["C2 VPS (qwins[.]co) — SUSPENDED via Abuse Report"]
    D --> F["Capabilities: download_file, launch, delete, delete_me.bat self-removal"]
```

## Timeline & Incident Overview

| Timestamp | Event |
| :--- | :--- |
| `2026-08-12 13:08:16 UTC` | PE compile timestamp (`TimeDateStamp: 0x6A7C7040`) of `Network.exe` |
| `2026-08-22 14:55:40` | Stage-1 dropper execution #1 creates `%LOCALAPPDATA%\feuq\`, writes `config_0..4.dat` |
| `2026-08-22 14:55:54` | Drops `feuq\downloads\Network.exe`, logs persistence in `optimization_log.txt` (+16s) |
| `2026-08-22 15:01:03` | Dropper execution #2 repeats identical staging in `%LOCALAPPDATA%\ukco\` (+15s) |
| `2026-08-22 15:37:14` | Dropper execution #3 repeats identical staging in `%LOCALAPPDATA%\zea\` (+15s) |
| `2026-11-11` | Startup persistence identified → static triage & VirusTotal lookup → clean Windows reinstall → abuse report submitted to `qwins[.]co` → **C2 VPS confirmed blocked the same day (<20h)** |

## Stage 1: "SuperOptimizer v3.14" Staging & Decoy Artifacts

Across all three installations (`feuq`, `ukco`, `zea`), the Stage-1 dropper produced an identical directory layout:

```text
%LOCALAPPDATA%\<3–4 random lowercase chars>\
├── config_0.dat          (1,024 bytes)
├── config_1.dat          (2,048 bytes)
├── config_2.dat          (3,072 bytes)
├── config_3.dat          (4,096 bytes)
├── config_4.dat          (5,120 bytes)
├── optimization_log.txt  (~300 bytes)
└── downloads\
    └── Network.exe       (727,552 bytes, identical SHA-256 across all instances)
```

### 1. Decoy Padding Files (`config_0..4.dat`): Unseeded `rand()` Proof

At first glance, `config_0.dat` through `config_4.dat` look like encrypted binary configuration files. However, across three separate executions minutes apart, all five files have **bit-for-bit identical SHA-256 hashes**.

Calling Windows' standard C runtime (`msvcrt.dll`) `rand()` in a loop **without ever calling `srand()`** reproduces all five files (all **15,360 bytes**) and matches every on-disk SHA-256 hash exactly:

```python
import ctypes, hashlib

# Standard Windows C runtime; srand() is never called (default seed = 1)
crt = ctypes.CDLL("msvcrt")

for i in range(5):
    data = bytes(crt.rand() & 0xFF for _ in range((i + 1) * 1024))
    print(f"config_{i}.dat ({len(data):4d} B): {hashlib.sha256(data).hexdigest()}")
```

Output matches the recovered files on disk 5/5:

```text
config_0.dat (1024 B): 53cb2b7b5f1936be06c3359af17b5fb3f3c755985f85c21e8d737be35dd49994
config_1.dat (2048 B): 55a24c578f79196a3257e8e516582d47397ca0148399ba8168555f19ecd39b1f
config_2.dat (3072 B): 3b4b073aa5bb17e402f1cfc51c30362606a8d5d5b56bbc6a5077e3d08af7e172
config_3.dat (4096 B): af4645a49e804b13f8295b731b8ba953ba110712aeedc80f1a04da1061cefc6a
config_4.dat (5120 B): c2cdc0721f6b3a9a4696af35f13038e1affadc82cf08d9590b33ed76a0d81569
```

This proves conclusively that `config_0..4.dat` contain **no encrypted C2 configuration** — they are deterministic junk padding written during the dropper's ~15-second fake optimization / anti-emulation delay.

### 2. French-Language Decoy Log (`optimization_log.txt`)

Each staging directory contained a spoofed optimization summary explicitly documenting the dropper's own actions (local username redacted):

```text
=== SuperOptimizer v3.14 Log ===
Date: 1787403356
Fichiers temp créés: 25
Blocs mémoire: 21
Mémoire utilisée: 31 MB
Fichier EXE: C:\Users\<USER>\AppData\Local\feuq\downloads\Network.exe
EXE exécuté: Oui
EXE ajouté au démarrage: Oui
Optimisation terminée: Oui (probablement)
```

*(Note the tongue-in-cheek final line: `"Optimization complete: Yes (probably)"`, reinforcing that the wrapper is a fabricated decoy around the loader drop.)*

## Stage 2: Static Analysis of `Network.exe`

### PE Metadata

| Property | Value |
| :--- | :--- |
| **Filename** | `Network.exe` (masqueraded via *SuperOptimizer v3.14*) |
| **File Size** | `727,552` bytes (`710.50 KiB`) |
| **SHA-256** | `97e6203463756a2b3f0f456ab91bceaf63bca081ee6626c6b29f07f7cb37b6f0` ([VirusTotal](https://www.virustotal.com/gui/file/97e6203463756a2b3f0f456ab91bceaf63bca081ee6626c6b29f07f7cb37b6f0)) |
| **MD5** | `f154cb382d1256fe98404685f5633bf5` |
| **Format / Arch** | PE32+ (`0x020B`), AMD64 / 64-bit, 6 sections, unpacked |
| **Subsystem** | Windows GUI (`2` — executes silently without spawning a console) |
| **Base / Entry Point** | `0x140000000` / `0x14005b490` (`SizeOfImage: 0xba000`) |
| **Compile Timestamp** | `2026-08-12 13:08:16 UTC` (`0x6A7C7040`) |
| **Toolchain / Crypto** | Visual Studio 2022 (17.13), MSVC `19.43.34808` (`LTCG/C++`), Linker `14.43.34808`, statically linked **mbedTLS 3.6.5** |
| **Debug / UAC** | CodeView Debug Data (Absolute PDB path) · `requestedExecutionLevel="asInvoker"` |

![Detect It Easy PE64 Overview](screenshots/die_pe_overview.png)

### Developer OPSEC Leaks (PDB & C++ RTTI)

Static inspection via Detect It Easy exposed unstripped debug and compiler metadata in `.rdata` and `.data`:

| Section / File Offset | Extracted Artifact | Forensic Significance |
| :--- | :--- | :--- |
| `.rdata` (`0x000a17a4`) | `C:\Users\danar\OneDrive\<non-ASCII>\Sources\Add\coach\x64\Release\coach.pdb` | Reveals developer Windows username (`danar`), internal project name (`coach`), and OneDrive-synced build path. |
| `.rdata` (`0x00077ec0`) | `C:\Users\danar\OneDrive\<non-ASCII>\mbedtls-3.6.5\library\ssl_tls.c` | Confirms local static compilation of **mbedTLS 3.6.5** on the same workstation. |
| `.data` (`0x000aa840`) | `.?AV<lambda_1>@?1???0ResilientClient@@QEAA@AEBV?$basic_string@...@@H0@Z@` | Unstripped MSVC RTTI exposes internal C++ class **`ResilientClient`** with constructor signature `(const std::string&, int, const std::string&)`. |

![Detect It Easy Strings — Auth Protocol and PDB Path](screenshots/die_strings_pdb_auth.png)

### C2 Protocol & Supported Capabilities

Strings clustered in `.rdata` (`0x000a0120`–`0x000a0520`) reveal the full network protocol and command dispatch logic:

- **Hardcoded C2 Endpoint:** `31.77.168[.]10` (`0x000a0120`), communicating over encrypted TLS via `mbedTLS 3.6.5` (`mbedtls_ssl_handshake`, `WS2_32.dll`).
- **Session Handshake & Keep-Alive:**
  - `AUTH|` → expects `AUTH_SUCCESS`
  - `PING|` / `active` / `ping_client_https`
- **JSON Command & Response Schema:**
  - Incoming keys: `"command"`, `"file_url"`, `"log_id"`
  - Outgoing telemetry: `{"response":"...","command":"...","log_id":...,"error":"..."}`
- **Command Handlers:**
  - `download_file` → downloads remote secondary payload over HTTP/HTTPS (`User-Agent: Mozilla/5.0`), reports `download_ok` / `download_failed`.
  - Execution → launches downloaded payload (`CreateProcessA` / `ShellExecuteExA`), reports `launch_ok` / `launch_failed`.
  - `delete` → deletes target artifacts (`DeleteFileA`), reports `delete_ok`.

![Detect It Easy Strings — Hardcoded C2 IP and JSON Commands](screenshots/die_strings_c2_commands.png)

### Self-Deletion Routine (`\delete_me.bat`)

Adjacent strings at `0x000a0320`–`0x000a03a0` reconstruct a classic delayed self-deletion batch script generated on uninstall/cleanup:

```bat
@echo off
:loop
timeout /t 2 /nobreak >nul
del "<payload_path>" 2>nul
if exist "<payload_path>" goto loop
del "<script_path>" 2>nul
```

### Notable Win32 API Imports

| DLL | Imported APIs | Behavioral Context |
| :--- | :--- | :--- |
| `WS2_32.dll` | `getaddrinfo`, `freeaddrinfo`, `inet_pton` | Raw socket setup for mbedTLS C2 transport |
| `KERNEL32.dll` | `CreateProcessA`, `DeleteFileA`, `CreateFileA/W`, `FindFirstFileW/NextFileW`, `GetModuleFileNameA/W`, `IsDebuggerPresent` | Payload execution, file enumeration/I/O, self-path resolution, basic anti-debug check |
| `SHELL32.dll` | `ShellExecuteExA`, `SHGetFolderPathA` | Secondary payload execution & user directory resolution |
| `USER32.dll` | `GetLastInputInfo` | User idle-time / activity detection (evasion or idle-triggered execution) |
| `ADVAPI32.dll` | `GetUserNameA` | Local username profiling |
| `bcrypt.dll` | `BCryptGenRandom` | Cryptographic RNG for mbedTLS session entropy |

## MITRE ATT&CK Mapping (Static + VirusTotal Cross-Check)

Techniques below distinguish between directly verified static artifacts and dynamic telemetry observed in VirusTotal sandboxes. Generic/noisy automated sandbox tags (e.g., `T1129 Shared Modules`, `T1027 Obfuscated Files`) were intentionally excluded where static inspection confirmed an unpacked MSVC C++ binary with standard CRT/mbedTLS linkage.

| Tactic | Technique ID | Technique Name | Source | Observed Evidence |
| :--- | :--- | :--- | :--- | :--- |
| **Persistence** | `T1547.001` | Boot or Logon Autostart Execution | Static | `Network.exe` registered for Windows startup (`optimization_log.txt`) |
| **Execution** | `T1059.003` | Windows Command Shell | Static | Drops and executes `\delete_me.bat` deletion loop |
| **Defense Evasion** | `T1036.005` | Masquerading: Match Legitimate Name | Static + VT | Disguised as `SuperOptimizer v3.14` / `Network.exe` |
| **Defense Evasion** | `T1070.004` | Indicator Removal: File Deletion | Static | `delete` command + self-deleting `\delete_me.bat` |
| **Defense Evasion** | `T1497.001` | Virtualization/Sandbox Evasion | Static | ~15s decoy loop, unseeded padding files, `GetLastInputInfo`, `IsDebuggerPresent` |
| **Discovery** | `T1033` | System Owner/User Discovery | Static + VT | `ADVAPI32.dll!GetUserNameA` |
| **Discovery** | `T1083` | File and Directory Discovery | Static + VT | `FindFirstFileW/NextFileW`, `std::filesystem::directory_iterator` |
| **Discovery** | `T1082` / `T1016` / `T1063` | System, Network & Security Software Discovery | VT Sandbox | Dynamic host/environment enumeration logged in VT sandbox runs |
| **Command & Control** | `T1573.002` | Encrypted Channel: Asymmetric Cryptography | Static | Custom pipe/JSON C2 protocol over statically linked `mbedTLS 3.6.5` |
| **Command & Control** | `T1071.001` / `T1571` | Web Protocols / Non-Standard Port | Static + VT | HTTP/HTTPS payload fetch (`Mozilla/5.0`); non-standard C2 port flagged by VT |
| **Command & Control** | `T1105` | Ingress Tool Transfer | Static + VT | `download_file` command with `"file_url"` |

## Detection Engineering (YARA)

A standalone YARA rule is provided in [`rules/coach_loader.yar`](rules/coach_loader.yar). It detects both the analyzed sample and stripped future variants via unique protocol and RTTI markers:

```yara
rule Win64_Loader_Coach_ResilientClient
{
    meta:
        description = "Detects 'coach' / ResilientClient x64 C++ TLS C2 loader"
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
```

## Remediation & C2 Takedown

1. **Host Eradication:** Because the loader supports arbitrary secondary payload execution (`download_file` + `launch`), partial file cleanup could not guarantee host integrity. The affected Windows installation was wiped and cleanly reinstalled, and local credentials/sessions were rotated.
2. **Infrastructure Attribution:** Reverse DNS and IP intelligence lookup (`2ip.io`) resolved `31.77.168[.]10` to `vm220936.hosted-by.qwins[.]co`, operated by VPS provider `qwins[.]co`.
3. **Abuse Reporting & Takedown:** On `2026-11-11`, submitted a structured abuse report to `qwins[.]co` support detailing the C2 IP, hostname, sample SHA-256, observed mbedTLS/JSON bot-loader protocol (`AUTH|`, `PING|`, `download_file`, `launch`), and unauthorized Windows persistence context. **Provider support confirmed the C2 VPS was blocked the same day (<20h turnaround).**

## Indicators of Compromise (Defanged)

Full machine-readable list available in [`iocs.txt`](iocs.txt).

| Type | Indicator | Notes |
| :--- | :--- | :--- |
| **SHA-256** | `97e6203463756a2b3f0f456ab91bceaf63bca081ee6626c6b29f07f7cb37b6f0` | `Network.exe` Stage-2 TLS loader |
| **MD5** | `f154cb382d1256fe98404685f5633bf5` | `Network.exe` Stage-2 TLS loader |
| **IPv4 (C2)** | `31.77.168[.]10` | Hardcoded C2 server (suspended by host) |
| **Hostname (C2)** | `vm220936.hosted-by.qwins[.]co` | Reverse DNS of C2 VPS |
| **PDB Path** | `C:\Users\danar\OneDrive\<...>\Sources\Add\coach\x64\Release\coach.pdb` | Build artifact |
| **SHA-256 (Decoy)** | `53cb2b7b5f1936be06c3359af17b5fb3f3c755985f85c21e8d737be35dd49994` | `config_0.dat` (1,024 B, unseeded MSVC `rand()`) |
| **SHA-256 (Decoy)** | `55a24c578f79196a3257e8e516582d47397ca0148399ba8168555f19ecd39b1f` | `config_1.dat` (2,048 B, unseeded MSVC `rand()`) |
| **SHA-256 (Decoy)** | `3b4b073aa5bb17e402f1cfc51c30362606a8d5d5b56bbc6a5077e3d08af7e172` | `config_2.dat` (3,072 B, unseeded MSVC `rand()`) |
| **SHA-256 (Decoy)** | `af4645a49e804b13f8295b731b8ba953ba110712aeedc80f1a04da1061cefc6a` | `config_3.dat` (4,096 B, unseeded MSVC `rand()`) |
| **SHA-256 (Decoy)** | `c2cdc0721f6b3a9a4696af35f13038e1affadc82cf08d9590b33ed76a0d81569` | `config_4.dat` (5,120 B, unseeded MSVC `rand()`) |
| **File Pattern** | `%LOCALAPPDATA%\<3-4 random chars>\downloads\Network.exe` | Staging path (`feuq`, `ukco`, `zea`) |
| **File Artifact** | `optimization_log.txt` / `\delete_me.bat` | Dropper decoy log / self-delete script |
