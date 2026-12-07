# KRYPT

[![CI](https://github.com/hdhw/krypt-tool/actions/workflows/ci.yml/badge.svg)](https://github.com/hdhw/krypt-tool/actions/workflows/ci.yml)

**Windows Kernel Driver Command-Line Toolkit**

KRYPT inspects Windows kernel driver files (`.sys`) from the terminal and tells
you exactly what they are, whether they are internally consistent, and whether
Windows will trust the signature they carry. It is a single statically linked
executable with no third-party dependencies, and it never writes to the file it
is inspecting.

- Reads the PE headers, sections, data directories, imports, exports, debug
  information, resources and Authenticode certificate table.
- Recomputes the PE image checksum and reports the match/mismatch.
- Computes MD5, SHA-1 and SHA-256 digests for comparison against a vendor
  published hash.
- Runs the same `WinVerifyTrust` policy the kernel itself uses, including the
  catalog path that covers every in-box Windows driver.
- Decodes every certificate in the signature: subject, issuer, serial,
  thumbprints, validity window, public key, enhanced key usages, chain and the
  RFC 3161 countersignature when present.
- Classifies the driver model (WDM, KMDF, NDIS, StorPort, audio, HID, filter).
- Flags structural, security and integrity anomalies as *findings* rather than
  silently ignoring them.
- Renders a coloured, aligned, timestamped report with `[+]`, `[-]`, `[!]` and
  `[*]` prefixes.

> **Scope.** KRYPT is read-only. It does not load drivers, patch the kernel,
> bypass driver signature enforcement, or otherwise change the state of the
> machine. Everything it needs comes from the file on disk and the Windows APIs
> that already run on it.

---

## Contents

- [Quick start](#quick-start)
- [Commands](#commands)
- [Options](#options)
- [Example output](#example-output)
- [Drag and drop](#drag-and-drop)
- [Administrator privileges](#administrator-privileges)
- [Exit codes](#exit-codes)
- [Building](#building)
- [Project structure](#project-structure)
- [How the parser is hardened](#how-the-parser-is-hardened)
- [Testing](#testing)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [License](#license)

---

## Quick start

```powershell
# inspect a driver
krypt.exe inspect C:\Windows\System32\drivers\tcpip.sys

# verify integrity and Authenticode trust
krypt.exe verify C:\Windows\System32\drivers\tcpip.sys

# a one-screen identification summary
krypt.exe info C:\Windows\System32\drivers\tcpip.sys

# or just drop the file on the executable
krypt.exe C:\Windows\System32\drivers\tcpip.sys
```

## Commands

| Command | Purpose |
| --- | --- |
| `inspect <driver.sys>` | Full inspection: structure, metadata, integrity, Authenticode and findings. |
| `verify <driver.sys>` | Integrity and trust only: checksum, digests, signature and chain. |
| `info <driver.sys>` | One screen: architecture, subsystem, driver model, timestamp, signer, verdict. |
| `sysinfo` | Host diagnostics: OS build, privilege level, console capabilities. |
| `help [command]` | Full help, or the long form for a single command. |
| `version` | Version, build stamp and supported targets. |

`inspect` is also the default: a bare path with no command runs a full
inspection, which is what makes drag-and-drop work.

## Options

| Option | Effect |
| --- | --- |
| `--no-color` | Disable coloured output. Also honours the `NO_COLOR` environment variable. |
| `--ascii` | Use `+`, `-` and `\|` rules instead of Unicode box drawing. |
| `--timestamps` | Prefix every status line with a local `[HH:MM:SS]` stamp. |
| `--no-banner` | Suppress the startup banner (scripts and CI logs). |
| `--quiet` | Suppress non-essential output. |
| `--verbose` | Print every finding, including the informational ones. |
| `--`, then arguments | Stop option parsing; everything after is positional. |

## Example output

`krypt info` on an in-box Windows driver:

```
[+] input file: tcpip.sys
[+] file format: valid PE

 ─[  DRIVER SUMMARY]──────────────────────────────────────────────────────────
  architecture          : AMD64
  bitness               : 64 bit
  subsystem             : NATIVE (kernel mode)
  driver model          : NDIS miniport / filter driver
  kernel mode           : yes
  timestamp             : 1977-07-12 18:34:25 UTC
  size                  : 3.33 MiB
  sections              : 17
  imports               : 818 function(s) from 9 module(s)
  exports               : 0 symbol(s)

 ─[  IDENTIFICATION]──────────────────────────────────────────────────────────
  file version          : 10.0.26100.9974
  product version       : 10.0.26100.9974

 ─[  TRUST]───────────────────────────────────────────────────────────────────
  signature             : valid
  policy detail         : the signature is valid
  countersigned         : no
  pe checksum           : valid

[+] identification completed in 0.06s
```

`krypt verify` on the same file:

```
[+] input file: tcpip.sys
  path                  : C:\Windows\System32\drivers\tcpip.sys
  size                  : 3.33 MiB  (3,493,240 bytes)
  modified              : 2026-11-11 02:50:52

[*] verifying the PE structure...
[+] PE structure: valid PE32+ image
  architecture          : AMD64
  subsystem             : NATIVE (kernel mode)
  entry point RVA       : 0x00289010
  sections              : 17

[*] recomputing the PE checksum...
 ─[  IMAGE CHECKSUM]──────────────────────────────────────────────────────────
[+] valid: header value 0x00363792 matches the computed 0x00363792

[*] computing MD5, SHA-1 and SHA-256...
 ─[  FILE DIGESTS]────────────────────────────────────────────────────────────
  MD5                   : 47dca4828b38ba07a43a7f55ea51db06
  SHA-1                 : 569108befc00d13732227deabce748ceeee1ee65
  SHA-256               : 28e8825be2f1bc740adf2e7f38d8b092fdc4cd102831d0165e8e7833b10bbfb4

[*] verifying the Authenticode signature...
 ─[  AUTHENTICODE]────────────────────────────────────────────────────────────
[+] trust: valid
  policy detail         : the signature is valid
[+] signed through the Windows catalog store
  signer                : Microsoft Windows
  signer issuer         : Windows Production PCA 2023
  signer serial         : 3300000143b8180a6621271eb0000000000143
  signer validity       : 2026-06-18 18:40:10 UTC  ->  2027-06-17 18:40:10 UTC

─────────────────────────────────────────────────────────────────────────────
VERDICT
  structure             : valid
  pe checksum           : valid
  signature             : valid
  timestamped           : no
─────────────────────────────────────────────────────────────────────────────
[+] verification completed in 0.09s
```

The banner that precedes every command (suppressed with --no-banner):

`
+----------------------------------------------------------------------+
|                                                                      |
|     #   # ### #   # #### #####                                       |
|     #  # #  # #   # #   #   #                                        |
|     # # #  #  # #  #   #   #                                         |
|     ##  ###   #   ####    #                                          |
|     # # # #   #   #      #   #                                       |
|     #  # #  #   #   #    #  #                                        |
|     #   # #   #   #   #   #    #                                     |
|     Windows Kernel Driver Toolkit                                    |
|     1.0.0  .  read-only inspection & Authenticode verification       |
|     Windows 10 / Windows 11  .  started 2026-12-07 01:43:45 UTC      |
|     token | administrator (elevated)                                 |
+----------------------------------------------------------------------+
`

# is U+2588 FULL BLOCK, and . is U+00B7 MIDDLE DOT. The wordmark is stored
as a 5-column-per-letter template in src/renderer.cpp, so it survives a
copy-paste into any font and never needs an image asset. Pass --ascii for
+/-/| rules on a console that cannot render box drawing glyphs.
## Drag and drop

Dropping a `.sys` file onto `krypt.exe` starts a full inspection of that file.
Explorer hands the process either a quoted or an unquoted path depending on
whether the path contains spaces, and KRYPT normalises both. The same works
from a shell when the path is the only argument:

```powershell
krypt.exe "C:\Program Files\My Vendor\custom.sys"
```

## Administrator privileges

KRYPT reports the privilege level of its own process and never elevates itself:

```
[+] running as a standard user; system owned drivers may be unreadable
    KRYPT never elevates itself. Launch it from an elevated prompt when you
    get an access denied on a file under %SystemRoot%\System32\drivers or a
    \Device\HarddiskVolume shadow copy.
```

Elevation is required only to read files that a standard token cannot open -
for example a driver in a protected directory, or one held exclusively by
another process. Every report is produced identically either way.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success. |
| `1` | Completed, but at least one warning-level finding. |
| `2` | Failure: a malformed file, a verification failure or an I/O error. |
| `64` | Command line usage error. |
| `69` | Environment problem (for example an unreadable or empty input file). |

## Building

Requirements:

- Windows 10 or Windows 11
- [CMake](https://cmake.org/) 3.20 or newer
- A C++20 toolchain: Visual Studio 2022 (MSVC 19.3x) with the Windows 10 SDK
  is what CI uses; MinGW-w64 with GCC 12+ also works

```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

The binary is produced at `build\Release\krypt.exe` and links the C runtime
statically, so it runs on a bare Windows installation.

Useful CMake options:

| Option | Default | Effect |
| --- | --- | --- |
| `KRYPT_BUILD_TESTS` | `ON` | Build the `krypt_tests` executable and register it with CTest. |
| `KRYPT_WERROR` | `OFF` | Treat compiler warnings as errors. |
| `-DKRYPT_BUILD_STAMP=...` | timestamp | The build stamp embedded in `krypt version`. |

## Project structure

```
KRYPT/
├── CMakeLists.txt
├── .gitignore
├── LICENSE
├── README.md
├── .github/workflows/ci.yml
├── docs/
│   ├── ARCHITECTURE.md
│   ├── CLI-REFERENCE.md
│   ├── EXAMPLES.md
│   └── PE-INSPECTION.md
├── include/krypt/
│   ├── common/      version, error propagation, string helpers
│   ├── console/     terminal capabilities, colour themes, the renderer
│   ├── system/      privileges, host info, path handling
│   ├── pe/          the guarded file mapping, the data model, the parser
│   ├── driver/      driver model classification
│   ├── security/    hashing, certificate decoding, WinVerifyTrust
│   └── app/         argument parsing, the run context, the commands
├── src/             implementation, mirroring the headers
├── tests/           dependency free unit tests
└── docs/            architecture, CLI reference, examples
```

`src/peparser*.cpp` is one parser split across four translation units:

| File | Contents |
| --- | --- |
| `peparser.cpp` | map and parse, headers, sections, directories, RVA translation, the checksum and entropy primitives |
| `peparser_symbols.cpp` | imports, delay imports, exports, debug directory, TLS callbacks, load configuration |
| `peparser_resources.cpp` | the resource tree, `VS_VERSIONINFO`, the embedded manifest |
| `peparser_audit.cpp` | reportable classification and every finding |

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the reasoning behind the
layering.

## How the parser is hardened

KRYPT parses untrusted input, so every read goes through one guarded view:

- `MappedFile` maps the file read-only and refuses to return a pointer unless
  the whole object fits inside the file (`in_range` / `at<T>()`).
- RVAs are translated only through `rva_to_offset`, which validates against the
  section table before it is used.
- Loops have hard caps (`kMaxSections`, `kMaxImportedModules`,
  `kMaxExportedSymbols`, `kMaxTlsCallbacks`), so a corrupt descriptor can
  never turn into an unbounded walk.
- Structural anomalies are recorded as findings; they never abort the run and
  never become a crash.

## Testing

```powershell
ctest --test-dir build -C Release --output-on-failure
```

The suite covers the checksum and entropy primitives, the formatters, the path
helpers, the CLI contract and - when a driver is present - a full parse of a
real system image. It uses a small dependency free assertion framework in
`include/krypt/test_framework.hpp` so a bare build machine can run it.

## Documentation

- [docs/CLI-REFERENCE.md](docs/CLI-REFERENCE.md) - every command, option and error path.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) - the layers, the ownership rules and the coding conventions.
- [docs/PE-INSPECTION.md](docs/PE-INSPECTION.md) - what is parsed, what is computed and what each finding means.
- [docs/EXAMPLES.md](docs/EXAMPLES.md) - annotated real transcripts.
- [docs/BUILDING.md](docs/BUILDING.md) - toolchains, CMake presets and troubleshooting.

## Contributing

1. Fork the repository and create a branch.
2. Keep the build warning-free: `cmake -DKRYPT_WERROR=ON`.
3. Add a test for anything you change that has a testable contract.
4. Keep every read of the input file going through `MappedFile`.
5. Open a pull request with a description of the change and the output it
   produces.

## License

[MIT](LICENSE). Copyright (c) 2026 KRYPT contributors.