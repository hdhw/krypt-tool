# KRYPT CLI reference

Every command, switch and error path, in one place. `krypt help` prints the same
information from inside the tool.

## Usage

```
krypt [options] <command> [arguments]
krypt [options] <driver-file>
```

The first positional token is the command, unless it looks like a path. A bare
path runs `inspect`, which is what makes drag-and-drop work. Switches may
appear before, between or after the positionals; `--` ends option parsing.

## `inspect`

```
krypt inspect <driver.sys>
```

The full read-only report. Sections:

| Section | What it reports |
| --- | --- |
| file header | Absolute path, size, last write time, the KRYPT version that ran |
| PE identification | Optional header flavour, machine constant, architecture, subsystem |
| IMAGE LAYOUT | Image base, size of image, size of headers, alignments, entry point RVA, linker version, COFF and DLL characteristics |
| COFF HEADER | Timestamp, raw `TimeDateStamp`, Rich header linker list |
| DRIVER MODEL | WDM / KMDF / NDIS / StorPort / audio / HID / classification, the evidence used, entry and unload exports, kernel mode answer |
| SECTIONS | Name, raw and virtual sizes, permission flags, Shannon entropy, entry point owner |
| DATA DIRECTORIES | Every populated directory with its RVA and size |
| IMPORTS | Module list, function counts, a sample of the imports per module |
| EXPORTS | Symbol names, ordinals, forwarders |
| DEBUG INFORMATION | CODEVIEW (PDB path, GUID, age), POGO, REPRO, EX_DLLCHARACTERISTICS |
| RESOURCES | Resource types found, version info, manifest, message table, WDF marker |
| VERSION METADATA | Company, description, versions, copyright, comments |
| INTEGRITY | PE checksum verdict |
| AUTHENTICODE SIGNATURE | Trust state, resolution path, signer, digest algorithm, signing time |
| CERTIFICATES | Full certificate detail for signer, chain and timestamp authority |
| FINDINGS | Every structural, security and metadata observation |
| VERDICT | The one-line answer and the summary fields |

## `verify`

```
krypt verify <driver.sys>
```

Integrity and trust only, for scripting:

1. PE structure validity, architecture, subsystem, entry point.
2. The PE image checksum, recomputed from the file bytes.
3. MD5, SHA-1 and SHA-256 of the whole file.
4. `WinVerifyTrust` with `WTD_REVOKE_WHOLECHAIN`, `WTD_UI_NONE`,
   `WTD_SAFER_FLAG` and `WTD_CACHE_ONLY_URL_RETRIEVAL`.
5. The embedded PKCS#7 signature: signer, issuer, serial, validity, chain and
   RFC 3161 countersignature when present.

Exit status is `0` only when the structure, the checksum and the signature all
pass.

## `info`

```
krypt info <driver.sys>
```

One screen: architecture, bitness, subsystem, driver model, timestamp, size,
section and import counts, the identification strings and the trust summary.

## `sysinfo`

```
krypt sysinfo
```

Host diagnostics: OS edition, version, build, release, the process user, SID,
elevation, Administrators membership, UAC filtering, integrity level, the
console capabilities KRYPT detected, and the toolkit's own build stamp.

## `help`

```
krypt help            # the full list
krypt help inspect    # the long form for one command
```

## `version`

```
krypt version
```

Product, semantic version, build stamp, platform and the supported OS targets.

## Options

| Option | Effect |
| --- | --- |
| `--no-color` | Disable ANSI colour. Also honoured through `NO_COLOR` and `KRYPT_NO_COLOR`. |
| `--ascii` | Use `+`, `-` and `\|` rules instead of Unicode box drawing. Also `KRYPT_ASCII=1`. |
| `--timestamps` | Prefix each status line with a local `[HH:MM:SS]`. |
| `--no-banner` | Suppress the startup banner. |
| `--quiet` | Suppress non-essential output. |
| `--verbose` | Print every finding, including the informational ones. |
| `--`, then... | Stop option parsing. |
| `--help` / `-h` / `-?` | Show help. |
| `--version` / `-v` | Show version information. |

Colours are lowered automatically when the output is redirected to a file or a
pipe, so `krypt ... > log.txt` never contains escape sequences. Set
`KRYPT_FORCE_COLOR=1` to override that.

## Exit codes

| Code | Constant | Meaning |
| --- | --- | --- |
| `0` | `Success` | Everything checked passed. |
| `1` | `Warning` | The command completed but a warning-level finding was recorded. |
| `2` | `Failure` | A malformed file, a failed verification, or an I/O error. |
| `64` | `Usage` | Command line parse error. |
| `69` | `Environment` | The input file could not be mapped or read. |

## Command aliases

| Canonical | Also accepted |
| --- | --- |
| `inspect` | `scan`, `analyse`, `analyze` |
| `verify` | `check`, `validate` |
| `info` | `summary`, `meta` |
| `sysinfo` | `diag`, `diagnostics`, `host` |
| `version` | `ver` |

## Error messages you may see

| Message | Meaning |
| --- | --- |
| `input file not found: <path>` | The path does not resolve to an existing file. |
| `could not map the file: ...` | `CreateFileMapping` / `MapViewOfFile` refused the file. |
| `input file is empty` | Zero bytes. |
| `input file is too large ...` | More than 512 MiB; not a driver image. |
| `the file is not a usable PE image: ...` | The DOS or NT header failed validation. |
| `unknown option '--xyz'` | A switch was not recognised; the hint suggests the nearest command. |
| `unknown command 'inspec'` | The command name is not known; the hint suggests the nearest. |
| `more than one input file was given` | Two positional file arguments. |