# What KRYPT parses, and what its findings mean

## The PE headers

| Field | How it is used |
| --- | --- |
| `IMAGE_DOS_HEADER.e_magic` | Must be `0x5A4D` (`MZ`) or the file is not a PE image. |
| `IMAGE_DOS_HEADER.e_lfanew` | Must land on a `IMAGE_NT_HEADERS` that fits inside the file. |
| `IMAGE_NT_HEADERS.Signature` | Must be `0x00004550` (`PE\0\0`). |
| `IMAGE_FILE_HEADER.Machine` | Architecture. AMD64 (`0x8664`) and ARM64 (`0xAA64`) are the supported driver targets; anything else is reported. |
| `IMAGE_FILE_HEADER.NumberOfSections` | Capped at 96. |
| `IMAGE_FILE_HEADER.TimeDateStamp` | Seconds since 1970. Zero means "not stamped". Values beyond 2037 are flagged as probably forged. |
| `IMAGE_FILE_HEADER.SizeOfOptionalHeader` | Cross-checked against the actual optional header size. |
| `IMAGE_OPTIONAL_HEADER.Magic` | `0x10B` (PE32) or `0x20B` (PE32+). Anything else aborts the parse. |
| `IMAGE_OPTIONAL_HEADER.Subsystem` | `NATIVE` (1) or `NATIVE_WINDOWS` (8) means kernel mode. |
| `IMAGE_OPTIONAL_HEADER.CheckSum` | Recomputed from the file bytes and compared. |
| `IMAGE_OPTIONAL_HEADER.DllCharacteristics` | Reported individually: `DYNAMIC_BASE`, `NX_COMPAT`, `FORCE_INTEGRITY`, `NO_SEH`, `TERMINAL_SERVER_AWARE`, and the guard flags from the load configuration. |
| `IMAGE_OPTIONAL_HEADER.DataDirectory[16]` | Every populated directory is reported with its RVA and size. |

## The Rich header

The linker stamp between the DOS stub and the PE header. KRYPT finds the
`Rich` and `DanS` markers, reads the XOR key that follows them, and decodes the
`(productId, build, count)` entries into a readable list of the compiler and
linker passes that produced the image. A present-but-undecodable header is
reported as such rather than guessed at.

## Sections

Each section reports:

- **raw and virtual size** - `SizeOfRawData` and `Misc.VirtualSize`.
- **permissions** - executable, writable, readable, discardable, shared,
  uninitialised, code, initialised data.
- **Shannon entropy** - bits per byte over the raw bytes. A value above
  roughly 7.2 with a size of at least 4 KiB is reported as a possible packed
  or encrypted region.
- **entry point ownership** - which section, if any, holds
  `AddressOfEntryPoint`.

Sections whose raw extent lies outside the file are reported, because that is
the single most common marker of a damaged image.

## Data directories

All sixteen are walked. Each one that is populated is reported with its RVA
and size; one whose RVA does not map into a section is flagged.

## Imports and exports

Imports are read from the import descriptors, preferring the
`OriginalFirstThunk` (import lookup table) and falling back to the
`FirstThunk` (IAT) when the former is absent - which is a note in its own
right, because a bound or overwritten IAT changes what the image actually
resolves. Ordinal-only imports are reported as `ordinal N`. Delay imports are
reported as a warning: kernel drivers do not implement the delay-load
machinery.

Exports report name, ordinal, RVA and forwarder target.

## Debug directory

- **CODEVIEW** - the `RSDS` signature yields the GUID, the age and the PDB
  path, which is the standard way to correlate a driver with a matching symbol
  file.
- **POGO** - profile guided optimisation data.
- **REPRO** - reproducible build marker.
- **VC_FEATURE**, **ILTCG**, **MPX**, **EX_DLLCHARACTERISTICS** - reported by
  name.

An empty debug directory is reported as an informational note, not a problem:
release drivers legitimately ship stripped.

## Resources

The tree is walked to three directory levels (type, name, language) and then
to the data entry. `OffsetToData` on a data entry is an RVA, so it is
translated through the section table before it is read.

- **VERSION** - the `VS_VERSIONINFO` tree. The fixed `FILEVERSION` block
  yields the numeric file and product versions, OS, type and subtype; the
  `StringFileInfo` tables yield the company, description, copyright and the
  rest.
- **MANIFEST** - the embedded assembly manifest, scanned for the well known
  `supportedOS` GUIDs.
- **MESSAGETABLE**, **ICON**, **RCDATA** - presence is reported. An `RCDATA`
  payload carrying the KMDF/WDF markers is reported as such.

## TLS callbacks

Addresses registered in `IMAGE_DIRECTORY_ENTRY_TLS` are reported as
informational: legitimate drivers rarely use them, and they are worth a second
look when one does.

## Integrity

### PE checksum

The classic image checksum: a one's complement 16-bit sum over the whole file
excluding the `CheckSum` field itself, plus the file length.

- `CheckSum` is zero - informational. Many third party drivers strip it, while
  kernel binaries shipped by Microsoft carry it.
- Mismatch - an error. The bytes changed after the linker stamped the header.
- Match - a success.

### File digests

MD5, SHA-1 and SHA-256 over the whole file, computed through CNG in 1 MiB
chunks. SHA-256 is the digest to compare against a vendor published hash.

## Authenticode

Two independent passes:

1. **The embedded PKCS#7** - `CryptQueryObject` pulls it out of the file. Every
   certificate in the message is decoded: subject, issuer, serial number,
   thumbprints, validity window, signature and public key algorithms, key size,
   enhanced key usages, basic constraints, key identifiers. The chain is built
   with `CertGetCertificateChain` and judged with `CERT_CHAIN_POLICY_BASE`.
   The RFC 3161 countersignature, when present, yields the timestamp authority
   and the signing time.

2. **`WinVerifyTrust`** - the policy the kernel itself consults, with
   `WTD_REVOKE_WHOLECHAIN`, no UI, `WTD_SAFER_FLAG` so the call stays read-only,
   and `WTD_CACHE_ONLY_URL_RETRIEVAL` so a hostile signature cannot make the
   tool fetch anything.

When the trust provider accepts a file that carries no PKCS#7 of its own, the
file is signed through a `.cat` catalog. That is how every in-box Windows
driver is signed, so the report says so and still shows the signer.

## Findings

Every observation is a `Finding` with a severity, a category and a message.

| Severity | Glyph | Effect on the exit code |
| --- | --- | --- |
| `Ok` | `[+]` | none |
| `Info` | `[*]` | none |
| `Warning` | `[!]` | exit code `1` |
| `Error` | `[-]` | exit code `2` |

| Category | Typical findings |
| --- | --- |
| `structure` | truncated headers, out-of-range RVAs, section extents beyond EOF, unmapped descriptors, entry point outside any executable section, `NumberOfSections` of zero |
| `security` | writable+executable sections, high entropy, no DllCharacteristics opt-ins, a CLR header in a kernel image, TLS callbacks, a missing Authenticode table |
| `integrity` | checksum mismatch, a certificate table that overruns the file |
| `metadata` | no debug directory, no import descriptors, a CLR (.NET) runtime header, delay imports, a framework-less native subsystem image |

`--verbose` prints the informational findings too; the default view starts at
`Warning`.