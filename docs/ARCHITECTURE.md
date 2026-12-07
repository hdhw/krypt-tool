# KRYPT architecture

## Layers

```
┌──────────────────────────────────────────────────────────────────────────┐
│ app        argument parsing, run context, the four commands, main()      │
├──────────────────────────────────────────────────────────────────────────┤
│ security   SHA/MD5 digests, certificate decoding, WinVerifyTrust         │
├──────────────────────────────────────────────────────────────────────────┤
│ driver     driver model classification (WDM / KMDF / NDIS / ...)        │
├──────────────────────────────────────────────────────────────────────────┤
│ pe         guarded file mapping, data model, the parser                 │
├──────────────────────────────────────────────────────────────────────────┤
│ system     privileges, host facts, path helpers                         │
├──────────────────────────────────────────────────────────────────────────┤
│ console    terminal capabilities, colour themes, the renderer            │
├──────────────────────────────────────────────────────────────────────────┤
│ common     status vocabulary, Result<T>, string formatting              │
└──────────────────────────────────────────────────────────────────────────┘
```

Dependencies point down only. `common` and `console` know nothing about PE
files; `pe` knows nothing about colours; `security` knows nothing about how a
report is laid out. That is what lets each layer be tested on its own, and it
is why the tests can parse a real driver without printing anything.

### `common`

- `version.hpp` - the single source of truth for every version string. The
  build system injects the build stamp through `KRYPT_BUILD_STAMP`.
- `status.hpp` - the semantic `Status` vocabulary (`Ok`, `Info`, `Warning`,
  `Error`) plus the bracket glyph each one renders with. The presentation
  layer and the parser share it, so "green means good" can never drift.
- `error.hpp` - `Result<T>`, a two-state variant of a value or an `Error`.
  KRYPT never throws across its API, so a failure is always a return value with
  a message and an optional Win32 code.
- `strings.hpp` - dependency free formatting: hex literals, byte sizes, number
  grouping, file times, narrow/wide conversion, GUID rendering.

### `console`

- `terminal.hpp` - capability detection (real console or redirected, virtual
  terminal processing, code page, width) and the single write funnel. Every
  piece of rendered text passes through `Terminal::write()`.
- `theme.hpp` - semantic `Tone` slots mapped to SGR parameter lists. The palette
  is a table, so a theme change is a one-line edit.
- `renderer.hpp` - the banner, dividers, status lines, aligned fields and
  tables. Presentation lives here so commands only describe *what* to show.

When virtual terminal processing is unavailable the renderer falls back to
`SetConsoleTextAttribute` with a legacy attribute map, so colours still work on
an old `conhost`. When output is redirected, colours are dropped entirely and
Unicode glyphs stay (so a log file is still readable text).

### `system`

- `privileges.cpp` - elevation, Administrators membership, UAC filtering and
  the integrity level, read out of the current process token. Nothing is
  enabled, duplicated or elevated.
- `environment.cpp` - the OS build through `RtlGetVersion`, the edition and
  display version from the registry, plus the console host and process image.
- `pathutil.cpp` - quoting removal for drag-and-drop, long path prefixes,
  normalisation and command line tokenisation.

### `pe`

- `mappedfile.hpp` - the read-only guarded view. `MappedFile::at<T>(offset)`
  returns `nullptr` unless the entire `T` fits inside the mapping, so no
  consumer can read past the end of the file.
- `peimage.hpp` - the data model. Plain aggregates with no ownership, so they
  can be passed by `const&`, diffed in tests, and built incrementally.
- `peparser.cpp` - the parser. Every structural anomaly becomes a `Finding`
  with a severity and a category instead of a crash or a silent skip.
- The integrity primitives (`shannon_entropy`, `compute_pe_checksum`) are
  free functions so they can be unit tested without a file.

The parser normalises the PE32 and PE32+ optional headers into one
`OptionalHeader` view, so the sections, imports, exports, debug, TLS and
resources passes are free of pointer-width branches.

### `driver`

Driver model classification from evidence that is itself printed, so the
conclusion can be audited:

| Model | Evidence |
| --- | --- |
| KMDF (WDF) | imports `WdfDriverCreate` / `WdfDriverCreateDispatcher`, or imports `WDFLDR`, or carries a WDF resource blob |
| NDIS | imports `NdisMRegisterMiniportDriver` / `NdisFRegisterFilterDriver`, or imports `NDIS.SYS` |
| StorPort | imports `StorPortInitialize` |
| Audio | imports `PcNewPort`, `StreamClassRegisterMinidriver`, `portcls.sys`, `stream.sys` |
| HID | imports `hidclass.sys`, `HidRegisterMinidriver` |
| Filter | imports `FltRegisterFilter` |
| WDM | native subsystem, no framework imports |
| Boot start | native subsystem and no import table at all |

### `security`

Two independent passes, merged by `sec::merge()`:

1. `certificate.cpp` - `CryptQueryObject` pulls the embedded PKCS#7 out of the
   file; every certificate in it is flattened into a `CertificateInfo`. The
   chain is then built with `CertGetCertificateChain` and judged with
   `CERT_CHAIN_POLICY_BASE`, which is why the report can say *why* a signature
   is invalid rather than just *that* it is.
2. `signature.cpp` - `WinVerifyTrust` with
   `WINTRUST_ACTION_GENERIC_VERIFY_V2`. This is the only honest way to judge an
   Authenticode signature on Windows, because it is the routine the kernel
   itself consults: it resolves catalog-signed in-box drivers, follows the
   trusted publisher rules and honours enterprise policy.

The merge resolves the catalog case: when the trust provider accepts a file
that carries no PKCS#7 of its own, the file is signed through a `.cat` catalog,
which is how every in-box Windows driver is signed. The signer certificate
resolved by the trust provider is reported in that case too.

### `app`

- `cli.cpp` - argument parsing. Strict, with a Damerau-Levenshtein suggestion
  for misspelled commands and switches.
- `context.hpp` - the parsed options, the privilege level, the host facts and
  a monotonic clock, assembled once in `main`.
- `commands.cpp` - dispatch plus the `help`, `version` and `sysinfo` commands.
- `inspect.cpp`, `verify.cpp`, `info.cpp` - one file per file-oriented
  command.

## Conventions

- **C++20, no exceptions across the API.** `Result<T>` is the contract.
- **No third-party dependencies.** Win32, CryptoAPI, WinTrust, CNG.
- **Every Windows API call is checked**, and the failure always carries a
  message built by `Error::describe()` (which includes the Win32 code and the
  system message).
- **Named constants over magic numbers.** `IMAGE_DIRECTORY_ENTRY_*`,
  `kMaxSections`, `kKernelModeCodeSigning`.
- **Headers include what they use**, and only that.
- **Guarded reads.** Anything that touches the file goes through
  `MappedFile`, and RVAs through `rva_to_offset`.
- **Bounded loops.** Every walk over untrusted data has a documented cap.

## Memory and ownership

`MappedFile` owns exactly one of: a file mapping view, or a private buffer used
when the page cache refuses the mapping (network shares, some removable media).
It is move-only, which makes the parse a single well-defined ownership chain
from `MappedFile::open` to the end of the command.

The renderer and the terminal are process-wide singletons, because there is
exactly one standard output stream. Everything else is stack allocated or
sliced by value.