# Building KRYPT

## Requirements

| Tool | Version | Notes |
| --- | --- | --- |
| CMake | 3.20+ | Configure generator of your choice. |
| A C++20 compiler | MSVC 19.3x+ / GCC 12+ / Clang 15+ | |
| Windows SDK | 10.0.19041+ | For `softpub.h`, `wintrust.h`, `bcrypt.h`. |

KRYPT is Windows only: it links `advapi32`, `crypt32`, `wintrust`, `bcrypt`,
`user32`, `version` and `ole32`, and uses `CryptQueryObject` and
`WinVerifyTrust`, which have no portable equivalent.

## Quick build

```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

The binary lands at `build\Release\krypt.exe`.

## Other generators

```powershell
# Ninja (fastest, single-config)
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build

# MSBuild, single file
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
msbuild build\KRYPT.sln /p:Configuration=Release

# NMake
cmake -S . -B build -G "NMake Makefiles" -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

## Options

| Option | Default | Effect |
| --- | --- | --- |
| `KRYPT_BUILD_TESTS` | `ON` | Build and register the unit tests. |
| `KRYPT_WERROR` | `OFF` | Treat warnings as errors. |
| `KRYPT_BUILD_STAMP` | build timestamp | Embedded in `krypt version`. |

```powershell
cmake -S . -B build -DKRYPT_WERROR=ON -DKRYPT_BUILD_STAMP="release-1.0.0"
```

## The compiler flags the build uses

| Flag | Why |
| --- | --- |
| `/std:c++20` | The required dialect, set through `target_compile_features`. |
| `/W4` | The highest warning level that still lets Windows headers alone. |
| `/permissive-` | Standards conformance. |
| `/Zc:__cplusplus /Zc:inline /Zc:preprocessor` | Correct language conformance. |
| `/EHsc` | No exceptions thrown across the API. |
| `/utf-8` | Source and literal encoding, so the glyph tables are unambiguous. |
| `/MT` (`MultiThreaded`) | Static CRT: the published binary runs on a bare install. |

The warning-free invariant is checked in CI. Run with `-DKRYPT_WERROR=ON`
locally before you push.

## Troubleshooting

**`error C1083: Cannot open include file 'softpub.h'`**
Install the Windows 10 SDK (the *Desktop C++ development* workload in the
Visual Studio Installer). `WINTRUST_ACTION_GENERIC_VERIFY_V2` lives there.

**`cmake -G "Visual Studio 17 2022"` is not recognised**
The generator name differs by CMake version. Run `cmake --help` and pick a
listed generator, for example `"Visual Studio 16 2019"`.

**`LNK2038: mismatch detected for '_ITERATOR_DEBUG_LEVEL'`**
Mixing Debug and Release objects. Build a single configuration, or use a
multi-config generator and build only that configuration.

**The banner looks misaligned**
Pass `--ascii` to switch to `+`/`-`/`|` rules. That also helps on a raster
font that cannot render box drawing glyphs.

**`not signed` on a driver you know is signed**
Run `sysinfo` and check the *console* lines. In-box Windows drivers are signed
through a `.cat` catalog rather than an embedded signature; KRYPT detects that
case and reports it as `signed through the Windows catalog store`.

**Revocation checks fail inside a locked-down network**
WinVerifyTrust will report a revocation problem when the CA endpoint is
unreachable. KRYPT uses `WTD_CACHE_ONLY_URL_RETRIEVAL` so it never makes a
network request; the resulting note says the status is unknown rather than
invalid.