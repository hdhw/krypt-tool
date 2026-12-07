# Annotated transcripts

Real output from a Windows 11 x64 machine, colour stripped for readability.
Line numbers and callouts are commentary, not part of the output.

## `krypt sysinfo`

```
 ─[  HOST]────────────────────────────────────────────────────────────────
  edition               : Windows 11 Core 25H2
  version               : 10.0.26200
  build                 : 26200
  revision              : 9974
  release               : 25H2
  server                : no
  supported             : Windows 10 / Windows 11

 ─[  PROCESS]─────────────────────────────────────────────────────────────
  user                  : CONTOSO\alice
  sid                   : S-1-5-21-253261222-4278990182-2648883849-1001
  elevated              : no
  administrator         : yes
  uac filtered          : yes
  integrity             : medium
  summary               : administrator, not elevated, medium integrity,
                          UAC filtered (CONTOSO\alice)

 ─[  CONSOLE]─────────────────────────────────────────────────────────────
  host                  : Windows Terminal
  attached              : console
  colours               : enabled
  glyphs                : unicode
  width                 : 120 cells

 ─[  TOOLKIT]─────────────────────────────────────────────────────────────
  product               : KRYPT
  version               : 1.0.0
  build                 : 2026-12-07 01:20:44 UTC
  dialect               : MSVC /std:c++20
  image                 : krypt.exe
  scope                 : read-only inspection and Authenticode verification
```

**Read it like this.** The process is in the Administrators group (`yes`) but
not elevated (`no`) and UAC filtered (`yes`). That is a filtered token: some
system files will be unreadable. KRYPT says so explicitly and never elevates
itself.

## `krypt info` on an in-box driver

```
[+] input file: tcpip.sys
[+] file format: valid PE

 ─[  DRIVER SUMMARY]──────────────────────────────────────────────────────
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

 ─[  IDENTIFICATION]──────────────────────────────────────────────────────
  file version          : 10.0.26100.9974
  product version       : 10.0.26100.9974

 ─[  TRUST]───────────────────────────────────────────────────────────────
  signature             : valid
  policy detail         : the signature is valid
  countersigned         : no
  pe checksum           : valid
```

The driver model is inferred from the imports: `tcpip.sys` imports
`NdisMRegisterMiniportDriver`, so KRYPT classifies it as an NDIS driver rather
than plain WDM.

## `krypt verify` - the checksum comparison

```
[*] recomputing the PE checksum...
 ─[  IMAGE CHECKSUM]──────────────────────────────────────────────────────
[+] valid: header value 0x00363792 matches the computed 0x00363792
```

A mismatch would look like this instead:

```
 ─[  IMAGE CHECKSUM]──────────────────────────────────────────────────────
[-] mismatch: header value 0x00363792 does not match the computed 0x00C1A244
    A PE checksum mismatch means the file bytes changed after the linker
    stamped the header.
```

## `krypt verify` - the signature

```
[*] verifying the Authenticode signature...
 ─[  AUTHENTICODE]────────────────────────────────────────────────────────
[+] trust: valid
  policy detail         : the signature is valid
[+] signed through the Windows catalog store
  signer                : Microsoft Windows
  signer issuer         : Windows Production PCA 2023
  signer serial         : 3300000143b8180a6621271eb0000000000143
  signer validity       : 2026-06-18 18:40:10 UTC  ->  2027-06-17 18:40:10 UTC
[*] timestamped via the catalog
    Driver signatures are usually timestamped inside the catalog that covers
    them, so a timestamp is not visible from the image alone. The certificate
    validity window above still applies.

────────────────────────────────────────────────────────────────────────
VERDICT
  structure             : valid
  pe checksum           : valid
  signature             : valid
  timestamped           : no
────────────────────────────────────────────────────────────────────────
[+] verification completed in 0.09s
```

`tcpip.sys` carries no embedded PKCS#7: its signature lives in a `.cat` file
under `C:\Windows\System32\CatRoot`. WinVerifyTrust resolves that, so the signer
and the trust state come from the provider, and the report explains why the
image itself has nothing to show.

A third-party driver with an embedded signature shows the full chain and the
countersignature instead:

```
 ─[  AUTHENTICODE]────────────────────────────────────────────────────────
[+] trust: valid
  policy detail         : the certificate chain builds to a trusted root and
                         every certificate is time valid
  form                  : embedded PKCS#7 Authenticode signature
  signer                : Contoso Storage Ltd
  signer issuer         : DigiCert SHA2 Extended Validation Code Signing CA
  digest algorithm      : sha256
  signing time          : 2024-03-11 09:41:17 UTC
[+] countersignature: trusted timestamp
  timestamp subject     : DigiCert Timestamp 2024 Responder
  timestamp time        : 2024-03-11 09:42:03 UTC
```

## `krypt inspect` - the section table

```
 ─[  SECTIONS]────────────────────────────────────────────────────────────
  .text                 : 394.88 KiB raw, 396.00 KiB virtual (executable |
                         readable | code (6.19 bits/byte entropy))
  .rdata                : 193.66 KiB raw, 196.00 KiB virtual (readable |
                         initialised data (5.54 bits/byte entropy))
  .data                 : 32.93 KiB raw, 4.00 KiB virtual (writable |
                         readable | initialised data (5.69 bits/byte
                         entropy))
  .pdata                : 62.36 KiB raw, 64.00 KiB virtual (readable |
                         initialised data (6.31 bits/byte entropy))
  INIT                  : 14.71 KiB raw, 16.00 KiB virtual (executable |
                         readable | discardable | code (6.26 bits/byte
                         entropy), entry point)
  .rsrc                 : 569.26 KiB raw, 572.00 KiB virtual (readable |
                         initialised data (3.76 bits/byte entropy))
```

`INIT` holds the entry point. A driver that has no `INIT` section is usually
built with `Boot Start` semantics, which KRYPT then reports as a separate
driver model.

## `krypt inspect` - findings

```
────────────────────────────────────────────────────────────────────────
FINDINGS
[*] 0 error(s), 2 warning(s), 2 informational note(s)
[!] metadata: the VERSION resource could not be decoded
[!] structure: TimeDateStamp 0x8BA9D805 lies beyond 2037 and is probably
                forged
────────────────────────────────────────────────────────────────────────
VERDICT
[!] the file is loadable but has concerns
  kernel driver         : yes
  driver model          : WDM (Windows Driver Model)
  signature             : valid
  pe checksum           : valid
────────────────────────────────────────────────────────────────────────
[+] inspection completed in 0.06s
```

Warnings never fail the command unless they are error-level. The exit code is
`1` here: something to look at, nothing that stops the driver from loading.

## `krypt inspect` - a file that is not a driver

```
[+] input file: notes.txt
  path                  : C:\Users\alice\notes.txt
  size                  : 35 B  (35 bytes)
  modified              : 2026-12-01 09:00:00

[*] mapping and parsing the PE image...
[-] the file is not a usable PE image: truncated before the DOS header
[!] the findings below describe everything KRYPT was able to recover

[-] structure: file is too small to contain an IMAGE_DOS_HEADER
────────────────────────────────────────────────────────────────────────
[-] inspection aborted; the file cannot be loaded by Windows
```

## `krypt inspect` - an unreadable file

```
[-] input file not found: C:\nope\missing.sys
  if the path was pasted, make sure surrounding quotes were removed
```

```
[-] could not map the file: opening the input file: failed (Win32 5: Access is
   denied.)
```

Exit code `69` for both.

## Suggested usage in a script

```powershell
# Fail the build when a driver is not signed or its checksum is wrong
$p = "C:\drivers\custom.sys"
krypt.exe verify $p --no-banner --no-color
if ($LASTEXITCODE -ne 0) {
    throw "driver verification failed with $LASTEXITCODE"
}

# Record the SHA-256 of every driver you ship
Get-ChildItem "C:\drivers\*.sys" | ForEach-Object {
    $line = & krypt.exe verify $_.FullName --no-banner --no-color |
            Select-String "SHA-256"
    "$($_.Name) $line"
}

# Ask KRYPT for the summary only, in a redirected log
krypt.exe info $p --no-banner --no-color | Out-File krypt-report.txt
```

Because colours are lowered automatically when the output is redirected, any
of these can be captured to a file without escape sequences.