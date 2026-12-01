# APK and Mach-O Inspectors (Phase 8)

## Android APK

The Advanced Analysis page lists APK archive entries and reports the Android package name and version when `AndroidManifest.xml` is plain XML. Binary Android XML is recognized but not decoded. DEX files and certificate-related `META-INF` entries are listed. Finding a certificate-related entry does not verify the APK signature.

The inspector never extracts archive contents. It caps the number of listed entries at 100,000 and reads at most 4 MiB from the manifest. It warns about suspicious path-like member names even though extraction is not performed.

## Mach-O

The page inspects thin 32-bit and 64-bit Mach-O files, in either byte order. It displays CPU type, file type, flags, and each validated load-command ID and size. Load-command payloads and segment contents are not parsed.

Universal/fat binaries are reported as unsupported. Both inspectors run synchronously in the UI and should be moved to workers if larger file workloads cause visible delays.
