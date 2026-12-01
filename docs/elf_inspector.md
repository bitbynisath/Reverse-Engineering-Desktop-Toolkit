# ELF Inspector (Phase 8)

The Advanced Analysis page can inspect ELF files without executing them. Select a file and choose **Inspect ELF** to view the ELF class, byte order, file type, machine architecture, entry point, and section table.

The parser reads header and section structures from the file as needed. It validates offsets and sizes against the file length, limits section-name reads to 1 MiB, and caps displayed section entries at 65,536. When a safety limit or unsupported feature is encountered, it reports a warning.

Current limitations:

- Extended section numbering is not supported.
- Program headers, symbols, relocations, and dynamic dependencies are not parsed.
- The page performs inspection synchronously; unusually large or malformed section tables may take time to process.
- ELF metadata describes file structure and does not establish that a file is safe or malicious.

The parser uses only Python's standard library and does not require LIEF.
