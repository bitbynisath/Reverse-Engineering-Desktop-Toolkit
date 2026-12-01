# Advanced Analysis Tools (Phase 8)

## Entropy

The entropy tab computes Shannon entropy for the scanned file and 64 KiB blocks. Reads are streamed and the default scan limit is 256 MiB; larger files are reported as truncated with the processed byte count. Entropy is a statistical property and does not establish whether a file is packed or malicious.

## Binary comparison

The compare tab streams both files in bounded chunks, counts byte positions that differ (including trailing bytes in a longer file), and groups adjacent differences into half-open offset ranges. It retains at most 10,000 ranges while continuing to compute the total difference count.

## YARA

YARA scanning uses the optional `yara-python` module and a user-selected local rules file. It rejects files larger than 512 MiB and requests a 15 second engine timeout. Rule matches are observations, not a malware verdict. Install the optional analysis dependencies with `pip install -e ".[analysis]"` on Python 3.12 or 3.13. The project currently runs on Python 3.14, where the PyPI release does not publish a CPython 3.14 wheel; the YARA match path was not exercised in this environment, and the app reports the missing optional dependency instead.

## Basic control flow

Control-flow analysis accepts up to 1 MiB of raw x86/x64 bytes and uses Capstone linear-sweep disassembly. It reports inferred basic-block starts and direct branch, call, and fallthrough edges. Indirect targets, data/code boundaries, and complete reachability are not resolved; this is not emulation or full control-flow recovery.

The entropy, comparison, YARA, and control-flow jobs run on a background Qt thread. They currently do not expose cancellation; YARA has an engine timeout and the other tools have bounded read/output policies.
