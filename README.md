#STRUCTURE BASED VULNERABILITY TOOL
An educational C CLI tool inspired by structure-based vulnerability analysis discussions (such as HyRES). It evaluates manually entered memory-access observations (offset, size, R/W) against a declared structure size.

Disclaimer: This is an educational simulation. It does not parse binaries, recover real C structs from machine code, or reproduce the HyRES framework.

##Features:
-Structure & Access Input: Enter a structure size (1–4096 bytes) and up to 100 read/write access observations.
-Candidate Layout Approximation: Groups accesses by starting offset and infers candidate regions (F1, F2, ...).
-Boundary & Consistency Checks: Flags out-of-bounds accesses (using overflow-safe arithmetic), conflicting access sizes at the same offset, and overlapping candidate regions.
-Memory Map & Boundary Tests: Renders an 8-byte-per-row read/write map (up to 64 bytes) and generates boundary test cases around structure edges.
-Report Export: Saves a summary and findings to vulnerability_report.txt.
