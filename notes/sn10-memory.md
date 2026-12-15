# sn10: sniff's memory on large debug information (sniff#58)

On the program the `startup-wolf-large-dwarf` row uses (`wolf/scalars/wolf-debug/prog`, a wolf program whose
linked runtime carries about 4.8 MB of `.debug_info`), sniff's peak resident memory was about 4.4 times the pinned
gdb's for `break helper` + `run`, and about 4.5 times for `bt` on a core of the same program (sniff#58: 248.0 and
252.2 MiB against 56.4). This note attributes that memory by reader phase, cuts it, and gates it.

## Where the memory was

`SNIFF_MEMORY_PHASES=1` makes the session print one line per phase of a program's load and per command, with the
process's peak and current resident memory (`MEMPHASE`), and the length of each structure the loader keeps
(`MEMSTRUCT`); nothing is printed otherwise (`src/session/memory.lu`). The element sizes are measured: a calibration
program pushing two million elements read List[int] 8 bytes, List[u32] 4, `DwarfEntry` 72, `DwarfAttribute` 64,
`LineEnt` 40 (struct fields take their natural sizes and alignment).

Measured on macOS 15.5 arm64, sniff built `--release` by wolf 0.2.42, loading (`break helper`) an x86-64 Linux ELF
of the scalars program built `-g` (14,258,952 bytes; `.debug_info` 4,822,532; `.debug_line` 1,011,101), three runs
each, every run within 1.5%. The ELF is read, never run, so the figures are the load alone.

| phase | trunk, peak KiB | change | what holds it | with the cuts, peak KiB |
|---|---|---|---|---|
| start | 1,824 | | the process | 1,824 |
| file read | 29,808 | +27,984 | the file, and the read's own buffer beside it | 29,792 |
| copy into the program | 30,480 | +48 | a second copy of the file, in the freed read buffer | (no copy) |
| DIE tree | 160,464 | +129,744 | 552,642 entries x 72 B (38,858 KiB) and 1,428,561 attributes x 64 B (89,285 KiB) | 77,776 (+47,072: the entries, the reference list and bitset) |
| line rows | 176,352 | +15,888 | 128,781 rows x 40 B (5,030 KiB) and every unit's own row table, never freed | 82,896 (+5,120) |
| line sort | 183,536 | +7,184 | two index lists and a sorted copy of every row | 82,912 (+16) |
| subprograms | 186,928 | +3,392 | 3,212 functions, their names and the names' temporaries | 84,560 |
| end of `break helper` | 187,136 | | | 84,752 |

The program's own macOS build (its dSYM's DWARF, 648,764 bytes of `.debug_info`) read 44.1 to 44.2 MiB at trunk for
`break helper` + `run` (45,120 to 45,296 KiB, three runs) and 19.3 to 21.8 MiB with the cuts (19,712 to 22,352 KiB).

**Why nothing came back.** wolf's native tier allocates every value a function makes in the ambient region, which by
default is the caller's, and frees a region only as a whole (`[mem.region.create.3]`, `[mem.region.intra.2]`): with
no `region` block anywhere, every temporary sniff made stayed resident until it exited. Three of those were whole
copies of the program's file, made on Linux only, per use:

- `unwind_cfi` copied the program's bytes for every frame it unwound through the program's CFI;
- `core_file_piece` copied them for every read of the program's own bytes from a core;
- the loader copied the file into the program beside the bytes it had read.

These do not show in the table above (the ELF is never run there). On the Linux take they are the difference between
the load and the session.

## The cuts

- **Attributes on demand.** The session reads entries only (`readers.dwarf_info_read_entries`): every attribute is
  decoded and checked as before, with the same failures in the same order and the same work charged, but none is kept.
  A value is decoded again from the section, through the entry's abbreviation, when it is asked for
  (`readers.dwarf_info_value`, the first in declaration order, as `dwarf_info_find` answered). The references are
  checked at the end against the entry-start bitset as before, from a list of one word a reference. `sniff dump`
  keeps the eager reader and its views.
- **No copies of the program's file:** the read bytes move into the program; unwinding and core reads use them in
  place.
- **Scratch in regions:** each unit's line table is read in its own region, its rows and file names copied out; the
  line sort's index lists are scratch in a region, and the rows move in place along the permutation's cycles rather
  than through a sorted copy.

What sniff prints is unchanged: the same decoder gives the same values, and every row of both gates is held.

## The gate

`tools/session-perf.py` has two memory rows on Linux, against the pinned gdb: `startup-wolf-large-dwarf`
(`break helper`, `run`) and `core-wolf-large-dwarf` (`bt` on a core gdb writes of the program stopped at helper). Both
debuggers run the same script, interleaved; each run's peak is read for that child alone (wait4's `ru_maxrss`), the
row's figure is the median of each tool's runs and their ratio, and a row fails above 2.0. The measuring parent's own
share of a child's peak (`ru_maxrss` survives exec) is printed beside each row as `floor_kib`, the same reading of
`/bin/true`. `tests/test_memory_gate.py` holds the limit at 2.0, the two rows' programs and scripts, and the
measurement itself (a child's peak is its own, not the largest child's so far).

A paired measurement also records each wait's user and system microseconds and the debugger's exit and stop or
backtrace facts. A missing CPU field, failed child, or different transcript invalidates the pair before it can
produce a ratio. CPU is reported separately; it is not a new limit on these two memory rows. A standalone Linux
record can use `--memory-only --core CORE --wait4 CHILD-USAGE --runs 31 --warmups 2 --out RECORD`, with the same
core and program for both debuggers. `tools/child-usage.c` is the small optional wait parent; `--memory-aa` uses
the pinned gdb in both slots to check the measuring floor and drift. `--check-memory-record RECORD --runs 31`
checks an existing paired record without running either debugger.

## What is left

- The DIE entries are 72 bytes each (38,858 KiB here); a narrower entry (offsets, units, parents and depths as 32-bit
  numbers, the tag through the abbreviation) would hold about a third of that, but every reader of the tree, the dump
  views included, reads those fields.
- The reference check keeps one word a reference until the read ends (about 6.6 MB here); checking each unit's own
  references when the unit ends would keep only the section-relative ones.
- On macOS the file's read buffer stays resident beside the file (about 14 MB here); on Linux it is returned when
  freed.
