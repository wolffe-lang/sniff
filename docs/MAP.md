# Architecture map

The table below is the intended module boundary, not an implementation claim.
The immutable pre-code prediction is `tests/prediction.json`; the measured
frontier and reader scope below refine it without rewriting that prediction.

| Stage | Modules / responsibility | Acceptance |
|---|---|---|
| S0 | fixture builders, binary oracle adapters, transcript comparison, census | digest-bound builds, named red-first harness failures |
| S1 | bounded bytes, ELF64, Mach-O64/dSYM, DWARF units/forms/lines, symbols, ranges/locations, CFI | dump modes byte-identical to the pinned reader oracle |
| S2 | Linux x86-64 process control, breakpoint patching, source stepping, unwind, scalar values, GDB command parser | scripted GDB sessions and lupin local-value agreement |
| S3 | macOS arm64 task/exception ports, BRK, register access, compact unwind, Mach-O + dSYM by UUID, signing | S2 commands against lldb facts, lupin, and the Linux goldens where both answer alike |
| S4 | PAX process backend, static dev-image packaging | S2 console session agrees with Linux after named normalization |
| S5 | hardware watchpoints, conditions, expressions, aggregate presentation | pinned fenrir front end; every unsupported construct refused by name |
| S6 | all-stop threads, signals, attach/detach | per-platform scripted sessions |
| S7 | ELF and Mach-O core readers | process-independent replay |
| S8 | remote serial client and small remote process stub | QEMU gdbstub and remote-process sessions |
| S9 | Debug Adapter Protocol server | recorded editor-client exchange |

## Reader invariants

DWARF format width is not target address width. Every unit, contribution,
attribute block and string has a containing byte bound; checked arithmetic
precedes allocation and offset arithmetic. Abbreviation references and DIE
references must remain within their specified domains. Unsupported encodings
are named errors, not a guessed byte skip.

Line-table sequences reset independently; an `end_sequence` row is not a
source statement. Preserve columns, discriminator, `is_stmt`, prologue and
epilogue flags, and the original row order. DWARF 4 and 5 use different file
and directory-table conventions.

CFI from the linked runtime is not proof of CFI for a wolf function. The census
must attribute units to producers and frame ranges to owning functions.
A base-type DIE does not imply an aggregate can be printed.

## Expressions

S5 will vendor a pinned, provenance-marked copy of fenrir's front end.
Its typed side tables are keyed by AST node ID; consumers must check the
nonempty diagnostic code before consuming partial tables. Its current F1
core has no indexing, dereference, casts, floating-point literals, methods,
generics, enum or list expressions. Reusing that core is not permission to
silently accept those constructs: named refusals remain visible.

## Measured fixture frontier

The corpus has five wolf programs (scalars, nested calls, loops, shared module
names and scalar types) and six C programs (aggregates, arrays, pointers,
recursion, inlining and threads). The build matrix is 17 Mach-O binaries and
29 ELF binaries. Each recorded build has two identical SHA-256 maps covering
its executable, object and dSYM files where applicable. The complete per-file
forms, attributes, type tags, expressions and line opcodes are in
`tests/evidence/{macos,linux}/census.json`; build digests and producer versions
are beside them. Binary files are not committed.

| Producer / artifact | Units and versions | Important observed encodings |
|---|---|---|
| wolf-owned ELF units | DWARF 4; one CU, or three for shared-name | addr, exprloc, ref4, sec_offset, string, udata; base_type/subprogram/formal_parameter/variable; fbreg and reg6 |
| wolf-owned dSYM units | DWARF 4; same source CU counts | dsymutil rewrites inline strings to strp; fbreg and reg29; linked line sequences can be coalesced |
| Bundled runtime | separate Rust/LLVM DWARF 4 units; counts vary with linking | many more tags, forms and location operations than wolf emits; never counted as wolf coverage |
| GCC and clang C, Linux | DWARF 5, O0 and O2 | strp/string/line_strp, addrx, strx1, loclistx, rnglistx, implicit_const, register/piece/entry_value/stack_value locations |
| Apple clang C, dSYM | DWARF 5, O0 and O2 | addrx, strx, implicit_const, exprloc and register/composite locations |

Wolf's own line programs use statement flags, prologue markers, standard and
special opcodes and explicit sequence termination. The census attributes
executed opcodes through each CU's stmt_list offset: merely declaring an
opcode's length in a line header does not count as using it.

Linux C binaries have `.eh_frame`; the measured macOS C binaries have neither
`.eh_frame` nor `.debug_frame` FDEs. This is not a claim that Mach-O lacks
compact unwind metadata. Wolf binaries have runtime `.eh_frame`, but no
measured FDE fully covers any wolf-owned function range. The successful
source backtraces must not be presented as proof of compiler CFI.

## S1 reader scope from the census

Start with bounded ELF64 little-endian x86-64 and Mach-O64 little-endian arm64
containers, symbols and UUID-matched dSYM companions. Decode DWARF 4 and 5,
keeping DWARF32/64 contribution widths separate from address size. Implement
abbreviations and DIEs, including zero-byte flag_present and implicit_const;
inline and referenced strings, including line_strp and indexed strings;
address tables; versioned line programs; DWARF 4 ranges/locations and DWARF 5
rnglists/loclists. The indexed forms are measured requirements, not speculative
future work.

Decode CIE/FDE tables in `.eh_frame` and `.debug_frame` from their respective
published formats. Dump decoding must cover the observed register, CFA,
frame-base, piece, stack-value and entry-value operations without pretending
that S1 evaluates an inferior's values. Runtime units are part of dump coverage
even though they do not establish wolf language coverage.

The first dump modes are `--debug-info`, `--debug-abbrev`, `--debug-line`,
`--debug-addr`, `--debug-str-offsets`, `--debug-ranges`, `--debug-rnglists`,
`--debug-loc`, `--debug-loclists`, `--eh-frame` and `--debug-frame`. Each output
is compared byte-for-byte with its platform's pinned binary oracle on the
same artifact, not with a cross-platform normalized approximation. Add
synthetic DWARF64, truncation, overflow, cyclic-reference and unknown-form
rows before implementing those paths. Optional macro/name indexes, split and
supplementary files, unsupported compression and other architectures get
named refusals until separately covered.

### S1 as implemented

`src/readers/` holds bounded bytes, ELF64, Mach-O 64 with dSYM resolution,
DWARF units, abbreviations, forms, DIE trees, indexed tables, line programs,
DWARF 4 and 5 range and location lists, expressions (decoded, never
evaluated) and CFI. `.debug_frame` and `.eh_frame` are read as separate
formats. `src/dump/` renders the twelve modes, and `src/main.lu` is the
`sniff dump MODE FILE` command. `tools/dump-matrix.py` compares every mode
with its pinned oracle on every built fixture, full bytes and exit status.
`tools/test-hostile.py` runs truncated and corrupted fixtures through every
mode. `tests/evidence/linux/reader-caps.json` records the measured counter
maxima behind each cap.

### Compressed ELF debug sections

The ELF metadata reader retains compressed payload spans without decoding them.
`object_load` materialises a consumer's section dependencies on first request:
gABI `SHF_COMPRESSED` with `ELFCOMPRESS_ZLIB`, or legacy `.zdebug*` envelopes.
It appends output to the file-owned byte arena, preserving all existing spans,
then caches the decoded span and uncompressed alignment in the section descriptor.
Repeated requests retain one inflated copy; dropping the file drops its cache.
The arena, including input, padding and inflated sections, is capped at 64 MiB;
each inflate has a 100-million-unit work cap. No header value is an unchecked
allocation size. Failed output and padding are rolled back before returning.

The private RFC 1950/1951 codec reads stored, fixed and dynamic Huffman blocks,
checks the zlib header, window and Adler-32, and requires the declared output
size exactly. Preset dictionaries, malformed streams and truncation have named
errors. Zstd and unknown compression types have separate section-local refusals;
unrequested sections do not prevent symbol dumps. Mach-O's `__zdebug` refusal
is unchanged. ELF32, big-endian ELF and additional machines remain outside the
container profile.

`tools/test-compression.py` makes gABI and legacy twins of the reader corpus
with objcopy and compares length-framed section bytes with the uncompressed twin.
gABI dumps and symbol dumps use direct oracle agreement on the same file. The
pinned llvm-dwarfdump does not decode legacy `.zdebug` payloads, so separately
named `compression-dump-reference` rows compare those dumps with the oracle on
the uncompressed twin. An allocated-section fingerprint binds both files to the
same program; only the first path header line is normalised. Readelf legacy
twins use a separate section-title-only `.zdebug_` to `.debug_` rule, guarded
against changes to attribute text. Unit tests and real-output subprocess
controls reject changed sniff bytes, a wrong program and an overbroad mapper.
These reference rows are never reported as direct legacy oracle agreement.
Breakpoint/backtrace/locals/print sessions compare with the uncompressed twins
and live gdb. The pinned wolf does not emit compressed sections itself; its
fixtures are compressed by objcopy like the C fixtures.

Stated boundaries that remain:
- The DWARF 5 file-zero ambiguity stays as published; no DWARF 6 rewrite.
- Vendor names appear only when a recorded fixture or a synthetic probe shows them.
- Compact unwind is refused by name (`--unwind-info`).
- Macro and name indexes have no mode yet.
- On hosted CI's macOS job the oracle rows skip by name. No hosted image
  carries the pinned oracle binaries, so those rows are local-record only (README).
- The dump reads one file. Pairing an image with its dSYM by UUID is a reader
  capability (`macho_match_uuid`) that `dump` does not use.

The twelfth mode, `--symbols`, mirrors `readelf --symbols --wide` on ELF and
SDK `llvm-nm --format=darwin --no-sort --debug-syms --no-demangle --no-dyldinfo`
on Mach-O. Both run only as binaries. `sniff-oracle.toml` fixes their argument
vectors, versions and SHA-256 digests. The gate checks the selected binary's
`--version` and bytes before fixture work; a different PATH binary is refused
by name, not silently replaced.

## S2 command/fixture prediction

These are planned command rows, not implemented sniff commands. The current
oracle seed records only the scalar helper stop, arguments, next-line local,
source backtrace and normal continuation under GDB and LLDB.

| Commands | Planned fixture rows |
|---|---|
| run, kill, continue | wolf/scalars, normal exit and a separately owned running inferior |
| break function, file:line, *address; info breakpoints; delete | wolf/scalars and wolf/shared-name, with both module-qualified names and the C main shim accounted for |
| step, next, finish, until | wolf/nested and wolf/loops; exact source-line order |
| bt, frame, up, down | wolf/nested and C/recursion; CFI versus named frame-pointer fallback |
| print, info locals, info args | initialized scalar rows and explicit lupin statement-boundary joins; unsigned boundaries remain a compiler gap |
| x, info registers | C/aggregates and C/pointers; target-width formatting, not host-width inference |

Optimized C inlining and the thread fixture seed later milestones; their
presence in the reader corpus is not S2 command coverage.

## Compiler boundaries

The scalar-types unit has signed `i8` and `int` DIEs for source `u8`, `u64`
and `uint`: the fixture's values 255 and 18446744073709551615 cannot be printed
truthfully using those signed encodings. Correct unsigned type identity and
encoding are needed alongside aggregate types and wolf-owned CFI. The scalar
base-type excerpt and lupin values retain this evidence.

Aggregates, strings, lists, enums and error unions are not described by wolf's
own units. Whole-function fbreg spill locations do not establish declaration
liveness, lexical scopes or live ranges; a variable seen before initialization
is not a verified value. Inline frames and optimized location fidelity remain
separate compiler work. These gaps are recorded, not silently reconstructed
from the source language.

## Evidence boundaries

GDB/LLDB sessions and lupin values are independent binary observations. The
three injected harness failures are wrong-value, wrong-line-order and
missing-frame; source coordinates prevent the C shim from masking frame loss.
A light-slot setup/census observation is not a final heavy-block gauntlet or a
timing measurement. Final-head records and the one-hunk plant are supplied
separately with the PR.

### S2 as implemented

`src/platform/` is the process layer (`linux.lu` for x86-64 Linux, `macos.lu` for arm64 macOS, `arch.lu` for what differs by architecture) and
`src/session/` the debugger: loader, line table, CFI unwinder, DWARF
expression machine, values and formatting, breakpoints, run control,
stepping, and the command interpreter. `src/numfmt/` formats floats exactly.
The platform boundary is the list under "For S3 and S4" in
`notes/sn02-the-linux-core.md`. Boundaries that remain: no CFI from wolf
(frame-pointer fallback), eager DWARF loading, signed encodings for unsigned
wolf types, and the unimplemented commands listed in the note. A backtrace stops at main and, on Linux (gdb the
oracle), at the function holding the program's entry point (gdb's `backtrace past-main` and `past-entry`, both off
by default); a caller at pc 0 is shown there as the outermost frame, as gdb shows one at QEMU's reset vector.

### S3 as implemented

`src/platform/macos.lu` starts the child with `posix_spawn` suspended and with ASLR off, takes its task
port with `task_for_pid`, receives its exceptions on a port set with `task_set_exception_ports`, steps with
`MDSCR_EL1.SS` and reads registers and memory through `thread_get_state` and `mach_vm_*`. Breakpoints are
`BRK #0xf000`. `src/session/arm64.lu` unwinds where no DWARF CFI covers a pc: compact unwind from
`__unwind_info`, a prologue and epilogue analysis, and the x29 chain; `maint frames` names the basis per
frame. The dSYM is paired with the image by UUID. The macOS rows are `tests/macos-rows.json`, run by
`tools/session-mac.py`: rows held to sn02's Linux output (after named normalisations and per-line drops
with reasons) and rows held to lldb facts (a named extraction per fact kind). Boundaries that remain: no
symbolication of system images (dyld, the shared cache) until S6, and no `fork` follow mode (a forked
child is detached when it first traps on an inherited breakpoint, after its original instructions are
written back).

### S4 as implemented

PAX answers ptrace(2), wait4(2), `/proc/PID/mem`, `fork` and `execve` with Linux's request numbers, wait
statuses and register layout, so `src/platform/linux.lu` is also the PAX layer and no new platform module
exists. PAX loads only static `ET_EXEC` files, so sniff for PAX is built static (`tools/build-static-sniff.sh`)
and the session runs on static fixtures (`tools/build-session.py --static`). Their gdb goldens are
`tests/evidence/pax-linux`, taken from the pinned gdb on those builds; `tests/pax-rows.json` names the few
per-line drops. `tools/session-pax.py` boots an image under KVM (pelt as init, boreutils' `cat`, the static
sniff, the fixtures and their sources at the paths the line tables name), types one command line at the
console, splits the console by marker, and compares each row with its golden. The five terminal rows are typed
key by key at sniff's own prompt. The same rows also run on Linux (`pax-rows-linux`). Boundaries that remain:
no `/proc/PID/maps`, `auxv` or `task/TID/stat` on PAX, and `personality` answers ENOSYS (`notes/sn04-sniff-on-pax.md`).

PAX's ptrace answers the debug-register requests a watchpoint makes (POKEUSER of DR0-DR3 and DR7, PEEKUSER and
POKEUSER of DR6) as Linux does, so the watch rows run at PAX's console as well. `tests/pax-probe/dr.c` makes exactly
those calls; its Linux answer is a golden (`tests/evidence/pax-linux/probe-dr.out`), and the console run holds PAX's
answer to it. A row of the PAX set that is skipped for a gap in PAX names the probe that witnesses the gap (`gap` in
`tests/pax-rows.json`); while PAX answers that probe differently from Linux the row is SKIP with the first differing
line, and once PAX answers alike the row is red by name (`skip-stale`) until its skip is removed. A skip for the
harness's own limit says `harness`. `tools/session-pax.py --smp N` (and `PAX_SMP` for `tools/gate-pax`) gives the guest
more than one processor.

### The session's list and help (sniff#11)

`src/session/listing.lu` lists source lines through the reader `step` and `frame` use, in every form of the GDB
manual's "Printing Source Lines" and with gdb's refusals; a frame's printed source line is the one a bare `list`
centres on, and a source file that cannot be read is warned about once, as gdb does. `src/session/help.lu`
answers `help` over `src/session/helptext.lu`, a table generated from the pinned gdb's help output and
restricted to sniff's commands: gdb's names lines, summaries and shared paragraphs, sniff's own paragraphs where
gdb's describe what sniff lacks, and gdb's command names that sniff lacks, which are named as not implemented
yet. At a terminal an empty line repeats the previous one as gdb repeats it. The help rows compare bytes, a
held head, a subset of gdb's lines or sniff's own text, named per row in `tests/session-rows.json`
(`tools/session.py`). Boundaries that remain are listed in `notes/sn06-list-and-help.md`.

### The session's threads and signals (S6)

`src/session/threads.lu` keeps the program's threads all-stop: on Linux and PAX a new thread is traced from its
clone event (`PTRACE_O_TRACECLONE`) and a stop stops every other thread (a SIGSTOP to each by `tgkill(2)`, each
awaited); on macOS the task is suspended at each reported exception and its thread list read then
(`task_threads`). It prints gdb's thread lines, `info threads` and `thread N`, in gdb's three target-id forms on
Linux and PAX and in sniff's own on macOS. `src/session/signals.lu` answers `handle`, `info signals` and `signal`
over gdb's signal table (`src/session/sigtable.lu`, generated from the pinned gdb's `info signals`), with pass
read at the resume. `src/session/libs.lu` unwinds a frame in a shared library by the library's own `.eh_frame` and
names it from the library's symbols. The macOS thread rows are lldb fact rows; the PAX rows run at PAX's console,
where a thread's name is the program's base name until PAX keeps procfs `comm` (pax#322). Boundaries that remain
are listed in `notes/sn07-threads-and-signals.md`.

`src/session/attach.lu` answers `attach PID`, `detach` and `sniff -p PID`: on Linux and PAX by `PTRACE_ATTACH` of
every thread in `/proc/PID/task` and `PTRACE_DETACH` of each, on macOS by the task port, sniff's exception port and
`PT_ATTACHEXC`, with the detach and kill orders a probe measured. A refused attach prints the errno the kernel
gave, after gdb's already-traced warning when another tracer holds the process. A session that ends attached
detaches. The attach rows start the sleeper fixture as the harness's own child and start the debugger once it
blocks; the macOS rows are lldb fact rows, and the PAX rows run at PAX's console. Boundaries that remain are listed
in `notes/sn07-attach-and-detach.md`.

### Core files (S7, Linux)

`src/readers/core.lu` reads an ELF64 x86-64 core: its PT_LOAD segments and the notes of its PT_NOTEs, as spans into
the file, every read bounded and charged. Notes are laid at 8 when the PT_NOTE's p_align says 8 and at 4 otherwise
(gdb's gcore writes p_align 1 and pads at 4); any other alignment is refused by name. The descriptors are decoded
only when a caller asks: threads (NT_PRSTATUS), the process (NT_PRPSINFO), the auxiliary vector and the mapped
files (NT_FILE), at the offsets `tools/abi-probe.c` measures against the C library. `sniff dump --notes` lists a
core's notes as the pinned readelf does. `src/session/core.lu` reads a core as a stopped program, given as
`PROG CORE`, `-c CORE [PROG]` or `core-file CORE`: every memory, register and thread-pointer read goes through
`src/session/source.lu`, which answers from the core when there is one. Memory is a PT_LOAD's bytes, else the bytes
of the file NT_FILE maps there (gcore leaves a library's unmodified text out of the core), else unreadable. A
position-independent program is placed only when its build ID is the core's (no symbol of it is shown otherwise),
where a program loaded at its own addresses keeps its symbols, as gdb does. `info proc mappings` lists NT_FILE
over a core, which the pinned readelf declines to decode. The rows take every core afresh with the
pinned gdb's `gcore` and hold sniff to gdb's session over the same core, on the Linux set and, for the static
builds' cores, at PAX's console.

### Core files (S7, macOS)

`src/readers/macho_core.lu` reads an arm64 MH_CORE as lldb's `process save-core` writes it: its LC_SEGMENT_64
segments, one LC_THREAD a thread with its flavours walked by their counts (ARM_THREAD_STATE64, ARM_EXCEPTION_STATE64),
and its LC_NOTEs. The layouts are the SDK's declarations, held by `tools/abi-probe-macos.c`. Two notes have no
declaration and were derived from lldb's own cores against lldb's `image list` (tests/s7-macho-prediction.json):
`all image infos`, the images with their paths, UUIDs, load addresses and segments, the program first; and
`addrable bits`. Every cap (load commands, segments, threads, flavours, a flavour's words, notes, images, a path's
bytes, an image's segments, the work) is the caller's, and a reader unit row holds each at its value and one past it.
`src/session/core.lu` reads such a core as a stopped program with the forms an ELF core has. Its segments are its
memory, and the program's own sections the memory it leaves out. The program is the image list's first image: one
given whose UUID differs is not placed, and with none placed the file the core names is read. The thread that
stopped is the one whose exception class is a stop (a breakpoint is SIGTRAP, a data abort SIGSEGV). The system
libraries' text is in the dyld shared cache, neither in the core nor in a file, so their frames have no name, as live.
The rows take every core afresh with the pinned lldb, under the take's own directory, capped at 64 MiB and deleted at
the end of the take; they hold sniff, over the take's own core, to the facts lldb gave over the capture's core of the
same stop. A stack word is compared as its distance from its frame, because a core's stack sits where the lldb that
wrote it put it: the gate's lldb is `/usr/bin/lldb` on every Mac (the harness's own PATH), a shim whose four added
variables move the stack 352 bytes from where the evidence's `xcrun --find lldb` put it. The return address the
memory row reads is compared as it is: lldb starts the program without address randomisation. The refusals of run control are held by
the Linux set's `core-gcc-refuse-*` rows, run over a Mach-O core of the clang build of the same program; anything
macOS-specific in how a refusal is reached is held by the macOS `expect` rows. Hosted macOS skips these rows by name
(they need the pinned lldb to write their cores): the Mac's record is their only evidence.

### Remote targets (S8, PR 1)

`src/remote/` is the client side of the GDB remote protocol, from the GDB manual's nodes alone (docs/SOURCES.md).
`packet.lu` frames and decodes packets (the checksum, acknowledgments and no-ack mode, the `}` escape, `*`
run-length decoding, hex, the standard replies), each cap the caller's: a packet's size, a reply's, resends and a
reply's time, each held by a unit row at its value and one past it. `tdesc.lu` reads a target description: the XML
subset a register file needs, inclusions resolved in place, register numbering and the `g` layout, and refuses one that
lacks `org.gnu.gdb.i386.core`'s registers. `link.lu` is one TCP connection (std.net) holding the socket's descriptor,
so a session can read a stopped target through a borrowed value; it reads a byte at a time and scans a packet once it
is whole. `client.lu` is the connect sequence (qSupported, the description, the threads), registers by `g`, memory by
`m`, software breakpoints by `Z0` (decided by the stub's reply alone), hardware breakpoints and watchpoints by `Z1` to
`Z4`, resumption by vCont (or `c` and `s`), stop replies with console output, the interrupt byte, a thread's extra
information, and `D`, `k` and closing the connection. A stand-in stub over the loopback drives the unit rows.

`src/session/remote_target.lu` makes a remote target the session's third source of a stopped program's memory and
registers (`src/session/source.lu`), beside a process and a core: `target remote HOST:PORT` (`:PORT`, `tcp:`), with
the pinned gdb's refusals, `disconnect`, `detach`, `kill`, `info threads`, breakpoints, `hbreak` (a remote target's
`Z1`; on a process or a core sniff refuses it by name), stepping, `finish`, the interrupt (a terminal's SIGINT sent on
as 0x03) and watchpoints. The register slots are Linux's x86-64 `user_regs_struct`, filled by name from the
description. The kernel rows (`tests/remote-rows.json`, `tools/session-remote.py`) boot PAX's console image under
QEMU's gdbstub at one processor, the processor frozen at reset, and hold sniff's terminal transcript to the pinned
gdb's: a golden is written only when a second capture on its own boot holds it, and each normalisation is declared
per row and replaces a value in a line that must be there.
- **The interrupt's stop** (`interrupt-stop`, in `remote-kernel-interrupt`, `remote-kernel-detach-signalled` and
  `remote-kernel-disconnect-signalled`) is recorded on a `LOCATION` line and never gated.
  - Where the byte stops the kernel is the machine's choice. In 404 measured stops, 399 were at the instruction after
    `pax_idle`'s `hlt`, and the rest were in the timer path, the interrupt entry and another kernel thread.
  - The rule's assertions must hold first: the byte was sent while the target ran; the stop is SIGINT's; the frame names
    the function that holds its address; where threads are listed, the thread line agrees with the stop; a halted
    processor sits just past a `hlt`; the session goes on; and after a disconnect the reconnect finds the same frame.
  - The function is found in the kernel binary's own DWARF and ELF symbols, read by the pinned `llvm-dwarfdump-18` and
    `readelf`. Each subprogram's own address range is used, since the kernel's compilation units carry none. A missing
    or unpinned tool is refused by name.
  - What the rule gives up: a stop in an unusual but real place is never red.

The rows run under KVM and TCG on the record host (`tools/gate-remote`); a host with no kernel image skips them by
name with the count held (`tools/gate`), as does the
Mac, whose build has no x86-64 register, CFI or call tables for the kernel. Boundaries that remain: no assignment
(`set var`) to memory or registers, no `<flags>` types in `info registers` (three rows wait for these as named
skips), and no Mac build for the kernel rows.

### The remote stub (S8, sniff-server)

`src/sniff_server.lu` and `src/server/` are the stub side of the same protocol, from the same manual nodes:
`sniff-server [--non-loopback] [HOST]:PORT PROG [ARGS...]` starts PROG stopped at its first instruction under
`ptrace(2)` and serves it to one client. The protocol has no authentication, so the address is loopback unless the
caller names another and asks for it with `--non-loopback`; a second client while one is attached gets an error reply
naming that and is closed once its acknowledgment is read (closed with that byte unread, the connection would end in a
reset). `requests.lu` parses the requests and the listen address, `replies.lu` writes the stop
replies (signal numbers from `tests/server-signals.tsv`, each measured under the pinned gdbserver; an unmeasured one
is refused by name), qSupported's reply, the thread list with names and the stub's own target description (core, SSE
and segment features, EFLAGS's flags from the processor manual), `x87.lu` turns FXSAVE's abridged tag byte into gdb's
full tag word and back, and `serve.lu` is the loop: one wait on the client and the listening socket (none at all while
the program is stopped, a 100 ms one while it runs, so an interrupt is answered within that), breakpoints by `int3`
with `swbreak`, hardware breakpoints and watchpoints in the debug registers, the registers read by `g` and `p` and written by
`P` (the x87 and SSE ones through the FXSAVE area) and by `G` (the general ones), threads in all-stop (each new one traced from its clone, every other
running thread halted before a stop is reported; the thread list with each thread's name; `T thread-id` answered
while the thread lives), `D` (every breakpoint and watchpoint out, every thread let go) and `k`. PAX answers PTRACE_SETFPREGS with EIO, so there the stub answers an x87 or SSE write with an error reply.

The server rows (`tests/remote-rows.json`, kind `server`) hold the stub to the pinned gdbserver run beside it in the
same container, on the same static fixture: packet by packet for the address rules, the one-client rule, the idle
cost and the interrupt's latency (each row states its number), the debug-register breakpoint, the SSE write, the tag
word, the threads and the detach, and through the pinned gdb for seventeen session rows, gdb's transcript through the
stub equal to its transcript through gdbserver after six named normalisations: `host-io` (only through gdbserver,
which offers Host I/O, does gdb read a separate debug file over the connection and warn that file transfers can be
slow), `inferior-name` (gdbserver's multiprocess names the inferior by its pid), `port` and `thread-id` (each run's
own), `spin` (the session set's own rule for the workers fixture's spinning threads) and `thread-table` (the padding
`info threads` gives gdbserver's longer thread ids). The packet rows speak to both stubs as gdb does (`?`, then `Hg`)
and read and write registers by `g` and `G`, the replies decoded as the manual says (run length, the escape):
gdbserver answers `p` and `P` with the empty reply, so those two are checked only by the stub's own rows. Three
rows are the stub's own, with no oracle, each a measured difference named: `server-detach-leftover` (`D` with
breakpoints still set: the stub takes them out; gdbserver leaves them, and its program never ends on its own),
`server-fp-tag-zero` (a register in use holding zero is tagged zero, 01, by the processor manual's table for the
full tag word; gdbserver tags every register in use valid) and the `p`/`P` reads and writes. A row's FAIL is its own
comparison or a fault named as one (`fault:`: a driver exception, a stub that never listened, a side's silence), and
a red is never a fault. gdbserver's transcript taken twice is held equal too, and every run names gdbserver and gdb by version and
SHA-256. One fixture, `step-gcc-calls`, is also held through the stub to the pinned gdb's native golden for the same
static build, with two lines dropped by name from the stub's side alone, both gdb's own on a remote target:
`connect-stop` (the stop at the first instruction a remote target reports on connecting) and `remote-kill` (gdb's
line on leaving a remote target at the end of batch mode). The kind `server-pax` rows run the stub, built static, in PAX's console image under KVM, reached through a
port QEMU forwards from the host's loopback (retried every 0.5 s for up to 60 s, twenty times the first round trip
measured there), and hold seven session rows to gdbserver on Linux with the PAX set's `stack` rule as well, plus the
SSE write's refusal. Hosted Linux runs the server rows (`tools/gate`); the record host runs the PAX ones
(`tools/gate-pax` builds the image, `tools/gate-remote` boots it); every other host skips them by name with the
counts held. Boundaries that remain: no multiprocess, Host I/O, non-stop or `vCont;t`, no Mac build of the stub, and
on PAX no x87 or SSE register writes.

Every load base comes off an address through `file_address` (a census in `tests/test_session.py` holds that no other
code subtracts one): an address or pc below a moved program (`x/2xg 0`, a call through a null function pointer) finds
nothing instead of trapping. A frame at a pc in no known code takes its caller from the top of the stack on x86-64,
and on arm64, at a pc whose instruction cannot be read, from the link register with the frame unchanged, as the pinned
gdb and Apple's lldb name the calling function there.

### Four-processor kernel sessions (S8b, first unit)

On Linux, a remote connection keeps every processor from the stub's thread list, its original order and selected
identity. Plain positive thread IDs are bounded at 1,024 and decoded before the session is made; duplicate aliases,
invalid IDs and an unlisted current thread are refused. Selecting a processor sends `Hg` and invalidates both the
register and frame views. A stop's `thread:` selects its owner before the next read; `vCont;s:THREAD` steps that
processor alone. Another processor poised at a conditional breakpoint is not stepped past merely because its PC
matches: only a processor that actually reported its stop is eligible, so an unreported hit still evaluates its
condition. A pure counterexample row holds that distinction and keeps native-process eligibility unchanged.
Only the thread table adds `qThreadExtraInfo`; current-thread and switching lines use the plain ID.

`tests/remote-smp-rows.json` and `tools/gate-remote-smp` hold enumeration, selection and invalid selection, a
conditional stop on a secondary processor, that processor's instruction step, and reconnect at reset to GDB under
KVM and TCG. The current kernel/image and the two source files used at the stops are digest-bound in
`tests/s8b-inputs.json`; the original binding remains in `tests/s8b-prediction.json`. The staged commit mounts at
`/pax`, the kernel's compilation root, and staging dates the source files and kernel copy at the commit time.
The condition derives CPU index 1's record from PAX's own `CPUS + SPAN`, with changed inputs refused as input faults.
The stop, step and reset reconnect goldens each require five agreeing boots per accelerator. Each accelerator keeps
its own literal golden: KVM reports reset APs as running, TCG as halted. No processor identity or frame is normalized.

A reconnect after start-up selects the BSP, whose stopped frame is incidental. That row prints one unjudged
processor-count/selection observation rather than comparing its frames. The judged reconnect instead steps the BSP
once at reset, selects an AP with a different PC, reconnects and checks the fresh selection and all four processors.
These are QEMU processors, not the kernel's scheduled tasks. Every remote row stores its command outcomes in a
`.driver.json` file. An unexpected timeout is a driver fault, even if its rescue interrupt produces a prompt and a
transcript difference; fault classification precedes comparison. Mac-host cross-architecture debugging remains open;
this unit does not complete S8.

### The debug adapter's base protocol (S9, `sniff --dap`)

`sniff --dap` speaks the Debug Adapter Protocol on standard input and output, and nowhere else. The protocol has no
authentication, so there is no listener. `src/dap/` holds it:
- **`frame.lu`** reads the base protocol: header fields ended by `\r\n`, `Content-Length` read in any case, any other
  field ignored, then the content part. Each refusal is by name: no length, a bad length, a broken header, a header
  line over 4,096 bytes, more than 32 fields, a content part over 64 MiB, and input that ends inside a message. A
  refused reader stays refused.
- **`proto.lu`** decodes the envelope over std.json and writes responses and events.
- **`serve.lu`** is the server:
  - `initialize` is answered with exactly the nine capabilities sniff's rows hold, each of which the pinned gdb also
    declares;
  - `disconnect` ends it with exit 0;
  - any other request is answered `success: false`, naming it;
  - a body that frames but is not a message is reported on standard error and skipped;
  - broken framing, or input that ends inside a message, ends it with exit 1.

The rows are of two kinds:
- **Units** (`src/dap_test.lu`, nine rows, natively and on the checked machine). Every cap has a row at its value and
  one past it.
- **The DAP rows** (`tests/dap-rows.json`). `tools/session-dap.py` runs them: a scripted client that starts
  `sniff --dap` afresh for each row, records every message both ways, and holds the answers to the row's
  expectations. Six rows are sniff's own, with the specification as their oracle and no program run.
  - The client's own units run it against a stand-in adapter: a red is the row's comparison, while a timeout, an
    adapter that ends early, or a body that is not JSON is a fault named as one.

### Sessions over the debug adapter (S9, `sniff --dap` with a program)

The protocol's requests run on the same session the command language does (`src/session/dapserve.lu`), and what a
stop shows is read from the records `bt`, `info args`, `info locals` and `print` print (`src/session/views.lu`):
- **The views.** A frame is a record (its level, pc, name, arguments, file, path, line and library) whose text is
  gdb's frame line; a variable is a record (name, value text, type, and its children's counts) whose text is
  `name = value`. The command language prints from them, so its rows hold the text unchanged.
- **Launch.** `launch` loads the program and answers; `configurationDone` starts it, as the specification's
  configuration sequence has it (the pinned gdb starts it at launch: rows name that `launch-start`).
  `stopAtBeginningOfMainSubprogram` is a temporary breakpoint at main, made at launch as the pinned gdb makes it (so
  it is breakpoint 1). `cwd` is entered by sniff itself before the program is read, as gdb's `cd` is, so a relative
  program is found from it and the program starts there. `env` is the program's whole environment: exactly the
  object, plus `PWD` as the shell the pinned gdb starts a program through adds it (measured). `stopOnEntry` is refused
  by name.
- **Attach.** `attach` with `pid` traces the running process as `attach PID` does, stops it where it is, and reports
  it at once: `initialized`, `process` (start method `attach`), each thread started, and `stopped` with reason
  `attach`. Its `program` names the executable (sniff reads no /proc link for it). A disconnect lets the process go,
  untraced, unless `terminateDebuggee` asks for its end; one that comes while the process runs interrupts it first,
  and is answered at once with no event, as gdb answers it. `attach` with `target` connects to a remote stub as
  `target remote` does (QEMU's gdbstub on the record host): the process is not local and has no id, each thread is
  named by the stub's thread information, a pause sends the stub the interrupt byte, and a frame outside the
  program's image has no `moduleId`. `coreFile` is refused by name: the pinned gdb answers an attach with a core
  "attach requires either 'pid' or 'target'", so no row can hold sniff to one (the row returns when the pinned
  oracle takes cores).
- **The program's streams.** Its standard output and error are pipes whose bytes come out as `output` events; its
  standard input is /dev/null. Nothing it writes reaches the protocol stream.
- **While it runs** the session waits on the program and on standard input together (a wait that never blocks, then
  50 ms on the descriptors, on Linux; a remote target's stop reply in 100 ms waits): `pause` interrupts it with SIGINT
  (a remote target with the interrupt byte) and is reported reason `pause`; `threads` is
  refused notStopped; `disconnect` and `terminate` kill it and are answered once its end is reported.
- **What a stop reports** follows the pinned gdb's transcripts: a `breakpoint` changed event for each counted hit,
  then `stopped` (breakpoint with the ids hit, step, signal, or pause); the end is each thread's `exited`, `exited`
  with the exit code (0 when a signal or a kill ended it) and `terminated`. Frames count from 0 at the innermost;
  scopes are the arguments and locals when there are any, then the registers; references are given out per stop.
  `evaluate` runs the command language in the repl and answers with its text, and answers any other expression as a
  variable. A type is spelled as gdb prints it: gcc's `short int`, `long int` and `long unsigned int` are `short`,
  `long` and `unsigned long`, as clang records them (the command language's type names follow the same spelling). A
  pointer has the value it points at as its one child, except a pointer to char, which is a string and has none.

The rows held to gdb (`compare: gdb` in `tests/dap-rows.json`) run over gcc's and clang's session builds on Linux and
compare with the pinned gdb's DAP transcripts (`tests/evidence/dap/`), taken twice by `session-dap.py capture` and
kept only when the two agreed. Normalising names ids by first appearance, addresses, process ids and the repository's
root, and leaves out module events; the named differences are `launch-start`, `registers-scope`, `breakpoint-echo` and
`interrupt-stop`. On macOS those rows are skipped by name and their count is held (macOS follows in a later change).

The attach rows start the sleeper fixture as the client's own child, wait until it sleeps in its nap, attach by its
pid, and after the disconnect read the sleeper's own last line (`done 500`: the debugger left it unharmed); one
disconnects while the sleeper is stopped, one while it runs. The cwd and env rows run `c/where`, a program that reads
its working directory, `SNIFF_ROW` and its environment's size and sorted names into globals before it calls `seen()`.
Both stop in main first (`stopAtBeginningOfMainSubprogram`): the pinned gdb starts a program at launch and answers a
breakpoint request only at a stop, so without it a program this short can end before the breakpoint is in. Where gdb
answers that request (at a library's load, or at the stop in main) follows the host's load; only the second echoes
gdb's own `Breakpoint N at` line, which the rows name (`breakpoint-echo`). `tests/dap-race/` keeps a recorded take of
each side, and the client's units hold the comparison to them, so every gate exercises the difference.
The target row (`"needs": "kvm"`) boots PAX's console image through PAX's `tools/qemu-run` with QEMU's gdbstub on a
free port and attaches to its kernel; where the pause after a `continue` finds the machine is timing's, so that stack
is named (`interrupt-stop`: a `LOCATION` line, never compared). Only the record host boots it (`tools/gate-remote`'s
`dap-target-kvm`); every other gate host skips it by name, its count held.

