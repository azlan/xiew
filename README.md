# xiew

A Hiew clone — hex editor and multi-architecture disassembler
(x86/x86-64, ARM, ARM64) with the look and feel of the DOS original.
It ships three frontends over one shared, platform-independent editor
core: a native Wayland GUI on Linux (built on the bundled
[wlgui](wlgui/) library), a pure Win32 (GDI) frontend for Windows
([gui/windows/](gui/windows/); cross-builds with MinGW from Linux,
and the 32-bit build even runs on Windows XP), and a Linux terminal
frontend ([gui/terminal/](gui/terminal/)) that needs nothing but
POSIX termios/ANSI.

**Highlights**

- Three views (Hex / Code disassembly / Text) with Hiew's read-mode
  safety model, exact Hiew 8.x F-key bars (including the Alt/Ctrl/
  Shift variants while a modifier is held), and syntax-colored
  disassembly (cyan mnemonics, white registers, magenta immediates,
  green memory operands, yellow import names). Code view uses
  Hiew's fixed-width continuous opcode column, branch keys
  (`1`–`9`, `A`–`Z`), destination markers, and the `; -^-^…`
  separator after `ret`.
- Executable parser and `F8` header browser for ELF, PE/COFF
  (PE32/PE32+ and plain `.obj`), DOS MZ, NE, LE/LX, NLM, and Mach-O:
  sections, imports (with filters and reference search), exports,
  TLS callbacks, resources and their string tables, PE base
  relocations, load-config (SEH/CFG) fields, Rich header and PDB
  path, ELF symbols and needed libraries — imports resolve to names
  in code view, including through import thunks. Parsing follows
  pefile's edge-case rules and never chokes on truncated or hostile
  input.
- Working set of Hiew power tools: block operations and block
  colors, per-view bookmarks, search with wildcards + replace, a
  subset assembler, the Crypt interpreter, keyboard macros (with
  timed playback), names/comments, a strings browser, Xlat
  translation tables with a glyph-chart dialog, and a 64-bit
  calculator.
- Multi-file buffers (`Tab` to cycle, `Ctrl+BkSp` history manager).
- The same backend runs headless: `ctest` exercises it with
  synthetic fixtures built entirely in code — no display or binary
  test files needed.

## Build

Requirements: CMake ≥ 3.16, a C++17 compiler, and pkg-config packages
`cairo`, `wayland-client`, `xkbcommon`, plus `wayland-scanner` and the
`wayland-protocols` XML files. Capstone 5 is loaded at runtime
(`libcapstone.so.5`); if it is unavailable the disassembler view falls
back to `.byte` rows (consecutive `90` NOPs still pack into one row).

```sh
cmake -S . -B build
cmake --build build -j
ctest --test-dir build        # backend logic test (no display needed)
./build/xiew path/to/binary   # run (several files may be given)
```

Running with no argument opens an empty editor; pass one or more file
paths to open them as buffers (`Ctrl+F11`/`Ctrl+F12` cycle the
command-line files). Hiew's `/o` switches are honored too — `/oh`
(hex), `/oc` (code), `/ot` (text), `/oep` (open at the entry point),
`/oc=oep` — e.g. `./build/xiew-term /oc=oep path/to/binary`.

### Windows (MinGW cross-compile from Linux)

With `mingw-w64` installed, the pure-WinAPI frontend cross-builds with
the bundled toolchain file — no Wayland/Cairo dependencies:

```sh
cmake -S . -B build-win \
  -DCMAKE_TOOLCHAIN_FILE=cmake/mingw-w64-x86_64.cmake \
  -DCMAKE_BUILD_TYPE=Release
cmake --build build-win -j
wine64 build-win/xiew.exe path/to/binary   # GUI smoke test under Wine
wine64 build-win/xiew_backend_test.exe build-win/xiew_backend_test_sample.bin
```

The resulting `xiew.exe` is statically linked (no MinGW runtime DLLs
needed). It is Per-Monitor DPI aware (V2): on HiDPI displays the font
and all geometry scale crisply, and dragging the window between
monitors with different scaling (or changing display scaling) resizes
and re-lays-out via `WM_DPICHANGED` instead of Windows stretching a
bitmap. Drop a Capstone 5 `capstone.dll` next to it for real
disassembly; without it the Code view falls back to `.byte` rows, same
as on Linux without `libcapstone.so.5`. (The few backend checks that
assert on decoded instructions need that DLL to pass under Wine.)
Capstone ships no official v5 Windows binary (the v6-alpha installers
have a different ABI), so build the DLL from source with the same
toolchain (x86 + ARM + ARM64 enabled, matching xiew's disassembler
machines):

```sh
git clone --depth 1 --branch 5.0.6 \
  https://github.com/capstone-engine/capstone.git /tmp/capstone-5.0.6
cmake -S /tmp/capstone-5.0.6 -B /tmp/capstone-build \
  -DCMAKE_TOOLCHAIN_FILE=$PWD/cmake/mingw-w64-x86_64.cmake \
  -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON \
  -DCAPSTONE_X86_SUPPORT=ON -DCAPSTONE_ARM_SUPPORT=ON \
  -DCAPSTONE_ARM64_SUPPORT=ON -DCAPSTONE_BPF_SUPPORT=OFF \
  -DCAPSTONE_EVM_SUPPORT=OFF -DCAPSTONE_M680X_SUPPORT=OFF \
  -DCAPSTONE_M68K_SUPPORT=OFF -DCAPSTONE_MIPS_SUPPORT=OFF \
  -DCAPSTONE_MOS65XX_SUPPORT=OFF -DCAPSTONE_PPC_SUPPORT=OFF \
  -DCAPSTONE_RISCV_SUPPORT=OFF -DCAPSTONE_SH_SUPPORT=OFF \
  -DCAPSTONE_SPARC_SUPPORT=OFF -DCAPSTONE_SYSZ_SUPPORT=OFF \
  -DCAPSTONE_TMS320C64X_SUPPORT=OFF -DCAPSTONE_TRICORE_SUPPORT=OFF \
  -DCAPSTONE_WASM_SUPPORT=OFF -DCAPSTONE_XCORE_SUPPORT=OFF
cmake --build /tmp/capstone-build -j
cp /tmp/capstone-build/libcapstone.dll build-win/capstone.dll
```

With that DLL present all backend checks pass under Wine too.
(Any Capstone 5.x `capstone.dll`/`libcapstone.dll` works — the Python
`capstone` wheel for Windows also bundles one — but avoid random
DLL-download sites.)

#### 32-bit build for Windows XP

With the 32-bit MinGW-w64 toolchain installed (Fedora:
`mingw32-gcc-c++`; Debian/Ubuntu: `mingw32` / `g++-mingw-w64-i686`),
the same commands with the i686 toolchain file produce a PE32
`xiew.exe` (subsystem 5.01, statically linked) that runs on
Windows XP and later:

```sh
cmake -S . -B build-win32 \
  -DCMAKE_TOOLCHAIN_FILE=cmake/mingw-w64-i686.cmake \
  -DCMAKE_BUILD_TYPE=Release
cmake --build build-win32 -j
```

Build `capstone.dll` with the i686 toolchain file instead of the
x86_64 one and drop the 32-bit DLL next to the 32-bit `xiew.exe`
(the 64-bit DLL won't load). The XP target is enforced at compile
time (`_WIN32_WINNT=0x0501`); post-XP APIs xiew needs (per-monitor
DPI) are resolved dynamically and degrade gracefully, and
`GetTickCount64` is replaced by a `GetTickCount`-based wrapper.
Per-monitor DPI awareness doesn't exist on XP — the font follows
the system DPI setting instead.

### Linux terminal

A third frontend runs in a plain terminal (no GUI libraries —
POSIX termios/ANSI only, same backend):

```sh
cmake -S . -B build && cmake --build build -j
./build/xiew-term path/to/binary
```

It uses the alternate screen, truecolor/256-color output
(auto-detected from `COLORTERM`/`TERM`, so colors don't depend on
the terminal's theme), SGR mouse reporting
(click/drag select, wheel, PercentBar and bottom-bar clicks,
dialog clicks, right-click to close a dialog), OSC 52 clipboard,
and handles resize, `Ctrl+Z` suspend, and clean terminal restore
on exit. Keyboard repeat comes from the terminal's own settings.
In a terminal that speaks the Kitty keyboard protocol (Konsole
does — its profile option "Kitty keyboard protocol"; also kitty,
WezTerm, foot, ghostty, …), `xiew-term` negotiates it at startup
so a plain tap of `Alt`/`Ctrl`/`Shift` switches the bottom F-key
bar to that modifier's labels while held, just like the GUI
frontends; in terminals without it, the modifier bars appear on
combo presses only (a lone modifier tap sends nothing there).

## Usage

The screen echoes Hiew: a grey top bar (filename/flags left, format +
virtual address right), offset gutter, hex bytes grouped in fours with
an ASCII pane — or, in Code view, opcode hex plus syntax-colored
disassembly with branch annotations (`--↓3`), destination markers
(the number at the left of a mnemonic), and resolved import names —
and a bottom F-key bar. Holding `Alt`, `Ctrl`, or `Shift` swaps the
bottom bar to that modifier's F-key labels (e.g. Alt: Global/FilBlk/
CryBlk/ReLoad/String/Direct/Table…), exactly as in Hiew; releasing
the modifier restores the plain bar.

You start in **read mode** (stray keystrokes never edit the file).
Press `F3` to enter edit mode: `Esc` discards the edit session,
`F9` (Update) saves it and leaves edit mode.

### Views and navigation

| Key | Action |
| --- | --- |
| `Enter` (read mode) | Cycle Hex → Code → Text |
| `F4` | Mode menu (jump directly to a view) |
| Arrows, `PgUp`/`PgDn`, `Home`/`End` | Move (in Code view, by instruction) |
| `Ctrl+Home` / `Ctrl+End` | Start / end of file (every view) |
| `Ctrl+PgUp` / `Ctrl+PgDn` | Shift the screen by one line |
| `Ctrl+Left` / `Ctrl+Right` | Shift the Hex/Text screen horizontally; in Code view, shrink/grow the opcode column |
| `1`–`9`, `A`–`Z` (Code view) | Follow the annotated branch; `0` returns |
| `Backspace` (read mode) | Return to the previous location |
| `/` (Code view) | Resynchronize disassembly at the cursor |
| `F5` | Goto — hex (`2C`), decimal (`44t`), octal (`17o`), binary (`1010i`), `0x` prefix, leading-zero octal, relative (`+64`, `-10t`), virtual address (`.140001000`); `PgDn` in the dialog shows entry history |
| `+` / `-` / `Alt+1..8` | Bookmarks (per view, max 8): save / restore current / jump by number (`Alt+-` delete, `Alt+0` clear) |
| Mouse | Click to place the cursor / switch pane; drag to select bytes; wheel scrolls; PercentBar click jumps by percent, wheel on it pages, wheel-click returns, double-click marks a block |

### Read-mode F-keys

`F1` Help · `F2` PutBlk (write block) · `F3` Edit · `F4` Mode ·
`F5` Goto · `F6` DatRef/Refer · `F7` Search · `F8` Header ·
`F9` Files · `F10` Quit · `F11` Hem · `F12` Names

| Key | Action |
| --- | --- |
| `F6` | DatRef (Hex/Text: find the cursor address stored as data) / Refer (Code: find call/jmp to cursor); `Ctrl+F6` next match; `Shift+F6` move block |
| `F8` | Header dialog for ELF/PE files (see *Executables* below) |
| `F9` | Files dialog (see *Files and buffers* below) |
| `F10` | Quit (asks to save first when modified: `Y` saves+quits, `N` quits discarding, `Esc` cancels) |
| `Shift+F9` / `Shift+F10` | Offsets-under-cursor table / follow the offset under the cursor |
| `Ctrl+F1` | Cycle opcode size 16/32/64 (in ARM mode: toggle Thumb) |
| `Shift+F1` | Toggle disassembler machine x86 ↔ ARM (four top-bar modes: 16/32/64/a32; ARM64 files auto-select ARM64) |
| `Alt+F1` | Toggle VA / file-offset display |
| `Alt+F6` | Strings dialog (see below) |
| `Tab` | Next open file buffer |
| `Ctrl+BkSp` | File-history manager |

Modified variants of block keys: `Ctrl+F2` read block from a file,
`Alt+F2` fill block with a pattern (or NOP the current instruction in
Code view), `Shift+F2` delete block, `Shift+F5` copy block,
`Shift+F3` insert N zero bytes at the cursor.

### Edit mode

The edit-mode F-key bar is different, as in Hiew:
`F1` Help · `F2` Asm (Code only) · `F3` Undo · `F4` Byte · `F5` Word ·
`F6` Dword · `F7` Crypt · `F8` Xor · `F9` Update · `F10` Trunc

| Key | Action |
| --- | --- |
| `Tab` | Switch hex ↔ ASCII focus (Code: hex opcodes ↔ assembler) |
| Type hex digits / characters | Edit byte(s) (ASCII pane in Text view and in Hex with ASCII focus) |
| `F3` | Undo the last edit |
| `F4`/`F5`/`F6` | Bit-edit byte/word/dword (Left/Right move bit, `F2` invert, `F3` restore original bit, `F9` leave bit mode) |
| `F7` | Crypt dialog (see below) |
| `F8` | Xor the block (or byte at cursor) with a hex pattern |
| `F9` | Update: save changes and leave edit mode |
| `F10` | Trunc: shorten the file at the cursor |
| `Esc` | Discard the edit session |
| `Ins` | Toggle insert/overwrite typing |

In Code edit mode, `Enter`/`F2` (or typing with assembler focus
active) opens the assembler line for the instruction at the cursor —
a subset assembler supporting common integer instructions with
register/immediate/memory operands (including RIP-relative) in
16/32/64-bit modes. `F2` in that dialog toggles opcode size,
`F4` cycles mnemonics sharing the typed prefix.

### Blocks

`*` marks a block (move to extend, `*` again to close; the block is
the same selection Shift+arrows makes). `Ctrl+*` extends to the whole
file, `Alt+*` resizes the block start to the cursor, `[`/`]` jump to
its ends. `F2` writes it to a file, `Ctrl+F2` reads a file into it,
`Alt+F2` fills it with a repeating pattern (in Code view without a
block it NOPs the current instruction), `Shift+F2` deletes it,
`Shift+F5` copies it at the cursor, `Shift+F6` moves it.
`Ctrl+C` copies the selection as hex to the clipboard.
`Alt+M` colours the block (DOS palette; persisted in a
`<path>.cmarkers` sidecar), `Shift+Alt+M` colours it randomly,
`Alt+N`/`Shift+Alt+N` jump between coloured blocks.

### Search and replace

`F7` searches a hex pattern (`DE AD`, `?` = nibble wildcard) or plain
text with wildcards (`?` any char, `*` any run, `{ABC}`/`{A-C}`/
`{!ABC}` classes). In the dialog: `F2` direction, `F4` scope
(file/block), `F5` go to last found, `F6` UTF-16 even/odd offset,
`F7` assembler instruction search. `Ctrl+Enter`/`Shift+F7` repeats,
`Alt+F7` toggles direction. `Ctrl+F3` is search & replace
(fixed-length patterns; honors the same scope/parity settings).

### Files and buffers

`F9` opens the Hiew-style file explorer over the current file's
directory (cwd when none loaded): `..` pinned first, directories
before files, columns *Name | Size | Attr | Date | Time* with the
directory path on the top border. `Enter` opens a file (preserving
other open buffers), enters a directory, or goes up on `..`;
`F2` toggles hidden (dot)files, `F3`–`F7` sort by
name/ext/time/size/unsorted, `F8` reverse, `F9` recent-files list,
`F10` name filter (`*.txt`, `prefix*`, or substring).
`Insert` creates a new file, `Delete` deletes the file under the
cursor, `Alt+F4` re-reads the directory, `Alt+F1`/`Alt+F2` go to
the root, `Ctrl+\` root, `Ctrl+PgUp` parent, `Ctrl+F10` home,
`Ctrl+F1`/`F3`/`F5`/`F7` store the current path in a slot and
`Ctrl+F2`/`F4`/`F6`/`F8` retrieve it, `Alt+F3` opens a device/path.

Every opened file is a buffer with its own cursor/view state:
`Tab` cycles buffers, `Ctrl+BkSp` opens the file-history manager
(F2 path toggle, F5 mark, F8 delete entry, Ctrl+F8 clear),
`Alt+F10` closes the current buffer back to the previous one,
`Alt+F4`/`Ctrl+F4` reloads the current file from disk.

### Names, comments, strings, calculator

- `;` adds/edits a comment at the cursor (shown in Code view and the
  status line); `Shift+F12` names the location; `F12` opens the
  Names window (sort by local/global/name, filter, clear,
  load/store/import/export as text lines). Names persist per file
  in a `<path>.names` sidecar, autoloaded on open.
- `Alt+F6` lists strings (ASCII or UTF-16 even/odd; `+`/`-` min
  length, `F2` offsets, `F6` type, `F9` filter, `F10` store);
  `Enter` jumps to a string, or finds its references in Code view.
- `Alt+=` is the 64-bit calculator: C-style operators, multi-base
  numbers (`…h/…t/…o/…i`, `0x`, leading-0 octal), packed strings
  (`"A"+1`), and `@B/@W/@D/@Q/@o/@O` reads of the value at the cursor.
  Its value persists between openings.

### Crypt and macros

- `Alt+F3` (or `F7` in edit mode) opens Crypt: a tiny interpreter
  over the marked block (or the unit at the cursor) with commands
  `mov/xor/add/sub/rol/ror/and/or/xchg/neg/mul/div/loop` over
  registers. `Enter` an edit command, `Ins` insert, `Del` delete,
  `+/−` move the instruction pointer, `F2` unit size,
  `F3` direction, `F4` clear, `F5` clear registers, `F6` next error,
  `F7` apply, `F9`/`F10` store/load program, `F11` trace one command.
- `Ctrl+.` records/releases Macro0, `Ctrl+0`–`Ctrl+8` play macros,
  `Ctrl+-` opens the macro manager (rename, delay, loop
  `Alt+F1`, abort-on-search-failure `Alt+F2`, store/load, reorder).

### Text view extras

`F2` toggles line wrapping, `F6` cycles the line-feed convention
(LF/CRLF/CR) used for wrapping, `F8`/`Alt+F8` (any view) selects a
translation table — As Is, CP437, Latin1, CP1251, Unicode
even/odd, or UTF-8 — affecting Text view and the Hex ASCII pane.
Search/replace text converts through the active table. `F9` in the
table dialog opens a 16×16 glyph-chart dialog (arrows pick the
foreground/background color indices, `PgUp`/`PgDn` switch table),
and `F4` on Unicode tables applies a custom single-byte codepage
remap. In wrap mode `Ctrl+Left`/`Ctrl+Right` move by 20 characters.

### Executables (ELF / PE / legacy formats)

xiew detects Linux ELF (32/64-bit, either endianness), Windows
PE/COFF (PE32/PE32+, plus plain `.obj` files), DOS MZ executables,
OS/2 NE and LE/LX, NetWare NLM, and Mach-O (32/64-bit segments +
`LC_MAIN` entry) by content, not by extension, using a small
bounds-checked parser in the backend
(`backend/src/executable.cpp`). For recognized files:

- The title bar and status line show the format, the section under the
  cursor, and virtual addresses; disasm rows show VAs.
- Code-view disassembly anchors at the first offset visible in the
  viewport when entered (`F8` then `F5` jumps to/re-anchors at the
  entry point, as do section-table jumps — such jumps align the
  screen to the target), decoding with the file's architecture
  (x86 16/32/64, ARM/Thumb, ARM64 auto-selected for matching files;
  `Ctrl+F1` cycles the x86 size, `Shift+F1` toggles x86 ↔ ARM).
  Consecutive `90` bytes pack into a single `nop` row.
- `F8` opens the header dialog with Hiew's bottom F-key bar:
  `F1` Help, `F3` Edit header, `F5` Entry, `F6` Sections/ObjTbl,
  `F7` Imports, `F10` Quit. `F6` shows the section table and `F7`
  the PE import table (`ordinal Name | DLL`, `F3`/`F4`/`F5` sort
  modes, `F7` DLLs-only, `F8` delay-only, `F9`/`F10` name/DLL
  filters, `F11`/`F12` find references); `Enter` jumps to the
  selected section start or import lookup-table entry. `F9` shows
  PE exports, `F11` TLS callbacks; for ELF, `F8` shows the symbol
  table and `F7` the needed libraries. PE files also get a resources
  page (`F12`, sort by type/offset/size, `F9` stores a resource to
  disk; `Alt+F6` inside `F8` lists its decoded string table), a
  relocations + load-config page (`Alt+F11`: base relocations with
  jump-to-target, SEH/CFG table pointers and guard flags), and
  Rich-header / PDB-path / overlay fields on the fields page. NE,
  LE/LX and NLM files get fields + segment/object tables and
  module/import lists, with `Ctrl+F1`–`F12` inside `F8` jumping to
  the named header tables. MZ files get their DOS header
  page (`F2` overlay, `F4` image top, `F5` entry, `F6`/`F8`
  new-executable header if present, `F10` header offset); Mach-O
  segments appear in the section table and `F5` jumps to the
  `LC_MAIN` entry.
- Import names are resolved in disassembly operands — including
  through import thunks (`jmp atexit`) and RIP-relative references.
- `F5` accepts a VA (`.140001000`) as well as a raw file offset.

Raw files keep the original behaviour: disassembly from offset 0,
anchored at the viewport top. The disassembly cache decodes linearly
from its anchor on demand, which is fine for typical binaries but not
yet a streaming decoder. Parsing is refreshed after every save, so
edits that break an executable are reflected immediately.

### Mouse

Click to place the cursor / switch pane, drag with the left button
held to select a byte range, right-click to close the current
dialog (like `Esc` there), click a bottom-bar item to press that
F-key (including the Alt/Ctrl/Shift variant currently displayed),
wheel scrolls one screen at
a time (three lines per notch). The right-edge PercentBar shows a
white position marker at the cursor's percent through the file:
click jumps to that percent of the file, wheel on it pages, wheel-click
returns to the previous position, double-click marks a block.
List dialogs (headers/sections, Files, Names, Strings, mode menu,
…) are mouse-operable too: click a row to select it, click the
selected row again to activate it (Enter), and the wheel moves
the selection — clicks outside the dialog box are ignored while
it is open.

### Known limitations

HEM plugins (`F11`) are not supported (message only). The assembler
is a subset (assembler focus in Code edit opens the assembler line
on typing); Crypt Trace steps a single command on the first unit of
the block; macro looping stops after 100 iterations (timed playback
itself is implemented). NE exports/entry table, the LX EntDDB page
and import-procedure name listing, and Mach-O fat-binary arch
selection are not parsed. The disassembly cache decodes linearly
from its anchor on demand — fine for typical binaries, not yet a
streaming decoder. Text-view wrap/line-feed interaction with
Unicode tables is approximate.

## Layout

| Path | What it is |
| --- | --- |
| `backend/` | Platform-independent editor core: `Document` (load/save/edit), `Executable` parser (ELF, PE/COFF, NE/LE/LX/NLM, MZ, Mach-O; VA↔offset mapping), `Disassembler` (Capstone via dlopen/`LoadLibrary`), `Editor` controller (modes, cursor, selection, dialogs, macros, names), and neutral `Key`/`KeyEvent` types. **No GUI or OS-window types** — shared unchanged by all three frontends. |
| `gui/wayland/main.cpp` | The Linux Wayland frontend. Translates wlgui events into backend `KeyEvent`s, derives the viewport geometry, and draws the DOS-style screen with Cairo. |
| `gui/windows/main.cpp` | The Windows frontend: pure Win32/GDI. Translates `WM_KEYDOWN`/`WM_CHAR`/mouse messages into the same backend `KeyEvent`s and draws the same screen; cross-builds with MinGW (see above). |
| `gui/terminal/` | The Linux terminal frontend (`xiew-term`): termios/ANSI only, SGR mouse, Kitty keyboard protocol negotiation, OSC 52 clipboard. Its escape-sequence parser is a pure state machine shared with the unit tests. |
| `wlgui/` | Local copy of the custom Wayland widget library (window, input, widgets). |
| `tests/backend_test.cpp` | Headless backend test suite (synthetic ELF/PE/NE/LX/NLM fixtures built in code). |
| `tests/terminal_input_test.cpp` | Headless tests for the terminal input parser (byte stream → key/mouse events). |

## Porting notes (frontends)

The seam is `backend/include/xiew/editor.h`: a frontend feeds the
controller `KeyEvent`s and mouse offsets, reports its cell geometry via
`setViewport(bytesPerRow, visibleRows)`, drives held-key repeat with
`tickRepeat(nowMs)`/`keyReleased()`, drains clipboard/quit requests
after every event, and renders `visibleLines()`, `statusLine()`,
`titleText()`, and the dialog view-model. `backend/` uses only the C++
standard library plus runtime Capstone loading (dlopen on POSIX,
`LoadLibrary` on Windows), so a frontend only needs to translate its
native keyboard/pointer events into `KeyEvent` and draw cells. The
Win32 frontend (`gui/windows/main.cpp`) does exactly that with GDI —
double-buffered painting, held-key repeat taken from the OS's own
`WM_KEYDOWN` repeats (the user's Windows repeat delay/rate settings;
the frontend never synthesizes repeats), and Ctrl-modified character
synthesis from `WM_KEYDOWN` (Alt characters arrive via `WM_SYSCHAR`
and are not synthesized, to avoid duplicates). The Wayland frontend
likewise follows the desktop's keyboard settings: it reads the
compositor's `wl_keyboard.repeat_info` (e.g. KWin forwarding KDE
Plasma's Keyboard KCM delay/rate — 300 ms / 40 repeats/s in the
screenshot that motivated this) via wlgui's
`wgui_window_key_repeat()` and programs the backend repeat timer
with `setRepeatTiming(delay, 1000/rate)`; a rate of 0 disables
repeat. Compositor-generated repeated key events, when a compositor
sends them, still pass through and take over from the timer.

## License

MIT — see [LICENSE](LICENSE). Capstone is loaded at runtime and is
not bundled; it carries its own license
([capstone-engine.org](https://www.capstone-engine.org/)).
