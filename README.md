# xiew

A Hiew clone — hex editor and x86/x86-64 disassembler with the look and
feel of the DOS original — built as a native Wayland GUI on top of the
bundled [wlgui](wlgui/) library. A Windows frontend is planned; the
editor core is deliberately platform-independent so it can be reused
unchanged.

## Layout

| Path | What it is |
| --- | --- |
| `backend/` | Platform-independent editor core: `Document` (load/save/edit), `Executable` parser (ELF + PE/COFF, VA↔offset mapping), `Disassembler` (Capstone via dlopen), `Editor` controller (modes, cursor, selection, dialogs), and neutral `Key`/`KeyEvent` types. **No GUI or OS-window types** — this is the part the future Windows port reuses. |
| `gui/wayland/main.cpp` | The Linux Wayland frontend. Translates wlgui events into backend `KeyEvent`s, derives the viewport geometry, and draws the DOS-style screen with Cairo. |
| `wlgui/` | Local copy of the custom Wayland widget library (window, input, widgets). |
| `tests/backend_test.cpp` | Headless backend smoke test. |

## Build

Requirements: CMake ≥ 3.16, a C++17 compiler, and pkg-config packages
`cairo`, `wayland-client`, `xkbcommon`, plus `wayland-scanner` and the
`wayland-protocols` XML files. Capstone 5 is loaded at runtime
(`libcapstone.so.5`); if it is unavailable the disassembler view falls
back to `.byte` rows.

```sh
cmake -S . -B build
cmake --build build -j
ctest --test-dir build        # backend logic test (no display needed)
./build/xiew path/to/binary   # run
```

Running with no argument opens an empty editor (use F10 / Save As after
editing — or just pass a file).

## Usage

The screen echoes Hiew: a maroon top bar, an offset ruler, hex bytes
grouped in fours with an ASCII pane (or the disassembly) on the right,
and a cyan status line.

Keys follow Hiew: you start in **read mode** (no accidental edits) and
press `F3` for edit mode. `Esc` discards an edit session, `F9` saves it.

| Key | Action |
| --- | --- |
| `Enter` | Cycle Hex → Code (disasm) → Text views |
| `F3` | Enter edit mode |
| `F9` | Files dialog (read mode) / Save changes (edit mode; also exits edit mode, updates timestamp) |
| `F5` | Goto offset/VA — hex (`2C`), decimal (`44t`), relative (`+64`, `-10t`), VA (`.401000`) |
| `F7` | Search (hex pattern like `DE AD` or plain text, e.g. `xiew`; wildcards `? * {ABC}` work) |
| `Ctrl+F3` | Search & replace |
| `Alt+=` | Calculator (`@D` reads the DWORD under the cursor; `…h/…t/…o/…i` bases) |
| `;` / `Shift+F12` / `F12` | Comment / name / Names window for the current location |
| `Alt+F6` | Strings dialog (ASCII/Unicode strings; Enter jumps or finds references in Code view) |
| `Enter`/`F2` (Code edit) | Assembler line (subset: common integer instructions, reg/imm/mem operands) |
| `Alt+F3` / edit `F7` | Crypt dialog (tiny interpreter over the marked block) |
| `Ctrl+.` / `Ctrl+0..8` / `Ctrl+-` | Record macro0 / play macro / macro manager |
| `Ctrl+Enter` / `Shift+F7` | Repeat last search (`Alt+F7` toggles direction) |
| `F6` | DatRef (Hex/Text: find cursor address stored as data) / Refer (Code: find call/jmp to cursor); `Ctrl+F6` = next |
| Edit-mode F-keys | `F3` Undo, `F4`/`F5`/`F6` Byte/Word/Dword entry unit, `F8` Xor, `F9` Update (save+exit), `F10` Trunc; `Ctrl+F1` cycles opcode size 16/32/64, `Alt+F1` VA/offset display, `Shift+F9` offsets-under-cursor table, `Shift+F10` follow offset at cursor; in Code view `1`–`9`/`A`–`Z` follow the annotated branch, `0` returns; `Tab` cycles open files, `Ctrl+BkSp` file-history manager, `Alt+F10` closes the current buffer |
| `F8` | ELF/PE header dialog (`F5` entry, `F6` sections, `F7` imports, `F10` quit) |
| `F10` | Save As (edit mode) / Quit (read mode) |
| `F1` | Help |
| `Esc` | Cancel dialog / discard edit / quit (asks to save if modified) |
| `Tab` (edit mode) | Switch hex ↔ ASCII focus |
| `*` | Mark block (move, then `*` again to close); `[` / `]` jump to block ends |
| `Backspace` (read mode) | Return to previous location |
| `/` (code view) | Resynchronize disassembly at the cursor |
| Arrows, `PgUp`/`PgDn`, `Home`, `End` | Move (in code view, by instruction row) |
| `Ctrl+Home` / `Ctrl+End` | Start / end of file |
| `Shift`+arrows | Select bytes |
| Type hex digits (or characters in the ASCII pane, edit mode only) | Edit byte |
| `Ctrl+C` | Copy selection as hex to the clipboard |
| `F9` Files dialog | Hiew-style explorer over the current file's directory: `Enter` opens a file / enters a directory (`..` row goes up), `F2` show hidden (dot)files, `F3`–`F7` sort by name/ext/time/size/unsorted, `F8` reverse, `F9` recent-files list, `F10` name filter (`*.txt`) |
| Mouse | Click to place the cursor / switch pane; wheel scrolls |

### Executables (ELF / PE)

xiew detects Linux ELF (32/64-bit, either endianness) and Windows
PE/COFF (PE32/PE32+, plus plain `.obj` files) by content, not by
extension, using a small bounds-checked parser in the backend
(`backend/src/executable.cpp`). For recognized files:

- The title bar and status line show the format, the section under the
  cursor, and virtual addresses; disasm rows show VAs.
- Code-view disassembly anchors at the first offset visible in the
  viewport when entered (`F8` then `F5` jumps to/re-anchors at the
  entry point), decoding with the file's architecture (x86 vs x86-64;
  `Ctrl+F1` cycles 16/32/64).
- `F8` opens the header dialog (PE COFF/optional fields or ELF header
  fields) with Hiewix's bottom F-key bar: `F1` Help, `F3` Edit header,
  `F5` Entry, `F6` Sections, `F7` Imports, `F10` Quit. `F6` shows the
  section table and `F7` the PE import table (`ordinal Name | DLL`,
  `F3`/`F4`/`F5` sort modes, `F7` DLLs-only toggle, `F8` delay-only,
  `F9`/`F10` name/DLL filters, `F11`/`F12` find references); `Enter`
  jumps to the selected section start / import lookup-table entry.
  `F9` shows PE exports,
  `F11` TLS callbacks; for ELF, `F8` shows the symbol table and `F7`
  the needed libraries.
- `F5` accepts a VA (`.140001000`) as well as a raw file offset.

Raw files keep the original behaviour: disassembly from offset 0.
The disassembly cache decodes linearly from its start on demand, which
is fine for typical binaries but not yet a streaming decoder. Parsing
is refreshed after every save, so edits that break an executable are
reflected immediately. Editing is disabled in disasm mode.

## Porting notes (Windows frontend)

The seam is `backend/include/xiew/editor.h`: a frontend feeds the
controller `KeyEvent`s and mouse offsets, reports its cell geometry via
`setViewport(bytesPerRow, visibleRows)`, and renders `visibleLines()`,
`statusLine()`, `titleText()`, and the dialog view-model. `backend/`
uses only the C++ standard library plus dlopen for Capstone, so a Win32
frontend only needs to translate `WM_KEYDOWN`/`WM_CHAR` into `KeyEvent`
and draw cells — no backend changes required.
