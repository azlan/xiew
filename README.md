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

| Key | Action |
| --- | --- |
| `F2` | Cycle Hex → Disasm → Text \| |
| `F3` | Search (hex pattern, e.g. `DE AD BE EF`) |
| `F4` | Go to offset (raw) or VA (ELF/PE) |
| `F5` | Toggle edit mode (read-only when off) |
| `F6` | Save |
| `F7` | Sections dialog (ELF/PE) |
| `F8` | Go to entry point (ELF/PE) |
| `F10` | Save As |
| `F1` | Help |
| `Tab` | Switch between the hex and ASCII panes |
| Arrows, `PgUp`/`PgDn`, `Home`, `End` | Move (in disasm mode, by instruction row) |
| `Ctrl+Home` / `Ctrl+End` | Start / end of file |
| `Shift`+arrows | Select bytes |
| Type hex digits (or characters in the ASCII pane) | Edit byte |
| `Ctrl+C` | Copy selection as hex to the clipboard |
| Mouse | Click to place the cursor / switch pane; wheel scrolls |
| `Esc` | Close dialog, or quit (asks to save if modified) |

### Executables (ELF / PE)

xiew detects Linux ELF (32/64-bit, either endianness) and Windows
PE/COFF (PE32/PE32+, plus plain `.obj` files) by content, not by
extension, using a small bounds-checked parser in the backend
(`backend/src/executable.cpp`). For recognized files:

- The title bar and status line show the format, the section under the
  cursor, and virtual addresses; disasm rows show VAs.
- `F2` disassembly starts at the entry point (or the first executable
  section), decoding with the file's architecture (x86 vs x86-64).
- `F7` lists sections/segments (name, VA, sizes, R/W/X); `Up`/`Down`
  selects, `Enter` jumps there.
- `F8` jumps to the entry point.
- `F4` accepts a VA (`0x140001000`) as well as a raw file offset.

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
