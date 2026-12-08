# xiew

A Hiew clone — hex editor and x86/x86-64 disassembler with the look and
feel of the DOS original — built as a native Wayland GUI on top of the
bundled [wlgui](wlgui/) library. A Windows frontend is planned; the
editor core is deliberately platform-independent so it can be reused
unchanged.

## Layout

| Path | What it is |
| --- | --- |
| `backend/` | Platform-independent editor core: `Document` (load/save/edit), `Disassembler` (Capstone via dlopen), `Editor` controller (modes, cursor, selection, dialogs), and neutral `Key`/`KeyEvent` types. **No GUI or OS-window types** — this is the part the future Windows port reuses. |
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
| `F4` | Go to offset (hex) |
| `F5` | Toggle edit mode (read-only when off) |
| `F6` | Save |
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

Disasm mode decodes x86-64 from offset 0 (Capstone) and shows one
instruction per row; the cursor sits on the instruction start. Editing
is disabled in disasm mode. Note the instruction cache decodes from
offset 0 on demand, which is fine for typical binaries but not yet a
streaming decoder.

## Porting notes (Windows frontend)

The seam is `backend/include/xiew/editor.h`: a frontend feeds the
controller `KeyEvent`s and mouse offsets, reports its cell geometry via
`setViewport(bytesPerRow, visibleRows)`, and renders `visibleLines()`,
`statusLine()`, `titleText()`, and the dialog view-model. `backend/`
uses only the C++ standard library plus dlopen for Capstone, so a Win32
frontend only needs to translate `WM_KEYDOWN`/`WM_CHAR` into `KeyEvent`
and draw cells — no backend changes required.
