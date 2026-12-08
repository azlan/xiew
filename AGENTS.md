# xiew — agent notes

xiew is a Hiew clone (hex editor / disassembler) built as a native
Wayland GUI on `wlgui/`. A Windows frontend is planned, so the editor
core is split from the frontend and must stay reusable unchanged.

## Build & verify

```sh
cmake -S . -B build
cmake --build build -j
ctest --test-dir build --output-on-failure
./build/xiew_backend_test build/xiew_backend_test_sample.bin  # single test binary; no per-case filter
./build/xiew path/to/binary   # GUI smoke test; needs a Wayland display
```

- Deps: CMake ≥ 3.16, C++17, pkg-config `cairo`, `wayland-client`,
  `xkbcommon`, plus `wayland-scanner` and `wayland-protocols` XMLs.
  There is no CI, linter, or formatter config — `-Wall -Wextra` on the
  backend/frontend/test targets is the whole gate besides the test.
- Capstone is **not** a build dependency: `backend/src/disassembler.cpp`
  dlopens `libcapstone.so.5`/`libcapstone.so` at runtime and falls back
  to one `.byte` row per byte when unavailable. Don't add a link-time
  Capstone dependency.
- CMake generates Wayland protocol code into
  `build/generated/wlgui-protocols/` (xdg-shell, xdg-decoration, and
  `wlgui/protocols/plasma-window-management.xml`). Never edit generated
  files; change the XML or the CMake generation instead.
- `tests/backend_test.cpp` is the headless gate (no display needed).
  It builds synthetic ELF64/PE32+ fixtures **in code** — extend it
  there, never add binary fixtures. Run it after every backend change.
  Its PE fixture deliberately uses the real `4D 5A 90 00` MZ stub bytes
  (regression guard: zero bytes 2–3 wrongly rejected real PEs) — keep
  them. The test writes its sample plus `.elf`/`.exe`/`.blk`
  sidecars next to the path it is given.
- Trust code and tests over `README.md`: its key table is stale on
  F9/F10 (see below) and its "disassembly starts at the entry point"
  claim is outdated.

## Architecture: the backend/frontend seam

- `backend/` is platform-independent: C++ standard library plus
  dlopen only. **No Wayland/X11/Win32/GUI types or calls** — this is
  the part a future Windows frontend reuses unchanged.
- `backend/include/xiew/editor.h` is the seam. `Editor`
  (`backend/src/editor.cpp`) owns modes (Hex/Disasm/Text), cursor,
  selection, dialogs, search/goto, the edit-mode snapshot, and all
  keyboard handling. A frontend feeds it neutral `KeyEvent`s
  (`xiew/key.h`) and mouse offsets, reports geometry via
  `setViewport(bytesPerRow, visibleRows)`, and renders the view-model:
  `visibleLines()`, `statusLine()`, `titleText()`, `topBarLeft/Right()`,
  dialog state, `mainKeyBar()` / `dialogKeyBar()`.
- `gui/wayland/main.cpp` is the only Wayland-specific file besides
  `wlgui/`. Frontend duties beyond drawing/key translation: call
  `setViewport()` on resize, drain `takeClipboardRequest()` and
  `quitRequested()` after every event, and service held-key repeat —
  set a short poll timeout (~16 ms), call `tickRepeat(nowMs)` in the
  dispatch loop, forward key releases to `keyReleased()`, and pass
  compositor repeats through flagged `repeat=true` (the backend then
  disables its own 400 ms/55 ms timer).
- `Document` is fixed-size and overwrite-only: no insert/delete/resize
  exists anywhere. `snapshot()`/`restoreSnapshot()` implement
  Esc-discards-edit. Byte edits invalidate the disassembly cache from
  the edited offset; successful saves re-parse executable metadata.
- `Executable` (`backend/src/executable.cpp`) is a bounds-checked,
  byte-by-byte ELF/PE-COFF parser detected by content, not extension.
  Truncated/hostile input must yield "not an executable", never UB.
  It supplies VA↔offset mapping, sections, PE imports, and the F8
  header fields.
- **Layout units (frontend):** `Layout` column positions are in
  *cells*; multiply by `cellW` at draw time only. Pixel constants
  (`kMarginX`) must be converted to cells exactly once in
  `computeLayout` — mixing the two caused the original left-gap and
  clipped-ASCII-pane bugs.

## Keymap: what is actually implemented (Hiew 8.x)

Follow modern Hiew (8.x), not older tutorials (pre-8.x F4/F5 meanings
are swapped). Research Hiew's keymap before inventing bindings — see
Sources. The core trait: **read mode is the default**; nothing edits
until F3. Stray keystrokes must never corrupt bytes.

- `F3` enters edit mode (snapshot taken; disabled in Disasm view).
  `Esc` in edit mode discards back to the snapshot; `F9` saves and
  leaves edit mode. `Tab` in edit mode switches hex↔ASCII focus
  (Hex/Text views only; no-op in Disasm — there is no inline
  assembler). `Backspace` in edit mode steps back a byte / cancels a
  half-typed nibble; in read mode it pops the back-jump history.
- `Enter` in read mode cycles Hex → Disasm → Text. `F4` opens a mode
  menu to jump directly. `Esc` cancels the current dialog first, then
  edit mode, and only quits when nothing is left to cancel (prompting
  if modified; in the Quit dialog `Enter` means *No*).
- F9/F10 are **context-dependent** (this is where README is stale):
  read mode `F9` = Files/Open, `F10` = Quit; edit mode `F9` = Save,
  `F10` = Save As. `mainKeyBar()` already encodes the labels — keep
  code, bar, and tests in sync.
- Implemented main-screen keys: `F1` Help, `F2` PutBlk (write `*`
  block), `F3` Edit, `F4` Mode menu, `F5` Goto, `F6` Refer (stand-in,
  below), `F7` Search, `F8` Headers (only for ELF/PE), `Ctrl+Enter`
  repeat search, `Ctrl+C` copy block as hex to clipboard.
- `F5` goto syntax (implemented subset): hex by default, `…t` =
  decimal, `+n`/`-n` relative, `.VA` = virtual address; a plain
  number that maps as a VA in an executable also jumps by VA. `0x`,
  `h`/`o`/`i` suffixes and leading-zero octal are **not** parsed.
- `F7` search accepts a hex pattern (`DE AD`) *or* plain text
  (`xiew`) in the single field — hex is tried first, other input is
  searched as raw bytes; `Tab` inside the dialog is a consumed no-op.
- Blocks: `*` sets the shared selection anchor (same anchor as
  Shift-selection, so rendering/`Ctrl+C` are shared); plain
  navigation preserves a `*` block (only `*`, mode/search jumps, etc.
  clear it); `[`/`]` jump to block start/end.
- `+`/`-`/`Alt+1..8` bookmarks and the F5/search back-jump stack all
  share **one** `history_` vector in the backend (capped at 256, not
  Hiew's 8-per-view bookmark stacks). Don't assume per-view stacks.
- F8 header dialog pages: fields (0), sections (F6 → page 1), PE
  imports (F7 → page 2, sort F3/F4/F5, DLLs-only toggle F7). Inside
  F8: `F5` = entry point jump (the `F8`+`F5` idiom), `F3` = edit
  header bytes, `Enter` jumps to the selected section/import name,
  `F10` = Quit. Many bottom-bar labels are placeholders that only
  show a message — wire `handleDialogKey`, `dialogKeyBar()`, and
  tests together when implementing one.

## Disassembly quirks

- Code view anchors decoding at the **first offset visible in the
  current viewport** when entered (`setMode`), *not* at the entry
  point. Only an explicit `gotoEntryPoint()` (`F8`+`F5`) pre-anchors
  at the entry point. Up/PageUp at that anchor re-anchors at the
  containing executable section start so earlier code is reachable.
- The disassembly cache decodes linearly from `disasmStartOffset_`
  on demand — fine for typical binaries, not a streaming decoder.
  `/` in code view resyncs decoding at the cursor.
- Navigation in code view is by instruction, not byte (arrows =
  ±1 instruction, PgUp/PgDn = a page, Home/End first/last) — byte
  movement lands mid-instruction.
- Arch (x86 vs x86-64) comes from the parsed executable; raw files
  keep the previous mode. Editing is disabled in disasm view.

## Not implemented (don't assume; several keys are placeholders)

Inline assembler, real xrefs (`F6` in code view merely jumps to the
entry point as a stand-in), branch-key following, names/comments
persistence (`F12` shows "not supported yet"), calculator, macros,
Crypt, strings dialog (`Alt+F6`), HEM plugins (`F11` message only),
multi-file buffers / `Tab` cycling in read mode, insert mode
(`Shift+F3`, `Ins` block operations), block fill/delete/copy/move,
block colours, `Alt+F1` addressing toggle, `/oc=oep`-style switches,
and Shift+F7 repeat-search. The disasm-view F-key bar labels are
informational — most are not wired to the same actions as Hex view.

## Conventions

- Periodic git commits during ongoing work.
- Match surrounding style (tabs, `xiew/` include paths, `-Wall
  -Wextra`-clean). Keep backend changes tested headlessly first;
  GUI-launch smoke test when a display is available.

## Sources (Hiew behaviour research)

- Hiew Documentation Project — https://taviso.github.io/hiewdocs/index.htm
- Hiew Hex Editor (Tavis Ormandy) — https://lock.cmpxchg8b.com/hiew.html
- HIEW tutorials — https://yurisk.info/2017/05/24/HIEW-hex-editor-tutorials-series-part-2-basics/
- HIEW cheat sheet — https://github.com/Azooz2014/it-gear-cheat-sheets/blob/master/cheat-sheets/HIEW-hexadecimal-editor-cheat-sheet.adoc
