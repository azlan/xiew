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

- F-key bars are **exact Hiew 8.x** (verified against hiewdocs demo
  frames): read Hex/Text `1Help 2PutBlk 3Edit 4Mode 5Goto 6DatRef
  7Search 8Header 9Files 10Quit 11Hem 12Names`; read Code is the same
  with `6Refer`; edit mode is a different bar — `1Help 2Asm` (code
  only, blank in Hex/Text) `3Undo 4Byte 5Word 6Dword 7Crypt 8Xor
  9Update 10Trunc`. `mainKeyBar()` encodes them and `handleKey`
  dispatches edit-mode F-keys separately — keep labels, dispatch,
  and tests in sync; never invent bar labels.
- `F3` enters edit mode (snapshot taken, also in Disasm view for
  opcode-hex editing). In edit mode `F3` = Undo last edit, `Esc`
  discards to the snapshot, `F9` Update saves and leaves. `Tab` in
  edit mode switches hex↔ASCII focus (code: hex↔assembler — focus
  state only, no assembler). `Backspace` in edit mode steps back a
  byte / cancels half-typed hex; in read mode it pops the separate
  back-jump history stack.
- `Enter` in read mode cycles Hex → Disasm → Text. `F4` opens a mode
  menu to jump directly. `Esc` cancels the current dialog first, then
  edit mode, and only quits when nothing is left to cancel (prompting
  if modified; in the Quit dialog `Enter` means *No*).
- F9 Files dialog (`Dialog::Files`, backend-owned via
  `std::filesystem`): lists the current file's directory (cwd when
  none) Hiew-style — teal double-border panel, path on the top
  border, name/size/Attr/date/time columns, `..` pinned first, dirs
  sorted before files. Keys: Enter opens/enters/goes up, Esc closes,
  F2 toggles dotfiles, F3–F7 sort byName/byExt/byTime/Size/Unsort,
  F8 Revers, F9 FilHis (session recent-files, newest first, capped
  32; buffers are kept per file — see navigation below),
  F10 Filter prompt (`*.txt` suffix, trailing `*` prefix, else
  substring; dirs always pass). Selection is preserved across
  sort/hidden/reverse changes by entry name.
- Implemented main-screen keys (read): `F1` Help (+ `Ctrl+F1` opcode
  size 16/32/64, `Alt+F1` VA/offset display, `Shift+F1` arch — x86
  only message), `F2` PutBlk (`Ctrl+F2` ReadBlock, `Alt+F2` Fill/NOP,
  `Shift+F2` Delete block), `F3` Edit (`Shift+F3` Insert zero bytes),
  `F4` Mode menu, `F5` Goto (`Shift+F5` Copy block), `F6` DatRef/Refer
  (`Ctrl+F6` next, `Shift+F6` Move block), `F7` Search (`Shift+F7` /
  `Ctrl+Enter` repeat, `Alt+F7` direction), `F8` Headers (only for
  ELF/PE), `F9` Files (`Shift+F9` offsets table, `Shift+F10` follow
  offset at cursor), `F10`
  Quit, `Ctrl+C` copy block as hex. Modified variants must dispatch
  to their own actions — never fall through to the plain-F-key action.
- `F6` refs are best-effort byte scans: DatRef searches for the
  cursor VA/offset stored little-endian as data; Refer scans for
  rel8/rel32 call/jmp/cond-branch opcodes targeting the cursor VA.
  False positives in data are possible (Hiew is best-effort too);
  use IDA-grade tools for reliable xrefs.
- `F5` goto syntax: hex by default, suffixes `h`/`t`/`o`/`i`
  (hex/dec/oct/bin), `0x` prefix, leading-zero octal (only when all
  digits are octal, so hex prefills like `0000002C` still parse),
  `+n`/`-n` relative, `.VA` virtual address; a plain number mapping
  as a VA in an executable jumps by VA. `PgDn` in the dialog cycles
  the entry history (stored inputs, newest first).
- `F7` search accepts a hex pattern (`DE AD`) *or* plain text
  (`xiew`) in the single field — hex tried first, other input is raw
  bytes; `Tab` inside is a consumed no-op. Dialog keys: `F2`
  direction, `F4` scope (file/block), `F6` UTF-16 even/odd parity,
  `F7` assembler instruction search (decode-and-compare per offset).
  Direction/scope/parity state persists and shows in the prompt.
- Blocks: `*` sets the shared selection anchor (same anchor as
  Shift-selection, so rendering/`Ctrl+C` are shared); `Ctrl+*`
  extends to the whole file, `Alt+*` resizes the start to the
  cursor; plain navigation preserves a `*` block; `[`/`]` jump to
  block start/end. `Ins` toggles insert/overwrite (typing and
  copy/read-block honour it; move-block always inserts).
- Bookmarks are **per-view stacks (max 8)**, separate from the
  Backspace back-jump `history_`: `+` saves, `-` restores the current
  bookmark, `Alt+1..8` jumps by number, `Alt+-` deletes current,
  `Alt+0` clears. The top-bar dashes show the current view's stack.
- Navigation extras: code-view branch keys `1`–`9`/`A`–`Z` follow
  the branch annotated `--↓n`/`--↑n` on the visible page (`0`
  returns via the back-jump stack; assignments are per visible page
  via `visibleBranches()`); `Shift+F9` offsets table (Tab cycles
  value size 2/4/8, Enter go, Ctrl+Enter go in reverse view);
  screen shifts `Ctrl+PgDn`/`Ctrl+PgUp` (±1 line) and
  `Ctrl+Right`/`Ctrl+Left` (Hex/Text horizontal shift with cursor,
  Code opcode-column pad). Multi-file buffers: every opened file is
  a buffer (document+cursor+view saved on switch), read-mode `Tab`
  cycles them, `Ctrl+BkSp` opens the FilHis manager (F2 path toggle,
  F5/Ctrl+F5/Alt+F5 marks, F8 delete entry, Ctrl+F8 clear),
  `Alt+F10` closes the current buffer, `Alt+F4`/`Ctrl+F4` reloads
  from disk. Mouse: PercentBar click = percent goto
  (`gotoPercent`), wheel on it = page up/down, wheel click = BkSp,
  double-click = mark block.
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
  movement lands mid-instruction. Branch keys are assigned per
  visible page in row order (`1`–`9`, then `A`–`Z`); direct branches
  only (absolute `0x…` operands).
- Arch (x86 vs x86-64) comes from the parsed executable; raw files
  keep the previous mode, overridable with Ctrl+F1 (16/32/64). F3
  edit works in disasm view for opcode-hex bytes (assembler text
  entry does not exist yet).

## Not implemented (don't assume; several keys are placeholders)

Inline assembler (code-view Asm focus is state only),
names/comments persistence (`F12` shows "not supported yet";
`;`/`Shift+F12` unwired), calculator, macros, Crypt (edit-mode `F7`
shows "not supported yet"), strings dialog (`Alt+F6`), HEM plugins
(`F11` message only), block colours, `/oc=oep`-style switches,
Ctrl+F3 search-and-replace, Ctrl+F5 goto origin, Ctrl+F11/F12
command-line file cycling (single-file argv only), and Shift+F1
architecture selection (x86 family only).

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
