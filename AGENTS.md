# xiew — agent notes

xiew is a Hiew clone (hex editor / disassembler) built as a native
Wayland GUI on top of the bundled `wlgui/` library. The long-term
target is a Windows port, so the codebase is split:

- `backend/` — platform-independent editor core. **No GUI/OS-window
  types.** Reused unchanged by any frontend (current: Wayland).
- `gui/wayland/main.cpp` — the only Wayland-specific file besides
  `wlgui/`. Translates wlgui events → backend `KeyEvent`s, derives
  viewport geometry, draws with Cairo.

This file records what we learned about **Hiew's behaviour** (from web
research) and how xiew maps it, plus project conventions for agents.
Hiew specifics below are sourced from the Hiew Documentation Project
(taviso/hiewdocs), Yuri Slobodyanyuk's tutorial series, and Tavis
Ormandy's hiew article — see "Sources" at the end.

---

## Hiew behaviour (researched)

### Overall model

- Hiew has **three views**: Hex (data), Code (disassembly/decode), and
  Text. You flip between them constantly without losing your place.
- **Read mode is the default.** Nothing edits until you enter edit
  mode. This is the single most important behavioural trait to copy:
  a hex editor must not silently corrupt bytes on stray keystrokes.
- Keyboard-first, DOS era design (since 1991), but actively
  maintained (8.x). Hiewix is the WinAPI variant; same appearance and
  functionality.
- Supports viewing/editing files of any length in text/hex/code
  modes; x86-64 disassembler/assembler (incl. AVX); physical/logical
  drive editing; formats NE, LE, LX, PE/PE32+, little-endian
  ELF/ELF64, NLM/DSK/LAN, Mach-O etc.

### View switching

- `Enter` in read mode cycles Hex → Code → Text → Hex…
- `F4` opens a mode menu to jump directly to Hex/Code/Text.
- Each view keeps its **own bookmark stack**; switching views does
  not discard bookmarks or lose context.

### Edit mode (core lifecycle)

- `F3` — enter edit mode. Cursor changes from block to caret;
  bookmark indicator shows `EDITMODE`.
- Exit edit mode:
  - `Esc` — exit and **discard** changes (restores pre-edit bytes).
  - `F9` — exit and **save** changes (also updates the file
    timestamp).
- In edit mode, `Tab` switches the input focus:
  - Hex mode: hex digits ↔ character (ASCII) pane.
  - Code mode: hex opcodes ↔ assembler text entry.
- `F7` inside the Crypt dialog / editing can open Crypt while
  editing (`Ctrl+F7` reopens Crypt mid-edit).

### Quitting / saving semantics

- `Esc` in hex/code/text mode exits Hiew **without updating the
  file timestamp**. (If you want the timestamp bumped, use `F10`.)
- `Esc` generally cancels the current mode/dialog first; it only
  exits Hiew when there is nothing left to cancel.
- `F9` — save the changes made so far. In edit mode this is also the
  "commit and leave edit mode" key (see above).
- `F10` — related save-with-timestamp-update action (see Esc note).

### Search

- `F7` — open the search dialog: search for a string, an instruction,
  or a byte sequence. `Tab` inside the dialog toggles string ↔ hex
  entry. `Esc` cancels the search.
- `Ctrl+Enter` — repeat the last search (next match). If no previous
  search exists, Hiew prompts for one.
- `Shift+F7` — same as `Ctrl+Enter` (next match).
- `Alt+F7` — change search direction (forwards/backwards); the
  direction is shown in the status line.
- In the search dialog:
  - `F2` — toggle search direction.
  - `F4` — search scope (whole file vs active block).
  - `F6` — toggle UTF-16 even/odd offset.
  - `F7` — call the assembler to search for an instruction mnemonic.
- Typing >3 non-hex characters in the hex entry auto-switches to
  ASCII entry and remembers what was typed.
- `Alt+?` — type a single-char wildcard in the search pattern.
- Unicode vs ASCII search encoding is set **outside** the dialog
  with `Alt+F8` (translation table / charset).

### Goto (`F5`)

- `F5` — goto. Default input base is **hexadecimal**.
- Number syntax:
  - `offset` — absolute file offset.
  - `+offset` / `-offset` — relative to the current position.
  - `.address` — virtual address.
  - Suffixes: `h` = hex, `t` = decimal, `o` = octal, `i` = binary;
    prefixes: `0x` = hex, `0…` (leading zero) = octal.
  - Example: `F5` then `-123t` + Enter moves back 123 decimal bytes.
- `PgDn` inside the goto dialog shows entry history.
- `Ctrl+F5` — set the offset calculation origin to something other
  than the default start.

### Headers / formats (`F8`)

- `F8` — view and edit PE/ELF/Mach-O etc. headers. When applicable,
  many tables can be browsed and edited with `F3`; common tables:
  imports `F7`, exports `F9`, sections `F6` (relative to the header
  view: `F8+F7` imports, `F8+F6` sections, …).
- Quickest way to the entry point: **`F8` then `F5`**.
- For a non-executable file, `F8` shows a minimal COM header.

### Code view / disassembly

- `F6` — find code references (xrefs) to the cursor location: finds
  the next `call`/`jmp` to the current address (IDA-style xrefs,
  best-effort). `Ctrl+F6` = next match; `BkSp` returns.
- Branch keys: Hiew auto-assigns a shortcut key (digits `1`–`9`, `A`…)
  to every branch in code view; the key is displayed next to the
  instruction with ↑/↓ direction. Press it to follow the branch;
  `BkSp` returns.
- `Ctrl+F1` — cycle opcode size 16/32/64-bit (current mode shown
  next to the bookmark indicator). `Shift+F1` — change architecture
  (e.g. ARM instead of x86-64).
- `/` — resynchronize disassembly from the current offset. Useful
  when mixed code/data desynced the decoder: move to the first
  instruction byte, press `/`.
- Alt+F2 in code view NOPs the current instruction (without an
  active block, it `nop`s the instruction under the cursor).

### Blocks (selection)

- `*` — mark/unmark a block (like Vim visual mode). Press `*` to
  start a block at the cursor, move (all navigation keys work,
  including `CtrlEnd`, `CtrlHome`, `F7` search, `CtrlEnter`, `F5`
  goto) to extend it, press `*` again at the end position to close.
  Only one block at a time.
- `Ctrl+*` — extend the block to the whole file.
- `Alt+*` — resize block: move the block start to the cursor.
- `[` / `]` — jump to block start / block end.
- `Ins` — toggle insert/overwrite block mode (shown in status).
- Block operations:
  - `F2` — write block to a file.
  - `Ctrl+F2` — read block (insert/overwrite from a file; honours
    Ins mode). Dialog prompts for filename/parameters.
  - `Alt+F2` — fill block with a repeating pattern (usually 1 byte,
    e.g. `nop`; any length allowed). In code view without a block it
    NOPs the current instruction.
  - `Shift+F2` — delete marked block (file truncated).
  - `Shift+F5` — copy marked block at the cursor (Ins-aware).
  - `Shift+F6` — move marked block (copy + delete; Ins-aware).
  - `Shift+F4` — print/save block as text screenshot (+clipboard).

### Bookmarks / history

- `+` — save the current location to the bookmark stack (max 8).
- `-` — restore the last bookmark state (diamond ◆ in the bookmark
  indicator marks the current bookmark).
- `Alt+-` — delete the current bookmark.
- `Alt+0` — clear all bookmarks.
- `Alt+1` … `Alt+8` — restore bookmark by number.
- `BkSp` (Backspace) — return to the previous location (the
  back-jump stack). E.g. after `F5`-jumping or following a
  `call`/`jmp`, `BkSp` takes you back.
- Shift+`+` adds a bookmark at the cursor (same family).

### Navigation

- `CtrlHome` / `CtrlEnd` — start / end of file. (Work inside block
  marking too: `*` then `CtrlEnd` marks to EOF.)
- Arrows, `PgUp`/`PgDn`, `Home`/`End` — ordinary cursor movement
  (`Home`/`End` are line-relative in hex/text views).

### Names, comments, marks

- `;` — enter a comment for the current instruction/location.
  Comments show as floating tips at the location and are added to
  the disassembly in code view.
- `Shift+F12` — name the current location (a location may have both
  a name and a comment). `F12` — open the Names window to browse
  symbols/comments and jump to one.
- Names/comments persist between sessions (binary format by
  default); import/export is plain text: `offset *comment`
  (`*` required), offsets in any Hiew `F5` format. ELF exports via
  e.g. `nm a.out | awk '{print "."$1,$3}'`.
- `Alt+M` — assign a colour to the active block (arrow keys in the
  dialog; colours persist per-block, saved to `.cmarkers`, reloaded
  automatically; Hiew asks to save colours on exit).
  `Shift+Alt+M` — random colour. `Alt+N` — jump to next marked
  block (`Shift` = previous).

### Strings

- `Alt+F6` — strings search dialog (lists ASCII/Unicode strings):
  - `+` / `-` — increase/decrease minimum string length.
  - `F6` — cycle string type (ASCII, odd/even Unicode).
  - `F2` — show/hide offsets in front of strings.
  - `F9` — filter option.

### Calculator (`Alt+=`)

- 64-bit programming calculator; C-style logical/bitwise/comparison
  operators (`+ - * / % ~ & ^ | ! && || < > <= >= == != << >>`).
- `@code` reads data under the cursor: `@b/@B` char, `@w/@W` short,
  `@d/@D` long, `@q/@Q` long long, `@o` local offset, `@O` global
  offset. E.g. `@Q*2`, or `@D`+Enter to see the DWORD in
  bin/hex/dec. Little-endian only (shift for big-endian).
- Number bases: default hex; `0x…` hex, `0…` octal, `…h` hex,
  `…t` decimal, `…o` octal, `…i` binary.
- Stateful (closing/reopening keeps the value); `Up`/`Down` moves
  the calculator window.

### Macros

- `Alt+.` (`Ctrl+.` in some docs) — start/stop recording a macro
  (`R` appears in the title bar). `Alt+=` — macro manager
  (name, loop `L` and abort-on-search-failure `S` flags, speed).
- `Ctrl+0` … `Ctrl+8` — play a saved macro by number.
- `Esc` aborts a running macro ("aborted by hacker").

### Misc keys

- `F1` — context-sensitive help.
- `Alt+F1` — change location addressing mode (offset ↔ VA display).
- `Tab` (read mode) — next file from file history (multiple open
  files; open new with `F9`… note: in current Hiew `F9` is save —
  older docs differ; see mapping notes below). `Ctrl+BkSp` —
  file history manager (switch/close open files).
  `Ctrl+F11` / `Ctrl+F12` — previous/next file on the command line
  (wildcards supported; `/oc=oep` opens code view at the entry
  point).
- `Alt+B` — toggle beeps. `Alt+P` — save a text screenshot of the
  screen (file or clipboard).
- `Alt+F3` — Crypt dialog: tiny x86-like interpreter over the block
  (`AL/AX/EAX/RAX` in/out per iteration, auto-loops; `F2` selects
  data size). Classic example fills a block `00 01 02 03 04…` with
  `mov al, cl` / `add cl, 1`.
- `F11` — HEM (plugin) menu; `F6` shows module info, `F5` unhide,
  `F9` unload.
- `Ctrl+Alt` — file/Hiew/system info (full path, size, free memory,
  last error).
- `Shift+F3` — insert N zero bytes at the cursor (file extended);
  fill afterwards with `Alt+F2` or insert a file with `Ctrl+F2`/Ins.

### xiew mapping decisions (where Hiew has no analogue / conflicts)

xiew implements the Hiew keymap as completely as the platform allows.
Deviations and rationale:

- **F-keys follow modern Hiew (8.x)**, not the older tutorial order:
  `Enter` = cycle views, `F3` = edit mode, `F5` = goto, `F6` = xrefs,
  `F7` = search, `F8` = headers, `F9` = save. (Some old tutorials
  list `F4` goto / `F5` edit — those are pre-8.x assignments.)
- **Backspace = previous location** in read mode (Hiew's `BkSp`).
  Inside edit mode it keeps the familiar "step back / cancel
  half-typed nibble" behaviour.
- **Tab** only switches hex/ascii focus **in edit mode** (Hiew
  semantics); in read mode there is no file history to cycle yet, so
  Tab is a no-op there. Code-view Tab (opcode hex ↔ assembler text)
  is a no-op — xiew has no inline assembler; `Alt+F2` NOP is not
  implemented either.
- **F6 xrefs** is approximated: it jumps to the executable entry
  point as a stand-in target in code view. A real xref scanner
  (find `call`/`jmp` to the cursor VA) is a TODO.
- **F10** = Save As in xiew (Hiew's timestamp-save); xiew's `F9`
  already updates the timestamp via the normal save path.
- **Search accepts both hex patterns (`DE AD`) and plain text**
  (`xiew`) in one field — Hiew splits hex/text with `Tab` inside the
  dialog; the outcome is the same.
- **Goto (`F5`)**: hex default, `t` decimal, `+`/`-` relative, `.VA`
  virtual address — matching Hiew (subset: `0x` prefix and `h`
  suffix also parse as hex via the hex parser).
- **Blocks**: `*` toggles the selection anchor (same anchor buffer
  as Shift-selection, so rendering/Ctrl+C are shared); `[`/`]`
  jump to block ends.
- **Bookmarks**: `+` pushes, `-` pops, `Alt+1..8` indexed jump,
  `Alt+0`/`Alt+-` not wired.
- **Not yet implemented** (documented Hiew features xiew lacks):
  inline assembler, real xrefs, names/comments persistence, block
  colours (`.cmarkers`), calculator, macros, Crypt, HEM plugins,
  strings dialog (`Alt+F6`), multi-file buffers/`Tab` cycling,
  insert-mode byte insertion (`Shift+F3`, `Ins` block ops beyond
  overwrite), branch-key following (`1`–`9`/`A` in code view),
  `Alt+F1` addressing toggle, `/` resync **is** implemented.

---

## Project conventions

- **Backend/frontend seam is sacred.** `backend/` must stay free of
  Wayland/X11/Win32 types and calls. Frontends only translate native
  events → `xiew::KeyEvent` and render the backend view-model
  (`visibleLines()`, `statusLine()`, `titleText()`, dialog state).
  Layout geometry (cells) is a frontend concern; the backend takes
  `setViewport(bytesPerRow, visibleRows)`.
- **Layout units:** frontend `Layout` column positions are in
  *cells*; multiply by `cellW` at draw time only. Pixel constants
  (`kMarginX`) must be converted to cells exactly once — mixing the
  two caused the original left-gap/clipped-ASCII bugs.
- **Tests:** `tests/backend_test.cpp` is the headless gate
  (`ctest --test-dir build`). It builds synthetic ELF64/PE32+
  fixtures in code — extend it there rather than adding binary
  fixtures. Run it after every backend change, plus a GUI launch
  smoke test.
- **Commits:** periodic commits during ongoing work (user taste),
  with the `Co-authored-by: CommandCodeBot` trailer.
- **Preferences (taste):** periodic git commits; Hiew keyboard
  shortcuts for all editor controls — research Hiew's keymap rather
  than inventing bindings.

## Sources

- Hiew Documentation Project — https://taviso.github.io/hiewdocs/index.htm
- Hiew Hex Editor (Tavis Ormandy) — https://lock.cmpxchg8b.com/hiew.html
- HIEW tutorials part 2 (basics) — https://yurisk.info/2017/05/24/HIEW-hex-editor-tutorials-series-part-2-basics/
- HIEW tutorials part 3 (navigation) — https://yurisk.info/2017/07/03/HIEW-hex-editor-tutorials-series-part-3-navigation/
- HIEW cheat sheet (Azooz2014/it-gear-cheat-sheets) — https://github.com/Azooz2014/it-gear-cheat-sheets/blob/master/cheat-sheets/HIEW-hexadecimal-editor-cheat-sheet.adoc
