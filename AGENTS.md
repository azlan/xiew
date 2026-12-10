# xiew — agent notes

xiew is a Hiew clone (hex editor / disassembler) built as a native
Wayland GUI on `wlgui/`, plus a pure-Win32 (GDI) frontend in
`gui/windows/` and a Linux terminal frontend in `gui/terminal/`.
The editor core is split from all frontends and must stay reusable
unchanged.

## Build & verify

```sh
cmake -S . -B build
cmake --build build -j
ctest --test-dir build --output-on-failure
./build/xiew_backend_test build/xiew_backend_test_sample.bin  # single test binary; no per-case filter
./build/xiew path/to/binary   # GUI smoke test; needs a Wayland display
./build/xiew-term path/to/binary   # terminal frontend smoke (needs a tty)
# Windows cross-build (MinGW-w64 from Linux; needs wine64 for smoke tests):
cmake -S . -B build-win -DCMAKE_TOOLCHAIN_FILE=cmake/mingw-w64-x86_64.cmake -DCMAKE_BUILD_TYPE=Release
cmake --build build-win -j
wine64 build-win/xiew_backend_test.exe build-win/xiew_backend_test_sample.bin  # 9 Capstone-dependent checks fail without capstone.dll
timeout 8 wine64 build-win/xiew.exe build/xiew_backend_test_sample.bin         # GUI smoke; exit 124 (killed while in message loop) = OK
# 32-bit Windows XP build (needs i686-w64-mingw32 toolchain; PE32, subsystem 5.01):
cmake -S . -B build-win32 -DCMAKE_TOOLCHAIN_FILE=cmake/mingw-w64-i686.cmake -DCMAKE_BUILD_TYPE=Release
cmake --build build-win32 -j
wine64 build-win32/xiew_backend_test.exe build-win32/xiew_backend_test_sample.bin  # needs the 32-bit capstone.dll beside it for disasm checks
timeout 8 wine64 build-win32/xiew.exe build-win32/xiew_backend_test_sample.bin      # GUI smoke; exit 124 = OK
```

- Deps: CMake ≥ 3.16, C++17, pkg-config `cairo`, `wayland-client`,
  `xkbcommon`, plus `wayland-scanner` and `wayland-protocols` XMLs.
  There is no CI, linter, or formatter config — `-Wall -Wextra` on the
  backend/frontend/test targets is the whole gate besides the test.
- Capstone is **not** a build dependency: `backend/src/disassembler.cpp`
  dlopens `libcapstone.so.5`/`libcapstone.so` (POSIX) or `LoadLibrary`s
  `capstone.dll`/`libcapstone.dll` (Win32) at runtime and falls back
  to one `.byte` row per byte when unavailable. Don't add a link-time
  Capstone dependency. The Win32 targets link MinGW-static
  (`-static -static-libgcc -static-libstdc++`, guarded by `MINGW`) so
  `xiew.exe`/`xiew_backend_test.exe` run under Wine without runtime
  DLLs; Wayland deps/protocol generation are inside `if(NOT WIN32)`.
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
- Trust code and tests over `README.md` where they disagree.
- Wayland GUI input testing on KDE Plasma: use `wdotool` (the
  xdotool-compatible Wayland tool; `wdotool --help`, `wdotool info`
  shows the `kde-dbus`/libei-Portal backend). Workflow: launch
  `./build/xiew <file>`, find the window with
  `wdotool search --pid <xiew-pid>` (match by PID, not `--name` —
  the title is the editor's `titleText()`, e.g. `PE .140000000`),
  `wdotool windowactivate <id>`, send keys with `wdotool key F5`
  etc., and screenshot with
  `spectacle -b -a -n -o out.png` (active window; read the image
  back). The F5 Goto dialog prefill is a precise cursor-offset
  readout for repeat/navigation tests.
  **Hold-key gotcha:** separate `wdotool keydown`/`keyup`
  invocations do *not* hold a key on the libei backend — the
  process exit tears down its virtual keyboard and the app sees
  the release ~5 ms after the press (verified by event logging).
  `wdotool replay` cannot hold either (`Key` trace events are
  press+release taps) and `prime` is wlr-protocols-only (KWin
  exposes no `zwp_virtual_keyboard` global). For held-key/repeat
  tests use a *single process*: a small Rust probe against
  `wdotool-core` 0.5.3 (path-depend on a clone of tag `v0.5.3`;
  `detector::Environment::detect()` + `detector::build()`, then
  `backend.key("Right", KeyDirection::Press)`, sleep,
  `KeyDirection::Release`) — the device stays alive between press
  and release. The probe used for the repeat-timing verification
  lives outside the repo at `/tmp/opencode/wdoprobe`. Note the
  libei virtual key was dropped by KWin after ~1.05 s in a 2 s
  hold test (physical keyboards are unaffected) — keep synthetic
  holds ≲1 s or interpret counts accordingly. Verified counts
  for the repeat_info work: 350 ms hold → offset 3, 1000 ms →
  offset 0x1C–0x1D, i.e. KDE's 300 ms delay / 40 repeats/s.

## Architecture: the backend/frontend seam

- `backend/` is platform-independent: C++ standard library plus
  runtime Capstone loading only (dlopen, or Win32 `LoadLibrary` in the
  disassembler). **No Wayland/X11/Win32 GUI types or calls** — this is
  the part both frontends reuse unchanged.
- `backend/include/xiew/editor.h` is the seam. `Editor`
  (`backend/src/editor.cpp`) owns modes (Hex/Disasm/Text), cursor,
  selection, dialogs, search/goto, the edit-mode snapshot, and all
  keyboard handling. A frontend feeds it neutral `KeyEvent`s
  (`xiew/key.h`) and mouse offsets, reports geometry via
  `setViewport(bytesPerRow, visibleRows)`, and renders the view-model:
  `visibleLines()`, `statusLine()`, `titleText()`, `topBarLeft/Right()`,
  dialog state, `mainKeyBar()` / `dialogKeyBar()`.
- `gui/wayland/main.cpp` is the only Wayland-specific file besides
  `wlgui/`; `gui/windows/main.cpp` is its pure-Win32/GDI twin.
  Frontend duties beyond drawing/key translation: call
  `setViewport()` on resize, drain `takeClipboardRequest()` and
  `quitRequested()` after every event, and service held-key repeat —
  set a short poll timeout (~16 ms), call `tickRepeat(nowMs)` in the
  dispatch loop, forward key releases to `keyReleased()`, and pass
  compositor repeats through flagged `repeat=true` (the backend then
  disables its own timer). Wayland repeat specifics: KWin does not
  generate repeated-key events for classic clients — it sends
  `wl_keyboard.repeat_info(rate, delay)` reflecting the Plasma KCM
  settings (verified live: `repeat_info(40, 300)`). wlgui stores it
  (`wgui_window.repeatRate/repeatDelay`, public getter
  `wgui_window_key_repeat()` — implement it in wlgui.cpp's
  `extern "C"` block, not input.cpp's anonymous namespace); the
  frontend applies changes via `Editor::setRepeatTiming(delay,
  1000/rate rounded)`, rate 0 → interval 0 = repeat disabled.
  Defaults stay 400/55 for frontends/compositors without repeat_info.
  Modifier F-key bars: holding Alt/Ctrl/Shift swaps the bottom bar
  to that modifier's labels (`Editor::mainKeyBar(BarModifier::Alt/
  Ctrl/Shift)`, sets from hiew.txt [Hex]/[Code] + 8.44 screenshots;
  dialogs keep their plain bars). Wayland frontends must **poll**
  `wgui_window_modifiers()` each loop for held state — tracking
  from key events fails because the compositor's `modifiers` event
  arrives after the key event, so modifier-key (and repeat) event
  snapshots carry alt/shift=false and fight any key-event tracker
  frame-by-frame. Win32 tracks from the modifier key down/up
  messages themselves (`WM_SYSKEYDOWN/UP` etc.).
  Mouse drag selection (both frontends): button-down in the editor
  area arms a *pending* drag (no selection yet, so plain clicks and
  double-click block-marking are unchanged); motion to a different
  byte/instruction activates it by moving the cursor and applying
  `Editor::setSelectionAnchor()` with the press offset. Wayland
  uses `callbacks.pointer_motion` (register it — it was unset);
  Win32 uses `WM_MOUSEMOVE`/`WM_LBUTTONUP` with `SetCapture`.
  Right-click (both frontends) synthesizes Escape *only while a
  dialog is open* — exits secondary views/dialogs like Esc, but in
  the main view it is a no-op (never quits, never discards edits).
  Dialog mouse support (both frontends): `drawDialog()` records
  box geometry + first/selected line (`App::dialogHit`, selected =
  the `>`-marked line in `dialogText()`); left-click on a list row
  synthesizes arrow presses to move the selection there, click on
  the selected row synthesizes Enter (ModeMenu activates on any
  item click), wheel over a list dialog synthesizes Up/Down per
  notch, and clicks elsewhere are consumed while a dialog is open
  (modal for the mouse). Recorded geometry is in surface/client
  pixels; row = `(y - firstBaselineY + rowH/2) / rowH + firstLine`.
  Bottom-bar clicks (both frontends): `drawStatus()` records each
  drawn item's x-range in `App::statusHits` (with the displayed
  modifier variant); a left press on the status row synthesizes
  that F-key `KeyEvent` (modifier flags from the hit) through the
  normal `handleKey` path, so dialog bars and Alt/Ctrl/Shift bars
  click through to their modified actions.
  Win32 specifics: never call
  `tickRepeat()` — Windows supplies repeats itself at the user's OS
  delay/rate as `WM_KEYDOWN` with `repeat=true`, and a local timer
  would pre-empt that setting for the first ~500 ms; Ctrl+char combos
  are synthesized on `WM_KEYDOWN` (their `WM_CHAR` is a filtered
  control code) but Alt+chars must **not** be synthesized — they
  arrive via `WM_SYSCHAR`, and synthesizing both delivers them twice.
  Both `WinMain` and `wWinMain` wrappers call one implementation;
  `GetTextMetricsW` (plural), `MAKEINTRESOURCEW(32512)` for
  `IDC_ARROW`, and `<shellapi.h>` for `CommandLineToArgvW` are the
  MinGW-correct spellings. HiDPI (Win32 only): the process sets
  Per-Monitor-V2 awareness at startup (dynamic
  `SetProcessDpiAwarenessContext(-4)`, fallback `SetProcessDPIAware`),
  `scaledPx(app, logicalPx)` converts every fixed pixel size from its
  96-dpi value, `createFontForDpi()` rebuilds the font from
  `MulDiv(16, dpi, 96)` and re-measures `cellW`/`rowH`, and
  `WM_DPICHANGED` recreates the font then accepts the suggested rect
  (WM_SIZE re-syncs the viewport). The initial window is sized
  `MulDiv(1024/640, dpi, 96)` after creation. Dynamic FARPROC casts
  there need the `-Wcast-function-type` GCC diagnostic pragma.
  XP targeting (all WIN32 targets): `_WIN32_WINNT=0x0501` compile
  definitions + subsystem version 5.01 (`-Wl,--subsystem,windows:5.01`
  under MinGW, `/SUBSYSTEM:WINDOWS,5.01` under MSVC), verified by
  import audit (only GDI32/KERNEL32/msvcrt/SHELL32/USER32, no
  post-XP imports). Watch for the traps that produced warnings or
  failures only in the 32-bit build: `GetTickCount64` (Vista+) —
  use `tickCountMs64()` (`GetTickCount` extended); `WM_DPICHANGED`
  is hidden by XP headers — numeric fallback `#define 0x02E0`;
  FARPROC casts (stdcall vs Capstone cdecl) — route `GetProcAddress`
  through `void*`; and never parse goto/VA values into `size_t`
  (32-bit truncation broke `F5 VA goto on PE` for image bases
  above 4 GB — `parseHex`/`parseNum` are `uint64_t`). The i686
  toolchain file is `cmake/mingw-w64-i686.cmake`; a 32-bit
  `capstone.dll` must be built with it separately.
  Files-dialog root is `fs::absolute("/")`
  (`C:\` on Windows) — backend guards `..`/Ctrl+PgUp at
  `root_path()` since `parent_path("C:\")` is `"C:"`, not empty.
- `Document` starts fixed-size (typing overwrites) but also has
  `insertBytesAt`/`eraseRange`/`truncateTo`/`replaceAt` for block
  ops, Trunc, and insert-mode typing. `snapshot()`/`restoreSnapshot()`
  implement Esc-discards-edit (and undo of truncate/insert).
  Byte edits invalidate the disassembly cache from the edited offset;
  successful saves re-parse executable metadata.
- **Big files:** regular files >16 MiB load in *paged* mode — a
  piece table (`DocumentPiece`: file ranges read through a 4 MiB
  LRU page cache via seek+read, or immutable memory buffers for
  edited ranges, COW-materialized on edit) instead of a whole-file
  vector. Structural edits are piece splits; snapshots share
  buffers (no full-file copies for Esc/undo); save streams pieces
  via temp-file+rename. ≤16 MiB files and non-regular inputs keep
  the historical in-memory path. 32-bit builds still cap at
  `size_t` range (clean "too large" failure rather than OOM).
  `parseExecutable` takes a `ByteReader` (vector adapter retained
  for tests); disassembler/search/block paths use windowed
  `readRange`, search&replace still materializes (documented v1
  limitation).
- `Executable` (`backend/src/executable.cpp`) is a bounds-checked,
  byte-by-byte ELF/PE-COFF parser detected by content, not extension.
  Truncated/hostile input must yield "not an executable", never UB.
  It supplies VA↔offset mapping, sections, PE imports, and the F8
  header fields. PE parsing follows pefile's (Ero Carrera) edge-case
  rules: optional-header fields clamp to SizeOfOptionalHeader/
  available bytes (zero-padded, tiny PEs still parse); directory
  count corrected upward from SizeOfOptionalHeader (delta rule,
  ≤16); PointerToRawData rounds down to 0x200 when
  SectionAlignment ≥ 0x1000, section VA rounds down to
  SectionAlignment/FileAlignment; section mapped spans use
  VirtualSize-vs-raw truncation semantics cut at the next section;
  section scan caps at 0x800, stops at all-zero headers and after
  3 simultaneous sanity errors; COFF string-table section names
  (`/123`) resolved. RVA→offset for directories falls back to
  header/raw file bytes (pefile get_data parity). Imports: ILT
  preferred over IAT, delay-load uses its own 32-byte descriptor
  layout (name +4, pIAT +12, pINT +16) with pre-VS6 VA
  normalization (32-bit, grAttrs=0), thunk scan bounded by the
  descriptor end, guards against repeated hint/name RVAs (>15),
  >128 MiB address spread, ordinal values >0xFFFF, and thunks
  pointing into their own table; invalid DLL/function names
  rejected (DLL → `*invalid*`, function → entry skipped).
  Exports: function RVAs inside the export directory become
  forwarders (recorded in `ExportInfo.forwarder`), duplicate
  guards (named >10, ordinal addr >120). Also pefile-parity:
  Rich header decode (XOR DanS..Rich, checksum-validated →
  `richChecksum`/`richValues`), overlay detection
  (`overlayOffset`, suppressed when a section is truncated
  past EOF), and CodeView PDB path extraction from the debug
  directory (`pdbPath`, RSDS/NB10) — all surfaced as extra F8
  header fields. Resources: directory tree flattened with
  pefile guards (depth/count/total-size caps, cycle-safe) into
  `resources`; RT_STRING blocks decoded to `resourceStrings`.
  F8: F12 Resour page (`Type | Size | ID | Name` columns —
  ID is the full language id, named types show as-is truncated
  to 12 chars; opens in directory order, F2 byType/F3 byOffs/
  F4 bySize resort, Enter jump, F9 Store via prompt), Alt+F6 string-table
  page, Alt+F2 GoOvr overlay jump on the fields page. Base
  relocations (directory 5; ABSOLUTE padding skipped, block/entry
  caps, directory-clamped) into `relocations` and the load-config
  directory (10; SecurityCookie/SEH/GuardCF pointers+counts/
  GuardFlags, PE32 and PE32+ field offsets, reads clamped to the
  declared directory size) into `loadConfig` — surfaced together
  on F8 page 8 (Alt+F11 toggle from any F8 page; Enter jumps to
  the relocation target offset). Synthetic PE32/PE32+ fixtures live in
  `tests/backend_test.cpp` (in-code only), including a
  deterministic mutation sweep (truncation prefixes + seeded
  byte flips through `parseExecutable`).
- **Layout units (frontend):** `Layout` column positions are in
  *cells*; multiply by `cellW` at draw time only. Pixel constants
  (`kMarginX`) must be converted to cells exactly once in
  `computeLayout` — mixing the two caused the original left-gap and
  clipped-ASCII-pane bugs.

## Terminal frontend (Linux, `gui/terminal/` → `xiew-term`) — IMPLEMENTED

All three phases below are implemented (`gui/terminal/main.cpp` +
`input.{h,cpp}`, CMake target `xiew-term` for `NOT WIN32`, parser
tests in `tests/terminal_input_test.cpp`). Verified live via a
Python `pty` harness (spawn at 100×30, keys/Shift+F1/Goto/mouse
drag/resize/Ctrl+Z/F10-quit, plus an F8 dialog mouse test).

Third frontend alongside Wayland/Win32, POSIX-only, no new deps
(termios/poll/ioctl/signals). Drives the same backend seam; built
only `if(NOT WIN32)`, links `xiew_backend` only.

- **Files**: `gui/terminal/main.cpp` (loop, termios, layout,
  renderer), `gui/terminal/input.{h,cpp}` (escape-sequence parser
  as a pure byte→event state machine so it is unit-testable
  headless via a new `xiew_term_input_test` target).
- **Loop** (mirrors Wayland): `poll(stdin, 16ms)` → parser events →
  `handleKey`/`keyReleased` → drain clipboard (OSC 52) + quit check
  → `tickRepeat(now)` → `syncViewport()` → render frame → `write()`.
  `SIGWINCH` flag → `TIOCGWINSZ` → re-sync viewport. `SIGINT`/
  `SIGTERM` set a quit flag; an RAII/signal cleanup always restores
  termios, leaves the alternate screen, and shows the cursor.
- **Renderer**: alternate screen, hide cursor while drawing, home +
  per-row SGR runs (group by fg/bg), full frame per redraw to start.
  Colors are emitted theme-independently: styles are ANSI-16 codes
  translated through the fixed DOS palette to truecolor
  (`COLORTERM=truecolor/24bit`) or nearest xterm-256 cube/grey
  (`TERM=*256color`), ANSI-16 only as last resort — raw ANSI-16
  rendered washed-out (light-blue bg, invisible bright-cyan labels)
  under theme-remapping terminals (verified in Konsole).
  Layout is natively in cells (no pixel scaling layer): margin 1,
  offset gutter, hex groups of 4 with `-` separators, ASCII pane
  via `xlatGlyph()` (wcwidth-normalized to 1 cell), Code rows with
  dest/branch annotations + segment colors, PercentBar arrows +
  white position marker at the right edge, status bar identical in
  structure to the GUI frontends, dialogs with Unicode box drawing.
- **Input parser**: ground bytes (UTF-8 decode; control bytes →
  Ctrl+char synthesis like Win32; `0x7F`/`0x08` Backspace);
  `ESC` state with a poll-timeout flush (lone ESC vs Alt prefix vs
  CSI/SS3); CSI/SS3 for arrows/Home/End/PgUp/PgDn/Ins/Del/F1–F12
  incl. modifier params (`1;5A` etc.), Shift+Tab, Linux-console
  `ESC[[A`–`E` F-keys, SGR mouse (phase 2), bracketed-paste markers
  ignored in phase 1. Alt+char = ESC prefix + char with `alt=true`.
  Kitty `CSI u` (see Repeat): query replies, functional/keypad
  codes, alternate (shifted) key subfield, event-type subfields
  on all CSI forms.
- **Repeat**: legacy terminals resend keys unfaced; each press
  re-arms the backend timer so the terminal's rate effectively
  wins — `tickRepeat` stays as fallback. **Kitty keyboard
  protocol**: at startup `xiew-term` sends `CSI ? u`; a terminal
  that replies (`CSI ?<flags>u`, e.g. Konsole — profile option
  "Kitty keyboard protocol", on by default) gets flags 15 pushed
  (`CSI >15u` = disambiguate | event types | alternate keys |
  report all keys) and popped on exit (`CSI <u`, re-pushed on
  Ctrl+Z resume). That last bit is what makes bare Alt/Ctrl/Shift
  taps arrive at all (legacy encoding sends nothing for a lone
  modifier): the parser surfaces modifier press/repeat/release
  (`57441`–`57449`) as dedicated events whose modifier bits are
  the post-event held state, so the F-key bar tracks a lone
  modifier tap/hold like the GUI frontends; normal-key
  press/repeat/release (`CSI u` + `:event` subfields on legacy
  letter/tilde forms) map onto `pressed`/`repeat` and release
  goes to `Editor::keyReleased()`. No reply within ~120 ms =>
  legacy mode unchanged (keys typed during the window are
  buffered as `backlog` and dispatched first thing). Verified
  live in Konsole 26.08 (query `?0u`; captured `57443;3u` /
  `57443;1:3u`, `97u`/`97;1:3u`, `15~`/`15;1:3~`) plus PTY
  harness; terminals without kitty support keep the transient
  combo-only modifier bars.
- **Phase 2 (mouse)**: enable SGR mouse (1006) + button tracking
  (1002); click/drag selection, wheel (editor + list dialogs),
  PercentBar click/wheel, bottom-bar clicks, dialog row
  click/activate, right-click-to-close — same semantics as the GUI
  frontends, hit-tested in cells.
- **Phase 3 (polish)**: bracketed paste into prompts, focus
  in/out redraw, Ctrl+Z suspend/resume (restore termios →
  `SIGTSTP` → re-enter on `SIGCONT`), frame diffing if profiling
  warrants it.
- **Testing**: parser unit tests (byte strings → expected
  `KeyEvent`/mouse sequences, incl. split feeds and ESC timeout);
  PTY integration via a Python `pty` harness (spawn, send keys,
  capture + strip ANSI, resize via ioctl, assert screen text /
  top-bar mode / dialog state).

## Keymap: what is actually implemented (Hiew 8.x)

Follow modern Hiew (8.x), not older tutorials (pre-8.x F4/F5 meanings
are swapped). Research Hiew's keymap before inventing bindings — see
Sources. The core trait: **read mode is the default**; nothing edits
until F3. Stray keystrokes must never corrupt bytes.

- F-key bars are **exact Hiew 8.x** (verified against hiewdocs demo
  frames): read Hex `1Help 2PutBlk 3Edit 4Mode 5Goto 6DatRef
  7Search 8Header 9Files 10Quit 11Hem 12Names`; read Text differs
  (`2Wrap`, `6LnFeed`, `8Table`); read Code is the same as Hex
  with `6Refer`; edit mode is a different bar — `1Help 2Asm` (code
  only, blank in Hex/Text) `3Undo 4Byte 5Word 6Dword 7Crypt 8Xor
  9Update 10Trunc`. `mainKeyBar()` encodes them and `handleKey`
  dispatches edit-mode F-keys separately — keep labels, dispatch,
  and tests in sync; never invent bar labels.
- `F3` enters edit mode (snapshot taken, also in Disasm view for
  opcode-hex editing). In edit mode `F3` = Undo last edit, `Esc`
  discards to the snapshot, `F9` Update saves and leaves. `Tab` in
  edit mode switches hex↔ASCII focus (code: hex↔assembler focus;
  Enter/F2 or typing in asm focus opens the Assembler dialog). `Backspace` in edit mode steps back a
  byte / cancels half-typed hex; in read mode it pops the separate
  back-jump history stack.
- `Enter` in read mode cycles Hex → Disasm → Text. Plain `F4` is a
  no-op (hiew32.exe 8.44 has no mode menu — verified live against
  `C:\tools\hiew32\hiew32.exe`; the DOS menu is gone in the Windows
  build). `Esc` cancels the current dialog first, then
  edit mode, and only quits when nothing is left to cancel (prompting
  if modified; in the Quit dialog Y = save+quit, N = quit discarding,
  Esc/Enter = cancel).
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
  size 16/32/64 / Thumb toggle in ARM, `Alt+F1` VA/offset display,
  `Shift+F1` cycles disassembler machine x86 → ARM → ARM64), `F2` PutBlk (`Ctrl+F2` ReadBlock, `Alt+F2` Fill/NOP,
  `Shift+F2` Delete block), `F3` Edit (`Shift+F3` Insert zero bytes),
  `F5` Goto (`Shift+F5` Copy block), `F6` DatRef/Refer
  (`Ctrl+F6` next, `Shift+F6` Move block), `F7` Search (`Shift+F7` /
  `Ctrl+Enter` repeat, `Alt+F7` direction), `F8` Headers (ELF/PE/MZ/
  NE/LE/LX/NLM/Mach-O), `F9` Files (`Shift+F9` offsets table, `Shift+F10` follow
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
- `F7` search opens the dual ASCII/Hex-field panel (`Tab`/`Up`/
  `Down` switch fields, converting the pattern; `[Forward][File]
  [Case][Even]` prompt toggles): the Hex field forces hex nibbles
  (`?` = nibble wildcard, `Alt+?` inserts the any-byte wildcard
  `??`), the ASCII field searches text (`?`/`*`/`{ABC}`/`{!ABC}`
  wildcards). Internal repeats (mode -1) sniff hex first, then
  wildcards, then raw text. Dialog keys: `F2` direction,
  `F4` scope (file/block), `F5` GoLast, `F6` UTF-16 even/odd parity,
  `F7` assembler instruction search (decode-and-compare per offset).
  Direction/scope/parity state persists and shows in the prompt.
  `Ctrl+F3` search & replace (fixed-length patterns only; `*`
  rejected) honors the same scope/parity settings.
- Names/comments/strings/calculator: `;` comment and Shift+F12
  name per offset (per-buffer, `<path>.names` sidecar autoloaded on
  open; F12 Names window with sort/filter/load/store/import/export,
  comments render in code lines and the status line); `Alt+F6`
  Strings dialog (ASCII/Unicode even/odd, min length +/-, filter,
  store, Enter go/find-refer); `Alt+=` stateful 64-bit calculator
  (`@B/@W/@D/@Q/@o/@O`, multi-base numbers, packed strings).
  Edit-mode F4/F5/F6 enter BitsEdit (bit cursor, F2 invert, F3
  restore original bit, F9 leave bits mode, Backspace restore
  previous bit) — typing is always byte-wise.
- Assembler/Crypt/macros: CodeEdit Tab/Enter/F2 (or typing in asm
  focus) opens the Assembler dialog with the current instruction
  prefilled-and-selected (first typed char replaces it; F2 opcode
  size, F4 command-select by mnemonic prefix; Enter assembles at
  the cursor, and from search context Enter searches instead);
  edit `F7` opens Crypt (grey panel: `[ Size/Dir ]` header,
  program lines, rax..r15 dump at right; Enter edit line, Ins
  insert, Del delete, +/− move IP, F2 size, F3 direction, F4
  clear, F5 clear registers, F6 next error, F7 apply/exit,
  F9/F10 store/load, F11 trace one command). Read-mode `Alt+F3`
  is CryBlk (apply the crypt program to the marked block, no
  editor; no block = no-op); edit-mode `Alt+F3`/`Alt+F4` edit the
  dword/qword under the cursor as a hex value (prefilled,
  first-typed-char replaces, writes LE + advances).
  `Ctrl+.` records Macro0, `Ctrl+0..8` plays, `Ctrl+-` opens the
  macro manager (`# LS Keys Delay(ms) Name` list; Macro0 defaults
  FailSr on + 400 ms delay; rename/delay/FailSr/loop/store/load/
  reorder; bar F2 "From0" copies Macro0).
- Blocks: `*` sets the shared selection anchor (same anchor as
  Shift-selection, so rendering/`Ctrl+C` are shared); `Ctrl+*`
  extends to the whole file, `Alt+*` resizes the start to the
  cursor; plain navigation preserves a `*` block; `[`/`]` jump to
  block start/end. `Ins` toggles insert/overwrite (typing and
  copy/read-block honour it; move-block always inserts). `Alt+M`
  colours the block (Shift+Alt+M random; `Alt+N`/`Shift+Alt+N`
  jump between coloured blocks; persisted per buffer in a
  `<path>.cmarkers` sidecar written in Hiew's binary format
  (`"HiewCMarkers"` header + 12-byte records; the reader also
  accepts the legacy xiew text lines), cleared by resizing
  block ops. PE relocation bytes get ColorFixup highlighting
  (color 1, below user block colors, above Alt+L) in Code
  view from a `relocOffsets_` set rebuilt by
  `refreshExecutableMetadata()`. Crypt file load tolerates
  real Hiew `.cry` files (`[HiewCrypt x.yz]` header, `;`
  comments and blanks skipped, 32-line cap).
- Bookmarks are **per-view stacks (max 8)**, separate from the
  Backspace back-jump `history_`: `+` saves, `-` restores the current
  bookmark, `Alt+1..8` jumps by number, `Alt+-` deletes current,
  `Alt+0` clears. The top-bar dashes show the current view's stack.
- Navigation extras: code-view branch keys `1`–`9`/`A`–`Z` follow
  the branch annotated `--↓n`/`--↑n` on the visible page (`0`
  returns via the back-jump stack; assignments are per visible page
  via `visibleBranches()`); the number at the *left* of a mnemonic
  is a destination marker (`LineView.destKey`: the key of a visible
  branch targeting that instruction), not the row's own branch key; `Shift+F9` offsets table (Tab cycles
  value size 2/4/8, Enter go, Ctrl+Enter go in reverse view);
  `Shift+F11` (8.89 semantics: Hex mode toggles fixed-16 vs
  adaptive hex width via `Editor::hexFixedWidth()` consulted by
  every frontend layout, Code mode follows the branch at the
  cursor, Text mode jumps by the signed value at the cursor);
  `/` in Hex mode toggles cursor to line begin and back (8.89);
  `Ctrl+F10` SavSta saves position/mode/bookmarks/last-search to
  a text state file (`Dialog::SaveState` prompt, default
  `<file>.sav`), reloaded on first open via `/SAV=<path>` in
  `applyCommandLine` (applied in `openFile` when the saved
  `file=` matches); `Alt+P` copies the screen as text and
  `Shift+F4` PrtBlk copies the marked block as a hexdump, both
  via the existing clipboard-request path; `$` in the Goto
  prompt substitutes the calculator result (8.90);
  `Alt+B` toggles error beeps (`takeBeepRequest()`, drained by
  every frontend; `showMessage` requests one while enabled);
  `Ctrl+Alt`+char opens the `Dialog::Info` file/version screen;
  `Ctrl+F7` Other finds the next byte != the byte at cursor in
  the search direction; `Alt+F9` toggles ScanStep (Code search
  steps instructions vs bytes, default command per ini);
  `Alt+F11` Naked hides import/export/symbol names in Code
  view (`resolveVaName`); `Alt+F5` OrdLdr is a stub message
  (ordinal naming not implemented); `Alt+D`/`Alt+I`/`Alt+T`
  toggle sign-of-displacement/sign-of-immediate/short-immediate
  formatting (plumbed through `decodeArch` params, cache
  cleared on toggle; ini defaults On/Off/On) and `Alt+L`
  highlights the cursor's contiguous instruction run in Code
  view (color 13 where no block color applies);
  OffsetsTable `Backspace` also goes to the selected offset;
  prompt `PgUp` clears the input line (StringEdit);
  OldHdr `F11`/`F12` Prev/Next walk paragraph-aligned MZ
  headers via `oldHdrOffset_` (page-10 dialog text + keys);
  command-line `/o<mode>=END`, `=<offset[th]>`, `=[.]<VA>`
  pending-goto forms, `/s` (Files filter also searches
  subdirectories, relative-path entries capped at 1000) and
  `/INI=`/unknown short `/o…` tokens are consumed, not file
  arguments; `Alt+F12` stores a section-local name
  (`localNames_`, `nameAt` falls back to it; session-only,
  not in the `.names` sidecar); `Ctrl+LButton+Move` drags
  call `shiftScreen()` in all frontends (terminal via SGR
  ctrl bit 16 -> `MouseEvent::ctrl`, Win32 `MK_CONTROL`,
  Wayland polled modifiers); plain `F10` quit touches the
  file mtime when unmodified (saving timestamp), `Esc` quit
  does not; prompt (StringEdit) cursor editing in the generic
  prompt handler — Left/Right/Home/End move `promptCursor_`,
  `Insert` toggles insert/overstrike, `Ctrl+End`/`Alt+X`
  truncate at cursor, `PgUp` clears, `pasteIntoPrompt()`
  inserts clipboard text (Win32 Shift+Ins reads the OS
  clipboard; terminal bracketed paste arrives as chars);
  FastKey in Files/Imports/Exports — type-ahead char jump,
  `*` repeats the last quick-search char, Files `Tab`
  completes the typed prefix (unique selects, multiple sets
  the `prefix*` filter); Files `Ctrl+F9` Sta___ is now
  functional: with keep-state on, opening a *new* file from
  Files inherits the previous cursor/mode (existing buffers
  switch as usual);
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
  imports (F7 → page 2, sort F3/F4/F5, DLLs-only toggle F7),
  exports/TLS/needed/Resour/String (3–7), relocations+load-config
  (Alt+F11 → page 8; xiew-only, Hiew has no such page). ELF F8:
  single-column fields page, SecTbl page 1 (`Num Name Type Flg
  VirtAddr Offset`, flags X.A.W, `Offset out` footer, F6 GoLink/
  F7 GoInfo select the linked/info section) and PrgTbl page 11
  (`Num Type Flg Offset VirtAddr PhysAddr`, flags R.W.X; F4 from
  the fields/symbol pages). Inside
  F8: `F5` = entry point jump (the `F8`+`F5` idiom), `F3` = edit
  header bytes, `Enter` jumps to the selected section start / import
  lookup-table (ILT) entry (not the hint/name string),
  `F10` = Quit. Many bottom-bar labels are placeholders that only
  show a message — wire `handleDialogKey`, `dialogKeyBar()`, and
  tests together when implementing one.

## Disassembly quirks

- Code view anchors decoding at the **first offset visible in the
  current viewport** when entered (`setMode`), *not* at the entry
  point. Only an explicit `gotoEntryPoint()` (`F8`+`F5`) pre-anchors
  at the entry point. Up/PageUp at that anchor re-anchors at the
  containing executable section start so earlier code is reachable.
  Any cursor landing *before* the anchor (branch keys `1`–`Z`,
  `0` return, bookmarks) likewise re-anchors decoding at the cursor
  in `instrIndexForOffset()` — without it the page stayed on the
  old anchor and e.g. `--↑1` to an address above the entry anchor
  looked like nothing happened (cursor invisibly moved).
- The disassembly cache decodes linearly from `disasmStartOffset_`
  on demand — fine for typical binaries, not a streaming decoder.
  `/` in code view resyncs decoding at the cursor. Consecutive
  single-byte NOPs (`0x90`) pack into one disassembly row whose
  length is the whole run (Hiew-style; multi-byte NOPs from Capstone
  stay single rows). Opcode hex is continuous (no inter-byte
  spaces) in a fixed-width column (arch max instruction size:
  x86 15 bytes, ARM/ARM64 4; plus the Ctrl+Left/Right pad), and
  operands start in a fixed mnemonic column (12 cells) — both
  columns stay put while scrolling, like Hiew. RET-family rows
  (`ret`/`retn`/`retf`/`iret`) get Hiew's caret separator comment
  (`; -^-^…` to the right edge) unless the user has a `;` comment
  there.
- Navigation in code view is by instruction, not byte (arrows =
  ±1 instruction, PgUp/PgDn = a page, Home/End first/last) — byte
  movement lands mid-instruction. Branch keys are assigned per
  visible page in row order (`1`–`9`, then `A`–`Z`); direct branches
  only (absolute `0x…` operands).
- Arch (x86 vs x86-64) comes from the parsed executable; raw files
  keep the previous mode, overridable with Ctrl+F1 (16/32/64). F3
  edit works in disasm view for opcode-hex bytes; Enter/F2 (or
  typing in asm focus) opens the Assembler dialog (subset
  encoder, Capstone-decode-validated).
- Disassembler machines (Shift+F1 toggles x86<->ARM, Ctrl+F1 cycles
  x86 size 16/32/64 and toggles Thumb in ARM; Hiew's four top-bar
  modes are 16/32/64/a32): x86 (16/32/64), ARM (A32/Thumb), ARM64
  (auto-selected for ARM64 executables only), all via the same
  Capstone handle cache (`Disassembler::decodeArch`). Auto-selected
  from the executable machine on open (ELF EM_ARM/EM_AARCH64, PE
  ARM/ARM64, Mach-O CPU types) in `refreshExecutableMetadata()`.
  Detail: (1) the 0x90 NOP-pack in `decodeNext` is x86-only;
  (2) invalid ARM/ARM64 words decode as full-width `#UD` rows
  (4 bytes, 2 for Thumb) so alignment survives — also the fallback
  when a Capstone build lacks the arch (the documented Windows
  `capstone.dll` recipe must enable ARM+ARM64); (3) branch keys
  accept ARM forms (`b`, `bl`, `b.<cond>`, `cbz/cbnz`, `#0x…`
  operands); (4) the assembler/search decode paths stay x86-only.
- Disassembly operands resolve names like Hiew: direct jmp/call to
  an IAT slot, to a thunk (`jmp [rip+..]` through the IAT), or RIP-
  relative references to named slots display the import/export/
  symbol/user name instead of the raw address (`resolveVaName()`
  in `visibleLines()`; branch-key assignment still uses the raw
  operands, so keys/targets are unaffected).
- Live comparison vs `C:\tools\hiew32\hiew32.exe` (8.44; driven by
  the pyautogui harness in `%TEMP%\opencode\hiewprobe\` — note
  `keybd_event` F-keys/arrows don't reach the console app, use
  SendInput scancodes; the file is a CUI binary needing
  `CREATE_NEW_CONSOLE`): x86 operands are Hiew-formatted by the
  disassembler (memory components bracketed separately —
  `[eax][ecx]*4[010]`; size letter `b/w/d/q,` before a first
  sized memory operand; magnitudes ≤9 minimal, larger padded
  to field-width+1 digits; RIP-relative shown as the absolute
  target `[00000001\`40431C68]` or a name; dotted VA targets
  with hi\`lo form for 64-bit; aliases `jc`/`jnc`, `shl`,
  `setalc`, `retn`, `jmpf`, `bnd` dropped); Capstone-rejected
  bytes become `#UD` rows sized by a built-in x86 length
  decoder, and 0x90/0xCC runs pack into ≤15-byte `nop`/`int 3`
  rows; external branches annotate `--X`;
  header-region VAs map 1:1 in `addressToFileOffset`; imm32s get
  `;'str'` comments. PercentBar is on the left (`Bar=Left`);
  plain F4 is a no-op; top bar shows `aXX` + format only in Code
  (`PE+` for PE32+), full path when it fits. Text view is always
  line-aware (Wrap only continues long lines) with Wrap/Tab
  "Auto" per file type (heuristic in `resetAfterOpen`). Main-screen
  colors: bright-cyan hex/ascii/text on blue, tight light-grey
  cursor box wrapping the glyphs, group '-' replacing the
  inter-byte space (`00-03`), segmented F-bar (black number
  boxes, steel-blue `RGB(58,150,221)` label cells, black
  dithered remainder; Windows frontend); top-bar
  flags are
  `↑FRO`/`↓FRO` (direction arrow + F + R/W + O/I) followed by the
  8-slot bookmark field (`-` empty, `■` saved).
- Dialogs vs hiew32.exe (live): Goto is a bare top-line prompt
  (empty field, charset-filtered, landing centered like the
  original; input starts at the gutter column past the
  PercentBar and the field is erased up to the 5th hex byte's
  column — no offset/hex remnants after the cursor, never
  cutting a byte in half); Search is a dual
  ASCII/Hex-field grey panel with `[Forward][File][Case][Even]`
  title toggles (F2/F4/F6, Tab/Up/Down field switch; ASCII field
  searches literal text, Hex field searches hex — no sniffing);
  not-found is a red "Target not found" popup with the cursor at
  EOF/BOF; match selection highlights only in Text view. Files
  starts in the process cwd (then remembers the last dir),
  dotfiles shown by default, selection starts on `..`, no
  header/hint rows (the `..` row carries Attr/Date/Time titles).
  Help is a green per-mode key list panel (`[Hex]`/`[Code]`/
  `[Text]`/edit sections from hiew.txt, selection + PgUp/PgDn).
  Panels have per-kind colors, `[x]` hints and drop shadows, no
  background dimming. F2 PutBlk without a block is a silent
  no-op; Ctrl+F6 in Text toggles tab expansion.
- F8 pages vs hiew32.exe (live): fields page uses decimal versions,
  a formatted ctime timestamp (no label), `Intel386` machine name
  and the `Overlay <off>[<size-hex>/<size-dec>/<Kb>]` row. New
  pages: Dir (9, F10 from fields; Name/RVA/Size, F5 RVA/Offset
  toggle, F7 Clear zeroes the doc entry, F3 entry editor) and
  OldHdr (10, F8 from fields; MZ stub fields + GoOvr/Image/Entry/
  NewExe/NewHdr/GoHdr keys). F2 on fields/sections opens the Flags
  inset (decoded characteristics/DLL/loader flags; Esc returns to
  fields). Sections page shows Number/Name/VirtSize/RVA/PhysSize/
  Offset/Flags from raw headers with an `Offset out`/`RVA out`
  footer (F6/F5 toggles jump mode) and is editable (PE only):
  F3/F4 entry editor (magenta field list, hex typing, Gl/Loc F5),
  F7 Clear, F8 Delete, F9 Update with a red SaveConfirm popup
  writing headers + section count back. Esc pops one panel level
  (sub-page -> fields -> close). Imports/exports formats match
  the original (hint col + right-aligned DLL; `ord[=] .VA Name
  [= forwarder]`); selected rows are black-on-white in header
  panels. Note the original misparses PE32+ headers as PE32 —
  ours parses them correctly (deliberate divergence).

## Not implemented (don't assume; several keys are placeholders)

HEM plugins (`F11` message only).
Assembler/Crypt/Macro
simplifications: assembler is a subset (see below), Crypt Trace
steps one command on the first unit, macro loop caps at 100
iterations (timed playback via `tickMacros` is implemented:
delay>0 macros queue events spaced by delayMs — Wayland/terminal
pump it in their loops, Win32 via a 16 ms WM_TIMER; a user key
interrupts).

## Roadmap (gap plan vs `hiew.txt` help file)

`hiew.txt` is Hiew's own help (42 sections); ~40% of its key actions
were missing at the time of analysis. Priority order decided:

- **Tier 1 (quick wins) — DONE**: BitsEdit mode (edit F4/F5/F6 are
  *bit* edit byte/word/dword per `hiew.txt`, not a typing unit);
  Calculator (`Alt+=`, `@B/@W/@D/@Q` cursor reads, multi-base
  numbers, packed strings); search wildcards (`? * {ABC} {!ABC}`,
  hex nibble `?`) + Search & Replace (`Ctrl+F3`); Text-view F-key
  corrections (F2 Wrap, F6 LnFeed, F8 Table — placeholder messages
  until implemented); Ctrl+F11/F12 argv file cycling (command
  line `/oc|/oh|/ot|/oep` and `/oc=oep` switches parsed centrally
  by `Editor::applyCommandLine` in all frontends: initial mode +
  open-at-entry on first open; unknown `/o...` tokens stay files).
- **Tier 2 (RE workflow) — DONE**: Names/comments (`;`, Shift+F12,
  F12 Names window, text-format load/store/import/export, per-buffer
  storage + `<path>.names` sidecar autoload, comment shown in code
  lines + status); Strings dialog (`Alt+F6`, ASCII/Unicode
  even/odd, Enter go/refer); PE/ELF completeness (export view,
  import name/DLL filters + Refer/RefAny, delay-import toggle, TLS
  callbacks, ELF symbol/needed-lib views). Header pages: 3 =
  exports (PE) / symbols (ELF), 4 = TLS, 5 = needed libs.
- **Tier 3 (signature, big) — DONE**: inline assembler + assembler
  line (subset first, Capstone-decode-validated), Crypt interpreter,
  keyboard macros + manager. Assembler subset: common integer
  instructions (mov/movzx/movsx/lea, ALU group, test, inc/dec/neg/
  not/mul/imul/div/idiv, shifts, xchg, push/pop, call/jmp/jcc/loop,
  ret, system basics) with reg/imm/mem (incl. RIP-relative) operands
  in 16/32/64-bit modes; 16-bit addressing is absolute-only.
- **Tier 4 (niche) — DONE**: NE/LE/LX/NLM header views (F8 fields
  page + segment/object table, module/import lists on page 5,
  Ctrl+F* table jumps via `headerTables`; NE segments and LX
  objects map VA==file-offset style like MZ, NLM exit via F6),
  Xlat/codepage
  tables (As Is/CP437/Latin1/CP1251/Unicode even/odd/Utf-8;
  search/replace text converts through the active table via
  `xlatEncodeText` — prompt dialogs accept UTF-8 input), Xlat chart
  dialog (F9 in the table dialog: 16×16 glyph grid, arrows cycle
  fg/bg colour indices, PgUp/PgDn switch single-byte table, Esc
  back; chart colours are tracked state shown in the header —
  dialog body uses theme colours), custom codepage (F4 in the
  Xlat dialog, Unicode tables only: remaps U+0080–U+00FF through
  CP437/Latin1/CP1251), Ctrl+F5 Basing (probed live vs
  hiew32: `Dialog::Base` is a *list* of previously used base
  values — stored signed %+08X, zero-padded slots, current
  base last/selected; Enter applies the selection, typing
  edits a custom value inline, Ctrl+F5 inside ("This") sets
  base = −current offset so the cursor displays 0; every
  application records into `baseHistory_` (cap 32, dupes
  kept). Display: with a base active, gutters/top bar show
  signed based *file offsets* (`LineView.displayOffset`,
  space/plus sign padding) instead of VAs — `basedAddress-
  ForOffset()` encodes exactly that switch; top bar shows
  `PE +00000000`-style signed based cursor. `*XX` in Goto
  sets base so the cursor displays XX. Saved by SavSta
  (`base=` + `basehist=` lines); `F6` inside the Base dialog
  restores VA display (base cleared + based mode off; xiew
  extension — Hiew has no such key). Supersedes the earlier
  gotoOrigin shortcut — the image-base jump remains via
  F8+F5 / `.VA` goto, and `gotoOrigin()` is retained as an
  internal helper),
  Text wrap
  mode + LnFeed (LF/CRLF/CR), MZ header view + Mach-O segments/LC_MAIN
  entry, block colours (Alt+M, `.cmarkers` sidecar), FileList extras
  (stored paths, home/root/parent, device prompt, insert-new,
  delete, reread).

## Next scope (after the hiew32 comparison)

Comparison vs hiew32.exe 8.44 is complete on the Windows
frontend (main screens, dialogs, F8 pages, Code operand
formatting); `%TEMP%\opencode\hiewprobe\REPORT.md` is the
record. Remaining work, roughly in suggested order:

- 32-bit MinGW/XP build (`build-win32`) re-verified after the
  MSVC-focused changes (Fedora 45 `mingw32-gcc-c++` 16.2.1: PE32,
  subsystem 5.01, XP import audit clean, Wine backend test and GUI
  smoke pass with the 32-bit `capstone.dll` beside the exes).
- Audit F8/dialog bottom-bar placeholders against the original
  (wire `handleDialogKey`, `dialogKeyBar()`, and tests together).
  (TLS page live-checked and fixed: inset list, single-callback
  direct Code jump, none = silent no-op. Edit-mode Code, Crypt
  and Macro manager live-compared and fixed: Tab opens the
  assembler prefilled-selected, Alt+F3 = CryBlk/Dword gating,
  Crypt grey panel with register dump, Macro `# LS Keys
  Delay(ms) Name` list with Macro0 defaults FailSr on + 400 ms.
  Placeholder audit done: blank-label bar keys (ELF fields
  F9/F10/F12, Files F11/F12) are silent no-ops — ours previously
  popped messages and quit on ELF F10. 16-bit disp16 pads to
  5 digits. Mach-O: orig hiew32 does not recognize it (shows
  the MZ page); ours parses Mach-O (deliberate divergence).
  ARM branch operands print as bare VAs and the top bar shows
  the arch token for raw files too (PE64 VAs hi\`lo); SSE/x87:
  `t,` size letter, explicit `st(0),` on fadd-family (Capstone
  knowing `rdrand` where orig shows #UD is accepted).)
- Real-world ELF comparison (only synthetic fixtures so far);
  16-bit disassembly operand formatting (disp16 padding);
  Mach-O/NE/LE/LX/NLM pages live-check if sample files appear.
- ELF section editing (currently a PE-only message) if wanted.
- Assembler completeness (SSE/FPU families; 16-bit addressing
  is absolute-only), full Crypt Trace, macro loop cap (100).
- HEM plugins: F11 message only (large; likely never).
- Deliberate divergences to revisit only on request: responsive
  bytes-per-row (orig fixed 16), correct PE32+ parsing (orig
  misparses as PE32), entry-editor commit semantics.
- Wayland/terminal: segmented bottom bar not yet mirrored and
  the frontends are not compile-verified on Windows — deferred
  to a Linux build session (fix Wayland there).
- Housekeeping: stale entries in REPORT.md's "Remaining known
  diffs" (cursor span, Hex selection, PE32+ VA targets are
  already fixed); untracked `hiew.txt`/`pefile.py` in the repo
  root are probe leftovers — do not commit them.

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
