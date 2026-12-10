// xiew -- Wayland frontend.
//
// This file is the only platform-specific part of xiew besides wlgui: it
// translates wlgui keyboard/pointer events into the backend's neutral
// KeyEvents, derives the backend viewport geometry from the window size,
// and draws the Hiew-style screen with Cairo. All editing behavior lives
// in backend/ (see backend/include/xiew/editor.h), so a future Windows
// frontend can reuse the backend unchanged.
//
// The look deliberately echoes the DOS original: a blue full-screen
// editing area, an offset ruler, hex bytes grouped in fours, an ASCII
// pane on the right, a cyan status line, and pop-up dialogs. The window
// is client-decorated with a small dark title bar (wlgui draws it only
// when the compositor does not provide server-side decorations).

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include <cairo.h>

#include "wlgui/wlgui.h"
#include "xiew/editor.h"

namespace {

using xiew::Dialog;
using xiew::Editor;
using xiew::Key;
using xiew::KeyEvent;
using xiew::LineView;
using xiew::Mode;

// --- geometry ------------------------------------------------------------
// Fixed metrics so DOS-style rows stay aligned at any window size. The
// backend viewport (bytes per row / visible rows) is derived from these.

constexpr int kFontSize = 15;
constexpr int kCellW = 11; // monospace advance, tuned below with real metrics
constexpr int kRowH = 20;

constexpr int kTitleH = WGUI_TITLE_BAR_HEIGHT;
constexpr int kTopBarH = 28; // taller strip: air above/below header text
constexpr int kRulerH = 22;
constexpr int kStatusH = 24;
constexpr int kMarginX = 12;
constexpr uint64_t kMessageIdleMs = 3000; // transient msg auto-hide

constexpr double kBlueR = 0.00, kBlueG = 0.00, kBlueB = 0.66;
constexpr double kCursorR = 0.00, kCursorG = 0.66, kCursorB = 0.66;
constexpr double kFgR = 1.00, kFgG = 1.00, kFgB = 1.00;
constexpr double kOffR = 0.55, kOffG = 0.85, kOffB = 1.00;
// Hiew marked-block colors (ColorMark 0x5E), sampled from
// hiew32.exe rendering: bg #881798, fg #F9F1A5.
constexpr double kSelR = 0.533, kSelG = 0.090, kSelB = 0.596;
constexpr double kSelFgR = 0.976, kSelFgG = 0.945, kSelFgB = 0.647;
// DOS 16-colour palette for Alt+M block colours.
constexpr double kBlockPalette[16][3] = {
	{ 0.0, 0.0, 0.0 }, { 0.0, 0.0, 0.66 }, { 0.0, 0.66, 0.0 },
	{ 0.0, 0.66, 0.66 }, { 0.66, 0.0, 0.0 }, { 0.66, 0.0, 0.66 },
	{ 0.66, 0.33, 0.0 }, { 0.75, 0.75, 0.75 }, { 0.33, 0.33, 0.33 },
	{ 0.0, 0.0, 1.0 }, { 0.0, 1.0, 0.0 }, { 0.0, 1.0, 1.0 },
	{ 1.0, 0.0, 0.0 }, { 1.0, 0.0, 1.0 }, { 1.0, 1.0, 0.0 },
	{ 1.0, 1.0, 1.0 },
};
constexpr double kBarR = 0.66, kBarG = 0.00, kBarB = 0.00;

// One clickable segment of the bottom F-key bar, recorded during
// drawStatus(): x range in surface coords, F-key number, and the
// modifier variant that was displayed (Alt/Ctrl/Shift bar).
struct StatusBarHit {
	float x0 = 0;
	float x1 = 0;
	int number = 0;
	bool alt = false;
	bool ctrl = false;
	bool shift = false;
};

// Dialog geometry/list state recorded during drawDialog(), used to
// make list dialogs (Sections, Files, Names, …) clickable/scrollable:
// click a row to select it, click the selected row for Enter, wheel
// synthesizes Up/Down. All in surface coordinates.
struct DialogHitInfo {
	bool active = false;
	bool isList = false;
	int boxX = 0, boxY = 0, boxW = 0, boxH = 0;
	int firstBaselineY = 0;
	int firstLine = 0;
	int selectedLine = -1;
	int lineCount = 0;
};

struct App {
	wgui_window* window = nullptr;
	Editor editor;
	std::string initialPath;
	std::vector<std::string> argFiles;
	bool minimizeOnClose = false;
	float cellW = kCellW;
	float cellH = kRowH;
	int bytesPerRow = 16;
	int visibleRows = 24;
	int width = 0;
	int height = 0;
	uint64_t lastClickMs = 0; // double-click detection (mark block)
	int lastClickX = 0;
	int lastClickY = 0;
	bool dragPending = false; // left button down, awaiting motion
	bool dragging = false; // selection-extending drag in progress
	size_t dragStart = 0;
	bool screenShiftDrag = false; // Ctrl+LButton+Move
	int screenShiftLastX = 0;
	bool altHeld = false; // held modifiers select the F-key bar variant
	bool ctrlHeld = false;
	bool shiftHeld = false;
	std::vector<StatusBarHit> statusHits; // from the last drawStatus()
	DialogHitInfo dialogHit; // from the last drawDialog()
	uint64_t lastActivityMs = 0; // last key/mouse activity (msg expiry)
	bool messageExpired = false; // transient msg idle >3s: show bar
	std::string seenMessage; // last message text serviceMessage saw
};

char hexDigitChar(unsigned int nibble) {
	return nibble < 10 ? static_cast<char>('0' + nibble)
		: static_cast<char>('A' + nibble - 10);
}

void drawText(cairo_t* cr, double x, double y, const std::string& text,
	double r, double g, double b) {
	cairo_set_source_rgb(cr, r, g, b);
	cairo_move_to(cr, x, y);
	cairo_show_text(cr, text.c_str());
}

void fillRect(cairo_t* cr, double x, double y, double w, double h,
	double r, double g, double b) {
	cairo_set_source_rgb(cr, r, g, b);
	cairo_rectangle(cr, x, y, w, h);
	cairo_fill(cr);
}

void measureCell(App& app, cairo_t* cr) {
	cairo_select_font_face(cr, "monospace", CAIRO_FONT_SLANT_NORMAL,
		CAIRO_FONT_WEIGHT_NORMAL);
	cairo_set_font_size(cr, kFontSize);
	cairo_text_extents_t extents;
	cairo_text_extents(cr, "M", &extents);
	if (extents.x_advance > 1)
		app.cellW = static_cast<float>(extents.x_advance);
	app.cellH = kRowH;
}

struct Layout {
	// Content band between the top bar and the status line.
	int editTop = 0;
	int editHeight = 0;
	int rulerY = 0;
	int firstRowY = 0;

	// Column starts (in cells, converted to pixels at draw time).
	float offsetX = 0;
	float hexX = 0;
	float asciiX = 0;
	float textX = 0;
	float disasmX = 0;

	int bytesPerRow = 16;
	int textBytesPerRow = 16;
	int visibleRows = 24;
};

float hexCellX(const Layout& layout, int column) {
	// Two hex digits plus a space, with an extra gap every 4 bytes.
	// Hiew pitch: 3 cells per byte; the group '-' replaces the
	// inter-byte space (no extra blank cell after it).
	int cells = column * 3;
	return layout.hexX + static_cast<float>(cells);
}

int offsetColumnWidth(const App& app) {
	// Offset field shows at least 8 hex digits (DOS style); wide
	// image bases (PE32+ 0x140000000) need one more.
	if (!app.editor.hasExecutable())
		return 8;
	uint64_t maxVa = app.editor.executable().imageBase +
		static_cast<uint64_t>(app.editor.size());
	maxVa = std::max(maxVa, app.editor.executable().entryPoint);
	int digits = 1;
	for (uint64_t v = maxVa; v; v >>= 4)
		++digits;
	return std::max(8, digits);
}

Layout computeLayout(const App& app) {
	Layout layout;
	int top = kTitleH + kTopBarH;
	layout.editTop = top;
	layout.rulerY = top;
	// No ruler/banner row in any mode: hiew32.exe draws rows
	// right under the top bar (verified live).
	int rulerH = 0;
	layout.firstRowY = top + rulerH + 4; // gap below the top bar
	int editBottom = app.height - kStatusH;
	layout.editHeight = std::max(0, editBottom - layout.firstRowY);

	// Layout column positions are in cells; kMarginX is in pixels, so
	// convert once here instead of letting the pixel margin be
	// multiplied by cellW again at every draw call.
	float cellW = app.cellW > 0 ? app.cellW : static_cast<float>(kCellW);
	// One cell at the far left is the PercentBar column.
	layout.offsetX = static_cast<float>(kMarginX) / cellW + 1.0f;
	int offsetCells = offsetColumnWidth(app);
	layout.hexX = layout.offsetX + offsetCells + 2;

	// Bytes per row must fit the whole row inside the window. hexX and
	// the ASCII pane are in cells from the window's left edge, so
	// compare cumulative cell positions against (width - right margin)
	// converted to cells; counting the left margin twice (once in
	// hexX, once via 2*kMarginX) over-selects and clips the ASCII pane.
	float availableCells =
		std::max(0.0f, (app.width - kMarginX) / cellW);
	int best = 8;
	for (int candidate = 8; candidate <= 48; candidate += 4) {
		float needed = layout.hexX +
			candidate * 3 + 2 + candidate;
		if (needed <= availableCells)
			best = candidate;
	}
	if (app.editor.mode() == Mode::Hex &&
		app.editor.hexFixedWidth())
		best = 16; // Shift+F11 fixed hex width
	layout.bytesPerRow = best;

	int hexCells = best * 3;
	layout.asciiX = layout.hexX + hexCells + 2;
	layout.disasmX = layout.offsetX + offsetCells + 2;

	// Text view: no hex pane at all. Text starts where the hex pane
	// would, and the row width spans from there to the right margin.
	layout.textX = layout.offsetX; // Text starts at the margin
	{
		int fit = static_cast<int>(availableCells - layout.textX);
		layout.textBytesPerRow = fit < 8 ? 8 : fit;
	}

	layout.visibleRows = layout.editHeight / kRowH;
	if (layout.visibleRows < 0)
		layout.visibleRows = 0;
	return layout;
}

void syncViewport(App& app) {
	Layout layout = computeLayout(app);
	app.bytesPerRow = app.editor.mode() == Mode::Text
		? layout.textBytesPerRow
		: layout.bytesPerRow;
	app.visibleRows = layout.visibleRows;
	app.editor.setViewport(app.bytesPerRow, layout.visibleRows);
}

// --- drawing -------------------------------------------------------------

void drawTopBar(App& app, cairo_t* cr, const Layout& layout) {
	int y = kTitleH;
	// Hiew default: grey top bar, black text (filename/flags left,
	// format + VA right). Falls back to maroon only with no file.
	bool hasFile = app.editor.size() > 0;
	double bgR = hasFile ? 0.75 : kBarR;
	double bgG = hasFile ? 0.75 : kBarG;
	double bgB = hasFile ? 0.75 : kBarB;
	double fgR = hasFile ? 0.0 : 1.0;
	double fgG = hasFile ? 0.0 : 1.0;
	double fgB = hasFile ? 0.0 : 1.0;
	fillRect(cr, 0, y, app.width, kTopBarH, bgR, bgG, bgB);
	std::string left = app.editor.topBarLeft();
	std::string right = app.editor.topBarRight();
	if (app.editor.mode() == Mode::Disasm && !app.editor.hasExecutable())
		right += std::string(" (") + app.editor.archName() + ")";
	right += " ";
	drawText(cr, 0, y + kTopBarH - 6, left, fgR, fgG, fgB);
	cairo_text_extents_t extents;
	cairo_text_extents(cr, right.c_str(), &extents);
	drawText(cr, app.width - extents.x_advance - 8, y + kTopBarH - 6,
		right, fgR, fgG, fgB);
	(void)layout;
}

void drawRuler(App& app, cairo_t* cr, const Layout& layout) {
	// No mode banner row (matches hiew32.exe).
	(void)app;
	(void)cr;
	(void)layout;
}

void drawRows(App& app, cairo_t* cr, const Layout& layout) {
	std::vector<LineView> lines = app.editor.visibleLines();
	size_t cursor = app.editor.cursorOffset();
	bool asciiFocus = app.editor.asciiFocus();
	Mode mode = app.editor.mode();
	// Fixed opcode column (Hiew): widest possible instruction
	// for the arch (x86 15 bytes, ARM/ARM64 4), continuous hex,
	// plus the Code-view pad (Ctrl+Left/Right).
	size_t hexColCells = 0;
	if (mode == Mode::Disasm) {
		size_t maxBytes = app.editor.disasmArch() == 0 ? 15 : 4;
		hexColCells = maxBytes * 2 + 2 +
			static_cast<size_t>(app.editor.disasmOpcodePad());
		if (hexColCells < 8)
			hexColCells = 8;
	}

	for (size_t row = 0; row < lines.size(); ++row) {
		const LineView& line = lines[row];
		int rowY = layout.firstRowY + static_cast<int>(row) * kRowH;
		int rowBottom = rowY + kRowH;

		// Selection background across the active pane.
		auto paintSelection = [&](float x0, float x1) {
			// x0/x1 are in cells (like Layout columns); convert to
			// pixels here, exactly once — passing the raw cell value
			// as pixels painted every selection over the gutter.
			fillRect(cr, x0 * app.cellW, rowY + 1,
				(x1 - x0) * app.cellW, kRowH - 2,
				kSelR, kSelG, kSelB);
		};

		// Offset gutter: Hiew shows ".VA:" for executables (dot =
		// virtual address), plain offset otherwise.
		char offsetText[24];
		if (app.editor.baseActive()) {
			int64_t v = line.displayOffset;
			uint64_t mag = v < 0
				? static_cast<uint64_t>(-(v + 1)) + 1
				: static_cast<uint64_t>(v);
			std::snprintf(offsetText, sizeof(offsetText), "%c%08llX:",
				v < 0 ? '-' : ' ',
				static_cast<unsigned long long>(mag));
		} else if (app.editor.hasExecutable()) {
			std::snprintf(offsetText, sizeof(offsetText), ".%08llX:",
				static_cast<unsigned long long>(line.displayAddress));
		} else {
			std::snprintf(offsetText, sizeof(offsetText), "%08llX:",
				static_cast<unsigned long long>(line.displayAddress));
		}
		if (mode == Mode::Disasm) {
			// (gutter drawn below, after the selection highlight,
			// so the cursor row's address stays visible)
		} else if (mode == Mode::Hex) {
			// Text view is gutterless in Hiew.
			drawText(cr, layout.offsetX * app.cellW, rowBottom - 5,
				offsetText, 0.33, 1.0, 1.0);
		}

		if (mode == Mode::Disasm) {
			// Hiew code view: ".VA:  <opcode hex>  mnemonic operands".
			// Gutter already shows the VA; the hex column has a
			// fixed width so mnemonics align on every page.
			bool selected = app.editor.isSelected(
				static_cast<size_t>(line.offset));
			bool isCursor = static_cast<size_t>(line.offset) == cursor;
			float hexW = static_cast<float>(hexColCells);
			int bc = !line.colors.empty() ? line.colors[0] : -1;
			if (bc >= 0 && !isCursor) {
				fillRect(cr, (layout.disasmX - 1) * app.cellW, rowY + 1,
					(hexW + 31) * app.cellW, kRowH - 2,
					kBlockPalette[bc][0], kBlockPalette[bc][1],
					kBlockPalette[bc][2]);
			} else if (selected && !isCursor) {
				paintSelection(layout.disasmX - 1,
					layout.disasmX + hexW + 30);
			} else if (isCursor) {
				// Hiew Code cursor: tight box on the first
				// opcode byte only (like the Hex cursor).
				fillRect(cr, layout.disasmX * app.cellW - 1,
					rowBottom - 5 - kFontSize,
					app.cellW * 2 + 1, kFontSize + 4,
					0.75, 0.75, 0.75);
			}
			std::string padded = line.opcodes;
			if (padded.size() < hexColCells)
				padded += std::string(hexColCells - padded.size(), ' ');
			drawText(cr, layout.disasmX * app.cellW, rowBottom - 5,
				padded, kOffR, kOffG, kOffB);
			if (isCursor && line.opcodes.size() >= 2) {
				drawText(cr, layout.disasmX * app.cellW, rowBottom - 5,
					line.opcodes.substr(0, 2), 0.0, 0.0, 0.66);
			}
			// Syntax coloring (Hiew palette): cyan mnemonic,
			// white registers/plain text, magenta immediates,
			// green [memory], yellow resolved names, olive branch
			// keys, cyan comments/annotations.
			auto segTextW = [&](const std::string& t) {
				cairo_text_extents_t ext;
				cairo_text_extents(cr, t.c_str(), &ext);
				return static_cast<float>(ext.x_advance);
			};
			float mnemX = (layout.disasmX + hexW) * app.cellW;
			if (line.destKey) {
				// Left-hand number is the destination marker: the
				// key of an incoming branch, not this row's own key
				// (that one is in the --<dir><key> annotation).
				char kbd[2] = { line.destKey, '\0' };
				drawText(cr, mnemX - app.cellW, rowBottom - 5, kbd,
					0.75, 0.75, 0.0);
			}
			float tx = mnemX;
			if (!line.mnemonic.empty()) {
				drawText(cr, tx, rowBottom - 5, line.mnemonic,
					kOffR, kOffG, kOffB);
				tx += segTextW(line.mnemonic);
				// Hiew: operands start in a fixed column.
				if (!line.segments.empty() ||
					!line.operands.empty()) {
					int mw = static_cast<int>(line.mnemonic.size());
					int pad = 12 - mw;
					tx += app.cellW * static_cast<float>(
						pad > 0 ? pad : 1);
				}
			}
			for (const auto& seg : line.segments) {
				double r = 1.0, g = 1.0, b = 1.0;
				if (seg.kind == 1) {
					r = 1.0; g = 0.0; b = 1.0; // immediate: magenta
				} else if (seg.kind == 2) {
					r = 0.0; g = 1.0; b = 0.0; // memory: green
				} else if (seg.kind == 3) {
					r = 1.0; g = 1.0; b = 0.0; // name: yellow
				}
				drawText(cr, tx, rowBottom - 5, seg.text, r, g, b);
				tx += segTextW(seg.text);
			}
			if (line.branchKey == 'X') {
				drawText(cr, tx, rowBottom - 5, " --",
					kOffR, kOffG, kOffB);
				tx += segTextW(" --");
				drawText(cr, tx, rowBottom - 5, "X", 0.75, 0.75, 0.0);
				tx += segTextW("X");
			} else if (line.branchKey) {
				drawText(cr, tx, rowBottom - 5, " --",
					kOffR, kOffG, kOffB);
				tx += segTextW(" --");
				std::string arrow = line.branchUp ? u8"\u2191" : u8"\u2193";
				drawText(cr, tx, rowBottom - 5, arrow,
					kOffR, kOffG, kOffB);
				tx += segTextW(arrow);
				char kbd[2] = { line.branchKey, '\0' };
				drawText(cr, tx, rowBottom - 5, kbd, 0.75, 0.75, 0.0);
				tx += segTextW(kbd);
			}
			if (!line.comment.empty()) {
				drawText(cr, tx, rowBottom - 5, " ;" + line.comment,
					kOffR, kOffG, kOffB);
			}
			// Redraw gutter last (bright on cursor row) so the
			// selection highlight never covers ".VA:".
			{
				double gr = isCursor ? 1.0 : 0.33;
				double gg = isCursor ? 1.0 : 1.0;
				double gb = isCursor ? 1.0 : 1.0;
				drawText(cr, layout.offsetX * app.cellW, rowBottom - 5,
					offsetText, gr, gg, gb);
			}
			continue;
		}

		if (mode == Mode::Text) {
			// Text view: characters only, no hex pane. Tabs
			// expand to 8-column stops for text files
			// (Hiew Tab=Auto), with byte->column mapping.
			bool expandTabs = app.editor.textTabExpand();
			std::vector<int> colOf(line.length, 0);
			std::string rowText;
			if (expandTabs) {
				int col = 0;
				for (size_t i = 0; i < line.length; ++i) {
					uint8_t b = app.editor.byteAt(
						static_cast<size_t>(line.offset) + i);
					colOf[i] = col;
					if (b == '\t') {
						int sp = 8 - (col % 8);
						rowText.append(static_cast<size_t>(sp), ' ');
						col += sp;
					} else {
						rowText += app.editor.xlatGlyph(b);
						++col;
					}
				}
			} else {
				rowText = line.text;
				for (size_t i = 0; i < line.length; ++i)
					colOf[i] = static_cast<int>(i);
			}
			for (size_t i = 0; i < line.length; ++i) {
				size_t offset = static_cast<size_t>(line.offset) + i;
				float cellX = layout.textX +
					static_cast<float>(colOf[i]);
				bool isCursor = offset == cursor;
				int bc = i < line.colors.size() ? line.colors[i] : -1;
				if (isCursor) {
					fillRect(cr, cellX * app.cellW - 1, rowY + 1,
						app.cellW + 1, kRowH - 2,
						1.0, 1.0, 1.0);
				} else if (bc >= 0) {
					fillRect(cr, cellX * app.cellW - 1, rowY + 1,
						app.cellW + 1, kRowH - 2,
						kBlockPalette[bc][0], kBlockPalette[bc][1],
						kBlockPalette[bc][2]);
				} else if (app.editor.isSelected(offset)) {
					// Text selection: light-grey cells
					// (glyphs overdrawn dark below).
					fillRect(cr, cellX * app.cellW - 1, rowY + 1,
						app.cellW + 1, kRowH - 2,
						0.75, 0.75, 0.75);
				}
			}
			drawText(cr, layout.textX * app.cellW, rowBottom - 5,
				rowText, 0.33, 1.0, 1.0);
			// Cursor + selected glyphs overdrawn dark.
			for (size_t i = 0; i < line.length; ++i) {
				size_t offset = static_cast<size_t>(line.offset) + i;
				if (offset == cursor ||
					app.editor.isSelected(offset)) {
					float cx = layout.textX +
						static_cast<float>(colOf[i]);
					drawText(cr, cx * app.cellW, rowBottom - 5,
						app.editor.xlatGlyph(
							app.editor.byteAt(offset)),
						0.0, 0.0, 0.66);
				}
			}
			continue;
		}

		// Hex pane. Hiew groups bytes in fours separated by '-':
		// "00 00 00 00-56 48 8B F4-48 83 …". hexCellX already leaves
		// the separator cell; draw the dash in it.
		for (size_t i = 0; i < line.length; ++i) {
			size_t offset = static_cast<size_t>(line.offset) + i;
			float cellX = hexCellX(layout, static_cast<int>(i));
			bool isCursor = offset == cursor;
			int bc = i < line.colors.size() ? line.colors[i] : -1;
			if (isCursor) {
				// Hiew cursor: light-grey box tightly
				// wrapping the glyphs, dark byte.
				fillRect(cr, cellX * app.cellW - 1,
					rowBottom - 5 - kFontSize,
					app.cellW * 2 + 1, kFontSize + 4,
					0.75, 0.75, 0.75);
			} else if (bc >= 0) {
				fillRect(cr, cellX * app.cellW - 1, rowY + 1,
					app.cellW * 3 - 1, kRowH - 2,
					kBlockPalette[bc][0], kBlockPalette[bc][1],
					kBlockPalette[bc][2]);
			} else if (app.editor.isSelected(offset)) {
				paintSelection(cellX, cellX + 3);
			}
			uint8_t byte = app.editor.byteAt(offset);
			char text[3] = { hexDigitChar(byte >> 4),
				hexDigitChar(byte & 0xF), '\0' };
			double gr = 0.33, gg = 1.0, gb = 1.0;
			if (isCursor) {
				gr = 0.0; gg = 0.0; gb = 0.66;
			} else if (bc < 0 && app.editor.isSelected(offset)) {
				gr = kSelFgR; gg = kSelFgG; gb = kSelFgB;
			}
			drawText(cr, cellX * app.cellW, rowBottom - 5, text,
				gr, gg, gb);
			if (i + 1 < line.length && ((i + 1) % 4) == 0) {
				float dashX = (cellX + 2) * app.cellW;
				drawText(cr, dashX, rowBottom - 5, "-",
					0.33, 1.0, 1.0);
			}
		}

		// ASCII pane.
		for (size_t i = 0; i < line.length; ++i) {
			size_t offset = static_cast<size_t>(line.offset) + i;
			float cellX = layout.asciiX + static_cast<float>(i);
			bool isCursor = offset == cursor;
			int bc = i < line.colors.size() ? line.colors[i] : -1;
			if (isCursor && mode != Mode::Disasm) {
				fillRect(cr, cellX * app.cellW - 1,
					rowBottom - 5 - kFontSize,
					app.cellW + 1, kFontSize + 4,
					0.75, 0.75, 0.75);
			} else if (bc >= 0) {
				fillRect(cr, cellX * app.cellW - 1, rowY + 1,
					app.cellW + 1, kRowH - 2,
					kBlockPalette[bc][0], kBlockPalette[bc][1],
					kBlockPalette[bc][2]);
			} else if (app.editor.isSelected(offset)) {
				paintSelection(cellX, cellX + 1);
			}
			std::string glyph = app.editor.cp437Glyph(
				app.editor.byteAt(offset));
			double gr = 0.33, gg = 1.0, gb = 1.0;
			if (isCursor) {
				gr = 0.0; gg = 0.0; gb = 0.66;
			} else if (bc < 0 && app.editor.isSelected(offset)) {
				gr = kSelFgR; gg = kSelFgG; gb = kSelFgB;
			}
			drawText(cr, cellX * app.cellW, rowBottom - 5, glyph,
				gr, gg, gb);
		}
		(void)asciiFocus;
	}

	if (app.editor.size() == 0) {
		std::string message = app.initialPath.empty()
			? "[no file loaded - pass a path: xiew <file>]"
			: "[empty file]";
		drawText(cr, layout.offsetX * app.cellW,
			layout.firstRowY + kRowH - 5, message, kFgR, kFgG, kFgB);
	}

	// Scrollbar arrows on the right edge (Hiew-style): up triangle at
	// the top of the data area, down triangle at the bottom.
	{
		// PercentBar on the left (hiew8.ini Bar=Left).
		int x0 = 0;
		int yTop = layout.firstRowY + 2;
		int yBot = layout.firstRowY + layout.visibleRows * kRowH - 10;
		if (yBot > yTop) {
			auto arrow = [&](int cx, int cy, bool up) {
				cairo_set_source_rgb(cr, kOffR, kOffG, kOffB);
				cairo_move_to(cr, cx - 5, up ? cy + 5 : cy - 5);
				cairo_line_to(cr, cx + 5, up ? cy + 5 : cy - 5);
				cairo_line_to(cr, cx, up ? cy - 5 : cy + 5);
				cairo_close_path(cr);
				cairo_fill(cr);
			};
			// Track line down the middle of the bar column.
			cairo_set_source_rgb(cr, kOffR, kOffG, kOffB);
			cairo_rectangle(cr, x0 + 4, yTop + 11, 2,
				std::max(0, (yBot - 11) - (yTop + 11)));
			cairo_fill(cr);
			arrow(x0 + 5, yTop, true);
			arrow(x0 + 5, yBot, false);
			// PercentBar position marker: white tick on the bar at
			// the cursor's fraction of the file (the same mapping
			// a PercentBar click uses), clamped between the arrows.
			if (app.editor.size() > 1) {
				double frac = static_cast<double>(
						app.editor.cursorOffset()) /
					static_cast<double>(app.editor.size() - 1);
				int trackTop = yTop + 11;
				int trackBot = yBot - 11;
				int cy = trackTop;
				if (trackBot > trackTop)
					cy = trackTop + static_cast<int>(frac *
						(trackBot - trackTop) + 0.5);
				cairo_set_source_rgb(cr, 1.0, 1.0, 1.0);
				cairo_rectangle(cr, x0 + 1, cy - 2, 10, 4);
				cairo_fill(cr);
			}
		}
	}
}

void drawStatus(App& app, cairo_t* cr) {
	int y = app.height - kStatusH;
	// DOS teal status line, as in Hiew.
	fillRect(cr, 0, y, app.width, kStatusH, 0.0, 0.5, 0.5);
	// Block indicator (Hiew): white box just above the bar at
	// the right edge showing "<end>/<length>" of the selection.
	if (app.editor.hasSelectionAnchor() &&
		app.editor.dialog() == Dialog::None) {
		auto [lo, hi] = app.editor.anchorRange();
		char buf[40];
		std::snprintf(buf, sizeof(buf), "%08zX/%zu", hi + 1,
			hi + 1 - lo);
		cairo_text_extents_t ext;
		cairo_text_extents(cr, buf, &ext);
		int bw = static_cast<int>(ext.x_advance) + 8;
		fillRect(cr, app.width - bw, y - kRowH, bw, kRowH,
			1.0, 1.0, 1.0);
		drawText(cr, app.width - bw + 4, y - 5, buf, 0.0, 0.0, 0.0);
	}
	// Dithered end-cap block at the far right of the bottom line
	// (the checkerboard segment in Hiew's F-key bar).
	auto checkerboard = [&]() {
		int cw = static_cast<int>(app.cellW * 3);
		int x0 = app.width - cw;
		const int sq = 2;
		for (int yy = y; yy < y + kStatusH; yy += sq)
			for (int xx = x0; xx < app.width; xx += sq) {
				bool dark = ((xx - x0) / sq + (yy - y) / sq) % 2 == 0;
				if (dark)
					fillRect(cr, xx, yy, sq, sq, 0.0, 0.0, 0.0);
				else
					fillRect(cr, xx, yy, sq, sq, 1.0, 1.0, 1.0);
			}
	};
	// Hiew's main screen bottom line is an F-key bar. Transient
	// messages (search found, block written, ...) still win for one
	// keypress; otherwise show the main bar. The F8 header dialog
	// swaps in its own bar via dialogKeyBar().
	auto bar = app.editor.dialogKeyBar();
	Editor::BarModifier shownMod = Editor::BarModifier::None;
	// Edit mode always shows the edit bar (see drawStatus in
	// the Win32 frontend; matches hiew32.exe).
	if (bar.empty() &&
		(app.editor.message().empty() || app.messageExpired ||
			app.editor.editMode())) {
		shownMod = app.altHeld
			? Editor::BarModifier::Alt
			: app.ctrlHeld ? Editor::BarModifier::Ctrl
			: app.shiftHeld ? Editor::BarModifier::Shift
			: Editor::BarModifier::None;
		bar = app.editor.mainKeyBar(shownMod);
	}
	app.statusHits.clear();
	if (!bar.empty()) {
		// Hiew exact style: each F-key number sits in a black box
		// spanning the full bar height (white digit), with the
		// label in bright cyan tight against the box, and one
		// cell of teal between items. Blank labels (unused
		// F-keys) still draw their black number box. Each drawn
		// item is recorded in statusHits for mouse clicks.
		// Hiew lays the bar out in uniform-width slots: every
		// F-key gets the same pitch (the widest item), so a
		// blank-label slot keeps a full slot of teal instead
		// of collapsing to the number box. When the bar does
		// not fit at uniform pitch, fall back to tight
		// per-item packing truncated at item boundaries (no
		// clipped labels), dropping trailing blank-label
		// items as a lone number box at the edge looks clipped.
		double pitch = 0;
		for (const auto& item : bar) {
			double itemW = app.cellW *
				static_cast<double>(
					std::to_string(item.number).size() +
					item.label.size());
			pitch = std::max(pitch, itemW);
		}
		// Floor the pitch at the normal bar's slot width
		// (1-char number + 6-char label segment): number-only
		// dialog bars (e.g. Goto) have all-blank labels and
		// would otherwise collapse every slot to its number box.
		pitch = std::max(pitch, 7.0 * app.cellW);
		bool uniform = pitch > 0 &&
			pitch * static_cast<double>(bar.size()) <=
				app.width - 3 * app.cellW;
		int fit = 0;
		if (uniform) {
			fit = static_cast<int>(bar.size());
		} else {
			double fx = 0;
			while (fit < static_cast<int>(bar.size())) {
				const auto& item = bar[fit];
				double itemW = app.cellW *
					static_cast<double>(
						std::to_string(item.number).size() +
						item.label.size() + 1);
				if (fx + itemW > app.width - 3 * app.cellW)
					break;
				fx += itemW;
				++fit;
			}
			while (fit > 0 && fit < static_cast<int>(bar.size()) &&
				bar[fit - 1].label.empty())
				--fit;
		}
		float x = 0;
		for (int i = 0; i < fit; ++i) {
			const auto& item = bar[i];
			std::string num = std::to_string(item.number);
			std::string label = item.label;
			double nw = app.cellW * static_cast<double>(num.size());
			double lw = app.cellW * static_cast<double>(label.size());
			double step = uniform ? pitch : nw + lw + app.cellW;
			(void)item.active; // Hiew's bar has no per-item highlight
			fillRect(cr, x, y, nw, kStatusH, 0.0, 0.0, 0.0);
			drawText(cr, x, y + kStatusH - 6, num, 1, 1, 1);
			// White labels on DOS teal: bright cyan on teal is
			// only ~3.8:1 contrast; white reaches ~4.8:1.
			drawText(cr, x + nw, y + kStatusH - 6, label, 0, 0, 0);
			app.statusHits.push_back({
				x, x + static_cast<float>(step),
				item.number,
				shownMod == Editor::BarModifier::Alt,
				shownMod == Editor::BarModifier::Ctrl,
				shownMod == Editor::BarModifier::Shift });
			x += static_cast<float>(step);
		}
		checkerboard();
		return;
	}
	std::string text = (app.editor.message().empty() ||
		app.messageExpired)
		? app.editor.statusLine()
		: app.editor.message();
	drawText(cr, 6, y + kStatusH - 6, text, 1, 1, 0);
	checkerboard();
	(void)app;
}

void drawDialog(App& app, cairo_t* cr) {
	Dialog dialog = app.editor.dialog();
	if (dialog == Dialog::None) {
		app.dialogHit.active = false;
		return;
	}

	std::string title = app.editor.dialogTitle();
	std::string body = app.editor.dialogText();
	bool isFiles = dialog == Dialog::Files;
	bool isTextDialog = dialog == Dialog::Message ||
		dialog == Dialog::SaveConfirm || dialog == Dialog::Replace ||
		dialog == Dialog::Flags || dialog == Dialog::HeaderEntryEdit ||
		dialog == Dialog::Help || dialog == Dialog::Sections ||
		dialog == Dialog::ModeMenu || dialog == Dialog::OffsetsTable ||
		dialog == Dialog::Names || dialog == Dialog::Strings ||
		dialog == Dialog::Crypt || dialog == Dialog::MacroManager ||
		dialog == Dialog::Xlat || dialog == Dialog::XlatChart ||
		dialog == Dialog::BlockColor || dialog == Dialog::Info ||
		dialog == Dialog::Base ||
		isFiles;

	bool isHeader = dialog == Dialog::Sections && !app.editor.inImportTable();
	bool isImport = app.editor.inImportTable();
	bool isBluePanel = dialog == Dialog::Sections &&
		app.editor.headerPage() != 0 && app.editor.headerPage() != 10;
	bool isHelp = dialog == Dialog::Help;
	bool isMessage = dialog == Dialog::Message ||
		dialog == Dialog::SaveConfirm;
	bool isEntryEdit = dialog == Dialog::HeaderEntryEdit;
	bool isSearch = dialog == Dialog::Search;
	bool isStrings = dialog == Dialog::Strings;
	bool isGrey = !isTextDialog && dialog != Dialog::Quit &&
		dialog != Dialog::Goto;
	if (dialog == Dialog::Goto) {
		// Hiew goto prompt: bare input at the top-left of the
		// first data row, no box (matches hiew32.exe).
		Layout layout = computeLayout(app);
		app.dialogHit = DialogHitInfo();
		app.dialogHit.active = true;
		app.dialogHit.boxX = 0;
		app.dialogHit.boxY = layout.firstRowY;
		app.dialogHit.boxW = app.width;
		app.dialogHit.boxH = kRowH;
		std::string input = app.editor.dialogInput();
		int y = layout.firstRowY + kRowH - 5;
		// Console-style prompt: input starts at the gutter
		// column and the field is erased up to the 5th hex
		// byte's column (hiew32 Goto prompt), so row glyphs
		// underneath don't show through after the cursor and
		// the erase never cuts a byte in half. Longer inputs
		// extend the field; the block sits at the prompt
		// cursor.
		size_t pc = std::min(app.editor.promptCursor(), input.size());
		double promptX = layout.offsetX * app.cellW;
		cairo_text_extents_t preExt;
		cairo_text_extents(cr, input.substr(0, pc).c_str(), &preExt);
		cairo_text_extents_t ext;
		cairo_text_extents(cr, input.c_str(), &ext);
		double cursorX = promptX + preExt.x_advance;
		double endX = std::min(static_cast<double>(app.width),
			std::max((layout.hexX + 12.0) *
					static_cast<double>(app.cellW),
				std::max(promptX + ext.x_advance,
					cursorX + app.cellW)));
		fillRect(cr, promptX, layout.firstRowY, endX - promptX,
			kRowH, kBlueR, kBlueG, kBlueB);
		drawText(cr, promptX, y, input, 0.33, 1.0, 1.0);
		fillRect(cr, cursorX, y - 2, app.cellW, 3, 1, 1, 0);
		return;
	}
	if (isSearch)
		isTextDialog = true;
	int boxW, boxH;
	if (isImport || isFiles || isStrings) {
		boxW = std::min(app.width - 40, 980);
		boxH = std::min(app.height - 90, 620);
	} else if (isHeader || isHelp) {
		boxW = std::min(app.width - 40, 1080);
		boxH = std::min(app.height - 110, 520);
	} else if (isMessage) {
		double tw = 0;
		{
			size_t start = 0;
			while (start <= body.size()) {
				size_t nl = body.find('\n', start);
				std::string one = body.substr(start,
					nl == std::string::npos
						? std::string::npos : nl - start);
				cairo_text_extents_t ext;
				cairo_text_extents(cr, one.c_str(), &ext);
				tw = std::max(tw, ext.x_advance);
				if (nl == std::string::npos)
					break;
				start = nl + 1;
			}
		}
		boxW = std::min(app.width - 40,
			std::max(320, static_cast<int>(tw) + 60));
		{
			int lines = 1;
			for (char c : body)
				if (c == '\n')
					++lines;
			boxH = std::min(app.height - 80, 36 + lines * kRowH);
		}
	} else if (isSearch || dialog == Dialog::Replace) {
		boxW = std::min(app.width - 40, 760);
		boxH = dialog == Dialog::Replace
			? std::min(app.height - 80, 52 + 6 * kRowH) : 210;
	} else if (isGrey) {
		boxW = std::min(app.width - 40, 700);
		boxH = 150;
	} else if (isTextDialog) {
		boxW = std::min(app.width - 40, 640);
		boxH = std::min(app.height - 80, 420);
	} else {
		boxW = std::min(app.width - 40, 520);
		boxH = dialog == Dialog::Quit ? 110 : 120;
	}
	int boxX = std::max(0, (app.width - boxW) / 2);
	int boxY = std::max(0, (app.height - boxH) / 2);

	app.dialogHit = DialogHitInfo();
	app.dialogHit.active = true;
	app.dialogHit.boxX = boxX;
	app.dialogHit.boxY = boxY;
	app.dialogHit.boxW = boxW;
	app.dialogHit.boxH = boxH;

	bool isPanel = isHeader || isImport || isFiles || isStrings ||
		isHelp || isMessage || isSearch || isGrey ||
		dialog == Dialog::Flags || isEntryEdit ||
		dialog == Dialog::Replace;
	if (!isPanel) {
		// Dim the editor behind ordinary dialogs.
		fillRect(cr, 0, 0, app.width, app.height, 0, 0, 0);
	} else {
		// Hiew panels cast a black down-right shadow.
		fillRect(cr, boxX + 10, boxY + 10, boxW, boxH, 0, 0, 0);
	}

	if (isImport || isFiles || isStrings || isBluePanel) {
		// Import table (Hiew F8 -> F7) and Files/Strings panels:
		// light-blue panel, double border, dark-blue text;
		// selected row black-on-white (handled in the text loop
		// below via the '>' marker).
		fillRect(cr, boxX, boxY, boxW, boxH, 0.36, 0.55, 0.75);
		cairo_set_source_rgb(cr, 0, 0, 0);
		cairo_set_line_width(cr, 1);
		cairo_rectangle(cr, boxX + 0.5, boxY + 3.5, boxW - 1, boxH - 6);
		cairo_stroke(cr);
		cairo_rectangle(cr, boxX + 6.5, boxY + 9.5, boxW - 13, boxH - 18);
		cairo_stroke(cr);
		if (isFiles) {
			// Hiew Files: the directory path sits on the top
			// border, tail-truncated to fit the panel width.
			std::string shown = title;
			cairo_text_extents_t ext;
			cairo_text_extents(cr, shown.c_str(), &ext);
			while (shown.size() > 4 && ext.x_advance > boxW - 48) {
				shown = shown.substr(1);
				cairo_text_extents(cr, shown.c_str(), &ext);
			}
			fillRect(cr, boxX + 12, boxY - 3, ext.x_advance + 8, 20,
				0.36, 0.55, 0.75);
			drawText(cr, boxX + 16, boxY + 12, shown, 0.0, 0.0, 0.35);
		}
	} else if (isHelp) {
		fillRect(cr, boxX, boxY, boxW, boxH, 0.0, 0.5, 0.0);
		cairo_set_source_rgb(cr, 0, 0, 0);
		cairo_set_line_width(cr, 1);
		cairo_rectangle(cr, boxX + 0.5, boxY + 3.5, boxW - 1, boxH - 6);
		cairo_stroke(cr);
		cairo_text_extents_t ext;
		cairo_text_extents(cr, title.c_str(), &ext);
		int tx = boxX + std::max(1, (boxW - static_cast<int>(ext.x_advance)) / 2);
		fillRect(cr, tx - 4, boxY - 3, ext.x_advance + 8, 20,
			0.0, 0.5, 0.0);
		drawText(cr, tx, boxY + 12, title, 0.75, 1.0, 0.75);
	} else if (isMessage) {
		fillRect(cr, boxX, boxY, boxW, boxH, 0.66, 0.0, 0.0);
		cairo_set_source_rgb(cr, 0, 0, 0);
		cairo_set_line_width(cr, 1);
		cairo_rectangle(cr, boxX + 0.5, boxY + 3.5, boxW - 1, boxH - 6);
		cairo_stroke(cr);
	} else if (isEntryEdit) {
		fillRect(cr, boxX, boxY, boxW, boxH, 0.63, 0.13, 0.56);
		cairo_set_source_rgb(cr, 0, 0, 0);
		cairo_set_line_width(cr, 1);
		cairo_rectangle(cr, boxX + 0.5, boxY + 3.5, boxW - 1, boxH - 6);
		cairo_stroke(cr);
	} else if (isSearch || isGrey || dialog == Dialog::Flags ||
			dialog == Dialog::Replace) {
		fillRect(cr, boxX, boxY, boxW, boxH, 0.75, 0.75, 0.75);
		cairo_set_source_rgb(cr, 0, 0, 0);
		cairo_set_line_width(cr, 1);
		cairo_rectangle(cr, boxX + 0.5, boxY + 3.5, boxW - 1, boxH - 6);
		cairo_stroke(cr);
		cairo_rectangle(cr, boxX + 6.5, boxY + 9.5, boxW - 13, boxH - 18);
		cairo_stroke(cr);
		if (isGrey && !isSearch) {
			cairo_text_extents_t ext;
			cairo_text_extents(cr, title.c_str(), &ext);
			int tx = boxX + std::max(1,
				(boxW - static_cast<int>(ext.x_advance)) / 2);
			fillRect(cr, tx - 4, boxY - 3, ext.x_advance + 8, 20,
				0.75, 0.75, 0.75);
			drawText(cr, tx, boxY + 12, title, 0.0, 0.0, 0.0);
		}
	} else if (isHeader) {
		// Hiew header dialog: light grey panel, double border,
		// no title strip. The hex/code view stays visible around it.
		fillRect(cr, boxX, boxY, boxW, boxH, 0.75, 0.75, 0.75);
		cairo_set_source_rgb(cr, 0, 0, 0);
		cairo_set_line_width(cr, 1);
		cairo_rectangle(cr, boxX + 0.5, boxY + 0.5, boxW - 1, boxH - 1);
		cairo_stroke(cr);
		cairo_rectangle(cr, boxX + 6.5, boxY + 6.5, boxW - 13, boxH - 13);
		cairo_stroke(cr);
		(void)title;
	} else {
		// Box with a maroon title strip, DOS style.
		fillRect(cr, boxX, boxY, boxW, boxH, 0.0, 0.0, 0.72);
		cairo_set_source_rgb(cr, 1, 1, 1);
		cairo_set_line_width(cr, 1);
		cairo_rectangle(cr, boxX + 0.5, boxY + 0.5, boxW - 1, boxH - 1);
		cairo_stroke(cr);
		fillRect(cr, boxX + 1, boxY + 1, boxW - 2, 24, kBarR, kBarG, kBarB);
		drawText(cr, boxX + 8, boxY + 19, title, 1, 1, 1);
	}

	if (isPanel) {
		double xr = isMessage ? 1.0 : isHelp ? 0.75 : 0.43;
		double xg = isMessage ? 1.0 : isHelp ? 1.0 : 0.43;
		double xb = isMessage ? 0.78 : isHelp ? 0.75 : 0.43;
		drawText(cr, boxX + boxW - 36, boxY + 20, "[x]", xr, xg, xb);
	}
	int textY = (isHeader || isImport || isFiles || isStrings ||
			isHelp || isMessage || isSearch || isGrey ||
			dialog == Dialog::Replace)
		? boxY + 34 : boxY + 48;
	if (isMessage)
		textY = boxY + boxH / 2 + 6;
	if (dialog == Dialog::Quit) {
		std::string text = "Save changes before quitting? (Y/N)";
		drawText(cr, boxX + 10, textY, text, kFgR, kFgG, kFgB);
		return;
	}
	if (isTextDialog) {
		// Lines with optional leading '>' selection marker (used by
		// the section/import tables): draw the row, highlighting the
		// selected import/header row black-on-white like Hiew.
		// Compute the visible window so the selection stays on screen.
		std::vector<std::string> allLines;
		{
			size_t start = 0;
			while (start <= body.size()) {
				size_t nl = body.find('\n', start);
				allLines.push_back(body.substr(start,
					nl == std::string::npos
						? std::string::npos : nl - start));
				if (nl == std::string::npos)
					break;
				start = nl + 1;
			}
		}
		int maxRows = std::max(1,
			(boxY + boxH - (isPanel ? 16 : 24) - textY) / kRowH);
		size_t selLine = 0;
		bool hasSel = false;
		for (size_t i = 0; i < allLines.size(); ++i) {
			if (!allLines[i].empty() && allLines[i][0] == '>') {
				selLine = i;
				hasSel = true;
				break;
			}
		}
		size_t first = 0;
		if (static_cast<int>(allLines.size()) > maxRows &&
			selLine >= static_cast<size_t>(maxRows))
			first = selLine - static_cast<size_t>(maxRows) + 1;
		app.dialogHit.isList = true;
		app.dialogHit.firstBaselineY = textY;
		app.dialogHit.firstLine = static_cast<int>(first);
		app.dialogHit.selectedLine = hasSel
			? static_cast<int>(selLine) : -1;
		app.dialogHit.lineCount = static_cast<int>(allLines.size());
		int lineY = textY;
		for (size_t li = first;
			li < allLines.size() &&
			(isMessage ||
			 static_cast<int>(li - first) < maxRows); ++li) {
			const std::string& lineText = allLines[li];
			bool selected = !lineText.empty() && lineText[0] == '>';
			std::string shown = selected
				? lineText.substr(1) : lineText;
			if (selected && (isImport || isHeader)) {
				// Hiew header/import tables: selected row
				// is black with white text.
				fillRect(cr, boxX + 8, lineY - 14,
					boxW - 16, kRowH - 2, 0.0, 0.0, 0.0);
			} else if (selected && (isFiles || isStrings || isHelp ||
					isEntryEdit)) {
				// Hiew Files/Help: selected row is black
				// with white text.
				fillRect(cr, boxX + 8, lineY - 14,
					boxW - 16, kRowH - 2, 0.0, 0.0, 0.0);
			}
			double r = (isHeader || isImport || isFiles ||
					isStrings || isSearch ||
					dialog == Dialog::Flags) ? 0.0 : kFgR;
			double g = (isHeader || isImport || isFiles ||
					isStrings || isSearch ||
					dialog == Dialog::Flags) ? 0.0 : kFgG;
			double b = (isHeader || isImport || isFiles ||
					isStrings || isSearch ||
					dialog == Dialog::Flags) ? 0.0 : kFgB;
			if (isHelp)
				r = 0.75, g = 1.0, b = 0.75;
			if (isMessage)
				r = 1.0, g = 1.0, b = 0.78;
			if (selected && (isHelp || isImport || isHeader ||
					isEntryEdit))
				r = 1.0, g = 1.0, b = 1.0;
			else if (selected && (isFiles || isStrings))
				r = 1.0, g = 1.0, b = 1.0;
			else if (selected && !isImport)
				r = 1.0, g = 1.0, b = 0.0;
			int drawX = boxX + 14;
			if (isMessage) {
				cairo_text_extents_t ext;
				cairo_text_extents(cr, shown.c_str(), &ext);
				drawX = boxX + std::max(1,
					(boxW - static_cast<int>(ext.x_advance)) / 2);
			}
			int focusedLine = -1;
			if (isSearch)
				focusedLine = app.editor.searchHexFocus() ? 2 : 1;
			else if (dialog == Dialog::Replace) {
				int rf = app.editor.replaceFocus();
				focusedLine = rf == 0 ? 1 : rf == 1 ? 2
					: rf == 2 ? 4 : 5;
			}
			if (focusedLine >= 0 && static_cast<int>(li) == focusedLine) {
				bool focused = true;
				int fieldX = drawX +
					static_cast<int>(7 * app.cellW);
				if (focused) {
					fillRect(cr, fieldX, lineY - 14,
						boxX + boxW - 14 - fieldX,
						kRowH - 2, 0.23, 0.48, 0.84);
					r = g = b = 1.0;
				}
				drawText(cr, drawX, lineY, shown, r, g, b);
				if (focused) {
					std::string fieldText =
						shown.size() > 7
						? shown.substr(7) : std::string();
					cairo_text_extents_t ext;
					cairo_text_extents(cr, fieldText.c_str(),
						&ext);
					fillRect(cr, fieldX + ext.x_advance,
						lineY - 12, app.cellW, kRowH - 6,
						1, 1, 0);
				}
				lineY += kRowH;
				continue;
			}
			drawText(cr, drawX, lineY, shown, r, g, b);
			lineY += kRowH;
		}
		if (!isPanel) {
			drawText(cr, boxX + 10, boxY + boxH - 10,
				"Press any key to close",
				kOffR, kOffG, kOffB);
		}
		return;
	}

	std::string prompt = app.editor.dialogPrompt();
	drawText(cr, boxX + 10, textY, prompt,
		isGrey ? 0.0 : kFgR, isGrey ? 0.0 : kFgG,
		isGrey ? 0.0 : kFgB);
	std::string input = app.editor.dialogInput();
	int inputY = textY + kRowH + 4;
	if (isGrey) {
		fillRect(cr, boxX + 12, inputY - 14, boxW - 24, kRowH - 2,
			0.23, 0.48, 0.84);
		drawText(cr, boxX + 14, inputY, input, 1, 1, 1);
	} else {
		drawText(cr, boxX + 10, inputY, input, 1, 1, 0);
	}
	// Block cursor at the prompt cursor position.
	std::string cursorPrefix = input.substr(0,
		std::min(app.editor.promptCursor(), input.size()));
	cairo_text_extents_t extents;
	cairo_text_extents(cr, cursorPrefix.c_str(), &extents);
	double cursorX = boxX + (isGrey ? 14 : 10) + extents.x_advance;
	fillRect(cr, cursorX, inputY - kFontSize + 2, app.cellW,
		kRowH - 4, 1, 1, 0);
}

void onDraw(cairo_t* cr, int width, int height, void* userdata) {
	App& app = *static_cast<App*>(userdata);
	app.width = width;
	app.height = height;
	measureCell(app, cr);
	syncViewport(app);
	Layout layout = computeLayout(app);

	fillRect(cr, 0, 0, width, height, kBlueR, kBlueG, kBlueB);

	cairo_select_font_face(cr, "monospace", CAIRO_FONT_SLANT_NORMAL,
		CAIRO_FONT_WEIGHT_NORMAL);
	cairo_set_font_size(cr, kFontSize);

	// Client-side title bar (a no-op when the compositor decorates).
	wgui_rect titleRect = { 0, 0, width, kTitleH };
	// wgui_title_bar needs a wgui_ui; we drive input through plain
	// callbacks instead, so replicate its look only when undecorated.
	if (app.window && !wgui_window_server_decorated(app.window)) {
		fillRect(cr, 0, 0, width, kTitleH, 0.16, 0.16, 0.18);
		std::string title = app.editor.titleText();
		cairo_text_extents_t extents;
		cairo_text_extents(cr, title.c_str(), &extents);
		drawText(cr, (width - extents.width) / 2.0 - extents.x_bearing,
			23, title, 1, 1, 1);
		// Minimize/maximize/close glyphs in the three 40px
		// cells at the right edge (the click targets in
		// onPointerButton). Drawn as strokes so no glyph
		// font support is needed; previously the targets
		// were invisible, so the buttons looked absent.
		cairo_set_source_rgb(cr, 0.85, 0.85, 0.85);
		cairo_set_line_width(cr, 2);
		double cy = kTitleH / 2.0;
		double minCx = width - 120 + 20;
		cairo_move_to(cr, minCx - 7, cy);
		cairo_line_to(cr, minCx + 7, cy);
		cairo_stroke(cr);
		double maxCx = width - 80 + 20;
		cairo_rectangle(cr, maxCx - 7, cy - 7, 14, 14);
		cairo_stroke(cr);
		double closeCx = width - 40 + 20;
		cairo_move_to(cr, closeCx - 7, cy - 7);
		cairo_line_to(cr, closeCx + 7, cy + 7);
		cairo_move_to(cr, closeCx - 7, cy + 7);
		cairo_line_to(cr, closeCx + 7, cy - 7);
		cairo_stroke(cr);
	}
	(void)titleRect;

	drawTopBar(app, cr, layout);
	drawRuler(app, cr, layout);
	drawRows(app, cr, layout);
	drawStatus(app, cr);
	drawDialog(app, cr);
}

// --- input translation ---------------------------------------------------
//
// wlgui's raw callbacks (not wgui_ui widgets) keep every key flowing to the
// backend controller; the frontend simply translates shapes.

KeyEvent translateKey(const wgui_key_event* event) {
	KeyEvent out;
	out.pressed = event->pressed;
	out.repeat = event->repeated;
	out.ctrl = event->ctrl;
	out.shift = event->shift;
	out.alt = event->alt;
	out.super = event->super;
	switch (event->key) {
	case WGUI_KEY_TEXT: {
		out.key = Key::Char;
		out.ch = 0;
		if (event->text && event->text[0]) {
			// Decode one UTF-8 code point (test inputs are ASCII, but
			// keep this correct for real keyboard layouts).
			const unsigned char* s =
				reinterpret_cast<const unsigned char*>(event->text);
			if ((s[0] & 0x80) == 0)
				out.ch = s[0];
			else if ((s[0] & 0xE0) == 0xC0 && s[1])
				out.ch = ((s[0] & 0x1F) << 6) | (s[1] & 0x3F);
			else if ((s[0] & 0xF0) == 0xE0 && s[1] && s[2])
				out.ch = ((s[0] & 0x0F) << 12) | ((s[1] & 0x3F) << 6) |
					(s[2] & 0x3F);
			else if ((s[0] & 0xF8) == 0xF0 && s[1] && s[2] && s[3])
				out.ch = ((s[0] & 0x07) << 18) | ((s[1] & 0x3F) << 12) |
					((s[2] & 0x3F) << 6) | (s[3] & 0x3F);
		}
		break;
	}
	case WGUI_KEY_BACKSPACE: out.key = Key::Backspace; break;
	case WGUI_KEY_DELETE: out.key = Key::Delete; break;
	case WGUI_KEY_LEFT: out.key = Key::Left; break;
	case WGUI_KEY_RIGHT: out.key = Key::Right; break;
	case WGUI_KEY_UP: out.key = Key::Up; break;
	case WGUI_KEY_DOWN: out.key = Key::Down; break;
	case WGUI_KEY_HOME: out.key = Key::Home; break;
	case WGUI_KEY_END: out.key = Key::End; break;
	case WGUI_KEY_PAGE_UP: out.key = Key::PageUp; break;
	case WGUI_KEY_PAGE_DOWN: out.key = Key::PageDown; break;
	case WGUI_KEY_INSERT: out.key = Key::Insert; break;
	case WGUI_KEY_ESCAPE: out.key = Key::Escape; break;
	case WGUI_KEY_ENTER: out.key = Key::Enter; break;
	case WGUI_KEY_TAB: out.key = Key::Tab; break;
	case WGUI_KEY_F1: out.key = Key::F1; break;
	case WGUI_KEY_F2: out.key = Key::F2; break;
	case WGUI_KEY_F3: out.key = Key::F3; break;
	case WGUI_KEY_F4: out.key = Key::F4; break;
	case WGUI_KEY_F5: out.key = Key::F5; break;
	case WGUI_KEY_F6: out.key = Key::F6; break;
	case WGUI_KEY_F7: out.key = Key::F7; break;
	case WGUI_KEY_F8: out.key = Key::F8; break;
	case WGUI_KEY_F9: out.key = Key::F9; break;
	case WGUI_KEY_F10: out.key = Key::F10; break;
	case WGUI_KEY_F11: out.key = Key::F11; break;
	case WGUI_KEY_F12: out.key = Key::F12; break;
	default: out.key = Key::Other; break;
	}
	return out;
}

void finishEvent(App& app) {
	if (auto text = app.editor.takeClipboardRequest())
		wgui_window_set_clipboard(app.window, text->c_str());
	if (app.editor.takeBeepRequest())
		std::fputc('\a', stderr);
	if (app.editor.quitRequested())
		wgui_window_close(app.window);
	else
		wgui_window_request_redraw(app.window);
}

// Transient-message idle expiry: noteActivity stamps key/mouse
// input; serviceMessage (polled in main's loop) flips
// messageExpired after kMessageIdleMs without activity so the
// F-key bar replaces the message. Defined below (needs
// nowMsMono); declared here for onKey.
void noteActivity(App& app);
bool serviceMessage(App& app);

void onKey(const wgui_key_event* event, void* userdata) {
	App& app = *static_cast<App*>(userdata);
	noteActivity(app);
	KeyEvent translated = translateKey(event);
	// Ctrl+C arrives as Char 'c' with ctrl from xkbcommon; some layouts
	// report the raw control byte instead, so accept both.
	if (translated.key == Key::Char && translated.ch >= 1 &&
		translated.ch <= 26) {
		translated.ch = static_cast<char32_t>('a' + translated.ch - 1);
		translated.ctrl = true;
	}
	// NOTE: held-modifier state for the F-key bar is tracked by
	// polling wgui_window_modifiers() in main(), not from key
	// events: the compositor's modifiers event arrives *after* the
	// key event, so a modifier key's own (and its repeats') events
	// carry alt/shift=false in their snapshots and would fight the
	// poller frame-by-frame.
	if (!event->pressed) {
		// wlgui drops releases; we only get here if a future wlgui
		// delivers them. Keep backend repeat state honest either way.
		app.editor.keyReleased(translated);
		return;
	}
	// Compositor repeats arrive flagged (event->repeated); the
	// backend passes them through and stops its own timer. Without
	// them (the classic Wayland model, e.g. KWin), tickRepeat() in
	// main() replays the held navigation key at the timing from
	// wl_keyboard.repeat_info — the user's KDE/desktop settings.
	// Releases clear the held state.
	app.editor.handleKey(translated);
	finishEvent(app);
}

uint64_t nowMsMono() {
	using namespace std::chrono;
	return static_cast<uint64_t>(
		duration_cast<milliseconds>(steady_clock::now().time_since_epoch())
			.count());
}

void noteActivity(App& app) {
	app.lastActivityMs = nowMsMono();
	app.messageExpired = false;
}

// Poll for transient-message expiry. A newly appeared message
// restarts the idle clock; after kMessageIdleMs without any
// stamped activity the message stops being drawn (the F-key
// bar returns) until the next activity/message. Returns true
// on the expiry transition so the caller redraws.
bool serviceMessage(App& app) {
	if (app.lastActivityMs == 0)
		app.lastActivityMs = nowMsMono();
	const std::string& msg = app.editor.message();
	if (msg != app.seenMessage) {
		app.seenMessage = msg;
		if (!msg.empty())
			noteActivity(app);
	}
	if (!msg.empty() && !app.messageExpired &&
		nowMsMono() - app.lastActivityMs > kMessageIdleMs) {
		app.messageExpired = true;
		return true;
	}
	return false;
}

// Map a pointer position to a document offset (hex/text) or pass the row
// (disasm). Returns false when the click misses the editing area.
bool pointerToOffset(App& app, int x, int y, size_t* offset, bool* ascii,
	int* row) {
	Layout layout = computeLayout(app);
	if (y < layout.firstRowY)
		return false;
	int rowIndex = (y - layout.firstRowY) / kRowH;
	if (rowIndex < 0 || rowIndex >= layout.visibleRows)
		return false;
	if (row)
		*row = rowIndex;

	std::vector<LineView> lines = app.editor.visibleLines();
	if (rowIndex >= static_cast<int>(lines.size()))
		return false;
	const LineView& line = lines[static_cast<size_t>(rowIndex)];

	if (app.editor.mode() == Mode::Disasm) {
		if (offset)
			*offset = static_cast<size_t>(line.offset);
		return true;
	}
	if (app.editor.mode() == Mode::Text) {
		float cellX = static_cast<float>(x) / app.cellW;
		if (ascii)
			*ascii = true;
		int column = cellX >= layout.textX
			? static_cast<int>(cellX - layout.textX) : 0;
		if (column < 0)
			column = 0;
		if (offset) {
			size_t candidate = static_cast<size_t>(line.offset) +
				static_cast<size_t>(column);
			if (candidate >= app.editor.size())
				candidate = app.editor.size()
					? app.editor.size() - 1 : 0;
			*offset = candidate;
		}
		return true;
	}

	float cellX = static_cast<float>(x) / app.cellW;
	if (ascii)
		*ascii = cellX >= layout.asciiX;
	// Column from the hex pane geometry; clicking the ascii pane maps by
	// its own cell index.
	int column;
	if (cellX >= layout.asciiX) {
		column = static_cast<int>(cellX - layout.asciiX);
	} else {
		column = 0;
		if (cellX >= layout.hexX) {
			float rel = cellX - layout.hexX;
			// invert hexCellX: 3 cells per byte + 1 extra every 4 bytes
			int bytes = static_cast<int>(rel / 3.0f);
			while (bytes > 0 && hexCellX(layout, bytes) > cellX)
				--bytes;
			while (hexCellX(layout, bytes + 1) <= cellX)
				++bytes;
			column = bytes;
		} else {
			return true; // offset gutter: keep the row, same column 0
		}
	}
	if (column < 0)
		column = 0;
	if (offset) {
		size_t candidate = static_cast<size_t>(line.offset) +
			static_cast<size_t>(column);
		if (candidate >= app.editor.size())
			candidate = app.editor.size() ? app.editor.size() - 1 : 0;
		*offset = candidate;
	}
	return true;
}

void onPointerButton(const wgui_pointer_event* event, void* userdata) {
	App& app = *static_cast<App*>(userdata);
	noteActivity(app);

	if (event->wheel != 0) {
		int delta = event->wheel > 0 ? 1 : -1;
		// Wheel over a list dialog moves its selection (Up/Down),
		// like the arrow keys.
		if (app.editor.dialog() != Dialog::None &&
			app.dialogHit.isList) {
			int notches = std::abs(event->wheel) / 120;
			if (notches == 0)
				notches = 1;
			KeyEvent arrow;
			arrow.key = delta > 0 ? Key::Down : Key::Up;
			arrow.pressed = true;
			for (int i = 0; i < notches; ++i)
				app.editor.handleKey(arrow);
			finishEvent(app);
			return;
		}
		Layout layout = computeLayout(app);
		bool onPercentBar = event->x < 18
			&& event->y >= layout.firstRowY
			&& event->y < layout.firstRowY
				+ layout.visibleRows * kRowH;
		if (onPercentBar) {
			// Wheel on the PercentBar: page up/down.
			KeyEvent page;
			page.key = delta > 0 ? Key::PageDown : Key::PageUp;
			app.editor.handleKey(page);
			finishEvent(app);
			return;
		}
		int notches = std::abs(event->wheel) / 120;
		if (notches == 0)
			notches = 1;
		app.editor.scrollLines(delta * notches * 3);
		wgui_window_request_redraw(app.window);
		return;
	}
	// Right-click exits the current dialog/secondary view (the
	// same thing Esc does there); in the main view it does nothing,
	// so it can never quit the app or discard an edit session.
	if (event->pressed && event->button == WGUI_MOUSE_RIGHT &&
		app.editor.dialog() != Dialog::None) {
		KeyEvent esc;
		esc.key = Key::Escape;
		esc.pressed = true;
		app.editor.handleKey(esc);
		finishEvent(app);
		return;
	}
	if (event->pressed && event->button == WGUI_MOUSE_MIDDLE) {
		// Wheel click: return to the previous position (BkSp).
		KeyEvent bk;
		bk.key = Key::Backspace;
		app.editor.handleKey(bk);
		finishEvent(app);
		return;
	}
	if (!event->pressed && event->button == WGUI_MOUSE_LEFT) {
		app.dragPending = false;
		app.dragging = false;
		app.screenShiftDrag = false;
		return;
	}
	if (!event->pressed || event->button != WGUI_MOUSE_LEFT)
		return;

	// Title-bar buttons when client-decorated (classic wlgui layout:
	// three 40px targets at the right edge ending in the close box).
	if (app.window && !wgui_window_server_decorated(app.window) &&
		event->y < kTitleH) {
		int closeX = app.width - 40;
		int maxX = closeX - 40;
		int minX = maxX - 40;
		if (event->x >= closeX) {
			// Close button: backend quit flow (like Esc), so
			// modified files prompt Y/N instead of closing
			// silently. (wgui_window_close alone also never
			// reached the loop exit — dispatch ignores
			// `running`; see the loop condition in main().)
			KeyEvent esc;
			esc.key = Key::Escape;
			esc.pressed = true;
			app.editor.handleKey(esc);
			finishEvent(app);
		}
		else if (event->x >= maxX)
			wgui_window_toggle_maximize(app.window);
		else if (event->x >= minX)
			wgui_window_minimize(app.window);
		else
			wgui_window_move(app.window, event->serial);
		return;
	}

	{
		// Click on the PercentBar (right-edge scrollbar): percent goto.
		Layout layout = computeLayout(app);
		if (event->x < 18
			&& event->y >= layout.firstRowY
			&& event->y < layout.firstRowY
				+ layout.visibleRows * kRowH) {
			double frac = static_cast<double>(event->y - layout.firstRowY)
				/ std::max(1, layout.visibleRows * kRowH);
			app.editor.gotoPercent(frac);
			wgui_window_request_redraw(app.window);
			return;
		}
	}

	// Bottom F-key bar click: synthesize the corresponding F-key
	// press (with the displayed modifier variant, if any).
	if (event->y >= app.height - kStatusH) {
		for (const auto& hit : app.statusHits) {
			if (event->x >= hit.x0 && event->x < hit.x1) {
				KeyEvent ev;
				ev.key = static_cast<Key>(
					static_cast<int>(Key::F1) +
					(hit.number - 1));
				ev.pressed = true;
				ev.alt = hit.alt;
				ev.ctrl = hit.ctrl;
				ev.shift = hit.shift;
				app.editor.handleKey(ev);
				finishEvent(app);
				return;
			}
		}
		return; // bar area outside any item: consume the click
	}

	// Dialog clicks: list dialogs are clickable — click a row to
	// select it (arrow keys), click the selected row again (or any
	// row in the mode menu) to activate it (Enter). Clicks anywhere
	// else are consumed: dialogs are modal for the mouse too.
	if (app.editor.dialog() != Dialog::None) {
		const DialogHitInfo& hit = app.dialogHit;
		auto pressKey = [&](Key k) {
			KeyEvent ev;
			ev.key = k;
			ev.pressed = true;
			app.editor.handleKey(ev);
		};
		// Quit prompt ("Save changes before quitting? (Y/N)"):
		// left half of the box = Y (save+quit), right half = N
		// (quit discarding); right-click cancels (handled
		// above). This completes the mouse-only close flow
		// (✕ / Alt+F4 / 10Quit) when a modified file blocks
		// quitting.
		if (app.editor.dialog() == Dialog::Quit) {
			if (hit.active && event->x >= hit.boxX &&
				event->x < hit.boxX + hit.boxW &&
				event->y >= hit.boxY &&
				event->y < hit.boxY + hit.boxH) {
				KeyEvent ev;
				ev.key = Key::Char;
				ev.ch = event->x < hit.boxX + hit.boxW / 2
					? U'y' : U'n';
				ev.pressed = true;
				app.editor.handleKey(ev);
				finishEvent(app);
			}
			return;
		}
		if (hit.active && hit.isList && hit.selectedLine >= 0 &&
			event->x >= hit.boxX &&
			event->x < hit.boxX + hit.boxW &&
			event->y >= hit.boxY &&
			event->y < hit.boxY + hit.boxH) {
			int rel = event->y - hit.firstBaselineY + kRowH / 2;
			if (rel >= 0) {
				int target = hit.firstLine + rel / kRowH;
				if (target >= hit.firstLine &&
					target < hit.lineCount) {
					if (target == hit.selectedLine) {
						pressKey(Key::Enter);
					} else {
						int diff = target - hit.selectedLine;
						Key arrow = diff > 0
							? Key::Down : Key::Up;
						for (int i = 0; i < std::abs(diff); ++i)
							pressKey(arrow);
						if (app.editor.dialog() ==
							Dialog::ModeMenu)
							pressKey(Key::Enter);
					}
					finishEvent(app);
				}
			}
		}
		return;
	}

	{
		// Ctrl+LButton+Move: screen-shift drag (modifiers are
		// polled, as the pointer event carries none).
		bool mAlt = false, mCtrl = false, mShift = false;
		if (app.window)
			wgui_window_modifiers(app.window, &mAlt, &mCtrl,
				&mShift, nullptr);
		if (mCtrl) {
			app.screenShiftDrag = true;
			app.screenShiftLastX = event->x;
			app.dragPending = app.dragging = false;
			return;
		}
	}

	uint64_t now = nowMsMono();
	bool isDouble = app.lastClickMs != 0
		&& now - app.lastClickMs < 500
		&& std::abs(event->x - app.lastClickX) < static_cast<int>(app.cellW)
		&& std::abs(event->y - app.lastClickY) < kRowH;
	app.lastClickMs = now;
	app.lastClickX = event->x;
	app.lastClickY = event->y;

	size_t offset = app.editor.cursorOffset();
	bool ascii = app.editor.asciiFocus();
	int row = -1;
	if (!pointerToOffset(app, event->x, event->y, &offset, &ascii, &row))
		return;
	if (app.editor.mode() == Mode::Disasm) {
		app.editor.setCursorRow(row);
	} else {
		app.editor.setCursorOffset(offset);
		app.editor.setAsciiFocus(ascii);
	}
	if (isDouble) {
		// Double-click: mark/unmark block at the clicked offset.
		app.lastClickMs = 0;
		KeyEvent star;
		star.key = Key::Char;
		star.ch = U'*';
		app.editor.handleKey(star);
		finishEvent(app);
		return;
	}
	// Arm a potential drag (not yet a selection: a plain click with
	// no motion must behave exactly as before, and a double-click
	// handled above must not become a drag anchor).
	app.dragPending = true;
	app.dragging = false;
	app.dragStart = offset;
	wgui_window_request_redraw(app.window);
}

void onPointerMotion(const wgui_pointer_event* event, void* userdata) {
	App& app = *static_cast<App*>(userdata);
	if (app.screenShiftDrag) {
		noteActivity(app);
		int dxCells = static_cast<int>(
			(event->x - app.screenShiftLastX) /
			std::max(1.0f, app.cellW));
		if (dxCells != 0) {
			app.editor.shiftScreen(dxCells);
			app.screenShiftLastX +=
				static_cast<int>(dxCells * app.cellW);
			wgui_window_request_redraw(app.window);
		}
		return;
	}
	if (!app.dragPending && !app.dragging)
		return;
	noteActivity(app);
	size_t offset = app.editor.cursorOffset();
	bool ascii = app.editor.asciiFocus();
	int row = -1;
	if (!pointerToOffset(app, event->x, event->y, &offset, &ascii, &row))
		return;
	if (!app.dragging && offset == app.dragStart)
		return; // still on the press byte: not a drag yet
	app.dragging = true;
	if (app.editor.mode() == Mode::Disasm) {
		app.editor.setCursorRow(row);
	} else {
		app.editor.setCursorOffset(offset);
		app.editor.setAsciiFocus(ascii);
	}
	app.editor.setSelectionAnchor(app.dragStart);
	wgui_window_request_redraw(app.window);
}

void onClose(void* userdata) {
	// Compositor close request (server-decoration ✕, Alt+F4,
	// taskbar close): route through the backend like Esc (the
	// Win32 WM_CLOSE path) so modified files prompt instead of
	// being discarded. wlgui leaves `running` set on close
	// requests; finishEvent closes the window only if the
	// backend actually quits.
	App& app = *static_cast<App*>(userdata);
	KeyEvent esc;
	esc.key = Key::Escape;
	esc.pressed = true;
	app.editor.handleKey(esc);
	finishEvent(app);
}

} // namespace

int main(int argc, char** argv) {
	App app;
	{
		std::vector<std::string> args;
		for (int i = 1; i < argc; ++i)
			args.push_back(argv[i]);
		app.editor.applyCommandLine(args);
		app.argFiles = app.editor.argFiles();
	}
	if (app.editor.versionRequested()) {
		std::printf("xiew %s\n", xiew::kVersion);
		return 0;
	}
	if (!app.argFiles.empty())
		app.initialPath = app.argFiles[0];

	if (!app.initialPath.empty() && !app.editor.openFile(app.initialPath)) {
		std::fprintf(stderr, "xiew: cannot open %s\n",
			app.initialPath.c_str());
		return 1;
	}

	wgui_window_options options;
	wgui_window_options_init(&options);
	options.title = "xiew";
	options.width = 1024;
	options.height = 640;
	options.request_server_decoration = false;

	app.window = wgui_window_create(&options);
	if (!app.window) {
		std::fprintf(stderr, "xiew: %s\n", wgui_last_error());
		return 1;
	}

	wgui_callbacks callbacks = {};
	callbacks.draw = onDraw;
	callbacks.key = onKey;
	callbacks.pointer_button = onPointerButton;
	callbacks.pointer_motion = onPointerMotion;
	callbacks.close = onClose;
	wgui_window_set_callbacks(app.window, &callbacks, &app);
	wgui_window_set_title(app.window, app.editor.titleText().c_str());
	// Wake every 16ms so held-key repeat ticks even with no events.
	wgui_window_set_poll_timeout(app.window, 16);

	int result = 0;
	int appliedRepeatRate = -2; // != any real rate, forces first apply
	int appliedRepeatDelay = -1;
	while (!app.editor.quitRequested() &&
		wgui_window_running(app.window)) {
		if (!wgui_window_dispatch(app.window)) {
			result = 1;
			break;
		}
		// Poll held modifiers (the compositor sends them via a
		// separate modifiers event after the key event, so key
		// callbacks alone miss Alt/Shift-only presses) and swap
		// the F-key bar variant when they change.
		{
			bool alt = false, ctrl = false, shift = false;
			wgui_window_modifiers(app.window, &alt, &ctrl, &shift,
				nullptr);
			if (alt != app.altHeld || ctrl != app.ctrlHeld ||
				shift != app.shiftHeld) {
				app.altHeld = alt;
				app.ctrlHeld = ctrl;
				app.shiftHeld = shift;
				wgui_window_request_redraw(app.window);
			}
		}
		// Adopt the compositor's repeat_info (sent once at keyboard
		// creation, guaranteed before any key event, and again if
		// the user changes settings): KDE's 300ms/40-per-sec becomes
		// a 300ms delay / 25ms interval in the backend's timer.
		// Rate 0 (repeat disabled in settings) turns repeat off.
		int ratePerSec = -1, delayMs = -1;
		if (wgui_window_key_repeat(app.window, &ratePerSec, &delayMs) &&
			(ratePerSec != appliedRepeatRate ||
				delayMs != appliedRepeatDelay)) {
			appliedRepeatRate = ratePerSec;
			appliedRepeatDelay = delayMs;
			uint64_t intervalMs = ratePerSec > 0
				? static_cast<uint64_t>(
					(1000 + ratePerSec / 2) / ratePerSec)
				: 0;
			app.editor.setRepeatTiming(
				delayMs > 0 ? static_cast<uint64_t>(delayMs) : 0,
				intervalMs);
		}
		bool ticked = app.editor.tickRepeat(nowMsMono()) ||
			app.editor.tickMacros(nowMsMono());
		if (ticked) {
			noteActivity(app);
			finishEvent(app);
		}
		if (serviceMessage(app))
			wgui_window_request_redraw(app.window);
	}
	wgui_window_destroy(app.window);
	return result;
}
