// xiew -- terminal frontend (Linux terminal / Windows console).
//
// A plain ANSI frontend driving the same backend as the Wayland
// and Win32 GUIs: poll input (16ms) -> escape-parser events ->
// Editor::handleKey / mouse setters -> syncViewport (in cells)
// -> render a full frame of ANSI 16-color runs -> write it out.
// No new dependencies beyond POSIX termios on Linux, or the
// Win32 console API (gui/windows/term.cpp) on Windows. Mouse is
// SGR reporting (1006+1002); clipboard goes out as OSC 52;
// resize is re-queried every loop; the terminal is always
// restored on exit (RAII + quit flags).

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <clocale>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include "windows/term.h"
// VT output flag (Windows 10+); enablement is decided at runtime
// in supportsVtProcessing(), so the byte value is all we need
// in headers restricted to XP (_WIN32_WINNT=0x0501).
#ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING
#define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004
#endif
#else
#include <poll.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>
#endif

#include "terminal/input.h"
#include "xiew/editor.h"

namespace {

using xiew::Dialog;
using xiew::Editor;
using xiew::Key;
using xiew::KeyEvent;
using xiew::LineView;
using xiew::Mode;
using xiewterm::InputEvent;
using xiewterm::InputParser;
using xiewterm::MouseEvent;

// --- small helpers -------------------------------------------------------

uint64_t nowMsMono() {
	using namespace std::chrono;
	return static_cast<uint64_t>(
		duration_cast<milliseconds>(steady_clock::now()
			.time_since_epoch())
			.count());
}

#ifdef _WIN32
// wcwidth() is POSIX; MSVC has no equivalent. The renderer only
// needs cell widths for its own byte accounting, and every
// glyph it draws (DOS palette box drawing, CP437 cells) is
// single-width; wide ranges are listed so CJK text in file
// names still measures correctly. Combining/control code
// points report -1, which strWidth() counts as one cell,
// matching the POSIX path's handling of its zero return.
int termWcwidth(char32_t cp) {
	if (cp == 0)
		return 0;
	if (cp < 0x20 || (cp >= 0x7F && cp < 0xA0))
		return -1;
	if ((cp >= 0x1100 && cp <= 0x115F) ||
		(cp >= 0x2E80 && cp <= 0x303E) ||
		(cp >= 0x3041 && cp <= 0x33FF) ||
		(cp >= 0x3400 && cp <= 0x4DBF) ||
		(cp >= 0x4E00 && cp <= 0x9FFF) ||
		(cp >= 0xA000 && cp <= 0xA4CF) ||
		(cp >= 0xAC00 && cp <= 0xD7A3) ||
		(cp >= 0xF900 && cp <= 0xFAFF) ||
		(cp >= 0xFE10 && cp <= 0xFE19) ||
		(cp >= 0xFE30 && cp <= 0xFE6F) ||
		(cp >= 0xFF00 && cp <= 0xFF60) ||
		(cp >= 0xFFE0 && cp <= 0xFFE6) ||
		(cp >= 0x1F300 && cp <= 0x1F64F) ||
		(cp >= 0x1F900 && cp <= 0x1F9FF) ||
		(cp >= 0x20000 && cp <= 0x2FFFD) ||
		(cp >= 0x30000 && cp <= 0x3FFFD))
		return 2;
	return 1;
}
#endif

// Display width of a UTF-8 string in terminal cells.
int strWidth(const std::string& s) {
	int w = 0;
	size_t i = 0;
	while (i < s.size()) {
		uint8_t c = static_cast<uint8_t>(s[i]);
		char32_t cp = 0;
		int len = 1;
		if (c < 0x80) {
			cp = c;
		} else if ((c & 0xE0) == 0xC0 && i + 1 < s.size()) {
			cp = ((c & 0x1F) << 6) |
				(static_cast<uint8_t>(s[i + 1]) & 0x3F);
			len = 2;
		} else if ((c & 0xF0) == 0xE0 && i + 2 < s.size()) {
			cp = ((c & 0x0F) << 12) |
				((static_cast<uint8_t>(s[i + 1]) & 0x3F) << 6) |
				(static_cast<uint8_t>(s[i + 2]) & 0x3F);
			len = 3;
		} else if ((c & 0xF8) == 0xF0 && i + 3 < s.size()) {
			cp = ((c & 0x07) << 18) |
				((static_cast<uint8_t>(s[i + 1]) & 0x3F) << 12) |
				((static_cast<uint8_t>(s[i + 2]) & 0x3F) << 6) |
				(static_cast<uint8_t>(s[i + 3]) & 0x3F);
			len = 4;
		} else {
			cp = 0xFFFD;
		}
#ifdef _WIN32
		int cw = termWcwidth(cp);
#else
		int cw = wcwidth(static_cast<wchar_t>(cp));
#endif
		w += cw > 0 ? cw : 1;
		i += static_cast<size_t>(len);
	}
	return w;
}

// Truncate to at most maxCells display cells (never split UTF-8).
std::string truncateCells(const std::string& s, int maxCells) {
	if (maxCells <= 0)
		return std::string();
	std::string out;
	int w = 0;
	size_t i = 0;
	while (i < s.size()) {
		uint8_t c = static_cast<uint8_t>(s[i]);
		int len = c < 0x80 ? 1 : (c & 0xE0) == 0xC0 ? 2
			: (c & 0xF0) == 0xE0 ? 3 : (c & 0xF8) == 0xF0 ? 4 : 1;
		if (i + static_cast<size_t>(len) > s.size())
			len = 1;
		int cw = strWidth(s.substr(i, static_cast<size_t>(len)));
		if (w + cw > maxCells)
			break;
		out += s.substr(i, static_cast<size_t>(len));
		w += cw;
		i += static_cast<size_t>(len);
	}
	return out;
}

std::string base64Encode(const std::string& in) {
	static const char* kTable =
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	std::string out;
	for (size_t i = 0; i < in.size(); i += 3) {
		size_t rem = in.size() - i;
		uint32_t a = static_cast<uint8_t>(in[i]);
		uint32_t b = rem > 1 ? static_cast<uint8_t>(in[i + 1]) : 0;
		uint32_t c = rem > 2 ? static_cast<uint8_t>(in[i + 2]) : 0;
		uint32_t n = (a << 16) | (b << 8) | c;
		out += kTable[(n >> 18) & 63];
		out += kTable[(n >> 12) & 63];
		out += rem > 1 ? kTable[(n >> 6) & 63] : '=';
		out += rem > 2 ? kTable[n & 63] : '=';
	}
	return out;
}

// --- styles --------------------------------------------------------------
// ANSI SGR codes. fg 30-37/90-97, bg = fg+10.

struct Style {
	int fg = 97;
	int bg = 44;
};

constexpr Style kDefault{ 97, 44 }; // white on blue (editor bg)
constexpr Style kOff{ 96, 44 }; // bright cyan on blue (main text/gutter)
constexpr Style kCursorCell{ 30, 47 }; // black on white (Hiew cursor box)
// Hiew marked block (ColorMark 0x5E in hiew8.ini): bright
// yellow on dark magenta (sampled rendered #F9F1A5 on
// #881798 in hiew32.exe; ANSI equivalents via the DOS palette).
constexpr Style kSelCell{ 93, 45 };
constexpr Style kTopBar{ 30, 47 }; // black on light grey
constexpr Style kTopBarNoFile{ 97, 41 }; // white on red
constexpr Style kRuler{ 97, 46 }; // white on teal (contrast)
constexpr Style kStatus{ 97, 46 }; // white on DOS teal (~4.8:1)
constexpr Style kNumBox{ 97, 40 }; // white on black
constexpr Style kMsg{ 93, 46 }; // yellow on teal
constexpr int kBlockBg[16] = { 40, 44, 42, 46, 41, 45, 43, 47,
	100, 104, 102, 106, 101, 105, 103, 107 };
constexpr uint64_t kMessageIdleMs = 3000; // transient msg auto-hide

// --- app state -----------------------------------------------------------

struct StatusBarHit {
	int x0 = 0;
	int x1 = 0;
	int number = 0;
	bool alt = false;
	bool ctrl = false;
	bool shift = false;
};

// Dialog geometry/list state recorded during drawDialog(), used to
// make list dialogs clickable/scrollable (same semantics as the GUI
// frontends). All coordinates are terminal cells (0-based).
struct DialogHitInfo {
	bool active = false;
	bool isList = false;
	int boxX = 0, boxY = 0, boxW = 0, boxH = 0;
	int firstLineRow = 0;
	int firstLine = 0;
	int selectedLine = -1;
	int lineCount = 0;
};

struct App {
	Editor editor;
	std::string initialPath;
	std::vector<std::string> argFiles;
	int width = 0; // terminal cells
	int height = 0;
	int bytesPerRow = 16;
	int visibleRows = 0;
	uint64_t lastClickMs = 0;
	int lastClickX = 0;
	int lastClickY = 0;
	bool dragPending = false;
	bool dragging = false;
	size_t dragStart = 0;
	bool screenShiftDrag = false; // Ctrl+LButton+Move
	int screenShiftLastX = 0;
	bool altHeld = false; // from last key event's modifier flags
	bool ctrlHeld = false;
	bool shiftHeld = false;
	std::vector<StatusBarHit> statusHits;
	DialogHitInfo dialogHit;
	std::string lastTitle;
	bool dirty = true;
	uint64_t lastActivityMs = 0; // last key/mouse activity (msg expiry)
	bool messageExpired = false; // transient msg idle >3s: show bar
	std::string seenMessage; // last message text serviceMessage saw
};

// Transient-message idle expiry (polled in main's loop): after
// kMessageIdleMs without stamped key/mouse activity the
// message stops being drawn and the F-key bar returns.
void noteActivity(App& app) {
	app.lastActivityMs = nowMsMono();
	app.messageExpired = false;
}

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

// --- color output --------------------------------------------------------
// Styles in this frontend are ANSI-16 codes, but terminals remap
// those to their theme (washed-out blues, invisible bright-cyan on
// cyan labels, ...). Translate each code through the fixed DOS
// palette and emit truecolor when COLORTERM allows it, else the
// nearest xterm-256 cube/grey entry (theme-independent), else the
// raw ANSI-16 code as a last resort.
enum class ColorMode { Ansi16, Color256, TrueColor };
ColorMode gColorMode = ColorMode::Ansi16;

struct Rgb {
	uint8_t r, g, b;
};

// DOS palette by ANSI color index (0 black .. 7 light grey,
// 8 bright black .. 15 bright white).
constexpr Rgb kAnsiRgb[16] = {
	{ 0, 0, 0 }, { 168, 0, 0 }, { 0, 168, 0 }, { 168, 168, 0 },
	{ 0, 0, 168 }, { 168, 0, 168 }, { 0, 128, 128 }, { 192, 192, 192 }, // cyan idx = DOS teal #008080
	{ 128, 128, 128 }, { 255, 0, 0 }, { 0, 255, 0 }, { 255, 255, 0 },
	{ 85, 85, 255 }, { 255, 0, 255 }, { 0, 255, 255 }, { 255, 255, 255 },
};

int ansiIndex(int code, bool isBg) {
	int idx = isBg ? (code >= 100 ? code - 100 + 8 : code - 40)
		: (code >= 90 ? code - 90 + 8 : code - 30);
	return std::max(0, std::min(15, idx));
}

int nearest256(Rgb c) {
	static const int kLevels[6] = { 0, 95, 135, 175, 215, 255 };
	auto nearestLevel = [](int v) {
		int best = 0, bestDist = 1000000;
		for (int i = 0; i < 6; ++i) {
			int d = std::abs(v - kLevels[i]);
			if (d < bestDist) {
				bestDist = d;
				best = i;
			}
		}
		return best;
	};
	int ri = nearestLevel(c.r), gi = nearestLevel(c.g), bi = nearestLevel(c.b);
	long cubeDist = 0;
	const int rgbv[3] = { c.r, c.g, c.b };
	const int cidx[3] = { ri, gi, bi };
	for (int i = 0; i < 3; ++i) {
		long d = rgbv[i] - kLevels[cidx[i]];
		cubeDist += d * d;
	}
	int grayAvg = (static_cast<int>(c.r) + c.g + c.b) / 3;
	int grayIdx = std::max(0, std::min(23, (grayAvg - 8 + 5) / 10));
	int grayVal = 8 + 10 * grayIdx;
	long grayDist = 0;
	for (int i = 0; i < 3; ++i) {
		long d = rgbv[i] - grayVal;
		grayDist += d * d;
	}
	if (grayDist < cubeDist)
		return 232 + grayIdx;
	return 16 + 36 * ri + 6 * gi + bi;
}

void detectColorMode() {
	const char* ct = std::getenv("COLORTERM");
	if (ct && (std::strstr(ct, "truecolor") || std::strstr(ct, "24bit"))) {
		gColorMode = ColorMode::TrueColor;
		return;
	}
	const char* term = std::getenv("TERM");
	if (term && std::strstr(term, "256color"))
		gColorMode = ColorMode::Color256;
}

// --- frame builder -------------------------------------------------------

struct Frame {
	std::string out;
	int width = 0;
	int curFg = -1, curBg = -1;
	int curRow = -1, curCol = -1;

	void moveTo(int r, int c) {
		if (r == curRow && c == curCol)
			return;
		out += "\x1b[";
		out += std::to_string(r + 1);
		out += ';';
		out += std::to_string(c + 1);
		out += 'H';
		curRow = r;
		curCol = c;
	}
	void style(Style s) {
		if (s.fg == curFg && s.bg == curBg)
			return;
		out += "\x1b[0m";
		auto emit = [&](int code, bool isBg) {
			if (gColorMode == ColorMode::Ansi16) {
				out += "\x1b[";
				out += std::to_string(code);
				out += 'm';
				return;
			}
			Rgb c = kAnsiRgb[ansiIndex(code, isBg)];
			if (gColorMode == ColorMode::TrueColor) {
				out += isBg ? "\x1b[48;2;" : "\x1b[38;2;";
				out += std::to_string(c.r);
				out += ';';
				out += std::to_string(c.g);
				out += ';';
				out += std::to_string(c.b);
			} else {
				out += isBg ? "\x1b[48;5;" : "\x1b[38;5;";
				out += std::to_string(nearest256(c));
			}
			out += 'm';
		};
		emit(s.fg, false);
		emit(s.bg, true);
		curFg = s.fg;
		curBg = s.bg;
	}
	void text(const std::string& s) {
		out += s;
		curCol += strWidth(s);
	}
	// Draw text at (row,col), truncated so it ends by maxColExclusive.
	void drawAt(int row, int col, Style st, const std::string& s,
		int maxColExclusive) {
		if (col >= maxColExclusive || row < 0)
			return;
		moveTo(row, col);
		style(st);
		text(truncateCells(s, maxColExclusive - col));
	}
	void fillRow(int row, Style st) {
		moveTo(row, 0);
		style(st);
		text(std::string(static_cast<size_t>(std::max(0, width)), ' '));
	}
};

// --- layout (in cells) ---------------------------------------------------

struct Layout {
	int firstRowY = 0;
	int offsetX = 1;
	int hexX = 0;
	int asciiX = 0;
	int disasmX = 0;
	int textX = 0;
	int bytesPerRow = 16;
	int textBytesPerRow = 16;
	int visibleRows = 0;
};

int offsetColumnWidth(const App& app) {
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
	const int marginX = 1;
	int rulerH = 0; // no banner row (matches hiew32.exe)
	layout.firstRowY = 1 + rulerH; // row 0 = top bar
	int editBottom = std::max(0, app.height - 1); // status row excluded
	layout.visibleRows = std::max(0, editBottom - layout.firstRowY);
	layout.offsetX = marginX;
	int offsetCells = offsetColumnWidth(app);
	layout.hexX = layout.offsetX + offsetCells + 2;
	int available = std::max(0, app.width - marginX);
	int best = 8;
	for (int candidate = 8; candidate <= 48; candidate += 4) {
		int needed = layout.hexX + candidate * 3 + 2 + candidate;
		if (needed <= available)
			best = candidate;
	}
	if (app.editor.mode() == Mode::Hex &&
		app.editor.hexFixedWidth())
		best = 16; // Shift+F11 fixed hex width
	layout.bytesPerRow = best;
	int hexCells = best * 3;
	layout.asciiX = layout.hexX + hexCells + 2;
	layout.disasmX = layout.offsetX + offsetCells + 2;
	layout.textX = layout.offsetX; // Text starts at the margin
	int fit = available - layout.textX;
	layout.textBytesPerRow = fit < 8 ? 8 : fit;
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

int hexCellX(const Layout& layout, int column) {
	return layout.hexX + column * 3;
}

// --- drawing -------------------------------------------------------------

struct CursorCell { int row = -1; int col = 0; };

void drawTopBar(App& app, Frame& fr) {
	bool hasFile = app.editor.size() > 0;
	Style st = hasFile ? kTopBar : kTopBarNoFile;
	fr.fillRow(0, st);
	std::string left = app.editor.topBarLeft();
	std::string right = app.editor.topBarRight();
	if (app.editor.mode() == Mode::Disasm && !app.editor.hasExecutable())
		right += std::string(" (") + app.editor.archName() + ")";
	right += " ";
	fr.drawAt(0, 0, st, left, app.width);
	int rw = strWidth(right);
	fr.drawAt(0, std::max(0, app.width - rw), st, right, app.width);
}

void drawRuler(App& app, Frame& fr, const Layout& layout) {
	// No mode banner row (matches hiew32.exe).
	(void)app;
	(void)fr;
	(void)layout;
}

// Width-1 display glyph for a byte (DOS CP437 font mapping),
// used for the ASCII pane.
std::string glyphCell(App& app, uint8_t byte) {
	std::string g = app.editor.cp437Glyph(byte);
	if (strWidth(g) != 1)
		return ".";
	return g;
}

CursorCell drawRows(App& app, Frame& fr, const Layout& layout) {
	CursorCell cursorCell;
	std::vector<LineView> lines = app.editor.visibleLines();
	size_t cursor = app.editor.cursorOffset();
	Mode mode = app.editor.mode();
	size_t hexColCells = 0;
	if (mode == Mode::Disasm) {
		// Hiew: fixed opcode column (widest possible instruction
		// for the arch: x86 15 bytes, ARM/ARM64 4), continuous
		// hex, plus the Code-view pad (Ctrl+Left/Right).
		size_t maxBytes = app.editor.disasmArch() == 0 ? 15 : 4;
		hexColCells = maxBytes * 2 + 2 + static_cast<size_t>(
			app.editor.disasmOpcodePad());
		if (hexColCells < 8)
			hexColCells = 8;
	}
	auto cellStyle = [&](const LineView& line, size_t i,
		size_t offset) -> Style {
		if (offset == cursor)
			return kCursorCell;
		int bc = i < line.colors.size() ? line.colors[i] : -1;
		if (bc >= 0)
			return Style{ 96, kBlockBg[std::max(0, std::min(15, bc))] };
		if (app.editor.isSelected(offset))
			return app.editor.mode() == Mode::Text
				? Style{ 30, 47 } : kSelCell;
		return kOff;
	};

	for (size_t row = 0; row < lines.size(); ++row) {
		const LineView& line = lines[row];
		int y = layout.firstRowY + static_cast<int>(row);
		fr.fillRow(y, kDefault);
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
			bool isCursor = static_cast<size_t>(line.offset) == cursor;
			bool selected = app.editor.isSelected(
				static_cast<size_t>(line.offset));
			int bc = !line.colors.empty() ? line.colors[0] : -1;
			Style rowStyle = kDefault;
			if (bc >= 0 && !isCursor)
				rowStyle = Style{ 96, kBlockBg[std::max(0, std::min(15, bc))] };
			else if (selected && !isCursor)
				rowStyle = kSelCell;
			if (rowStyle.bg != kDefault.bg)
				fr.fillRow(y, rowStyle);
			std::string padded = line.opcodes;
			if (padded.size() < hexColCells)
				padded += std::string(hexColCells - padded.size(), ' ');
			if (isCursor && padded.size() >= 2) {
				// Hiew Code cursor: inverted first opcode
				// byte only (like the Hex cursor cell).
				fr.drawAt(y, layout.disasmX, kCursorCell,
					padded.substr(0, 2), app.width);
				fr.drawAt(y, layout.disasmX + 2,
					Style{ 96, rowStyle.bg }, padded.substr(2),
					app.width);
			} else {
				fr.drawAt(y, layout.disasmX, Style{ 96, rowStyle.bg },
					padded, app.width);
			}
			int tx = layout.disasmX + static_cast<int>(hexColCells);
			if (line.destKey) {
				char kbd[2] = { line.destKey, '\0' };
				fr.drawAt(y, tx - 1, Style{ 93, rowStyle.bg }, kbd,
					app.width);
			}
			if (!line.mnemonic.empty()) {
				fr.drawAt(y, tx, Style{ 96, rowStyle.bg },
					line.mnemonic, app.width);
				int mw = strWidth(line.mnemonic);
				tx += mw;
				// Hiew: operands start in a fixed column.
				if (!line.segments.empty() ||
					!line.operands.empty()) {
					int pad = 12 - mw;
					tx += pad > 0 ? pad : 1;
				}
			}
			for (const auto& seg : line.segments) {
				Style st{ 97, rowStyle.bg };
				if (seg.kind == 1)
					st.fg = 95;
				else if (seg.kind == 2)
					st.fg = 92;
				else if (seg.kind == 3)
					st.fg = 93;
				fr.drawAt(y, tx, st, seg.text, app.width);
				tx += strWidth(seg.text);
			}
			if (line.branchKey == 'X') {
				fr.drawAt(y, tx, Style{ 96, rowStyle.bg }, " --",
					app.width);
				tx += 3;
				fr.drawAt(y, tx, Style{ 93, rowStyle.bg }, "X",
					app.width);
				tx += 1;
			} else if (line.branchKey) {
				fr.drawAt(y, tx, Style{ 96, rowStyle.bg }, " --",
					app.width);
				tx += 3;
				fr.drawAt(y, tx, Style{ 96, rowStyle.bg },
					line.branchUp ? "\u2191" : "\u2193",
					app.width);
				++tx;
				char kbd[2] = { line.branchKey, '\0' };
				fr.drawAt(y, tx, Style{ 93, rowStyle.bg }, kbd,
					app.width);
				tx += 1;
			}
			if (!line.comment.empty())
				fr.drawAt(y, tx, Style{ 96, rowStyle.bg },
					" ;" + line.comment, app.width);
			fr.drawAt(y, layout.offsetX,
				Style{ isCursor ? 97 : 96, rowStyle.bg },
				offsetText, app.width);
			if (isCursor) {
				cursorCell.row = y;
				cursorCell.col = layout.disasmX;
			}
			continue;
		}

		// Hex gutter only (Text view is gutterless in Hiew).
		if (mode == Mode::Hex)
			fr.drawAt(y, layout.offsetX, kOff, offsetText, app.width);

		if (mode == Mode::Text) {
			bool expandTabs = app.editor.textTabExpand();
			int cx = layout.textX;
			for (size_t i = 0; i < line.length; ++i) {
				size_t offset = static_cast<size_t>(line.offset) + i;
				uint8_t b = app.editor.byteAt(offset);
				if (offset == cursor) {
					cursorCell.row = y;
					cursorCell.col = cx;
				}
				if (expandTabs && b == '\t') {
					int rel = cx - layout.textX;
					cx = layout.textX + ((rel / 8) + 1) * 8;
					continue;
				}
				fr.drawAt(y, cx, cellStyle(line, i, offset),
					glyphCell(app, b), app.width);
				++cx;
			}
			continue;
		}

		// Hex pane.
		for (size_t i = 0; i < line.length; ++i) {
			size_t offset = static_cast<size_t>(line.offset) + i;
			int cx = hexCellX(layout, static_cast<int>(i));
			bool isCursor = offset == cursor;
			if (isCursor) {
				cursorCell.row = y;
				cursorCell.col = app.editor.asciiFocus()
					? layout.asciiX + static_cast<int>(i) : cx;
			}
			if (i > 0) {
				const char* sep = ((i % 4) == 0) ? "-" : " ";
				fr.drawAt(y, cx - 1, kOff, sep, app.width);
			}
			uint8_t byte = app.editor.byteAt(offset);
			char two[3] = { "0123456789ABCDEF"[byte >> 4],
				"0123456789ABCDEF"[byte & 0xF], '\0' };
			fr.drawAt(y, cx, cellStyle(line, i, offset), two,
				app.width);
		}
		// ASCII pane.
		for (size_t i = 0; i < line.length; ++i) {
			size_t offset = static_cast<size_t>(line.offset) + i;
			int cx = layout.asciiX + static_cast<int>(i);
			fr.drawAt(y, cx, cellStyle(line, i, offset),
				glyphCell(app, app.editor.byteAt(offset)),
				app.width);
		}
	}

	// Rows below the last line are not drawn by the loop above.
	// Fill them with the background so cells from the previous
	// frame (a just-closed dialog, the previous buffer after a
	// Tab switch to a shorter file) cannot linger on screen.
	for (int y = layout.firstRowY + static_cast<int>(lines.size());
		y < layout.firstRowY + layout.visibleRows; ++y)
		fr.fillRow(y, kDefault);

	if (app.editor.size() == 0) {
		std::string message = app.initialPath.empty()
			? "[no file loaded - pass a path: xiew-term <file>]"
			: "[empty file]";
		fr.drawAt(layout.firstRowY, layout.offsetX, kDefault, message,
			app.width);
	}

	// PercentBar: arrows at the right edge + white position marker.
	if (layout.visibleRows > 0 && app.width > 0) {
		// PercentBar on the left (hiew8.ini Bar=Left).
		int x = 0;
		int yTop = layout.firstRowY;
		int yBot = layout.firstRowY + layout.visibleRows - 1;
		for (int yy = yTop; yy <= yBot; ++yy)
			fr.drawAt(yy, x, kOff, "│", app.width);
		fr.drawAt(yTop, x, kOff, "\u25B2", app.width);
		fr.drawAt(yBot, x, kOff, "\u25BC", app.width);
		if (app.editor.size() > 1 && yBot - yTop > 2) {
			double frac = static_cast<double>(
					app.editor.cursorOffset()) /
				static_cast<double>(app.editor.size() - 1);
			int trackTop = yTop + 1;
			int trackBot = yBot - 1;
			int cy = trackTop + static_cast<int>(
				frac * (trackBot - trackTop) + 0.5);
			fr.drawAt(cy, x, Style{ 97, 44 }, "\u2588", app.width);
		}
	}
	return cursorCell;
}

void drawStatus(App& app, Frame& fr) {
	int y = app.height - 1;
	if (y < 0)
		return;
	fr.fillRow(y, kStatus);
	// Block indicator (Hiew): "<end>/<length>" in a white box
	// just above the status bar at the right edge.
	if (app.editor.hasSelectionAnchor() &&
		app.editor.dialog() == Dialog::None && y > 0) {
		auto [lo, hi] = app.editor.anchorRange();
		char buf[40];
		std::snprintf(buf, sizeof(buf), "%08zX/%zu", hi + 1,
			hi + 1 - lo);
		std::string text = std::string(" ") + buf + " ";
		int tw = strWidth(text);
		fr.drawAt(y - 1, std::max(0, app.width - tw),
			Style{ 30, 47 }, text, app.width);
	}
	// Dithered checkerboard end-cap (3 cells at the far right).
	for (int cx = app.width - 3; cx < app.width; ++cx) {
		if (cx < 0)
			continue;
		bool dark = ((cx - (app.width - 3)) % 2) == 0;
		fr.drawAt(y, cx, Style{ 30, dark ? 40 : 47 }, " ", app.width);
	}
	auto bar = app.editor.dialogKeyBar();
	Editor::BarModifier shownMod = Editor::BarModifier::None;
	// Edit mode always shows the edit bar (message must not
	// suppress it), matching hiew32.exe.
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
		// Hiew lays the bar out in uniform-width slots: every
		// F-key gets the same pitch (the widest item), so a
		// blank-label slot (e.g. F6 in the Ctrl Hex bar) keeps
		// a full slot of teal instead of collapsing to the
		// number box. When the bar does not fit at uniform
		// pitch, fall back to tight per-item packing and
		// truncate at item boundaries (no clipped labels);
		// trailing blank-label items are then dropped too, as
		// a lone number box at the edge looks clipped.
		int pitch = 0;
		for (const auto& item : bar) {
			int itemW = strWidth(std::to_string(item.number)) +
				strWidth(item.label);
			pitch = std::max(pitch, itemW);
		}
		// Floor the pitch at the normal bar's slot width
		// (1-char number + 6-char label segment): number-only
		// dialog bars (e.g. Goto) have all-blank labels and
		// would otherwise collapse every slot to its number box.
		pitch = std::max(pitch, 7);
		bool uniform = pitch > 0 &&
			pitch * static_cast<int>(bar.size()) <= app.width - 3;
		int fit = 0;
		if (uniform) {
			fit = static_cast<int>(bar.size());
		} else {
			int fx = 0;
			while (fit < static_cast<int>(bar.size())) {
				const auto& item = bar[fit];
				int itemW = strWidth(std::to_string(item.number)) +
					strWidth(item.label) + 1;
				if (fx + itemW > app.width - 3)
					break;
				fx += itemW;
				++fit;
			}
			while (fit > 0 && fit < static_cast<int>(bar.size()) &&
				bar[fit - 1].label.empty())
				--fit;
		}
		int x = 0;
		for (int i = 0; i < fit; ++i) {
			const auto& item = bar[i];
			std::string num = std::to_string(item.number);
			int nw = strWidth(num);
			int lw = strWidth(item.label);
			int step = uniform ? pitch : nw + lw + 1;
			fr.drawAt(y, x, kNumBox, num, app.width);
			fr.drawAt(y, x + nw, Style{ 30, 46 }, item.label, app.width);
			app.statusHits.push_back({
				x, x + step, item.number,
				shownMod == Editor::BarModifier::Alt,
				shownMod == Editor::BarModifier::Ctrl,
				shownMod == Editor::BarModifier::Shift });
			x += step;
		}
		return;
	}
	std::string text = (app.editor.message().empty() ||
		app.messageExpired)
		? app.editor.statusLine()
		: app.editor.message();
	fr.drawAt(y, 1, kMsg, text, app.width);
}

void drawBoxBorder(Frame& fr, int x, int y, int w, int h, Style st) {
	if (w < 2 || h < 2)
		return;
	for (int cx = x + 1; cx < x + w - 1; ++cx) {
		fr.drawAt(y, cx, st, "\u2500", x + w);
		fr.drawAt(y + h - 1, cx, st, "\u2500", x + w);
	}
	for (int ry = y + 1; ry < y + h - 1; ++ry) {
		fr.drawAt(ry, x, st, "\u2502", x + w);
		fr.drawAt(ry, x + w - 1, st, "\u2502", x + w);
	}
	fr.drawAt(y, x, st, "\u250C", x + w);
	fr.drawAt(y, x + w - 1, st, "\u2510", x + w);
	fr.drawAt(y + h - 1, x, st, "\u2514", x + w);
	fr.drawAt(y + h - 1, x + w - 1, st, "\u2518", x + w);
}

void fillBox(Frame& fr, int x, int y, int w, int h, Style st) {
	for (int ry = y; ry < y + h; ++ry) {
		fr.moveTo(ry, x);
		fr.style(st);
		fr.text(std::string(static_cast<size_t>(std::max(0, w)), ' '));
	}
}

void drawDialog(App& app, Frame& fr) {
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
		app.dialogHit.boxH = 1;
		std::string input = app.editor.dialogInput();
		size_t pc = std::min(app.editor.promptCursor(), input.size());
		int iw = strWidth(input);
		int cursorW = strWidth(input.substr(0, pc));
		// Hiew32 Goto prompt: input starts at the gutter
		// column (column 1, past the PercentBar) and the
		// field is erased up to the 5th hex byte's column,
		// so no offset/hex remnants show after the cursor
		// and the erase never cuts a byte in half. Longer
		// inputs extend the field to cover them.
		int startCol = layout.offsetX;
		int endCol = std::min(app.width,
			std::max(layout.hexX + 12,
				std::max(startCol + iw, startCol + cursorW + 1)));
		fr.drawAt(layout.firstRowY, startCol, kDefault,
			std::string(
				static_cast<size_t>(std::max(0, endCol - startCol)),
				' '),
			app.width);
		fr.drawAt(layout.firstRowY, startCol, kOff, input, app.width);
		if (pc < input.size()) {
			size_t end = pc + 1;
			while (end < input.size() &&
				(static_cast<uint8_t>(input[end]) & 0xC0) == 0x80)
				++end;
			fr.drawAt(layout.firstRowY, startCol + cursorW,
				Style{ 30, 43 }, input.substr(pc, end - pc),
				app.width);
		} else if (startCol + cursorW < app.width) {
			fr.drawAt(layout.firstRowY, startCol + cursorW,
				Style{ 30, 43 }, " ", app.width);
		}
		return;
	}
	if (isSearch)
		isTextDialog = true;

	int boxW, boxH;
	if (isImport || isFiles || isStrings) {
		boxW = std::min(app.width - 4, 120);
		boxH = std::min(app.height - 6, 38);
	} else if (isHeader || isHelp) {
		boxW = std::min(app.width - 4, 108);
		boxH = std::min(app.height - 7, 34);
	} else if (isMessage) {
		int tw = 0;
		{
			size_t start = 0;
			while (start <= body.size()) {
				size_t nl = body.find('\n', start);
				std::string one = body.substr(start,
					nl == std::string::npos
						? std::string::npos : nl - start);
				tw = std::max(tw, strWidth(one));
				if (nl == std::string::npos)
					break;
				start = nl + 1;
			}
		}
		boxW = std::min(app.width - 4, std::max(24, tw + 6));
		boxH = 5;
		for (char c : body)
			if (c == '\n')
				++boxH;
	} else if (isSearch || dialog == Dialog::Replace) {
		boxW = std::min(app.width - 4, 96);
		boxH = dialog == Dialog::Replace ? 12 : 8;
	} else if (isGrey) {
		boxW = std::min(app.width - 4, 88);
		boxH = 6;
	} else if (isTextDialog) {
		boxW = std::min(app.width - 4, 80);
		boxH = std::min(app.height - 5, 26);
	} else {
		boxW = std::min(app.width - 4, 64);
		boxH = dialog == Dialog::Quit ? 4 : 5;
	}
	boxW = std::max(4, boxW);
	boxH = std::max(3, boxH);
	int boxX = std::max(0, (app.width - boxW) / 2);
	int boxY = std::max(0, (app.height - boxH) / 2);

	app.dialogHit = DialogHitInfo();
	app.dialogHit.active = true;
	app.dialogHit.boxX = boxX;
	app.dialogHit.boxY = boxY;
	app.dialogHit.boxW = boxW;
	app.dialogHit.boxH = boxH;

	bool isBluePanel = dialog == Dialog::Sections &&
		app.editor.headerPage() != 0 && app.editor.headerPage() != 10;
	Style panelStyle = isEntryEdit ? Style{ 97, 45 }
		: isBluePanel ? Style{ 30, 46 }
		: isHeader ? Style{ 30, 47 }
		: (isImport || isFiles || isStrings) ? Style{ 30, 46 }
		: isHelp ? Style{ 92, 42 }
		: isMessage ? Style{ 97, 41 }
		: (isSearch || isGrey || dialog == Dialog::Flags ||
			dialog == Dialog::Replace)
			? Style{ 30, 47 }
		: Style{ 97, 44 };
	bool isPanel = isHeader || isImport || isFiles || isStrings ||
		isHelp || isMessage || isSearch || isGrey ||
		dialog == Dialog::Flags || isEntryEdit ||
		dialog == Dialog::Replace;
	if (!isPanel) {
		for (int ry = 0; ry < app.height; ++ry)
			fr.fillRow(ry, Style{ 30, 40 });
	} else {
		// Hiew panels cast a black down-right shadow.
		fillBox(fr, boxX + 1, boxY + 1, boxW, boxH, Style{ 30, 40 });
	}
	fillBox(fr, boxX, boxY, boxW, boxH, panelStyle);
	drawBoxBorder(fr, boxX, boxY, boxW, boxH,
		Style{ panelStyle.fg, panelStyle.bg });
	if (isImport || isFiles || isHeader || isStrings || isSearch ||
		isGrey || dialog == Dialog::Flags ||
		dialog == Dialog::Replace) {
		// Inner double border, as in the GUI frontends.
		if (boxW > 8 && boxH > 6)
			drawBoxBorder(fr, boxX + 1, boxY + 1, boxW - 2,
				boxH - 2, Style{ panelStyle.fg, panelStyle.bg });
		if (isFiles) {
			std::string shown = title;
			while (shown.size() > 4 &&
				strWidth(shown) > boxW - 6)
				shown = shown.substr(1);
			int tw = strWidth(shown);
			fr.drawAt(boxY, boxX + 2, Style{ 34, 46 },
				std::string(static_cast<size_t>(tw + 1), ' '),
				boxX + boxW);
			fr.drawAt(boxY, boxX + 2, Style{ 34, 46 }, shown,
				boxX + boxW);
		}
		if (isGrey && !isSearch) {
			int tw = strWidth(title);
			int tx = boxX + std::max(1, (boxW - tw) / 2);
			fr.drawAt(boxY, tx, panelStyle,
				std::string(static_cast<size_t>(tw + 1), ' '),
				boxX + boxW);
			fr.drawAt(boxY, tx, panelStyle, title, boxX + boxW);
		}
	} else if (isHelp) {
		int tw = strWidth(title);
		int tx = boxX + std::max(1, (boxW - tw) / 2);
		fr.drawAt(boxY, tx, panelStyle,
			std::string(static_cast<size_t>(tw + 1), ' '),
			boxX + boxW);
		fr.drawAt(boxY, tx, panelStyle, title, boxX + boxW);
	} else if (!isPanel) {
		// Maroon title strip (non-panel dialogs only; panels
		// without a branch above, e.g. EntryEdit/Message, get
		// no strip like the GUI frontends).
		for (int cx = boxX + 1; cx < boxX + boxW - 1; ++cx)
			fr.drawAt(boxY + 1, cx, Style{ 97, 41 }, " ",
				boxX + boxW);
		fr.drawAt(boxY + 1, boxX + 1, Style{ 97, 41 }, title,
			boxX + boxW - 1);
	}

	if (isPanel) {
		fr.drawAt(boxY, boxX + boxW - 4,
			Style{ 90, panelStyle.bg }, "[x]", boxX + boxW);
	}
	int textRow = (isHeader || isImport || isFiles || isStrings ||
			isHelp || isMessage || isSearch || isGrey)
		? boxY + 2 : boxY + 3;
	if (isMessage)
		textRow = boxY + boxH / 2;
	if (dialog == Dialog::Quit) {
		fr.drawAt(textRow, boxX + 1, panelStyle,
			"Save changes before quitting? (Y/N)", boxX + boxW - 1);
		return;
	}
	if (isTextDialog) {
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
		int footerRows = isPanel ? 0 : 1;
		int maxRows = std::max(1,
			boxH - 2 - (textRow - boxY) - footerRows);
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
		app.dialogHit.firstLineRow = textRow;
		app.dialogHit.firstLine = static_cast<int>(first);
		app.dialogHit.selectedLine = hasSel
			? static_cast<int>(selLine) : -1;
		app.dialogHit.lineCount = static_cast<int>(allLines.size());
		for (size_t li = first;
			li < allLines.size() &&
			(isMessage ||
			 static_cast<int>(li - first) < maxRows); ++li) {
			int ry = textRow + static_cast<int>(li - first);
			const std::string& lineText = allLines[li];
			bool selected = !lineText.empty() && lineText[0] == '>';
			std::string shown = selected
				? lineText.substr(1) : lineText;
			Style st = panelStyle;
			if (selected && isImport)
				st = Style{ 97, 40 };
			else if (selected && (isFiles || isStrings || isHelp ||
					isHeader || isEntryEdit))
				st = Style{ 97, 40 };
			else if (selected)
				st = Style{ 93, panelStyle.bg };
			if (selected && (isImport || isFiles || isStrings ||
					isHelp || isHeader || isEntryEdit)) {
				fr.moveTo(ry, boxX + 2);
				fr.style(st);
				fr.text(std::string(
					static_cast<size_t>(std::max(0, boxW - 4)),
					' '));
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
				// Dual-field panel: label + focused field.
				bool focused = true;
				std::string label = shown.size() > 7
					? shown.substr(0, 7) : shown;
				std::string field = shown.size() > 7
					? shown.substr(7) : std::string();
				fr.drawAt(ry, boxX + 2, panelStyle, label,
					boxX + boxW - 1);
				Style fst = focused ? Style{ 97, 44 }
					: panelStyle;
				fr.drawAt(ry, boxX + 9, fst, field,
					boxX + boxW - 1);
				if (focused) {
					int curX = boxX + 9 + strWidth(field);
					if (curX < boxX + boxW - 1)
						fr.drawAt(ry, curX,
							Style{ 30, 43 }, " ",
							boxX + boxW);
				}
				continue;
			}
			int drawX = boxX + 2;
			if (isMessage) {
				int tw3 = strWidth(shown);
				drawX = boxX + std::max(1, (boxW - tw3) / 2);
			}
			fr.drawAt(ry, drawX, st, shown, boxX + boxW - 1);
		}
		if (!isPanel) {
			fr.drawAt(boxY + boxH - 2, boxX + 1,
				Style{ 96, 44 }, "Press any key to close",
				boxX + boxW - 1);
		}
		return;
	}

	// Prompt dialog: prompt line, input line with block cursor.
	int promptRow = boxY + 2;
	int inputRow = boxY + 3;
	fr.drawAt(promptRow, boxX + 1, panelStyle,
		app.editor.dialogPrompt(), boxX + boxW - 1);
	std::string input = app.editor.dialogInput();
	size_t promptCursor = std::min(app.editor.promptCursor(),
		input.size());
	if (isGrey) {
		// Grey panels: full-width blue input field.
		fr.drawAt(inputRow, boxX + 1, Style{ 97, 44 },
			std::string(static_cast<size_t>(
				std::max(0, boxW - 4)), ' '),
			boxX + boxW - 1);
	}
	fr.drawAt(inputRow, boxX + 1,
		isGrey ? Style{ 97, 44 } : Style{ 93, panelStyle.bg }, input,
		boxX + boxW - 1);
	int cursorW = strWidth(input.substr(0, promptCursor));
	if (promptCursor < input.size()) {
		// Block cursor over the char at the prompt cursor.
		size_t end = promptCursor + 1;
		while (end < input.size() &&
			(static_cast<uint8_t>(input[end]) & 0xC0) == 0x80)
			++end;
		fr.drawAt(inputRow, boxX + 1 + cursorW, Style{ 30, 43 },
			input.substr(promptCursor, end - promptCursor),
			boxX + boxW);
	} else if (boxX + 1 + cursorW < boxX + boxW - 1) {
		fr.drawAt(inputRow, boxX + 1 + cursorW, Style{ 30, 43 }, " ",
			boxX + boxW);
	}
}

std::string renderFrame(App& app) {
	Frame fr;
	fr.width = app.width;
	fr.out += "\x1b[?25l"; // hide cursor while drawing
	drawTopBar(app, fr);
	Layout layout = computeLayout(app);
	drawRuler(app, fr, layout);
	CursorCell cc = drawRows(app, fr, layout);
	drawStatus(app, fr);
	drawDialog(app, fr);
	// Park the hardware cursor on the editor cursor cell (dialog
	// input cursor is drawn as a block; park there too when open is
	// unnecessary — the editor cursor round-trips fine).
#ifndef _WIN32
	int r = cc.row >= 0 ? cc.row : 0;
	int c = cc.col;
	fr.out += "\x1b[";
	fr.out += std::to_string(r + 1);
	fr.out += ';';
	fr.out += std::to_string(c + 1);
	fr.out += 'H';
	fr.out += "\x1b[?25h";
#else
	// Windows console: keep the hardware cursor hidden (the
	// editor cursor is drawn as a cell style; a visible
	// conhost cursor blinks). TerminalGuard also hides it via
	// SetConsoleCursorInfo for non-VT hosts. Parking/showing
	// it here would re-enable the blink every frame.
	(void)cc;
	fr.out += "\x1b[?25l";
#endif
	return fr.out;
}

// --- mouse ---------------------------------------------------------------

// Map a cell position to a document offset. Returns false when the
// position is not on a data row (or is in the gutter in Hex mode).
bool pointerToOffset(App& app, int x, int y, size_t* offset, bool* ascii,
	int* row) {
	Layout layout = computeLayout(app);
	int rowIndex = y - layout.firstRowY;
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
		if (ascii)
			*ascii = true;
		int column = std::max(0, x - layout.textX);
		if (offset) {
			size_t cand = static_cast<size_t>(line.offset) +
				static_cast<size_t>(column);
			if (cand >= app.editor.size())
				cand = app.editor.size()
					? app.editor.size() - 1 : 0;
			*offset = cand;
		}
		return true;
	}
	if (ascii)
		*ascii = x >= layout.asciiX;
	int column;
	if (x >= layout.asciiX) {
		column = x - layout.asciiX;
	} else if (x >= layout.hexX) {
		column = 0;
		while (hexCellX(layout, column + 1) <= x)
			++column;
	} else {
		return false; // gutter click: no cursor move
	}
	if (offset) {
		size_t cand = static_cast<size_t>(line.offset) +
			static_cast<size_t>(column);
		if (cand >= app.editor.size())
			cand = app.editor.size() ? app.editor.size() - 1 : 0;
		*offset = cand;
	}
	return true;
}

void pressKey(App& app, Key k, bool alt = false, bool ctrl = false,
	bool shift = false) {
	KeyEvent ev;
	ev.key = k;
	ev.pressed = true;
	ev.alt = alt;
	ev.ctrl = ctrl;
	ev.shift = shift;
	app.editor.handleKey(ev);
	app.dirty = true;
}

void handleMouse(App& app, const MouseEvent& mev) {
	if (mev.wheel) {
		if (app.editor.dialog() != Dialog::None &&
			app.dialogHit.isList) {
			pressKey(app, mev.wheelDir > 0 ? Key::Down : Key::Up);
			return;
		}
		Layout layout = computeLayout(app);
		bool onPercentBar = mev.x == 0 &&
			mev.y >= layout.firstRowY &&
			mev.y < layout.firstRowY + layout.visibleRows;
		if (onPercentBar) {
			pressKey(app, mev.wheelDir > 0
				? Key::PageDown : Key::PageUp);
			return;
		}
		app.editor.scrollLines(mev.wheelDir * 3);
		app.dirty = true;
		return;
	}
	if (mev.pressed && mev.button == 2) { // right: close dialog
		if (app.editor.dialog() != Dialog::None)
			pressKey(app, Key::Escape);
		return;
	}
	if (mev.pressed && mev.button == 1) { // middle: BkSp
		pressKey(app, Key::Backspace);
		return;
	}
	if (mev.button != 0)
		return;
	if (mev.motion) {
		if (app.screenShiftDrag) {
			int dx = mev.x - app.screenShiftLastX;
			if (dx != 0) {
				app.editor.shiftScreen(dx);
				app.screenShiftLastX = mev.x;
				app.dirty = true;
			}
			return;
		}
		if (!app.dragPending && !app.dragging)
			return;
		size_t offset = app.editor.cursorOffset();
		bool ascii = app.editor.asciiFocus();
		int row = -1;
		if (!pointerToOffset(app, mev.x, mev.y, &offset, &ascii, &row))
			return;
		if (!app.dragging && offset == app.dragStart)
			return;
		app.dragging = true;
		if (app.editor.mode() == Mode::Disasm) {
			app.editor.setCursorRow(row);
		} else {
			app.editor.setCursorOffset(offset);
			app.editor.setAsciiFocus(ascii);
		}
		app.editor.setSelectionAnchor(app.dragStart);
		app.dirty = true;
		return;
	}
	if (!mev.pressed) { // left release
		app.dragPending = false;
		app.dragging = false;
		app.screenShiftDrag = false;
		return;
	}
	// Left press.
	if (mev.ctrl) {
		// Ctrl+LButton+Move: screen shift drag, not selection.
		app.screenShiftDrag = true;
		app.screenShiftLastX = mev.x;
		app.dragPending = app.dragging = false;
		return;
	}
	if (mev.y >= app.height - 1) { // status bar row
		for (const auto& hit : app.statusHits) {
			if (mev.x >= hit.x0 && mev.x < hit.x1) {
				pressKey(app,
					static_cast<Key>(
						static_cast<int>(Key::F1) +
						(hit.number - 1)),
					hit.alt, hit.ctrl, hit.shift);
				return;
			}
		}
		return;
	}
	if (app.editor.dialog() != Dialog::None) {
		const DialogHitInfo& hit = app.dialogHit;
		if (hit.active && hit.isList && hit.selectedLine >= 0 &&
			mev.x >= hit.boxX &&
			mev.x < hit.boxX + hit.boxW &&
			mev.y >= hit.boxY &&
			mev.y < hit.boxY + hit.boxH) {
			int target = hit.firstLine +
				(mev.y - hit.firstLineRow);
			if (target >= hit.firstLine &&
				target < hit.lineCount) {
				if (target == hit.selectedLine) {
					pressKey(app, Key::Enter);
				} else {
					int diff = target - hit.selectedLine;
					Key arrow = diff > 0
						? Key::Down : Key::Up;
					for (int i = 0; i < std::abs(diff); ++i)
						pressKey(app, arrow);
					if (app.editor.dialog() ==
						Dialog::ModeMenu)
						pressKey(app, Key::Enter);
				}
			}
		}
		return; // modal for the mouse
	}
	{
		Layout layout = computeLayout(app);
		if (mev.x == 0 &&
			mev.y >= layout.firstRowY &&
			mev.y < layout.firstRowY + layout.visibleRows) {
			double frac = layout.visibleRows > 0
				? static_cast<double>(mev.y -
					layout.firstRowY) /
					layout.visibleRows
				: 0.0;
			app.editor.gotoPercent(frac);
			app.dirty = true;
			return;
		}
	}
	uint64_t now = nowMsMono();
	bool isDouble = app.lastClickMs != 0 &&
		now - app.lastClickMs < 500 &&
		mev.x == app.lastClickX && mev.y == app.lastClickY;
	app.lastClickMs = now;
	app.lastClickX = mev.x;
	app.lastClickY = mev.y;
	size_t offset = app.editor.cursorOffset();
	bool ascii = app.editor.asciiFocus();
	int row = -1;
	if (!pointerToOffset(app, mev.x, mev.y, &offset, &ascii, &row))
		return;
	if (app.editor.mode() == Mode::Disasm) {
		app.editor.setCursorRow(row);
	} else {
		app.editor.setCursorOffset(offset);
		app.editor.setAsciiFocus(ascii);
	}
	app.dirty = true;
	if (isDouble) {
		app.lastClickMs = 0;
		app.dragPending = app.dragging = false;
		KeyEvent star;
		star.key = Key::Char;
		star.ch = U'*';
		star.pressed = true;
		app.editor.handleKey(star);
		app.dirty = true;
		return;
	}
	app.dragPending = true;
	app.dragging = false;
	app.dragStart = offset;
}

// --- signals / terminal guard --------------------------------------------

#ifndef _WIN32
volatile sig_atomic_t gResizeFlag = 0;
#endif
volatile sig_atomic_t gQuitFlag = 0;

#ifndef _WIN32
void onSigWinch(int) { gResizeFlag = 1; }
void onSigQuit(int) { gQuitFlag = 1; }
#else
// While the Ctrl+Z suspend shell runs, console control events
// belong to it; our handler must not set the quit flag.
volatile sig_atomic_t gWinSuspended = 0;

BOOL WINAPI consoleCtrlHandler(DWORD type) {
	if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT ||
		type == CTRL_CLOSE_EVENT || type == CTRL_LOGOFF_EVENT ||
		type == CTRL_SHUTDOWN_EVENT) {
		if (!gWinSuspended)
			gQuitFlag = 1;
		return TRUE; // main loop leaves the terminal cleanly
	}
	return FALSE;
}

bool stdinIsConsole() {
	DWORD mode = 0;
	HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
	return h != INVALID_HANDLE_VALUE && GetConsoleMode(h, &mode);
}

bool stdoutIsConsole() {
	DWORD mode = 0;
	HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
	return h != INVALID_HANDLE_VALUE && GetConsoleMode(h, &mode);
}

// True on Windows 10 (build 10586+) conhosts, where the console
// interprets ANSI/VT output. Queried via RtlGetVersion (the
// manifest-aware GetVersionEx lies about Windows 10) and
// resolved dynamically so the exe still loads on XP.
bool supportsVtProcessing() {
	HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
	if (!ntdll)
		return false;
	using RtlGetVersionFn = LONG(NTAPI*)(OSVERSIONINFOEXW*);
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wcast-function-type"
#endif
	auto rtlGetVersion = reinterpret_cast<RtlGetVersionFn>(
		reinterpret_cast<void*>(GetProcAddress(ntdll,
			"RtlGetVersion")));
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif
	if (!rtlGetVersion)
		return false;
	OSVERSIONINFOEXW vi{};
	vi.dwOSVersionInfoSize = sizeof(vi);
	if (rtlGetVersion(&vi) != 0)
		return false;
	return vi.dwMajorVersion > 10 ||
		(vi.dwMajorVersion == 10 && vi.dwBuildNumber >= 10586);
}
#endif

// Write raw bytes (escape sequences) to the console/terminal.
void writeStdoutBytes(const char* s, size_t n) {
#ifndef _WIN32
	while (n > 0) {
		ssize_t w = ::write(STDOUT_FILENO, s, n);
		if (w <= 0)
			break;
		s += w;
		n -= static_cast<size_t>(w);
	}
#else
	HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
	if (out == INVALID_HANDLE_VALUE)
		return;
	while (n > 0) {
		DWORD written = 0;
		if (!WriteFile(out, s, static_cast<DWORD>(n), &written,
				nullptr) ||
			written == 0)
			break;
		s += written;
		n -= written;
	}
#endif
}

// Write one rendered frame. On Windows the frame is UTF-8 text
// (box drawing, CP437 glyphs); WriteConsoleW takes wide chars,
// so convert first -- this keeps glyphs correct regardless of
// the console output code page. The embedded ANSI escapes are
// ASCII and pass through untouched either way.
void writeStdoutFrame(const std::string& frame) {
#ifndef _WIN32
	size_t off = 0;
	while (off < frame.size()) {
		ssize_t w = ::write(STDOUT_FILENO, frame.data() + off,
			frame.size() - off);
		if (w <= 0)
			break;
		off += static_cast<size_t>(w);
	}
#else
	HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
	if (out == INVALID_HANDLE_VALUE)
		return;
	int len = MultiByteToWideChar(CP_UTF8, 0, frame.data(),
		static_cast<int>(frame.size()), nullptr, 0);
	if (len <= 0) {
		writeStdoutBytes(frame.data(), frame.size());
		return;
	}
	std::wstring wide(static_cast<size_t>(len), L'\0');
	MultiByteToWideChar(CP_UTF8, 0, frame.data(),
		static_cast<int>(frame.size()), wide.data(), len);
	DWORD off = 0;
	DWORD total = static_cast<DWORD>(wide.size());
	while (off < total) {
		DWORD written = 0;
		if (!WriteConsoleW(out, wide.data() + off, total - off,
				&written, nullptr) ||
			written == 0)
			break;
		off += written;
	}
#endif
}

struct TerminalGuard {
#ifdef _WIN32
	HANDLE inHandle = INVALID_HANDLE_VALUE;
	HANDLE outHandle = INVALID_HANDLE_VALUE;
	DWORD origInMode = 0;
	DWORD origOutMode = 0;
	bool haveInMode = false;
	bool haveOutMode = false;
	CONSOLE_CURSOR_INFO origCursorInfo{};
	bool haveCursorInfo = false;
#else
	termios orig{};
#endif
	bool entered = false;
	bool kittyEnabled = false; // desired (terminal answered CSI ? u)
	bool kittyPushed = false; // CSI >15u currently in effect
	static void writeStr(const char* s) {
		writeStdoutBytes(s, std::strlen(s));
	}
	void enter() {
#ifdef _WIN32
		inHandle = GetStdHandle(STD_INPUT_HANDLE);
		outHandle = GetStdHandle(STD_OUTPUT_HANDLE);
		if (inHandle == INVALID_HANDLE_VALUE ||
			outHandle == INVALID_HANDLE_VALUE)
			return;
		if (!GetConsoleMode(inHandle, &origInMode))
			return;
		haveInMode = true;
		// Raw key input: no line editing/echo, no Ctrl+C
		// processing (records carry the control state);
		// mouse input stays enabled.
		DWORD rawIn = origInMode & ~(ENABLE_LINE_INPUT |
			ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT);
		rawIn |= ENABLE_MOUSE_INPUT;
		SetConsoleMode(inHandle, rawIn);
		if (GetConsoleMode(outHandle, &origOutMode)) {
			haveOutMode = true;
			DWORD outMode = origOutMode;
			if (supportsVtProcessing())
				outMode |= ENABLE_VIRTUAL_TERMINAL_PROCESSING;
			SetConsoleMode(outHandle, outMode);
		}
		// Hide the hardware cursor (no blink): the editor
		// cursor is drawn as a cell style. Restored in leave().
		{
			CONSOLE_CURSOR_INFO ci{};
			if (GetConsoleCursorInfo(outHandle, &ci)) {
				origCursorInfo = ci;
				haveCursorInfo = true;
				ci.bVisible = FALSE;
				SetConsoleCursorInfo(outHandle, &ci);
			}
		}
#else
		if (tcgetattr(STDIN_FILENO, &orig) != 0)
			return;
		termios raw = orig;
		cfmakeraw(&raw);
		raw.c_cc[VMIN] = 0;
		raw.c_cc[VTIME] = 0;
		tcsetattr(STDIN_FILENO, TCSANOW, &raw);
#endif
		writeStr("\x1b[?1049h"); // alternate screen
		writeStr("\x1b[?1006h\x1b[?1002h"); // SGR mouse + button tracking
		entered = true;
		if (kittyEnabled && !kittyPushed) {
			writeStr("\x1b[>15u"); // Kitty keyboard flags 1|2|4|8
			kittyPushed = true;
		}
	}
	void enableKitty() {
		kittyEnabled = true;
		if (entered && !kittyPushed) {
			writeStr("\x1b[>15u");
			kittyPushed = true;
		}
	}
	void leave() {
		if (!entered)
			return;
		if (kittyPushed) {
			writeStr("\x1b[<u"); // pop Kitty keyboard flags
			kittyPushed = false;
		}
		writeStr("\x1b[?1002l\x1b[?1006l");
		writeStr("\x1b[?25h");
		writeStr("\x1b[?1049l");
#ifdef _WIN32
		if (haveInMode)
			SetConsoleMode(inHandle, origInMode);
		if (haveOutMode)
			SetConsoleMode(outHandle, origOutMode);
		if (haveCursorInfo)
			SetConsoleCursorInfo(outHandle, &origCursorInfo);
		haveInMode = haveOutMode = false;
		haveCursorInfo = false;
#else
		tcsetattr(STDIN_FILENO, TCSANOW, &orig);
#endif
		entered = false;
	}
	~TerminalGuard() { leave(); }
};

void queryWinsize(App& app) {
#ifdef _WIN32
	// The window rectangle is the visible cell grid (the
	// buffer may be taller with scrollback on legacy hosts).
	HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
	if (out == INVALID_HANDLE_VALUE)
		return;
	CONSOLE_SCREEN_BUFFER_INFO csbi{};
	if (GetConsoleScreenBufferInfo(out, &csbi)) {
		int w = csbi.srWindow.Right - csbi.srWindow.Left + 1;
		int h = csbi.srWindow.Bottom - csbi.srWindow.Top + 1;
		if (w > 0 && h > 0) {
			app.width = w;
			app.height = h;
		}
	}
#else
	struct winsize ws {};
	if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 &&
		ws.ws_col > 0 && ws.ws_row > 0) {
		app.width = ws.ws_col;
		app.height = ws.ws_row;
	}
#endif
}

// Read one chunk of input bytes, waiting up to timeoutMs.
// Returns the byte count (> 0), 0 on timeout, -1 on EOF/error.
int readInputChunk(uint8_t* data, size_t cap, int timeoutMs) {
#ifdef _WIN32
	return xiewtermwin::pollConsoleBytes(data, cap, timeoutMs);
#else
	struct pollfd pfd {};
	pfd.fd = STDIN_FILENO;
	pfd.events = POLLIN;
	int ready = poll(&pfd, 1, timeoutMs);
	if (ready <= 0 || !(pfd.revents & POLLIN))
		return ready < 0 ? -1 : 0;
	ssize_t n = ::read(STDIN_FILENO, data, cap);
	return n > 0 ? static_cast<int>(n) : -1;
#endif
}

void drainClipboard(App& app) {
	if (auto text = app.editor.takeClipboardRequest()) {
		std::string out = "\x1b]52;c;";
		out += base64Encode(*text);
		out += '\a';
		TerminalGuard::writeStr(out.c_str());
	}
	// Error beeps (backend showMessage): bell byte to the tty.
	if (app.editor.takeBeepRequest())
		TerminalGuard::writeStr("\a");
}

void syncTitle(App& app) {
	std::string title = app.editor.titleText();
	if (title != app.lastTitle) {
		app.lastTitle = title;
		std::string clean;
		for (char ch : title)
			clean += (static_cast<uint8_t>(ch) < 0x20) ? ' ' : ch;
		std::string out = "\x1b]2;";
		out += clean;
		out += '\a';
		TerminalGuard::writeStr(out.c_str());
	}
}

} // namespace

int main(int argc, char** argv) {
#ifndef _WIN32
	std::setlocale(LC_ALL, "");
#else
	(void)argc;
	(void)argv;
#endif
	detectColorMode();
	App app;
	{
		std::vector<std::string> args;
#ifdef _WIN32
		// Wide command line -> UTF-8 (ANSI argv would
		// mangle non-codepage paths).
		args = xiewtermwin::commandLineArgsUtf8();
#else
		for (int i = 1; i < argc; ++i)
			args.push_back(argv[i]);
#endif
		app.editor.applyCommandLine(args);
		app.argFiles = app.editor.argFiles();
	}
	if (app.editor.versionRequested()) {
		std::printf("xiew-term %s\n", xiew::kVersion);
		return 0;
	}
	if (!app.argFiles.empty())
		app.initialPath = app.argFiles[0];
	if (!app.initialPath.empty() &&
		!app.editor.openFile(app.initialPath)) {
		std::fprintf(stderr, "xiew-term: cannot open %s\n",
			app.initialPath.c_str());
		return 1;
	}
#ifdef _WIN32
	if (!stdinIsConsole() || !stdoutIsConsole()) {
#else
	if (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO)) {
#endif
		std::fprintf(stderr, "xiew-term: needs a terminal on stdin/stdout\n");
		return 1;
	}

#ifndef _WIN32
	struct sigaction sa {};
	sa.sa_handler = onSigWinch;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = 0;
	sigaction(SIGWINCH, &sa, nullptr);
	sa.sa_handler = onSigQuit;
	sigaction(SIGINT, &sa, nullptr);
	sigaction(SIGTERM, &sa, nullptr);
#else
	SetConsoleCtrlHandler(consoleCtrlHandler, TRUE);
#endif

	TerminalGuard guard;
	guard.enter();
	queryWinsize(app);
	if (app.width <= 0 || app.height <= 0) {
		app.width = 80;
		app.height = 24;
	}

	InputParser parser;
	std::vector<uint8_t> readBuf(8192);
	// Kitty keyboard protocol negotiation: query CSI ? u; a
	// terminal that replies CSI ?<flags>u supports CSI-u key
	// events, so push flags 15 (disambiguate | event types |
	// alternate keys | report all keys) — that last bit is what
	// makes bare Alt/Ctrl/Shift presses/repeats/releases arrive
	// as events at all. No reply within ~120ms means legacy mode
	// (the push would be ignored anyway, but don't change the
	// encoding unnecessarily). Keys typed during the window are
	// buffered and dispatched first thing in the main loop.
	std::vector<InputEvent> backlog;
#ifndef _WIN32
	// (Windows consoles deliver records with full modifier
	// state, so there is no Kitty negotiation to do there.)
	{
		TerminalGuard::writeStr("\x1b[?u");
		uint64_t deadline = nowMsMono() + 120;
		bool kitty = false;
		while (!kitty && nowMsMono() < deadline) {
			struct pollfd pfd {};
			pfd.fd = STDIN_FILENO;
			pfd.events = POLLIN;
			int ready = poll(&pfd, 1, 10);
			std::vector<InputEvent> evs;
			if (ready > 0 && (pfd.revents & POLLIN)) {
				ssize_t n = ::read(STDIN_FILENO,
					readBuf.data(), readBuf.size());
				if (n > 0) {
					auto got = parser.feed(
						readBuf.data(),
						static_cast<size_t>(n),
						nowMsMono());
					evs.insert(evs.end(), got.begin(),
						got.end());
				}
			}
			auto flushed = parser.pollTimeout(nowMsMono());
			evs.insert(evs.end(), flushed.begin(), flushed.end());
			for (const auto& ev : evs) {
				if (ev.isKittyQuery)
					kitty = true;
				else
					backlog.push_back(ev);
			}
		}
		if (kitty)
			guard.enableKitty();
	}
#endif
	while (!app.editor.quitRequested() && !gQuitFlag) {
#ifdef _WIN32
		// No SIGWINCH: re-query the size every pass.
		{
			int ow = app.width, oh = app.height;
			queryWinsize(app);
			if (app.width != ow || app.height != oh)
				app.dirty = true;
		}
#else
		if (gResizeFlag) {
			gResizeFlag = 0;
			queryWinsize(app);
			app.dirty = true;
		}
#endif
		std::vector<InputEvent> events;
		int nread = readInputChunk(readBuf.data(),
			readBuf.size(), 16);
		if (nread < 0)
			break;
		if (nread > 0) {
			auto ev = parser.feed(readBuf.data(),
				static_cast<size_t>(nread), nowMsMono());
			events.insert(events.end(), ev.begin(), ev.end());
		}
		auto flushed = parser.pollTimeout(nowMsMono());
		events.insert(events.end(), flushed.begin(), flushed.end());
		if (!backlog.empty()) {
			std::vector<InputEvent> merged = backlog;
			merged.insert(merged.end(), events.begin(),
				events.end());
			events = std::move(merged);
			backlog.clear();
		}
		for (const auto& ev : events) {
			if (ev.isMouse) {
				noteActivity(app);
				handleMouse(app, ev.mouse);
				drainClipboard(app);
				continue;
			}
			if (ev.isKittyQuery)
				continue; // late negotiation reply: ignore
			noteActivity(app);
			if (ev.isKittyModifier) {
				// Bare modifier press/repeat/release: the
				// protocol modifier bits are the post-event
				// held state, so the F-key bar can track a
				// lone Alt/Ctrl/Shift tap or hold.
				app.altHeld = ev.key.alt;
				app.ctrlHeld = ev.key.ctrl;
				app.shiftHeld = ev.key.shift;
				if (!ev.key.pressed)
					app.editor.keyReleased(ev.key);
				app.dirty = true;
				continue;
			}
			if (!ev.key.pressed) {
				// Kitty release of a normal key.
				app.altHeld = ev.key.alt;
				app.ctrlHeld = ev.key.ctrl;
				app.shiftHeld = ev.key.shift;
				app.editor.keyReleased(ev.key);
				app.dirty = true;
				continue;
			}
			// Ctrl+Z: suspend like a shell job-control program.
			// (Raw mode delivers it as a byte, not SIGTSTP.)
			if (ev.key.key == Key::Char && ev.key.ch == U'z' &&
				ev.key.ctrl) {
#ifdef _WIN32
				// No SIGTSTP on Windows: leave the
				// terminal and run an interactive
				// shell to exit from, then re-enter.
				gWinSuspended = 1;
				guard.leave();
				xiewtermwin::runSuspendedShell();
				gWinSuspended = 0;
				guard.enter();
				app.dirty = true;
				continue;
#else
				guard.leave();
				std::signal(SIGTSTP, SIG_DFL);
				std::raise(SIGTSTP);
				// Resumed here after SIGCONT: re-enter terminal.
				guard.enter();
				app.dirty = true;
				continue;
#endif
			}
			app.altHeld = ev.key.alt;
			app.ctrlHeld = ev.key.ctrl;
			app.shiftHeld = ev.key.shift;
			app.editor.handleKey(ev.key);
			drainClipboard(app);
			app.dirty = true;
			if (app.editor.quitRequested())
				break;
		}
		{
			bool acted = app.editor.tickRepeat(nowMsMono());
			acted = app.editor.tickMacros(nowMsMono()) || acted;
			if (acted) {
				noteActivity(app);
				drainClipboard(app);
				app.dirty = true;
				if (app.editor.quitRequested())
					break;
			}
		}
		if (serviceMessage(app))
			app.dirty = true;
#ifdef _WIN32
		// Poll physical modifier state (like the GUI
		// frontends): a bare Alt/Ctrl/Shift tap then swaps
		// the F-key bar even between key events.
		{
			bool a = (GetAsyncKeyState(VK_MENU) & 0x8000) != 0;
			bool c = (GetAsyncKeyState(VK_CONTROL) & 0x8000) != 0;
			bool s = (GetAsyncKeyState(VK_SHIFT) & 0x8000) != 0;
			if (a != app.altHeld || c != app.ctrlHeld ||
				s != app.shiftHeld) {
				app.altHeld = a;
				app.ctrlHeld = c;
				app.shiftHeld = s;
				app.dirty = true;
			}
		}
#endif
		syncTitle(app);
		if (app.dirty) {
			syncViewport(app);
			std::string frame = renderFrame(app);
			writeStdoutFrame(frame);
			app.dirty = false;
		}
	}
	guard.leave();
	return 0;
}
