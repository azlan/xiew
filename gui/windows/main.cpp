// xiew -- Windows (Win32) frontend.
//
// Pure Windows API (GDI) frontend: translates Win32 keyboard/pointer
// messages into backend KeyEvents, derives the backend viewport
// geometry from the client area, and draws the Hiew-style screen with
// GDI. All editing behavior lives in backend/ (the same backend the
// Wayland frontend drives), so this file is the only Windows-specific
// part besides the backend's Win32 Capstone loading.
//
// HiDPI: the process declares Per-Monitor DPI Awareness V2, the font
// and all fixed pixel geometry are scaled from logical (96 dpi)
// values via scaledPx(), and WM_DPICHANGED recreates the font and
// resizes the window when moved between monitors or the display
// scaling changes.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00 // Windows 10: DPI APIs
#endif
#include <windows.h>
#include <shellapi.h>

// WM_DPICHANGED is only declared for _WIN32_WINNT >= 0x0600; the XP
// build (0x0501) still defines it numerically so the handler compiles
// (the message simply never arrives on XP).
#ifndef WM_DPICHANGED
#define WM_DPICHANGED 0x02E0
#endif

#include <algorithm>
#include <cmath>
#include <map>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <optional>
#include <string>
#include <vector>

#include "xiew/editor.h"

namespace {

using xiew::Dialog;
using xiew::Editor;
using xiew::Key;
using xiew::KeyEvent;
using xiew::LineView;
using xiew::Mode;

// --- geometry ------------------------------------------------------------

// Logical (96 dpi) sizes; multiply by dpi/96 via scaledPx() at use.
constexpr int kFontPx = -16;
constexpr int kTopBarH = 28; // taller strip: air above/below header text
constexpr int kRulerH = 22;
constexpr int kStatusH = 24;
constexpr int kMarginX = 12;
constexpr uint64_t kMessageIdleMs = 3000; // transient msg auto-hide

constexpr COLORREF kBlue = RGB(0, 0, 168);
constexpr COLORREF kCursor = RGB(0, 168, 168);
constexpr COLORREF kFg = RGB(255, 255, 255);
// DOS Hiew main-screen text (hex bytes, ASCII pane, Text view):
// bright cyan on blue, as in hiew32.exe.
constexpr COLORREF kMainFg = RGB(85, 255, 255);
constexpr COLORREF kOff = RGB(140, 217, 255);
// Hiew marked-block colors (ColorMark 0x5E in hiew8.ini),
// sampled from hiew32.exe on this machine's console palette:
// bg index 5 = #881798, fg index 14 = #F9F1A5. (Pure DOS
// magenta #FF00FF read as garish by comparison.)
constexpr COLORREF kSel = RGB(136, 23, 152);
constexpr COLORREF kSelFg = RGB(249, 241, 165);
constexpr COLORREF kBar = RGB(168, 0, 0);
constexpr COLORREF kStatusBg = RGB(0, 128, 128); // DOS teal, as in Hiew
constexpr double kBlockPalette[16][3] = {
	{ 0.0, 0.0, 0.0 }, { 0.0, 0.0, 0.66 }, { 0.0, 0.66, 0.0 },
	{ 0.0, 0.66, 0.66 }, { 0.66, 0.0, 0.0 }, { 0.66, 0.0, 0.66 },
	{ 0.66, 0.33, 0.0 }, { 0.75, 0.75, 0.75 }, { 0.33, 0.33, 0.33 },
	{ 0.0, 0.0, 1.0 }, { 0.0, 1.0, 0.0 }, { 0.0, 1.0, 1.0 },
	{ 1.0, 0.0, 0.0 }, { 1.0, 0.0, 1.0 }, { 1.0, 1.0, 0.0 },
	{ 1.0, 1.0, 1.0 },
};

// One clickable segment of the bottom F-key bar, recorded during
// drawStatus(): x range in client pixels, F-key number, and the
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
// synthesizes Up/Down. All in client pixels.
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
	HWND hwnd = nullptr;
	Editor editor;
	std::string initialPath;
	std::vector<std::string> argFiles;
	HFONT font = nullptr;
	int dpi = 96;
	int fontHeight = 16;
	float cellW = 11;
	int rowH = 20;
	int bytesPerRow = 16;
	int visibleRows = 24;
	int width = 0;
	int height = 0;
	uint64_t lastClickMs = 0;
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
	std::string lastTitle;
	uint32_t pendingHighSurrogate = 0; // WM_CHAR surrogate pairing
	uint64_t lastActivityMs = 0; // last key/mouse activity (msg expiry)
	bool messageExpired = false; // transient msg idle >3s: show bar
	std::string seenMessage; // last message text serviceMessage saw
};

App g_app;

// --- DPI awareness -------------------------------------------------------

// Scale a logical (96 dpi) pixel size to the window's physical pixels.
int scaledPx(const App& app, int logicalPx) {
	int scaled = static_cast<int>(std::lround(
		logicalPx * (app.dpi / 96.0)));
	return std::max(1, scaled);
}

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wcast-function-type"
#endif
int getWindowDpi(HWND hwnd) {
	using GetDpiForWindowFn = UINT(WINAPI*)(HWND);
	HMODULE user32 = GetModuleHandleW(L"user32.dll");
	if (user32) {
		auto fn = reinterpret_cast<GetDpiForWindowFn>(
			GetProcAddress(user32, "GetDpiForWindow"));
		if (fn) {
			UINT dpi = fn(hwnd);
			if (dpi > 0)
				return static_cast<int>(dpi);
		}
	}
	HDC dc = GetDC(hwnd);
	int dpi = dc ? GetDeviceCaps(dc, LOGPIXELSX) : 0;
	if (dc)
		ReleaseDC(hwnd, dc);
	return dpi > 0 ? dpi : 96;
}

// Per-Monitor V2 awareness (Win10 1703+) so WM_DPICHANGED is delivered
// and GDI text is rendered at native resolution instead of being
// bitmap-stretched by Windows. Falls back to classic DPI awareness.
// Resolved dynamically so the exe still loads on older Windows.
void setDpiAwareness() {
	HMODULE user32 = GetModuleHandleW(L"user32.dll");
	if (!user32)
		return;
	using SetContextFn = BOOL(WINAPI*)(HANDLE);
	auto setContext = reinterpret_cast<SetContextFn>(
		GetProcAddress(user32, "SetProcessDpiAwarenessContext"));
	// DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 == (HANDLE)-4
	if (setContext && setContext(
			reinterpret_cast<HANDLE>(static_cast<intptr_t>(-4))))
		return;
	using SetAwareFn = BOOL(WINAPI*)();
	auto setAware = reinterpret_cast<SetAwareFn>(
		GetProcAddress(user32, "SetProcessDPIAware"));
	if (setAware)
		setAware();
}
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif

// (Re)create the font at app.dpi and re-measure cell metrics from it.
void createFontForDpi(App& app, HDC dc) {
	int heightPx = -MulDiv(-kFontPx, app.dpi, 96);
	HFONT newFont = CreateFontW(heightPx, 0, 0, 0, FW_NORMAL, FALSE,
		FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
		CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, FF_MODERN,
		L"Consolas");
	if (!newFont)
		newFont = CreateFontW(heightPx, 0, 0, 0, FW_NORMAL, FALSE,
			FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
			CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, FF_MODERN,
			L"Courier New");
	HFONT oldFont = app.font;
	if (newFont)
		app.font = newFont;
	HGDIOBJ prev = SelectObject(dc, app.font);
	TEXTMETRICW tm{};
	if (GetTextMetricsW(dc, &tm)) {
		app.fontHeight = tm.tmHeight;
		app.rowH = tm.tmHeight + tm.tmExternalLeading +
			scaledPx(app, 2);
	}
	SIZE sz{};
	if (GetTextExtentPoint32W(dc, L"MMMMMMMMMM", 10, &sz) && sz.cx > 10)
		app.cellW = static_cast<float>(sz.cx) / 10.0f;
	SelectObject(dc, prev);
	if (oldFont && oldFont != app.font)
		DeleteObject(oldFont);
}

// GetTickCount64() is Vista+; extend the 32-bit GetTickCount()
// (wraps every ~49.7 days) to 64 bits so the binary loads on XP.
// UI-thread only (mouse timing), so plain statics are safe.
uint64_t tickCountMs64() {
	static uint64_t high = 0;
	static DWORD last = 0;
	static bool initialized = false;
	DWORD now = GetTickCount();
	if (!initialized) {
		initialized = true;
	} else if (now < last) {
		high += 1ULL << 32;
	}
	last = now;
	return high | static_cast<uint64_t>(now);
}

// Transient-message idle expiry (polled from WM_TIMER): after
// kMessageIdleMs without stamped key/mouse activity the
// message stops being drawn and the F-key bar returns.
void noteActivity(App& app) {
	app.lastActivityMs = tickCountMs64();
	app.messageExpired = false;
}

bool serviceMessage(App& app) {
	if (app.lastActivityMs == 0)
		app.lastActivityMs = tickCountMs64();
	const std::string& msg = app.editor.message();
	if (msg != app.seenMessage) {
		app.seenMessage = msg;
		if (!msg.empty())
			noteActivity(app);
	}
	if (!msg.empty() && !app.messageExpired &&
		tickCountMs64() - app.lastActivityMs > kMessageIdleMs) {
		app.messageExpired = true;
		return true;
	}
	return false;
}

char hexDigitChar(unsigned int nibble) {
	return nibble < 10 ? static_cast<char>('0' + nibble)
		: static_cast<char>('A' + nibble - 10);
}

std::wstring utf8ToWide(const std::string& s) {
	if (s.empty())
		return std::wstring();
	int n = MultiByteToWideChar(CP_UTF8, 0, s.data(),
		static_cast<int>(s.size()), nullptr, 0);
	if (n <= 0)
		return std::wstring();
	std::wstring out(static_cast<size_t>(n), L'\0');
	MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()),
		out.data(), n);
	return out;
}

// y is a baseline, matching the Cairo frontend's drawText convention.
// Note it is NOT the glyph baseline: TextOut's top is
// yBaseline - fontHeight, so glyphs land tmDescent above the
// nominal baseline. The parameter is the font line box's bottom
// edge; boxes around text must anchor to that line box
// (top = yBaseline - fontHeight) or center it, never to the
// nominal baseline with a fixed pixel offset.
void drawText(HDC dc, int x, int yBaseline, const std::string& text,
	COLORREF color) {
	SetTextColor(dc, color);
	SetBkMode(dc, TRANSPARENT);
	std::wstring w = utf8ToWide(text);
	TextOutW(dc, x, yBaseline - g_app.fontHeight, w.c_str(),
		static_cast<int>(w.size()));
}

// Baseline parameter for drawText that centers the font line
// box vertically in [boxTop, boxTop + boxH).
int centeredBaseline(const App& app, int boxTop, int boxH) {
	return boxTop + (boxH + app.fontHeight) / 2;
}

float textWidth(HDC dc, const std::string& text) {
	std::wstring w = utf8ToWide(text);
	SIZE sz{};
	if (GetTextExtentPoint32W(dc, w.c_str(), static_cast<int>(w.size()), &sz))
		return static_cast<float>(sz.cx);
	return static_cast<float>(text.size()) * g_app.cellW;
}

void fillRect(HDC dc, int x, int y, int w, int h, COLORREF color) {
	// Cache solid brushes by color (UI thread only): creating
	// and deleting a brush per rect cost ~0.8us on top of the
	// fill itself. The color set used is small; the cache
	// lives for the process lifetime.
	static std::map<COLORREF, HBRUSH> brushes;
	auto it = brushes.find(color);
	HBRUSH brush = it != brushes.end() ? it->second
		: (brushes[color] = CreateSolidBrush(color));
	RECT rc{ x, y, x + w, y + h };
	FillRect(dc, &rc, brush);
}

COLORREF blockColorRef(int idx) {
	const double* c = kBlockPalette[std::max(0, std::min(15, idx))];
	return RGB(static_cast<int>(c[0] * 255), static_cast<int>(c[1] * 255),
		static_cast<int>(c[2] * 255));
}

struct Layout {
	int editTop = 0;
	int editHeight = 0;
	int rulerY = 0;
	int firstRowY = 0;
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
	// Hiew pitch: 3 cells per byte; the group '-' replaces the
	// inter-byte space (no extra blank cell after it).
	int cells = column * 3;
	return layout.hexX + static_cast<float>(cells);
}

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
	int marginX = scaledPx(app, kMarginX);
	int top = scaledPx(app, kTopBarH);
	layout.editTop = top;
	layout.rulerY = top;
	// No ruler/banner row: hiew32.exe draws Code/Text rows right
	// under the top bar (verified live). Keep the field for
	// layout compatibility but reserve no height.
	int rulerH = 0;
	// A few px of air between the top bar and the first row
	// (the original has a small gap; rows used to touch it).
	layout.firstRowY = top + rulerH + scaledPx(app, 4);
	int editBottom = app.height - scaledPx(app, kStatusH);
	layout.editHeight = std::max(0, editBottom - layout.firstRowY);
	float cellW = app.cellW > 0 ? app.cellW : 11.0f;
	// One cell at the far left is the PercentBar column.
	layout.offsetX = static_cast<float>(marginX) / cellW + 1.0f;
	int offsetCells = offsetColumnWidth(app);
	layout.hexX = layout.offsetX + offsetCells + 2;
	float availableCells =
		std::max(0.0f, (app.width - marginX) / cellW);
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
	layout.textX = layout.offsetX; // Text starts at the margin
	{
		int fit = static_cast<int>(availableCells - layout.textX);
		layout.textBytesPerRow = fit < 8 ? 8 : fit;
	}
	layout.visibleRows = layout.editHeight / std::max(1, g_app.rowH);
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

void drawTopBar(App& app, HDC dc, const Layout& layout) {
	int y = 0;
	bool hasFile = app.editor.size() > 0;
	COLORREF bg = hasFile ? RGB(191, 191, 191) : kBar;
	COLORREF fg = hasFile ? RGB(0, 0, 0) : kFg;
	int topBarH = scaledPx(app, kTopBarH);
	fillRect(dc, 0, y, app.width, topBarH, bg);
	std::string left = app.editor.topBarLeft();
	std::string right = app.editor.topBarRight();
	if (app.editor.mode() == Mode::Disasm && !app.editor.hasExecutable())
		right += std::string(" (") + app.editor.archName() + ")";
	right += " ";
	drawText(dc, 0, centeredBaseline(app, y, topBarH), left, fg);
	float rw = textWidth(dc, right);
	drawText(dc, static_cast<int>(app.width - rw - scaledPx(app, 8)),
		centeredBaseline(app, y, topBarH), right, fg);
	(void)layout;
}

void drawRuler(App& app, HDC dc, const Layout& layout) {
	// hiew32.exe has no mode banner row in Code/Text view
	// (verified live); rows start directly under the top bar.
	(void)app;
	(void)dc;
	(void)layout;
}

void drawRows(App& app, HDC dc, const Layout& layout) {
	std::vector<LineView> lines = app.editor.visibleLines();
	size_t cursor = app.editor.cursorOffset();
	Mode mode = app.editor.mode();
	int rowH = app.rowH;
	int baseGap = scaledPx(app, 5); // baseline distance above row bottom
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

	for (size_t row = 0; row < lines.size(); ++row) {
		const LineView& line = lines[row];
		int rowY = layout.firstRowY + static_cast<int>(row) * rowH;
		int rowBottom = rowY + rowH;
		// Cell boxes wrap the glyph line box (top at the
		// baseline parameter minus fontHeight), like the
		// cursor boxes below; rowY+1 anchored them a descent
		// too low, leaving glyph tops poking out above.
		auto paintSelection = [&](float x0, float x1) {
			fillRect(dc, static_cast<int>(x0 * app.cellW),
				rowBottom - baseGap - app.fontHeight,
				static_cast<int>((x1 - x0) * app.cellW),
				app.fontHeight, kSel);
		};
		auto colorAt = [&](size_t i) -> int {
			return i < line.colors.size() ? line.colors[i] : -1;
		};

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
		// Gutter in Hex only: hiew32.exe Text view is gutterless
		// text starting at the left margin (verified live).
		if (mode == Mode::Hex) {
			drawText(dc, static_cast<int>(layout.offsetX * app.cellW),
				rowBottom - baseGap, offsetText, kMainFg);
		}

		if (mode == Mode::Disasm) {
			bool selected = app.editor.isSelected(
				static_cast<size_t>(line.offset));
			bool isCursor = static_cast<size_t>(line.offset) == cursor;
			float hexW = static_cast<float>(hexColCells);
			int bc = colorAt(0) >= 0 && !line.colors.empty()
				? line.colors[0] : -1;
			if (bc >= 0 && !isCursor) {
				fillRect(dc,
					static_cast<int>((layout.disasmX - 1) * app.cellW),
					rowBottom - baseGap - app.fontHeight,
					static_cast<int>((hexW + 31) * app.cellW),
					app.fontHeight, blockColorRef(bc));
			} else if (selected && !isCursor) {
				paintSelection(layout.disasmX - 1,
					layout.disasmX + hexW + 30);
			} else if (isCursor) {
				// Hiew Code cursor: tight box on the first
				// opcode byte only (like the Hex cursor).
				fillRect(dc,
					static_cast<int>(layout.disasmX * app.cellW - 1),
					rowBottom - baseGap - g_app.fontHeight +
						scaledPx(app, 1),
					static_cast<int>(app.cellW * 2 + 1),
					g_app.fontHeight, RGB(192, 192, 192));
			}
			std::string padded = line.opcodes;
			if (padded.size() < hexColCells)
				padded += std::string(hexColCells - padded.size(), ' ');
			drawText(dc, static_cast<int>(layout.disasmX * app.cellW),
				rowBottom - baseGap, padded, kOff);
			if (isCursor && line.opcodes.size() >= 2) {
				drawText(dc,
					static_cast<int>(layout.disasmX * app.cellW),
					rowBottom - baseGap,
					line.opcodes.substr(0, 2), RGB(0, 0, 168));
			}
			float mnemX = (layout.disasmX + hexW) * app.cellW;
			if (line.destKey) {
				char kbd[2] = { line.destKey, '\0' };
				drawText(dc, static_cast<int>(mnemX - app.cellW),
					rowBottom - baseGap, kbd, RGB(191, 191, 0));
			}
			float tx = mnemX;
			if (!line.mnemonic.empty()) {
				drawText(dc, static_cast<int>(tx), rowBottom - baseGap,
					line.mnemonic, kOff);
				tx += textWidth(dc, line.mnemonic);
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
				COLORREF col = kFg;
				if (seg.kind == 1)
					col = RGB(255, 0, 255);
				else if (seg.kind == 2)
					col = RGB(0, 255, 0);
				else if (seg.kind == 3)
					col = RGB(255, 255, 0);
				drawText(dc, static_cast<int>(tx), rowBottom - baseGap,
					seg.text, col);
				tx += textWidth(dc, seg.text);
			}
			if (line.branchKey == 'X') {
				// External branch target: Hiew shows " --X".
				drawText(dc, static_cast<int>(tx), rowBottom - baseGap,
					" --", kOff);
				tx += textWidth(dc, " --");
				drawText(dc, static_cast<int>(tx), rowBottom - baseGap,
					"X", RGB(191, 191, 0));
				tx += textWidth(dc, "X");
			} else if (line.branchKey) {
				drawText(dc, static_cast<int>(tx), rowBottom - baseGap,
					" --", kOff);
				tx += textWidth(dc, " --");
				std::string arrow = line.branchUp ? u8"\u2191" : u8"\u2193";
				drawText(dc, static_cast<int>(tx), rowBottom - baseGap,
					arrow, kOff);
				tx += textWidth(dc, arrow);
				char kbd[2] = { line.branchKey, '\0' };
				drawText(dc, static_cast<int>(tx), rowBottom - baseGap, kbd,
					RGB(191, 191, 0));
				tx += textWidth(dc, kbd);
			}
			if (!line.comment.empty()) {
				drawText(dc, static_cast<int>(tx), rowBottom - baseGap,
					" ;" + line.comment, kOff);
			}
			{
				COLORREF gc = isCursor ? RGB(255, 255, 255)
					: kMainFg;
				drawText(dc, static_cast<int>(layout.offsetX * app.cellW),
					rowBottom - baseGap, offsetText, gc);
			}
			continue;
		}

		if (mode == Mode::Text) {
			// Tab expansion (Hiew Tab=Auto: on for text files):
			// build the display string with tabs expanded to
			// 8-column stops and map byte index -> display
			// column for cursor/selection cells.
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
				int bc = colorAt(i);
				if (isCursor) {
					fillRect(dc,
						static_cast<int>(cellX * app.cellW - 1),
						rowBottom - baseGap - app.fontHeight +
							scaledPx(app, 1),
						static_cast<int>(app.cellW + 1),
						app.fontHeight, RGB(255, 255, 255));
				} else if (bc >= 0) {
					fillRect(dc,
						static_cast<int>(cellX * app.cellW - 1),
						rowBottom - baseGap - app.fontHeight,
						static_cast<int>(app.cellW + 1),
						app.fontHeight, blockColorRef(bc));
				} else if (app.editor.isSelected(offset)) {
					// Text selection: light-grey cells
					// (glyphs overdrawn dark below), like
					// Hiew's highlighted match in Text view.
					fillRect(dc,
						static_cast<int>(cellX * app.cellW - 1),
						rowBottom - baseGap - app.fontHeight,
						static_cast<int>(app.cellW + 1),
						app.fontHeight, RGB(192, 192, 192));
				}
			}
			drawText(dc, static_cast<int>(layout.textX * app.cellW),
				rowBottom - baseGap, rowText, kMainFg);
			// Selected glyphs overdrawn dark on grey.
			for (size_t i = 0; i < line.length; ++i) {
				size_t offset = static_cast<size_t>(line.offset) + i;
				if (offset != cursor &&
					app.editor.isSelected(offset)) {
					float cx = layout.textX +
						static_cast<float>(colOf[i]);
					drawText(dc,
						static_cast<int>(cx * app.cellW),
						rowBottom - baseGap,
						app.editor.xlatGlyph(
							app.editor.byteAt(offset)),
						RGB(0, 0, 168));
				}
			}
			// Cursor glyph overdrawn dark on its white box.
			if (cursor >= static_cast<size_t>(line.offset)
				&& cursor < static_cast<size_t>(line.offset)
					+ line.length) {
				size_t ci = cursor -
					static_cast<size_t>(line.offset);
				float cx = layout.textX +
					static_cast<float>(colOf[ci]);
				drawText(dc, static_cast<int>(cx * app.cellW),
					rowBottom - baseGap,
					app.editor.xlatGlyph(
						app.editor.byteAt(cursor)),
					RGB(0, 0, 168));
			}
			continue;
		}

		// Glyph color class per byte: 0 normal, 1 marked
		// (Hiew ColorMark fg), 2 cursor.
		auto glyphClass = [&](size_t idx) -> int {
			size_t off = static_cast<size_t>(line.offset) + idx;
			if (off == cursor)
				return 2;
			if (colorAt(idx) < 0 && app.editor.isSelected(off))
				return 1;
			return 0;
		};
		// Hex pane: backgrounds first (cursor box, block
		// colors, batched selection runs), then glyphs in
		// same-color runs: one TextOut per run instead of per
		// byte (~45 calls/row -> ~5). Group dashes between
		// runs are drawn separately in kMainFg, as before
		// (dashes inside a normal run are already kMainFg).
		{
			size_t i = 0;
			while (i < line.length) {
				size_t offset = static_cast<size_t>(line.offset) + i;
				float cellX = hexCellX(layout, static_cast<int>(i));
				if (offset == cursor) {
					// Hiew cursor: light-grey box tightly
					// wrapping the glyphs (font height,
					// baseline-aligned), dark byte.
					fillRect(dc,
						static_cast<int>(cellX * app.cellW - 1),
						rowBottom - baseGap - g_app.fontHeight +
							scaledPx(app, 1),
						static_cast<int>(app.cellW * 2 + 1),
						g_app.fontHeight, RGB(192, 192, 192));
					++i;
				} else if (colorAt(i) >= 0) {
					fillRect(dc,
						static_cast<int>(cellX * app.cellW - 1),
						rowBottom - baseGap - app.fontHeight,
						static_cast<int>(app.cellW * 3 - 1),
						app.fontHeight,
						blockColorRef(colorAt(i)));
					++i;
				} else if (app.editor.isSelected(offset)) {
					size_t j = i + 1;
					while (j < line.length) {
						size_t o2 =
							static_cast<size_t>(line.offset) + j;
						if (o2 == cursor || colorAt(j) >= 0 ||
							!app.editor.isSelected(o2))
							break;
						++j;
					}
					paintSelection(cellX,
						hexCellX(layout,
							static_cast<int>(j - 1)) + 3);
					i = j;
				} else {
					++i;
				}
			}
			i = 0;
			while (i < line.length) {
				int glyphCls = glyphClass(i);
				size_t j = i + 1;
				while (j < line.length && glyphClass(j) == glyphCls)
					++j;
				std::string run;
				for (size_t k = i; k < j; ++k) {
					if (k > i)
						run += (k % 4 == 0) ? '-' : ' ';
					uint8_t byte = app.editor.byteAt(
						static_cast<size_t>(line.offset) + k);
					run += hexDigitChar(byte >> 4);
					run += hexDigitChar(byte & 0xF);
				}
				drawText(dc,
					static_cast<int>(
						hexCellX(layout, static_cast<int>(i)) *
						app.cellW),
					rowBottom - baseGap, run,
					glyphCls == 2 ? RGB(0, 0, 168)
					: glyphCls == 1 ? kSelFg : kMainFg);
				if (j < line.length && (j % 4) == 0) {
					float dashX = (hexCellX(layout,
						static_cast<int>(j - 1)) + 2) * app.cellW;
					drawText(dc, static_cast<int>(dashX),
						rowBottom - baseGap, "-", kMainFg);
				}
				i = j;
			}
		}

		// ASCII pane: same batching as the hex pane above
		// (backgrounds first, glyphs in same-color runs).
		{
			size_t i = 0;
			while (i < line.length) {
				size_t offset = static_cast<size_t>(line.offset) + i;
				float cellX = layout.asciiX + static_cast<float>(i);
				if (offset == cursor) {
					fillRect(dc,
						static_cast<int>(cellX * app.cellW - 1),
						rowBottom - baseGap - g_app.fontHeight +
							scaledPx(app, 1),
						static_cast<int>(app.cellW + 1),
						g_app.fontHeight, RGB(192, 192, 192));
					++i;
				} else if (colorAt(i) >= 0) {
					fillRect(dc,
						static_cast<int>(cellX * app.cellW - 1),
						rowBottom - baseGap - app.fontHeight,
						static_cast<int>(app.cellW + 1),
						app.fontHeight,
						blockColorRef(colorAt(i)));
					++i;
				} else if (app.editor.isSelected(offset)) {
					size_t j = i + 1;
					while (j < line.length) {
						size_t o2 =
							static_cast<size_t>(line.offset) + j;
						if (o2 == cursor || colorAt(j) >= 0 ||
							!app.editor.isSelected(o2))
							break;
						++j;
					}
					paintSelection(cellX,
						layout.asciiX + static_cast<float>(j));
					i = j;
				} else {
					++i;
				}
			}
			i = 0;
			while (i < line.length) {
				int glyphCls = glyphClass(i);
				size_t j = i + 1;
				while (j < line.length && glyphClass(j) == glyphCls)
					++j;
				std::string run;
				for (size_t k = i; k < j; ++k)
					run += app.editor.cp437Glyph(
						app.editor.byteAt(
							static_cast<size_t>(
								line.offset) + k));
				drawText(dc,
					static_cast<int>(
						(layout.asciiX +
						static_cast<float>(i)) * app.cellW),
					rowBottom - baseGap, run,
					glyphCls == 2 ? RGB(0, 0, 168)
					: glyphCls == 1 ? kSelFg : kMainFg);
				i = j;
			}
		}
	}

	if (app.editor.size() == 0) {
		std::string message = app.initialPath.empty()
			? "[no file loaded - pass a path: xiew <file>]"
			: "[empty file]";
		drawText(dc, static_cast<int>(layout.offsetX * app.cellW),
			layout.firstRowY + rowH - baseGap, message, kFg);
	}

	{
		// PercentBar on the left (hiew8.ini Bar=Left; this is
		// the leftmost column in hiew32.exe's screen). The
		// layout reserves one cell for it (see computeLayout).
		int x0 = 0;
		int arrowR = scaledPx(app, 4);
		int yTop = layout.firstRowY + scaledPx(app, 2);
		int yBot = layout.firstRowY + layout.visibleRows * rowH -
			scaledPx(app, 10);
		if (yBot > yTop) {
			auto arrow = [&](int cx, int cy, bool up) {
				POINT pts[3] = {
					{ cx - arrowR, up ? cy + arrowR : cy - arrowR },
					{ cx + arrowR, up ? cy + arrowR : cy - arrowR },
					{ cx, up ? cy - arrowR : cy + arrowR },
				};
				HBRUSH brush = CreateSolidBrush(kOff);
				HRGN reg = CreatePolygonRgn(pts, 3, WINDING);
				FillRgn(dc, reg, brush);
				DeleteObject(reg);
				DeleteObject(brush);
			};
			arrow(x0 + arrowR + 1, yTop, true);
			arrow(x0 + arrowR + 1, yBot, false);
			// Track line down the middle of the bar column.
			fillRect(dc, x0 + arrowR, yTop + scaledPx(app, 11),
				scaledPx(app, 2),
				std::max(0, (yBot - scaledPx(app, 11)) -
					(yTop + scaledPx(app, 11))),
				kOff);
			// PercentBar position marker: white tick on the bar at
			// the cursor's fraction of the file (the same mapping
			// a PercentBar click uses), clamped between the arrows.
			if (app.editor.size() > 1) {
				double frac = static_cast<double>(
						app.editor.cursorOffset()) /
					static_cast<double>(app.editor.size() - 1);
				int trackTop = yTop + scaledPx(app, 11);
				int trackBot = yBot - scaledPx(app, 11);
				int cy = trackTop;
				if (trackBot > trackTop)
					cy = trackTop + static_cast<int>(frac *
						(trackBot - trackTop) + 0.5);
				int markerH = scaledPx(app, 4);
				fillRect(dc, x0 + 1,
					cy - markerH / 2, scaledPx(app, 10), markerH,
					kFg);
			}
		}
	}
}

void drawStatus(App& app, HDC dc) {
	int statusH = scaledPx(app, kStatusH);
	int y = app.height - statusH;
	// Center the font line box in the bar (see drawText).
	int barBaseline = centeredBaseline(app, y, statusH);
	// Hiew F-bar background is black; label cells are steel
	// blue (sampled from hiew32.exe: RGB(58,150,221)).
	fillRect(dc, 0, y, app.width, statusH, RGB(0, 0, 0));
	// Block indicator (Hiew): white box just above the bar at
	// the right edge showing "<end>/<length>" of the selection.
	if (app.editor.hasSelectionAnchor() &&
		app.editor.dialog() == Dialog::None) {
		auto [lo, hi] = app.editor.anchorRange();
		char buf[40];
		std::snprintf(buf, sizeof(buf), "%08zX/%zu", hi + 1,
			hi + 1 - lo);
		float tw = textWidth(dc, buf);
		int bw = static_cast<int>(tw) + scaledPx(app, 8);
		int bh = app.rowH;
		fillRect(dc, app.width - bw, y - bh, bw, bh,
			RGB(255, 255, 255));
		drawText(dc, app.width - bw + scaledPx(app, 4),
			centeredBaseline(app, y - bh, bh), buf, RGB(0, 0, 0));
	}
	// Dithered remainder of the bottom line (Hiew's
	// checkerboard segment fills whatever the F-key items
	// leave at the right; dark grey squares on black). One
	// pattern-brush fill instead of a fillRect (brush
	// create/delete) per square: at 200% DPI the remainder
	// is ~1500 squares, ~3ms of GDI calls per paint.
	auto checkerboard = [&](float fromX) {
		int x0 = std::max(0, static_cast<int>(fromX));
		if (x0 >= app.width)
			return;
		int sq = scaledPx(app, 2);
		// 2x2-sq tile, dark squares on the diagonal; brush
		// origin at (x0, y) keeps the old parity (the square
		// at (x0, y) is dark).
		HDC mem = CreateCompatibleDC(dc);
		HBITMAP tile = CreateCompatibleBitmap(dc, sq * 2, sq * 2);
		HGDIOBJ oldTile = SelectObject(mem, tile);
		fillRect(mem, 0, 0, sq, sq, RGB(0, 0, 0));
		fillRect(mem, sq, 0, sq, sq, RGB(58, 58, 58));
		fillRect(mem, 0, sq, sq, sq, RGB(58, 58, 58));
		fillRect(mem, sq, sq, sq, sq, RGB(0, 0, 0));
		SelectObject(mem, oldTile);
		HBRUSH pattern = CreatePatternBrush(tile);
		HGDIOBJ oldBrush = SelectObject(dc, pattern);
		POINT prevOrg{};
		SetBrushOrgEx(dc, x0, y, &prevOrg);
		RECT rc{ x0, y, app.width, y + statusH };
		FillRect(dc, &rc, pattern);
		SetBrushOrgEx(dc, prevOrg.x, prevOrg.y, nullptr);
		SelectObject(dc, oldBrush);
		DeleteObject(pattern);
		DeleteObject(tile);
		DeleteDC(mem);
	};
	auto bar = app.editor.dialogKeyBar();
	Editor::BarModifier shownMod = Editor::BarModifier::None;
	// In edit mode Hiew always shows the edit F-key bar (the
	// "EDITMODE" status message must not suppress it; verified
	// against hiew32.exe live). Read mode keeps the transient
	// message-over-bar behaviour.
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
		// Hiew exact style: black full-height number box (white
		// digit), steel-blue label segment tight against it.
		// Blank labels still draw their number box + empty
		// blue segment. Each drawn item is recorded in
		// statusHits for mouse clicks.
		// Hiew lays the bar out in uniform-width slots: every
		// F-key gets the same pitch (the widest item), so a
		// blank-label slot keeps a full slot instead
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
			fillRect(dc, static_cast<int>(x), y,
				static_cast<int>(nw), statusH, RGB(0, 0, 0));
			// Raised 1 logical px: digit ink tops (mostly
			// curved/pointed) render ~1px below the flat cap
			// tops of the adjacent label despite equal glyph
			// outline heights, which reads as misaligned.
			drawText(dc, static_cast<int>(x),
				barBaseline - scaledPx(app, 1), num, kFg);
			// Steel-blue label segment (Hiew) filling the
			// rest of this item's slot, black label text.
			fillRect(dc, static_cast<int>(x + nw), y,
				static_cast<int>(step - nw), statusH,
				RGB(58, 150, 221));
			drawText(dc, static_cast<int>(x + nw),
				barBaseline, label, RGB(0, 0, 0));
			app.statusHits.push_back({
				x, x + static_cast<float>(step),
				item.number,
				shownMod == Editor::BarModifier::Alt,
				shownMod == Editor::BarModifier::Ctrl,
				shownMod == Editor::BarModifier::Shift });
			x += static_cast<float>(step);
		}
		checkerboard(x);
		return;
	}
	std::string text = (app.editor.message().empty() ||
		app.messageExpired)
		? app.editor.statusLine()
		: app.editor.message();
	drawText(dc, scaledPx(app, 6), barBaseline, text,
		RGB(255, 255, 0));
	checkerboard(app.width - app.cellW * 3);
}

void drawDialog(App& app, HDC dc) {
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
	// F8 sub-pages (sections/imports/exports/dir/...) are nested
	// light-blue panels over the grey fields page (hiew32 style).
	bool isBluePanel = dialog == Dialog::Sections &&
		app.editor.headerPage() != 0 && app.editor.headerPage() != 10;
	bool isHelp = dialog == Dialog::Help;
	bool isMessage = dialog == Dialog::Message ||
		dialog == Dialog::SaveConfirm;
	bool isEntryEdit = dialog == Dialog::HeaderEntryEdit;
	bool isSearch = dialog == Dialog::Search;
	// Macro manager shares the Strings light-blue panel.
	bool isStrings = dialog == Dialog::Strings ||
		dialog == Dialog::MacroManager;
	// Prompt dialogs drawn as grey panels (hiew32 style), except
	// Goto which is a bare top-line prompt (handled below).
	bool isGrey = !isTextDialog && dialog != Dialog::Quit &&
		dialog != Dialog::Goto;
	int rowH = app.rowH;
	auto spx = [&](int logicalPx) { return scaledPx(app, logicalPx); };
	if (dialog == Dialog::Goto) {
		// Hiew goto prompt: bare input at the top-left of the
		// first data row, no box (verified live in hiew32.exe).
		Layout layout = computeLayout(app);
		app.dialogHit = DialogHitInfo();
		app.dialogHit.active = true;
		app.dialogHit.boxX = 0;
		app.dialogHit.boxY = layout.firstRowY;
		app.dialogHit.boxW = app.width;
		app.dialogHit.boxH = rowH;
		std::string input = app.editor.dialogInput();
		int y = layout.firstRowY + rowH - spx(5);
		// Console-style prompt: input starts at the gutter
		// column and the field is erased up to the 5th hex
		// byte's column (hiew32 Goto prompt), so row glyphs
		// underneath don't show through after the cursor and
		// the erase never cuts a byte in half. Longer inputs
		// extend the field; the block sits at the prompt
		// cursor.
		size_t pc = std::min(app.editor.promptCursor(), input.size());
		float promptX = layout.offsetX * app.cellW;
		float cursorX = promptX +
			textWidth(dc, input.substr(0, pc));
		float inputW = textWidth(dc, input);
		float endX = std::min(static_cast<float>(app.width),
			std::max((layout.hexX + 12) * app.cellW,
				std::max(promptX + inputW, cursorX + app.cellW)));
		fillRect(dc, static_cast<int>(promptX), layout.firstRowY,
			static_cast<int>(endX - promptX), rowH, kBlue);
		drawText(dc, static_cast<int>(promptX), y, input, kMainFg);
		fillRect(dc, static_cast<int>(cursorX), y - spx(2),
			static_cast<int>(app.cellW), spx(3), RGB(255, 255, 0));
		return;
	}
	if (isSearch)
		isTextDialog = true;
	int boxW, boxH;
	if (isImport || isFiles ||
		(isStrings && dialog != Dialog::MacroManager)) {
		boxW = std::min(app.width - spx(40), spx(980));
		boxH = std::min(app.height - spx(90), spx(620));
	} else if (dialog == Dialog::MacroManager) {
		boxW = std::min(app.width - spx(40), spx(760));
		boxH = std::min(app.height - spx(80),
			spx(36) + 12 * rowH);
	} else if (isHeader || isHelp || dialog == Dialog::Crypt) {
		boxW = std::min(app.width - spx(40), spx(1080));
		boxH = std::min(app.height - spx(110), spx(520));
	} else if (isMessage) {
		float tw = 0;
		{
			size_t start = 0;
			while (start <= body.size()) {
				size_t nl = body.find('\n', start);
				std::string one = body.substr(start,
					nl == std::string::npos
						? std::string::npos : nl - start);
				tw = std::max(tw, textWidth(dc, one));
				if (nl == std::string::npos)
					break;
				start = nl + 1;
			}
		}
		boxW = std::min(app.width - spx(40),
			std::max(spx(320), static_cast<int>(tw) + spx(60)));
		{
			int lines = 1;
			for (char c : body)
				if (c == '\n')
					++lines;
			boxH = std::min(app.height - spx(80),
				spx(36) + lines * rowH);
		}
	} else if (isSearch || dialog == Dialog::Replace) {
		boxW = std::min(app.width - spx(40), spx(760));
		boxH = dialog == Dialog::Replace
			? std::min(app.height - spx(80), spx(52) + 6 * rowH)
			: spx(210);
	} else if (isGrey) {
		boxW = std::min(app.width - spx(40), spx(700));
		boxH = spx(150);
	} else if (isTextDialog) {
		boxW = std::min(app.width - spx(40), spx(640));
		boxH = std::min(app.height - spx(80), spx(420));
	} else {
		boxW = std::min(app.width - spx(40), spx(520));
		boxH = dialog == Dialog::Quit ? spx(110) : spx(120);
	}
	int boxX = std::max(0, (app.width - boxW) / 2);
	int boxY = std::max(0, (app.height - boxH) / 2);
	// Title-on-border strips are spx(20) tall at boxY-spx(3)
	// (Files path, Help/grey titles): center the line box in
	// the strip instead of anchoring to its nominal baseline.
	int stripBaseline = centeredBaseline(app, boxY - spx(3), spx(20));

	app.dialogHit = DialogHitInfo();
	app.dialogHit.active = true;
	app.dialogHit.boxX = boxX;
	app.dialogHit.boxY = boxY;
	app.dialogHit.boxW = boxW;
	app.dialogHit.boxH = boxH;

	bool isPanel = isHeader || isImport || isFiles || isStrings ||
		isHelp || isMessage || isSearch || isGrey ||
		dialog == Dialog::Flags || isEntryEdit ||
		dialog == Dialog::Replace || dialog == Dialog::Crypt;
	if (!isPanel)
		fillRect(dc, 0, 0, app.width, app.height, RGB(0, 0, 0));
	if (isPanel) {
		// Hiew panels cast a black drop shadow down-right.
		fillRect(dc, boxX + spx(10), boxY + spx(10), boxW, boxH,
			RGB(0, 0, 0));
	}

	auto frameRect = [&](int x, int y, int w, int h, COLORREF color) {
		HPEN pen = CreatePen(PS_SOLID, 1, color);
		HGDIOBJ oldPen = SelectObject(dc, pen);
		HGDIOBJ oldBrush = SelectObject(dc, GetStockObject(NULL_BRUSH));
		Rectangle(dc, x, y, x + w, y + h);
		SelectObject(dc, oldBrush);
		SelectObject(dc, oldPen);
		DeleteObject(pen);
	};
	if (isImport || isFiles || isStrings || isBluePanel) {
		const COLORREF kPanelBlue = RGB(91, 140, 192);
		fillRect(dc, boxX, boxY, boxW, boxH, kPanelBlue);
		frameRect(boxX, boxY + spx(3), boxW - 1, boxH - spx(6),
			RGB(0, 0, 0));
		frameRect(boxX + spx(6), boxY + spx(9), boxW - spx(13),
			boxH - spx(18), RGB(0, 0, 0));
		if (isFiles) {
			std::string shown = title;
			while (shown.size() > 4 &&
				textWidth(dc, shown) > boxW - spx(48))
				shown = shown.substr(1);
			float tw = textWidth(dc, shown);
			fillRect(dc, boxX + spx(12), boxY - spx(3),
				static_cast<int>(tw + spx(8)), spx(20),
				kPanelBlue);
			drawText(dc, boxX + spx(16), stripBaseline, shown,
				RGB(0, 0, 89));
		}
	} else if (isHelp) {
		const COLORREF kHelpGreen = RGB(0, 128, 0);
		fillRect(dc, boxX, boxY, boxW, boxH, kHelpGreen);
		frameRect(boxX, boxY + spx(3), boxW - 1, boxH - spx(6),
			RGB(0, 0, 0));
		float tw = textWidth(dc, title);
		int tx = boxX + (boxW - static_cast<int>(tw)) / 2;
		fillRect(dc, tx - spx(4), boxY - spx(3),
			static_cast<int>(tw + spx(8)), spx(20), kHelpGreen);
		drawText(dc, tx, stripBaseline, title, RGB(192, 255, 192));
	} else if (isMessage) {
		fillRect(dc, boxX, boxY, boxW, boxH, RGB(168, 0, 0));
		frameRect(boxX, boxY + spx(3), boxW - 1, boxH - spx(6),
			RGB(0, 0, 0));
	} else if (isEntryEdit) {
		// Hiew header-entry editor: magenta panel.
		fillRect(dc, boxX, boxY, boxW, boxH, RGB(160, 32, 144));
		frameRect(boxX, boxY + spx(3), boxW - 1, boxH - spx(6),
			RGB(0, 0, 0));
	} else if (isSearch || isGrey || dialog == Dialog::Flags ||
			dialog == Dialog::Replace || dialog == Dialog::Crypt) {
		const COLORREF kGrey = RGB(191, 191, 191);
		fillRect(dc, boxX, boxY, boxW, boxH, kGrey);
		frameRect(boxX, boxY + spx(3), boxW - 1, boxH - spx(6),
			RGB(0, 0, 0));
		frameRect(boxX + spx(6), boxY + spx(9), boxW - spx(13),
			boxH - spx(18), RGB(0, 0, 0));
		if (isGrey && !isSearch) {
			float tw = textWidth(dc, title);
			int tx = boxX + (boxW - static_cast<int>(tw)) / 2;
			fillRect(dc, tx - spx(4), boxY - spx(3),
				static_cast<int>(tw + spx(8)), spx(20), kGrey);
			drawText(dc, tx, stripBaseline, title, RGB(0, 0, 0));
		}
	} else if (isHeader) {
		fillRect(dc, boxX, boxY, boxW, boxH, RGB(191, 191, 191));
		frameRect(boxX, boxY, boxW - 1, boxH - 1, RGB(0, 0, 0));
		frameRect(boxX + spx(6), boxY + spx(6), boxW - spx(13),
			boxH - spx(13), RGB(0, 0, 0));
	} else {
		fillRect(dc, boxX, boxY, boxW, boxH, RGB(0, 0, 184));
		frameRect(boxX, boxY, boxW - 1, boxH - 1, kFg);
		fillRect(dc, boxX + 1, boxY + 1, boxW - 2, spx(24), kBar);
		drawText(dc, boxX + spx(8),
			centeredBaseline(app, boxY + 1, spx(24)), title, kFg);
	}

	// "[x]" close hint at the top-right inside panel dialogs
	// (hiew32 style).
	if (isPanel) {
		COLORREF xc = isMessage ? RGB(255, 255, 200)
			: isHelp ? RGB(192, 255, 192) : RGB(110, 110, 110);
		drawText(dc, boxX + boxW - spx(36), stripBaseline + spx(8),
			"[x]", xc);
	}
	int textY = (isHeader || isImport || isFiles || isStrings ||
			isHelp || isMessage || isSearch || isGrey ||
			dialog == Dialog::Replace)
		? boxY + spx(34) : boxY + spx(48);
	if (isMessage)
		// Center the (first) line box on the panel center:
		// the parameter is the line-box bottom.
		textY = boxY + boxH / 2 + app.fontHeight / 2;
	if (dialog == Dialog::Quit) {
		drawText(dc, boxX + spx(10), textY,
			"Save changes before quitting? (Y/N)", kFg);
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
		int maxRows = std::max(1,
			(boxY + boxH -
				(isHeader || isImport || isFiles ? spx(16) : spx(24))
				- textY) / rowH);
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
			std::string shown = selected ? lineText.substr(1) : lineText;
			// Highlight boxes below anchor to the glyph line
			// box (top = baseline parameter - fontHeight), not
			// a fixed offset above the nominal baseline.
			if (selected && dialog == Dialog::Crypt) {
				// Crypt program selection: steel-blue bar.
				fillRect(dc, boxX + spx(8), lineY - app.fontHeight,
					boxW - spx(16), rowH - spx(2), RGB(58, 123, 213));
			} else if (selected && (isImport || isHeader)) {
				// Hiew header/import tables: selected row
				// is black with white text.
				fillRect(dc, boxX + spx(8), lineY - app.fontHeight,
					boxW - spx(16), rowH - spx(2), RGB(0, 0, 0));
			} else if (selected && (isFiles || isStrings || isHelp ||
					isEntryEdit)) {
				fillRect(dc, boxX + spx(8), lineY - app.fontHeight,
					boxW - spx(16), rowH - spx(2), RGB(0, 0, 0));
			}
			COLORREF col = (isHeader || isImport || isFiles ||
					isStrings || isSearch ||
					dialog == Dialog::Flags ||
					dialog == Dialog::Crypt)
				? RGB(0, 0, 0) : kFg;
			if (isHelp)
				col = RGB(192, 255, 192);
			if (isMessage)
				col = RGB(255, 255, 200);
			if (selected && (isHelp || isImport || isHeader ||
					isEntryEdit || dialog == Dialog::Crypt))
				col = RGB(255, 255, 255);
			else if (selected && (isFiles || isStrings))
				col = kFg;
			else if (selected && !isImport)
				col = RGB(255, 255, 0);
			int drawX = boxX + spx(14);
			if (isMessage) {
				float tw2 = textWidth(dc, shown);
				drawX = boxX + (boxW - static_cast<int>(tw2)) / 2;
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
				// Dual-field panel: highlight the focused
				// field (blue) and its input cursor.
				bool focused = true;
				int fieldX = drawX + static_cast<int>(7 * app.cellW);
				if (focused) {
					fillRect(dc, fieldX, lineY - app.fontHeight,
						boxX + boxW - spx(14) - fieldX,
						rowH - spx(2), RGB(58, 123, 213));
					col = RGB(255, 255, 255);
				}
				drawText(dc, drawX, lineY, shown, col);
				if (focused) {
					std::string fieldText =
						shown.size() > 7 ? shown.substr(7)
						: std::string();
					float curX = fieldX +
						textWidth(dc, fieldText);
					fillRect(dc, static_cast<int>(curX),
						lineY - app.fontHeight + spx(2),
						static_cast<int>(app.cellW),
						rowH - spx(6), RGB(255, 255, 0));
				}
				lineY += rowH;
				continue;
			}
			drawText(dc, drawX, lineY, shown, col);
			lineY += rowH;
		}
		if (!isPanel) {
			drawText(dc, boxX + spx(10), boxY + boxH - spx(10),
				"Press any key to close", kOff);
		}
		return;
	}

	std::string prompt = app.editor.dialogPrompt();
	drawText(dc, boxX + spx(10), textY, prompt,
		isGrey ? RGB(0, 0, 0) : kFg);
	std::string input = app.editor.dialogInput();
	int inputY = textY + rowH + spx(4);
	if (isGrey) {
		// Grey panels: full-width blue input field (hiew32
		// Name-edit style), white text, yellow cursor block.
		fillRect(dc, boxX + spx(12), inputY - app.fontHeight,
			boxW - spx(24), rowH - spx(2), RGB(58, 123, 213));
		drawText(dc, boxX + spx(14), inputY, input,
			RGB(255, 255, 255));
	} else {
		drawText(dc, boxX + spx(10), inputY, input, RGB(255, 255, 0));
	}
	float cursorX = boxX + spx(isGrey ? 14 : 10) +
		textWidth(dc, input.substr(0,
			std::min(app.editor.promptCursor(), input.size())));
	fillRect(dc, static_cast<int>(cursorX),
		inputY - g_app.fontHeight + spx(2),
		static_cast<int>(app.cellW), rowH - spx(6), RGB(255, 255, 0));
}

void onPaint(App& app, HDC dc) {
	RECT client{};
	GetClientRect(app.hwnd, &client);
	app.width = client.right;
	app.height = client.bottom;
	// Re-sync the backend viewport on every paint (as the Wayland
	// frontend does): bytes-per-row depends on the current mode
	// (Text fills the width, Hex/Code use the hex column widths),
	// so a mode switch must re-derive it or Text stays stuck at
	// the Hex view's narrow byte count.
	syncViewport(app);
	Layout layout = computeLayout(app);
	fillRect(dc, 0, 0, app.width, app.height, kBlue);
	HGDIOBJ oldFont = SelectObject(dc, app.font);
	drawTopBar(app, dc, layout);
	drawRuler(app, dc, layout);
	drawRows(app, dc, layout);
	drawStatus(app, dc);
	drawDialog(app, dc);
	SelectObject(dc, oldFont);
}

// --- input translation ---------------------------------------------------

bool keyDown(int vk) {
	return (GetKeyState(vk) & 0x8000) != 0;
}

std::optional<KeyEvent> translateKeyDown(WPARAM vkRaw, LPARAM lp,
	bool sysKey) {
	int vk = static_cast<int>(vkRaw);
	KeyEvent ev;
	ev.pressed = true;
	ev.ctrl = keyDown(VK_CONTROL);
	ev.shift = keyDown(VK_SHIFT);
	ev.alt = sysKey || keyDown(VK_MENU);
	ev.repeat = (lp & (1 << 30)) != 0;
	switch (vk) {
	case VK_BACK: ev.key = Key::Backspace; return ev;
	case VK_DELETE: ev.key = Key::Delete; return ev;
	case VK_LEFT: ev.key = Key::Left; return ev;
	case VK_RIGHT: ev.key = Key::Right; return ev;
	case VK_UP: ev.key = Key::Up; return ev;
	case VK_DOWN: ev.key = Key::Down; return ev;
	case VK_HOME: ev.key = Key::Home; return ev;
	case VK_END: ev.key = Key::End; return ev;
	case VK_PRIOR: ev.key = Key::PageUp; return ev;
	case VK_NEXT: ev.key = Key::PageDown; return ev;
	case VK_INSERT: ev.key = Key::Insert; return ev;
	case VK_ESCAPE: ev.key = Key::Escape; return ev;
	case VK_RETURN: ev.key = Key::Enter; return ev;
	case VK_TAB: ev.key = Key::Tab; return ev;
	default: break;
	}
	if (vk >= VK_F1 && vk <= VK_F12) {
		ev.key = static_cast<Key>(static_cast<int>(Key::F1) + (vk - VK_F1));
		return ev;
	}
	// Character keys with Ctrl held do not produce a usable WM_CHAR
	// (it carries a control code, filtered in WM_CHAR below); the
	// backend expects Char events for them (Ctrl+C, Ctrl+digits,
	// Ctrl+-, ...), so synthesize them here. Alt characters DO
	// arrive via WM_SYSCHAR with the right character and shift
	// state, so they must not be synthesized here as well (that
	// would deliver every Alt+char twice: Alt+N would jump two
	// blocks, Alt+- would delete two bookmarks, ...).
	if (ev.ctrl && !ev.alt) {
		char32_t cp = 0;
		if (vk >= '0' && vk <= '9')
			cp = static_cast<char32_t>(vk);
		else if (vk >= 'A' && vk <= 'Z')
			cp = static_cast<char32_t>(vk - 'A' + 'a');
		else if (vk == VK_OEM_MINUS) cp = U'-';
		else if (vk == VK_OEM_PLUS) cp = U'=';
		else if (vk == VK_OEM_4) cp = U'[';
		else if (vk == VK_OEM_6) cp = U']';
		else if (vk == VK_OEM_1) cp = U';';
		else if (vk == VK_OEM_2) cp = U'/';
		else if (vk == VK_OEM_3) cp = U'`';
		else if (vk == VK_SPACE) cp = U' ';
		else if (vk == VK_OEM_COMMA) cp = U',';
		else if (vk == VK_OEM_PERIOD) cp = U'.';
		if (cp) {
			ev.key = Key::Char;
			ev.ch = cp;
			return ev;
		}
	}
	return std::nullopt;
}

void finishEvent(App& app) {
	if (app.editor.takeBeepRequest())
		MessageBeep(MB_ICONHAND);
	if (auto text = app.editor.takeClipboardRequest()) {
		std::wstring wide = utf8ToWide(*text);
		if (OpenClipboard(app.hwnd)) {
			EmptyClipboard();
			HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE,
				(wide.size() + 1) * sizeof(wchar_t));
			if (mem) {
				void* p = GlobalLock(mem);
				if (p) {
					std::memcpy(p, wide.c_str(),
						(wide.size() + 1) * sizeof(wchar_t));
					GlobalUnlock(mem);
					SetClipboardData(CF_UNICODETEXT, mem);
				} else {
					GlobalFree(mem);
				}
			}
			CloseClipboard();
		}
	}
	std::string title = app.editor.titleText();
	if (title != app.lastTitle) {
		app.lastTitle = title;
		SetWindowTextW(app.hwnd, utf8ToWide(title).c_str());
	}
	if (app.editor.quitRequested()) {
		DestroyWindow(app.hwnd);
	} else {
		InvalidateRect(app.hwnd, nullptr, FALSE);
	}
}

void handleKeyEvent(App& app, const KeyEvent& ev) {
	noteActivity(app);
	app.editor.handleKey(ev);
	finishEvent(app);
}

bool pointerToOffset(App& app, int x, int y, size_t* offset, bool* ascii,
	int* row) {
	Layout layout = computeLayout(app);
	if (y < layout.firstRowY)
		return false;
	int rowIndex = (y - layout.firstRowY) / app.rowH;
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
	int column;
	if (cellX >= layout.asciiX) {
		column = static_cast<int>(cellX - layout.asciiX);
	} else {
		column = 0;
		if (cellX >= layout.hexX) {
			float rel = cellX - layout.hexX;
			int bytes = static_cast<int>(rel / 3.0f);
			while (bytes > 0 && hexCellX(layout, bytes) > cellX)
				--bytes;
			while (hexCellX(layout, bytes + 1) <= cellX)
				++bytes;
			column = bytes;
		} else {
			return true;
		}
	}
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

std::string wideToUtf8(const wchar_t* s); // defined below wndProc

LRESULT CALLBACK wndProc(HWND hwnd, UINT msg, WPARAM wParam,
	LPARAM lParam) {
	App& app = g_app;
	// Track held modifiers so drawStatus can swap in the Alt/Ctrl/
	// Shift F-key bar while the modifier is down (Hiew behaviour).
	if (msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN ||
		msg == WM_KEYUP || msg == WM_SYSKEYUP) {
		bool down = msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN;
		int vk = static_cast<int>(wParam);
		bool changed = false;
		auto setMod = [&](bool& flag) {
			if (flag != down) {
				flag = down;
				changed = true;
			}
		};
		if (vk == VK_MENU || vk == VK_LMENU || vk == VK_RMENU)
			setMod(app.altHeld);
		else if (vk == VK_CONTROL || vk == VK_LCONTROL ||
			vk == VK_RCONTROL)
			setMod(app.ctrlHeld);
		else if (vk == VK_SHIFT || vk == VK_LSHIFT || vk == VK_RSHIFT)
			setMod(app.shiftHeld);
		if (changed)
			InvalidateRect(hwnd, nullptr, FALSE);
	}
	switch (msg) {
	case WM_CREATE: {
		app.hwnd = hwnd;
		app.dpi = getWindowDpi(hwnd);
		HDC dc = GetDC(hwnd);
		createFontForDpi(app, dc);
		ReleaseDC(hwnd, dc);
		RECT client{};
		GetClientRect(hwnd, &client);
		app.width = client.right;
		app.height = client.bottom;
		syncViewport(app);
		// No repeat timer here: Windows generates repeated
		// WM_KEYDOWNs at the user's OS-configured repeat delay and
		// rate (Settings > Accessibility > Keyboard / Control
		// Panel), flagged via lParam bit 30 and passed through as
		// KeyEvent.repeat. Synthesizing repeats in tickRepeat()
		// would override that OS setting with our hardcoded
		// 400 ms/55 ms, so this frontend never calls it.
		return 0;
	}
	case WM_DPICHANGED: {
		// Moved to a monitor with a different scaling (or the
		// scaling changed): recreate the font at the new DPI and
		// accept the suggested rect (triggers WM_SIZE, which
		// re-syncs the editor viewport with the new cell size).
		app.dpi = HIWORD(wParam);
		if (app.dpi <= 0)
			app.dpi = getWindowDpi(hwnd);
		HDC dc = GetDC(hwnd);
		createFontForDpi(app, dc);
		ReleaseDC(hwnd, dc);
		RECT* suggested = reinterpret_cast<RECT*>(lParam);
		if (suggested) {
			SetWindowPos(hwnd, nullptr, suggested->left,
				suggested->top,
				suggested->right - suggested->left,
				suggested->bottom - suggested->top,
				SWP_NOZORDER | SWP_NOACTIVATE);
		} else {
			syncViewport(app);
			InvalidateRect(hwnd, nullptr, FALSE);
		}
		return 0;
	}
	case WM_SIZE:
		app.width = LOWORD(lParam);
		app.height = HIWORD(lParam);
		syncViewport(app);
		InvalidateRect(hwnd, nullptr, FALSE);
		return 0;
	case WM_KEYDOWN:
	case WM_SYSKEYDOWN: {
		if (wParam == VK_INSERT &&
			(GetKeyState(VK_SHIFT) & 0x8000)) {
			// Shift+Ins: paste clipboard text into the
			// prompt at its cursor (StringEdit).
			noteActivity(app);
			if (OpenClipboard(hwnd)) {
				HGLOBAL mem = GetClipboardData(
					CF_UNICODETEXT);
				if (mem) {
					const wchar_t* wide =
						static_cast<const wchar_t*>(
							GlobalLock(mem));
					if (wide) {
						app.editor.pasteIntoPrompt(
							wideToUtf8(wide));
						GlobalUnlock(mem);
					}
				}
				CloseClipboard();
			}
			finishEvent(app);
			return 0;
		}
		auto ev = translateKeyDown(wParam, lParam, msg == WM_SYSKEYDOWN);
		if (ev)
			handleKeyEvent(app, *ev);
		return 0;
	}
	case WM_KEYUP:
	case WM_SYSKEYUP: {
		auto ev = translateKeyDown(wParam, lParam, msg == WM_SYSKEYUP);
		if (ev) {
			ev->pressed = false;
			app.editor.keyReleased(*ev);
		}
		return 0;
	}
	case WM_CHAR:
	case WM_SYSCHAR: {
		// WM_CHAR delivers UTF-16 code units: combine
		// surrogate pairs into one code point instead of
		// emitting CESU-8 halves downstream.
		uint32_t unit = static_cast<uint32_t>(wParam);
		char32_t cp;
		if (unit >= 0xD800 && unit <= 0xDBFF) {
			app.pendingHighSurrogate = unit;
			return 0;
		}
		if (unit >= 0xDC00 && unit <= 0xDFFF) {
			if (!app.pendingHighSurrogate)
				return 0; // lone low surrogate: drop
			cp = static_cast<char32_t>(0x10000 +
				((app.pendingHighSurrogate - 0xD800) << 10) +
				(unit - 0xDC00));
			app.pendingHighSurrogate = 0;
		} else {
			app.pendingHighSurrogate = 0;
			cp = static_cast<char32_t>(unit);
		}
		if (cp >= 0x20 && cp != 0x7f) {
			KeyEvent ev;
			ev.key = Key::Char;
			ev.ch = cp;
			ev.ctrl = keyDown(VK_CONTROL);
			ev.shift = keyDown(VK_SHIFT);
			ev.alt = msg == WM_SYSCHAR || keyDown(VK_MENU);
			ev.repeat = (lParam & (1 << 30)) != 0;
			handleKeyEvent(app, ev);
		}
		return 0;
	}
	case WM_MOUSEWHEEL: {
		noteActivity(app);
		int delta = GET_WHEEL_DELTA_WPARAM(wParam);
		POINT pt{ static_cast<short>(LOWORD(lParam)),
			static_cast<short>(HIWORD(lParam)) };
		ScreenToClient(hwnd, &pt);
		// Wheel over a list dialog moves its selection (Up/Down),
		// like the arrow keys. Windows wheel convention: delta>0
		// is wheel-away (up), so Up; delta<0 is Down.
		if (app.editor.dialog() != Dialog::None &&
			app.dialogHit.isList) {
			int notches = std::abs(delta) / WHEEL_DELTA;
			if (notches == 0)
				notches = 1;
			KeyEvent arrow;
			arrow.key = delta > 0 ? Key::Up : Key::Down;
			arrow.pressed = true;
			for (int i = 0; i < notches; ++i)
				handleKeyEvent(app, arrow);
			return 0;
		}
		Layout layout = computeLayout(app);
		bool onPercentBar = pt.x < scaledPx(app, 18)
			&& pt.y >= layout.firstRowY
			&& pt.y < layout.firstRowY + layout.visibleRows * app.rowH;
		if (onPercentBar) {
			KeyEvent page;
			// delta>0 is wheel-away (up): page up, as in
			// the dialog-list branch above.
			page.key = delta > 0 ? Key::PageUp : Key::PageDown;
			handleKeyEvent(app, page);
			return 0;
		}
		int notches = std::abs(delta) / WHEEL_DELTA;
		if (notches == 0)
			notches = 1;
		// scrollLines(+): view toward EOF (down). Windows
		// delta>0 is wheel-away (up), so negate (unlike the
		// Wayland/terminal frontends, whose wheel+ is down).
		app.editor.scrollLines((delta > 0 ? -1 : 1) * notches * 3);
		InvalidateRect(hwnd, nullptr, FALSE);
		return 0;
	}
	case WM_MBUTTONDOWN: {
		noteActivity(app);
		KeyEvent bk;
		bk.key = Key::Backspace;
		handleKeyEvent(app, bk);
		return 0;
	}
	case WM_RBUTTONDOWN:
		noteActivity(app);
		// Right-click exits the current dialog/secondary view
		// (Escape there); in the main view it does nothing, so it
		// can never quit the app or discard an edit session.
		if (app.editor.dialog() != Dialog::None) {
			KeyEvent esc;
			esc.key = Key::Escape;
			esc.pressed = true;
			handleKeyEvent(app, esc);
		}
		return 0;
	case WM_LBUTTONDOWN: {
		noteActivity(app);
		int x = static_cast<short>(LOWORD(lParam));
		int y = static_cast<short>(HIWORD(lParam));
		Layout layout = computeLayout(app);
		if (x < scaledPx(app, 18) && y >= layout.firstRowY
			&& y < layout.firstRowY + layout.visibleRows * app.rowH) {
			double frac = static_cast<double>(y - layout.firstRowY)
				/ std::max(1, layout.visibleRows * app.rowH);
			app.editor.gotoPercent(frac);
			InvalidateRect(hwnd, nullptr, FALSE);
			return 0;
		}
		// Bottom F-key bar click: synthesize the corresponding
		// F-key press (with the displayed modifier variant, if any).
		if (y >= app.height - scaledPx(app, kStatusH)) {
			for (const auto& hit : app.statusHits) {
				if (x >= hit.x0 && x < hit.x1) {
					KeyEvent ev;
					ev.key = static_cast<Key>(
						static_cast<int>(Key::F1) +
						(hit.number - 1));
					ev.pressed = true;
					ev.alt = hit.alt;
					ev.ctrl = hit.ctrl;
					ev.shift = hit.shift;
					handleKeyEvent(app, ev);
					return 0;
				}
			}
			return 0; // bar area outside any item: consume click
		}
		// Dialog clicks: list dialogs are clickable — click a row
		// to select it (arrow keys), click the selected row again
		// (or any row in the mode menu) to activate it (Enter).
		// Clicks anywhere else are consumed: dialogs are modal.
		if (app.editor.dialog() != Dialog::None) {
			const DialogHitInfo& hit = app.dialogHit;
			auto pressKey = [&](Key k) {
				KeyEvent ev;
				ev.key = k;
				ev.pressed = true;
				handleKeyEvent(app, ev);
			};
			if (hit.active && hit.isList && hit.selectedLine >= 0 &&
				x >= hit.boxX && x < hit.boxX + hit.boxW &&
				y >= hit.boxY && y < hit.boxY + hit.boxH) {
				int rel = y - hit.firstBaselineY + app.rowH / 2;
				if (rel >= 0) {
					int target = hit.firstLine + rel / app.rowH;
					if (target >= hit.firstLine &&
						target < hit.lineCount) {
						if (target == hit.selectedLine) {
							pressKey(Key::Enter);
						} else {
							int diff = target -
								hit.selectedLine;
							Key arrow = diff > 0
								? Key::Down : Key::Up;
							for (int i = 0;
								i < std::abs(diff); ++i)
								pressKey(arrow);
							if (app.editor.dialog() ==
								Dialog::ModeMenu)
								pressKey(Key::Enter);
						}
					}
				}
			}
			return 0;
		}
		if (wParam & MK_CONTROL) {
			// Ctrl+LButton+Move: screen-shift drag.
			app.screenShiftDrag = true;
			app.screenShiftLastX = x;
			app.dragPending = app.dragging = false;
			SetCapture(hwnd);
			return 0;
		}
		uint64_t now = tickCountMs64();
		bool isDouble = app.lastClickMs != 0
			&& now - app.lastClickMs < 500
			&& std::abs(x - app.lastClickX) < static_cast<int>(app.cellW)
			&& std::abs(y - app.lastClickY) < app.rowH;
		app.lastClickMs = now;
		app.lastClickX = x;
		app.lastClickY = y;
		size_t offset = app.editor.cursorOffset();
		bool ascii = app.editor.asciiFocus();
		int row = -1;
		if (!pointerToOffset(app, x, y, &offset, &ascii, &row))
			return 0;
		if (app.editor.mode() == Mode::Disasm) {
			app.editor.setCursorRow(row);
		} else {
			app.editor.setCursorOffset(offset);
			app.editor.setAsciiFocus(ascii);
		}
		if (isDouble) {
			app.lastClickMs = 0;
			KeyEvent star;
			star.key = Key::Char;
			star.ch = U'*';
			handleKeyEvent(app, star);
			return 0;
		}
		// Arm a potential drag (only becomes a selection once the
		// pointer moves off the press byte; see WM_MOUSEMOVE).
		app.dragPending = true;
		app.dragging = false;
		app.dragStart = offset;
		SetCapture(hwnd);
		InvalidateRect(hwnd, nullptr, FALSE);
		return 0;
	}
	case WM_MOUSEMOVE: {
		if (app.screenShiftDrag) {
			noteActivity(app);
			if ((wParam & MK_LBUTTON) == 0) {
				app.screenShiftDrag = false;
				return 0;
			}
			int x = static_cast<short>(LOWORD(lParam));
			int dxCells = static_cast<int>(
				(x - app.screenShiftLastX) /
				std::max(1.0f, app.cellW));
			if (dxCells != 0) {
				app.editor.shiftScreen(dxCells);
				app.screenShiftLastX +=
					static_cast<int>(dxCells * app.cellW);
				InvalidateRect(hwnd, nullptr, FALSE);
			}
			return 0;
		}
		if (!app.dragPending && !app.dragging)
			return 0;
		noteActivity(app);
		if ((wParam & MK_LBUTTON) == 0) {
			app.dragPending = app.dragging = false;
			return 0;
		}
		int x = static_cast<short>(LOWORD(lParam));
		int y = static_cast<short>(HIWORD(lParam));
		size_t offset = app.editor.cursorOffset();
		bool ascii = app.editor.asciiFocus();
		int row = -1;
		if (!pointerToOffset(app, x, y, &offset, &ascii, &row))
			return 0;
		if (!app.dragging && offset == app.dragStart)
			return 0; // still on the press byte: not a drag yet
		app.dragging = true;
		if (app.editor.mode() == Mode::Disasm) {
			app.editor.setCursorRow(row);
		} else {
			app.editor.setCursorOffset(offset);
			app.editor.setAsciiFocus(ascii);
		}
		app.editor.setSelectionAnchor(app.dragStart);
		InvalidateRect(hwnd, nullptr, FALSE);
		return 0;
	}
	case WM_LBUTTONUP:
		app.dragPending = app.dragging = false;
		app.screenShiftDrag = false;
		if (GetCapture() == hwnd)
			ReleaseCapture();
		return 0;
	case WM_CLOSE: {
		KeyEvent esc;
		esc.key = Key::Escape;
		handleKeyEvent(app, esc);
		return 0;
	}
	case WM_ERASEBKGND:
		return 1;
	case WM_PAINT: {
		PAINTSTRUCT ps{};
		HDC dc = BeginPaint(hwnd, &ps);
		RECT client{};
		GetClientRect(hwnd, &client);
		if (client.right > 0 && client.bottom > 0) {
			HDC mem = CreateCompatibleDC(dc);
			HBITMAP bmp = CreateCompatibleBitmap(dc, client.right,
				client.bottom);
			HGDIOBJ oldBmp = SelectObject(mem, bmp);
			onPaint(app, mem);
			BitBlt(dc, 0, 0, client.right, client.bottom, mem, 0, 0,
				SRCCOPY);
			SelectObject(mem, oldBmp);
			DeleteObject(bmp);
			DeleteDC(mem);
		}
		EndPaint(hwnd, &ps);
		return 0;
	}
	case WM_TIMER:
		// Timed macro playback pump (16 ms timer, see xiewWinMain)
		// plus transient-message idle expiry.
		if (app.editor.tickMacros(tickCountMs64())) {
			noteActivity(app);
			// A macro step can set clipboard/beep/quit
			// requests: drain exactly like a key event.
			finishEvent(app);
		}
		if (serviceMessage(app))
			InvalidateRect(hwnd, nullptr, FALSE);
		return 0;
	case WM_DESTROY:
		if (app.font)
			DeleteObject(app.font);
		PostQuitMessage(0);
		return 0;
	default:
		return DefWindowProcW(hwnd, msg, wParam, lParam);
	}
}

std::string wideToUtf8(const wchar_t* s) {
	if (!s)
		return std::string();
	int n = WideCharToMultiByte(CP_UTF8, 0, s, -1, nullptr, 0, nullptr,
		nullptr);
	if (n <= 0)
		return std::string();
	std::string out(static_cast<size_t>(n - 1), '\0');
	WideCharToMultiByte(CP_UTF8, 0, s, -1, out.data(), n, nullptr, nullptr);
	return out;
}

} // namespace

namespace {
int xiewWinMain(HINSTANCE hInstance) {
	setDpiAwareness();
	App& app = g_app;
	int argc = 0;
	LPWSTR* argvW = CommandLineToArgvW(GetCommandLineW(), &argc);
	if (argvW) {
		std::vector<std::string> args;
		for (int i = 1; i < argc; ++i)
			args.push_back(wideToUtf8(argvW[i]));
		LocalFree(argvW);
		app.editor.applyCommandLine(args);
		app.argFiles = app.editor.argFiles();
	}
	if (app.editor.versionRequested()) {
		// GUI-subsystem binary: no console to print to, so
		// report the version in a message box and exit.
		std::string text = std::string("xiew ") + xiew::kVersion;
		MessageBoxA(nullptr, text.c_str(), "xiew",
			MB_OK | MB_ICONINFORMATION);
		return 0;
	}
	if (!app.argFiles.empty())
		app.initialPath = app.argFiles[0];
	if (!app.initialPath.empty() && !app.editor.openFile(app.initialPath)) {
		std::string text = "xiew: cannot open " + app.initialPath;
		MessageBoxA(nullptr, text.c_str(), "xiew", MB_OK | MB_ICONERROR);
		return 1;
	}

	WNDCLASSEXW wc{};
	wc.cbSize = sizeof(wc);
	wc.style = CS_HREDRAW | CS_VREDRAW;
	wc.lpfnWndProc = wndProc;
	wc.hInstance = hInstance;
	wc.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512)); // IDC_ARROW
	wc.lpszClassName = L"XiewWindow";
	if (!RegisterClassExW(&wc))
		return 1;
	HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"xiew",
		WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 1024, 640,
		nullptr, nullptr, hInstance, nullptr);
	if (!hwnd)
		return 1;
	app.hwnd = hwnd;
	// Scale the initial 1024x640 (at 96 dpi) window to the monitor's
	// DPI so it opens at the same logical size on HiDPI displays.
	app.dpi = getWindowDpi(hwnd);
	if (app.dpi != 96) {
		SetWindowPos(hwnd, nullptr, 0, 0,
			MulDiv(1024, app.dpi, 96), MulDiv(640, app.dpi, 96),
			SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
	}
	app.lastTitle = app.editor.titleText();
	SetWindowTextW(hwnd, utf8ToWide(app.lastTitle).c_str());
	ShowWindow(hwnd, SW_SHOWDEFAULT);
	UpdateWindow(hwnd);
	SetTimer(hwnd, 1, 16, nullptr); // timed macro playback pump

	MSG msg{};
	while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
		TranslateMessage(&msg);
		DispatchMessageW(&msg);
	}
	return static_cast<int>(msg.wParam);
}
} // namespace

// Both entry points call the common implementation: the ANSI CRT
// startup references WinMain, the Unicode (-municode / UNICODE MSVC)
// startup references wWinMain. Providing both links either way.
int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE, LPSTR, int) {
	return xiewWinMain(hInstance);
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, LPWSTR, int) {
	return xiewWinMain(hInstance);
}
