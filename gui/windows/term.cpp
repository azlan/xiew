// Windows console input translation (see term.h).

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shellapi.h>

#include <chrono>
#include <cstdint>
#include <string>
#include <vector>

#include "windows/term.h"

// MOUSE_HWHEELED is hidden by XP-era headers; the record flag
// value itself is stable.
#ifndef MOUSE_HWHEELED
#define MOUSE_HWHEELED 0x0008
#endif

namespace xiewtermwin {
namespace {

uint64_t nowMsMono() {
	using namespace std::chrono;
	return static_cast<uint64_t>(
		duration_cast<milliseconds>(steady_clock::now()
			.time_since_epoch())
			.count());
}

void appendUtf8(std::string& out, uint32_t cp) {
	if (cp < 0x80) {
		out += static_cast<char>(cp);
	} else if (cp < 0x800) {
		out += static_cast<char>(0xC0 | (cp >> 6));
		out += static_cast<char>(0x80 | (cp & 0x3F));
	} else if (cp < 0x10000) {
		out += static_cast<char>(0xE0 | (cp >> 12));
		out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
		out += static_cast<char>(0x80 | (cp & 0x3F));
	} else {
		out += static_cast<char>(0xF0 | (cp >> 18));
		out += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
		out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
		out += static_cast<char>(0x80 | (cp & 0x3F));
	}
}

// SGR mouse report: ESC[<bits;x;yM (press) or ...m (release),
// with 1-based coordinates -- the form the parser decodes.
void appendMouseReport(std::string& out, int bits, int x, int y,
	bool pressed) {
	out += "\x1b[<";
	out += std::to_string(bits);
	out += ';';
	out += std::to_string(x + 1);
	out += ';';
	out += std::to_string(y + 1);
	out += pressed ? 'M' : 'm';
}

// dwButtonState bits (numeric: the symbolic names differ
// between the MSVC and MinGW headers, and the middle button
// has been reported as bit 0x0004 or 0x0010 depending on the
// console host vintage, so both count as middle).
constexpr DWORD kBtnLeft = 0x0001;
constexpr DWORD kBtnRight = 0x0002;
constexpr DWORD kBtnMiddle = 0x0004 | 0x0010;
constexpr DWORD kBtnMask = kBtnLeft | kBtnRight | kBtnMiddle;

int buttonCodeFromState(DWORD state) {
	if (state & kBtnLeft)
		return 0; // left
	if (state & kBtnRight)
		return 2; // right
	if (state & kBtnMiddle)
		return 1; // middle
	return -1;
}

// Previous button state, used to turn absolute button-state
// records into press/release transitions.
DWORD prevButtonState = 0;

void appendMouseRecord(std::string& out,
	const MOUSE_EVENT_RECORD& rec) {
	int x = rec.dwMousePosition.X;
	int y = rec.dwMousePosition.Y;
	// SGR modifier bits (standard encoding the parser
	// expects): Shift=4, Alt=8, Ctrl=16. dwControlKeyState
	// bits per wincontypes.h: RAlt 0x1, LAlt 0x2, RCtrl 0x4,
	// LCtrl 0x8, Shift 0x10.
	int modBits = 0;
	if (rec.dwControlKeyState & 0x0010)
		modBits |= 4;
	if (rec.dwControlKeyState & (0x0001 | 0x0002))
		modBits |= 8;
	if (rec.dwControlKeyState & (0x0004 | 0x0008))
		modBits |= 16;
	if ((rec.dwEventFlags & MOUSE_WHEELED) ||
		(rec.dwEventFlags & MOUSE_HWHEELED)) {
		// Wheel delta is in the high word of dwButtonState.
		// Horizontal wheels report vertical wheel events
		// (the parser has no horizontal axis).
		short delta = HIWORD(rec.dwButtonState);
		appendMouseReport(out,
			(delta > 0 ? 64 : 65) | modBits, x, y, true);
	} else if (rec.dwEventFlags & MOUSE_MOVED) {
		int btn = buttonCodeFromState(rec.dwButtonState);
		if (btn >= 0)
			appendMouseReport(out, 32 | btn | modBits, x, y, true);
	} else {
		// Button press/release (and double-click, which the
		// frontend detects by timing, as on a real terminal).
		struct Btn { DWORD mask; int code; };
		static const Btn kButtons[] = {
			{ kBtnLeft, 0 },
			{ kBtnMiddle, 1 },
			{ kBtnRight, 2 },
		};
		for (const Btn& b : kButtons) {
			bool down = (rec.dwButtonState & b.mask) != 0;
			bool was = (prevButtonState & b.mask) != 0;
			if (down && !was)
				appendMouseReport(out, b.code | modBits, x, y, true);
			else if (!down && was)
				appendMouseReport(out, b.code | modBits, x, y, false);
		}
	}
	// Buttons only; the wheel delta lives in the high word.
	prevButtonState = rec.dwButtonState & kBtnMask;
}

// CSI sequence for a modified special key, e.g. ESC[1;5A for
// Ctrl+Up, or the plain form when no modifier parameter is
// needed (modParam == 1 and oneParam form available).
std::string csiForMod(int firstParam, int modParam, char finalByte) {
	std::string s = "\x1b[";
	s += std::to_string(firstParam);
	if (modParam != 1) {
		s += ';';
		s += std::to_string(modParam);
	}
	s += finalByte;
	return s;
}

void appendKeyRecord(std::string& out,
	const KEY_EVENT_RECORD& rec) {
	if (!rec.bKeyDown)
		return; // releases: repeats arrive as records of
			// their own; bare modifiers are polled by
			// the frontend loop (GetAsyncKeyState)
	int repeats = rec.wRepeatCount;
	if (repeats <= 0)
		repeats = 1;
	if (repeats > 32)
		repeats = 32;
	DWORD state = rec.dwControlKeyState;
	// dwControlKeyState bits (values per wincontypes.h; the
	// symbolic names differ between SDK generations).
	bool alt = (state & (0x0001 | 0x0002)) != 0; // R/L Alt
	bool ctrl = (state & (0x0004 | 0x0008)) != 0; // R/L Ctrl
	bool shift = (state & 0x0010) != 0; // Shift
	int modParam = 1 + (shift ? 1 : 0) + (alt ? 2 : 0) + (ctrl ? 4 : 0);
	WORD vk = rec.wVirtualKeyCode;
	WCHAR uc = rec.uChar.UnicodeChar;

	std::string seq;
	bool handled = true;
	switch (vk) {
	case VK_ESCAPE:
		seq = alt ? "\x1b\x1b" : "\x1b";
		break;
	case VK_RETURN:
		// Ctrl+Enter is LF on a real terminal (the parser
		// maps it to Enter with ctrl held).
		seq = ctrl ? "\n" : "\r";
		if (alt)
			seq = std::string("\x1b") + seq;
		break;
	case VK_TAB:
		if (shift)
			seq = "\x1b[Z"; // Shift+Tab
		else
			seq = alt ? "\x1b\t" : "\t";
		break;
	case VK_BACK:
		seq = alt ? "\x1b\x7f" : "\x7f";
		break;
	case VK_UP: seq = (modParam == 1) ? "\x1b[A"
		: csiForMod(1, modParam, 'A'); break;
	case VK_DOWN: seq = (modParam == 1) ? "\x1b[B"
		: csiForMod(1, modParam, 'B'); break;
	case VK_RIGHT: seq = (modParam == 1) ? "\x1b[C"
		: csiForMod(1, modParam, 'C'); break;
	case VK_LEFT: seq = (modParam == 1) ? "\x1b[D"
		: csiForMod(1, modParam, 'D'); break;
	case VK_HOME: seq = (modParam == 1) ? "\x1b[H"
		: csiForMod(1, modParam, 'H'); break;
	case VK_END: seq = (modParam == 1) ? "\x1b[F"
		: csiForMod(1, modParam, 'F'); break;
	case VK_PRIOR: seq = csiForMod(5, modParam, '~'); break;
	case VK_NEXT: seq = csiForMod(6, modParam, '~'); break;
	case VK_INSERT: seq = csiForMod(2, modParam, '~'); break;
	case VK_DELETE: seq = csiForMod(3, modParam, '~'); break;
	case VK_F1: case VK_F2: case VK_F3: case VK_F4:
		if (modParam == 1) {
			seq = "\x1bO"; // SS3 form: ESC O P..S
			seq += static_cast<char>('P' + (vk - VK_F1));
		} else {
			seq = csiForMod(1, modParam,
				static_cast<char>('P' + (vk - VK_F1)));
		}
		break;
	case VK_F5: case VK_F6: case VK_F7: case VK_F8:
	case VK_F9: case VK_F10: case VK_F11: case VK_F12: {
		static const int kTilde[8] = { 15, 17, 18, 19,
			20, 21, 23, 24 };
		seq = csiForMod(kTilde[vk - VK_F5], modParam, '~');
		break;
	}
	case VK_MENU: case VK_CONTROL: case VK_SHIFT:
	case VK_LWIN: case VK_RWIN: case VK_CAPITAL:
	case VK_NUMLOCK: case VK_SCROLL: case VK_PAUSE:
	case VK_SNAPSHOT:
		break; // modifier/system keys: no byte sequence
	default:
		handled = false;
		break;
	}
	if (!handled && uc == 0 && vk >= VK_NUMPAD0 && vk <= VK_NUMPAD9) {
		// Numpad digit with NumLock off (reports as an
		// arrow key): use the parser's Kitty keypad codes.
		seq = "\x1b[" + std::to_string(57399 + (vk - VK_NUMPAD0)) +
			';' + std::to_string(modParam) + 'u';
		handled = true;
	}
	if (!handled && uc == 0) {
		int code = 0;
		switch (vk) {
		case VK_DECIMAL: code = 57409; break; // KP .
		case VK_DIVIDE: code = 57410; break; // KP /
		case VK_MULTIPLY: code = 57411; break; // KP *
		case VK_SUBTRACT: code = 57412; break; // KP -
		case VK_ADD: code = 57413; break; // KP +
		default: break;
		}
		if (code != 0) {
			seq = "\x1b[" + std::to_string(code) + ';' +
				std::to_string(modParam) + 'u';
			handled = true;
		}
	}
	if (handled) {
		for (int i = 0; i < repeats; ++i)
			out += seq;
		return;
	}

	// Printable/character keys via the record's Unicode char.
	if (uc == 0) {
		// Ctrl+letter sometimes reports no character;
		// synthesize the control byte from the VK code.
		if (ctrl && vk >= 'A' && vk <= 'Z') {
			for (int i = 0; i < repeats; ++i) {
				if (alt)
					out += '\x1b';
				out += static_cast<char>(vk - 'A' + 1);
			}
		}
		return;
	}
	uint32_t cp = uc;
	if (cp >= 0xD800 && cp <= 0xDFFF)
		cp = 0xFFFD; // lone surrogate half: replacement char
	if (ctrl && cp >= 1 && cp <= 26 && cp != '\t' && cp != '\r') {
		// Ctrl+letter (Tab/Enter/Backspace took the switch
		// path above). The parser maps control bytes to
		// Ctrl+char, exactly like a real terminal.
		for (int i = 0; i < repeats; ++i) {
			if (alt)
				out += '\x1b';
			out += static_cast<char>(cp);
		}
		return;
	}
	if (ctrl && cp >= 0x20) {
		// Ctrl+printable cannot be a ground byte; CSI u
		// carries the modifier flags through the parser.
		std::string s = "\x1b[" + std::to_string(cp) + ';' +
			std::to_string(modParam) + 'u';
		for (int i = 0; i < repeats; ++i)
			out += s;
		return;
	}
	std::string s;
	if (alt)
		s += '\x1b';
	appendUtf8(s, cp);
	for (int i = 0; i < repeats; ++i)
		out += s;
}

std::string wideToUtf8(const wchar_t* s) {
	if (!s)
		return std::string();
	int n = WideCharToMultiByte(CP_UTF8, 0, s, -1, nullptr, 0,
		nullptr, nullptr);
	if (n <= 0)
		return std::string();
	std::string out(static_cast<size_t>(n - 1), '\0');
	WideCharToMultiByte(CP_UTF8, 0, s, -1, out.data(), n,
		nullptr, nullptr);
	return out;
}

} // namespace

int pollConsoleBytes(uint8_t* data, size_t cap, int timeoutMs) {
	HANDLE hin = GetStdHandle(STD_INPUT_HANDLE);
	if (hin == INVALID_HANDLE_VALUE)
		return -1;
	if (timeoutMs < 0)
		timeoutMs = 0;
	uint64_t deadline = nowMsMono() + static_cast<uint64_t>(timeoutMs);
	std::string bytes;
	while (true) {
		DWORD avail = 0;
		INPUT_RECORD rec{};
		if (!PeekConsoleInputW(hin, &rec, 1, &avail))
			return bytes.empty() ? -1
				: static_cast<int>(bytes.size());
		if (avail == 0) {
			if (nowMsMono() >= deadline)
				break;
			Sleep(1);
			continue;
		}
		// Read one record at a time: a multi-record batch
		// could translate past `cap` and the tail bytes
		// would be silently dropped. Stopping here leaves
		// unread records queued for the next poll.
		DWORD read = 0;
		if (!ReadConsoleInputW(hin, &rec, 1, &read) || read == 0)
			return bytes.empty() ? -1
				: static_cast<int>(bytes.size());
		size_t before = bytes.size();
		switch (rec.EventType) {
		case KEY_EVENT:
			appendKeyRecord(bytes, rec.Event.KeyEvent);
			break;
		case MOUSE_EVENT:
			appendMouseRecord(bytes, rec.Event.MouseEvent);
			break;
		default:
			break; // resize/focus/menu: no bytes
		}
		// Return promptly once anything was translated;
		// input types that produce no bytes (resize,
		// bare modifier taps) keep waiting to deadline.
		if (!bytes.empty() && bytes.size() != before)
			break;
		if (bytes.size() >= cap)
			break;
	}
	if (bytes.empty())
		return 0;
	size_t n = bytes.size() < cap ? bytes.size() : cap;
	for (size_t i = 0; i < n; ++i)
		data[i] = static_cast<uint8_t>(bytes[i]);
	return static_cast<int>(n);
}

bool runSuspendedShell() {
	wchar_t comspec[MAX_PATH];
	DWORD len = GetEnvironmentVariableW(L"COMSPEC", comspec,
		MAX_PATH);
	std::wstring path;
	if (len > 0 && len < MAX_PATH)
		path.assign(comspec, len);
	else
		path = L"cmd.exe";
	std::wstring cmdline = L"\"" + path + L"\"";
	STARTUPINFOW si{};
	si.cb = sizeof(si);
	PROCESS_INFORMATION pi{};
	BOOL ok = CreateProcessW(nullptr, cmdline.data(), nullptr,
		nullptr, TRUE, 0, nullptr, nullptr, &si, &pi);
	if (!ok)
		return false;
	WaitForSingleObject(pi.hProcess, INFINITE);
	CloseHandle(pi.hThread);
	CloseHandle(pi.hProcess);
	return true;
}

std::vector<std::string> commandLineArgsUtf8() {
	std::vector<std::string> args;
	int argc = 0;
	LPWSTR* argvW = CommandLineToArgvW(GetCommandLineW(), &argc);
	if (!argvW)
		return args;
	for (int i = 1; i < argc; ++i)
		args.push_back(wideToUtf8(argvW[i]));
	LocalFree(argvW);
	return args;
}

} // namespace xiewtermwin
