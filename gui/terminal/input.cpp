// Terminal escape-sequence parser (see input.h).

#include "terminal/input.h"

#include <cstdlib>
#include <vector>

namespace xiewterm {
namespace {

constexpr uint64_t kEscTimeoutMs = 40;
constexpr uint64_t kPartialTimeoutMs = 200;

struct Mods {
	bool alt = false;
	bool ctrl = false;
	bool shift = false;
};

// CSI modifier parameter (the "1;<mod>" form): value-1 is a bitmask
// 1=Shift, 2=Alt, 4=Ctrl.
Mods modsFromParam(int modParam) {
	Mods m;
	int bits = modParam - 1;
	if (bits < 0)
		bits = 0;
	m.shift = (bits & 1) != 0;
	m.alt = (bits & 2) != 0;
	m.ctrl = (bits & 4) != 0;
	return m;
}

std::vector<int> splitParams(const std::string& s) {
	std::vector<int> out;
	size_t start = 0;
	while (start <= s.size()) {
		size_t semi = s.find(';', start);
		std::string part = s.substr(start,
			semi == std::string::npos ? std::string::npos
						   : semi - start);
		out.push_back(part.empty() ? 0 : std::atoi(part.c_str()));
		if (semi == std::string::npos)
			break;
		start = semi + 1;
	}
	return out;
}

bool isUpperAscii(char32_t cp) {
	return cp >= U'A' && cp <= U'Z';
}

} // namespace

void InputParser::emitKey(std::vector<InputEvent>& out, xiew::Key k,
	bool alt, bool ctrl, bool shift) {
	InputEvent ev;
	ev.key.key = k;
	ev.key.pressed = true;
	ev.key.alt = alt;
	ev.key.ctrl = ctrl;
	ev.key.shift = shift;
	out.push_back(ev);
}

void InputParser::emitChar(std::vector<InputEvent>& out, char32_t cp,
	bool alt, bool ctrl, bool shift) {
	emitKey(out, xiew::Key::Char, alt, ctrl, shift);
	out.back().key.ch = cp;
}

bool InputParser::groundByte(uint8_t b, uint64_t nowMs,
	std::vector<InputEvent>& out, bool altPrefix) {
	if (b == 0x1B) {
		state_ = State::Esc;
		escDeadlineMs_ = nowMs + kEscTimeoutMs;
		altPending_ = altPrefix;
		return true;
	}
	if (b >= 0x80) {
		int cont = 0;
		if ((b & 0xE0) == 0xC0)
			cont = 1;
		else if ((b & 0xF0) == 0xE0)
			cont = 2;
		else if ((b & 0xF8) == 0xF0)
			cont = 3;
		else {
			emitChar(out, 0xFFFD, altPrefix, false, false);
			return true;
		}
		utf8Buf_.assign(1, static_cast<char>(b));
		utf8Expected_ = cont;
		utf8Alt_ = altPrefix;
		state_ = State::Utf8;
		return true;
	}
	if (b == '\r') {
		emitKey(out, xiew::Key::Enter, altPrefix, false, false);
		return true;
	}
	if (b == '\n') {
		emitKey(out, xiew::Key::Enter, altPrefix, true, false);
		return true;
	}
	if (b == '\t') {
		emitKey(out, xiew::Key::Tab, altPrefix, false, false);
		return true;
	}
	if (b == 0x7F || b == 0x08) {
		emitKey(out, xiew::Key::Backspace, altPrefix, false, false);
		return true;
	}
	if (b < 0x20) {
		if (b == 0x00)
			emitChar(out, U' ', altPrefix, true, false);
		else if (b == 0x1C)
			emitChar(out, U'\\', altPrefix, true, false);
		else if (b == 0x1D)
			emitChar(out, U']', altPrefix, true, false);
		else if (b == 0x1E)
			emitChar(out, U'^', altPrefix, true, false);
		else if (b == 0x1F)
			emitChar(out, U'/', altPrefix, true, false);
		else
			emitChar(out,
				static_cast<char32_t>(U'a' + b - 1),
				altPrefix, true, false);
		return true;
	}
	emitChar(out, static_cast<char32_t>(b), altPrefix, false,
		isUpperAscii(static_cast<char32_t>(b)));
	return true;
}

bool InputParser::escByte(uint8_t b, uint64_t nowMs,
	std::vector<InputEvent>& out) {
	if (b == 0x1B) {
		if (altPending_) {
			// Alt+Esc: complete the pending Alt prefix.
			emitKey(out, xiew::Key::Escape, true, false, false);
			altPending_ = false;
			state_ = State::Ground;
		} else {
			// First ESC of a possible Alt+key sequence; stay in
			// Esc state so a following '['/'O'/char is Alt+that.
			altPending_ = true;
			escDeadlineMs_ = nowMs + kEscTimeoutMs;
		}
		return true;
	}
	if (b == '[') {
		state_ = State::Csi;
		csiParams_.clear();
		linuxF_ = false;
		return true;
	}
	if (b == 'O') {
		state_ = State::Ss3;
		return true;
	}
	// Alt+char (or Alt+control): decode as a ground byte with alt.
	bool r = groundByte(b, nowMs, out, true);
	altPending_ = false;
	if (state_ == State::Esc)
		state_ = State::Ground; // completed char; Utf8 keeps its state
	return r;
}

bool InputParser::csiByte(uint8_t b, uint64_t /*nowMs*/,
	std::vector<InputEvent>& out) {
	if (linuxF_ == false && csiParams_.empty() && b == '[') {
		linuxF_ = true; // ESC [ [ A..E: Linux console F1-F5
		return true;
	}
	if (b >= 0x30 && b <= 0x3F) {
		csiParams_ += static_cast<char>(b);
		return true;
	}
	if (b >= 0x20 && b <= 0x2F)
		return true; // intermediate bytes: ignore
	if (b >= 0x40 && b <= 0x7E) {
		finishCsi(b, out);
		state_ = State::Ground;
		csiParams_.clear();
		linuxF_ = false;
		return true;
	}
	// Control byte mid-sequence: abort and reprocess it as ground.
	state_ = State::Ground;
	csiParams_.clear();
	linuxF_ = false;
	altPending_ = false;
	return false;
}

void InputParser::finishMouseCsi(uint8_t finalByte,
	std::vector<InputEvent>& out) {
	std::vector<int> p = splitParams(csiParams_.substr(1));
	if (p.size() < 3)
		return;
	MouseEvent m;
	int bits = p[0];
	m.x = p[1] > 0 ? p[1] - 1 : 0;
	m.y = p[2] > 0 ? p[2] - 1 : 0;
	m.motion = (bits & 32) != 0;
	m.pressed = finalByte == 'M';
	if (bits & 64) {
		m.wheel = true;
		m.button = -1;
		m.wheelDir = (bits & 1) ? 1 : -1; // 65=down(+), 64=up(-)
	} else {
		int btn = bits & 3;
		m.button = btn == 3 ? -1 : btn;
	}
	InputEvent ev;
	ev.isMouse = true;
	ev.mouse = m;
	out.push_back(ev);
}

void InputParser::finishCsi(uint8_t finalByte,
	std::vector<InputEvent>& out) {
	if (!csiParams_.empty() && csiParams_[0] == '<') {
		altPending_ = false;
		finishMouseCsi(finalByte, out);
		return;
	}
	bool alt = altPending_;
	altPending_ = false;
	if (linuxF_ && finalByte >= 'A' && finalByte <= 'E') {
		emitKey(out, static_cast<xiew::Key>(
			static_cast<int>(xiew::Key::F1) +
			(finalByte - 'A')), alt, false, false);
		return;
	}
	std::vector<int> p = splitParams(csiParams_);
	int first = p.empty() ? 0 : p[0];
	Mods mods = modsFromParam(p.size() >= 2 ? p[1] : 1);
	mods.alt = mods.alt || alt;
	switch (finalByte) {
	case 'A': emitKey(out, xiew::Key::Up, mods.alt, mods.ctrl, mods.shift); return;
	case 'B': emitKey(out, xiew::Key::Down, mods.alt, mods.ctrl, mods.shift); return;
	case 'C': emitKey(out, xiew::Key::Right, mods.alt, mods.ctrl, mods.shift); return;
	case 'D': emitKey(out, xiew::Key::Left, mods.alt, mods.ctrl, mods.shift); return;
	case 'H': emitKey(out, xiew::Key::Home, mods.alt, mods.ctrl, mods.shift); return;
	case 'F': emitKey(out, xiew::Key::End, mods.alt, mods.ctrl, mods.shift); return;
	case 'E': emitKey(out, xiew::Key::Other, mods.alt, mods.ctrl, mods.shift); return;
	case 'Z':
		emitKey(out, xiew::Key::Tab, mods.alt, mods.ctrl, true);
		return;
	case 'P': case 'Q': case 'R': case 'S':
		if (first == 0 || first == 1)
			emitKey(out, static_cast<xiew::Key>(
				static_cast<int>(xiew::Key::F1) +
				(finalByte - 'P')),
				mods.alt, mods.ctrl, mods.shift);
		return;
	case '~': {
		if (first == 200) { pasteMode_ = true; return; }
		if (first == 201) { pasteMode_ = false; return; }
		xiew::Key k;
		switch (first) {
		case 1: case 7: k = xiew::Key::Home; break;
		case 2: k = xiew::Key::Insert; break;
		case 3: k = xiew::Key::Delete; break;
		case 4: case 8: k = xiew::Key::End; break;
		case 5: k = xiew::Key::PageUp; break;
		case 6: k = xiew::Key::PageDown; break;
		case 11: k = xiew::Key::F1; break;
		case 12: k = xiew::Key::F2; break;
		case 13: k = xiew::Key::F3; break;
		case 14: k = xiew::Key::F4; break;
		case 15: k = xiew::Key::F5; break;
		case 17: k = xiew::Key::F6; break;
		case 18: k = xiew::Key::F7; break;
		case 19: k = xiew::Key::F8; break;
		case 20: k = xiew::Key::F9; break;
		case 21: k = xiew::Key::F10; break;
		case 23: k = xiew::Key::F11; break;
		case 24: k = xiew::Key::F12; break;
		default: return; // unknown tilde code: ignore
		}
		emitKey(out, k, mods.alt, mods.ctrl, mods.shift);
		return;
	}
	default:
		return; // unknown final byte: ignore
	}
}

static xiew::Key ss3Key(uint8_t b) {
	switch (b) {
	case 'P': return xiew::Key::F1;
	case 'Q': return xiew::Key::F2;
	case 'R': return xiew::Key::F3;
	case 'S': return xiew::Key::F4;
	case 'A': return xiew::Key::Up;
	case 'B': return xiew::Key::Down;
	case 'C': return xiew::Key::Right;
	case 'D': return xiew::Key::Left;
	case 'H': return xiew::Key::Home;
	case 'F': return xiew::Key::End;
	default: return xiew::Key::Other;
	}
}

std::vector<InputEvent> InputParser::feed(const uint8_t* data, size_t len,
	uint64_t nowMs) {
	std::vector<InputEvent> out;
	// A lone ESC whose deadline passed before this batch arrived is
	// a plain Escape key, not an Alt prefix for what follows.
	if (state_ == State::Esc && nowMs >= escDeadlineMs_) {
		emitKey(out, xiew::Key::Escape, altPending_, false, false);
		altPending_ = false;
		state_ = State::Ground;
	}
	lastByteMs_ = nowMs;
	size_t i = 0;
	while (i < len) {
		uint8_t b = data[i];
		bool consumed = false;
		switch (state_) {
		case State::Ground:
			consumed = groundByte(b, nowMs, out, false);
			break;
		case State::Esc:
			consumed = escByte(b, nowMs, out);
			break;
		case State::Csi:
			consumed = csiByte(b, nowMs, out);
			break;
		case State::Ss3: {
			bool alt = altPending_;
			altPending_ = false;
			emitKey(out, ss3Key(b), alt, false, false);
			state_ = State::Ground;
			consumed = true;
			break;
		}
		case State::Utf8: {
			if ((b & 0xC0) != 0x80) {
				emitChar(out, 0xFFFD, utf8Alt_, false, false);
				utf8Buf_.clear();
				utf8Alt_ = false;
				state_ = State::Ground;
				consumed = false; // reprocess in Ground
				break;
			}
			utf8Buf_ += static_cast<char>(b);
			consumed = true;
			if (static_cast<int>(utf8Buf_.size()) ==
				utf8Expected_ + 1) {
				char32_t cp = 0;
				const uint8_t* u =
					reinterpret_cast<const uint8_t*>(
						utf8Buf_.data());
				if (utf8Expected_ == 1)
					cp = ((u[0] & 0x1F) << 6) | (u[1] & 0x3F);
				else if (utf8Expected_ == 2)
					cp = ((u[0] & 0x0F) << 12) |
						((u[1] & 0x3F) << 6) |
						(u[2] & 0x3F);
				else
					cp = ((u[0] & 0x07) << 18) |
						((u[1] & 0x3F) << 12) |
						((u[2] & 0x3F) << 6) |
						(u[3] & 0x3F);
				static const char32_t kMin[4] = { 0, 0x80, 0x800,
					0x10000 };
				if (cp < kMin[utf8Expected_] || cp > 0x10FFFF ||
					(cp >= 0xD800 && cp <= 0xDFFF))
					cp = 0xFFFD;
				emitChar(out, cp, utf8Alt_, false,
					isUpperAscii(cp));
				utf8Buf_.clear();
				utf8Alt_ = false;
				state_ = State::Ground;
			}
			break;
		}
		}
		if (consumed)
			++i;
	}
	return out;
}

std::vector<InputEvent> InputParser::pollTimeout(uint64_t nowMs) {
	std::vector<InputEvent> out;
	if (state_ == State::Esc && nowMs >= escDeadlineMs_) {
		emitKey(out, xiew::Key::Escape, altPending_, false, false);
		altPending_ = false;
		state_ = State::Ground;
	} else if ((state_ == State::Csi || state_ == State::Ss3 ||
		    state_ == State::Utf8) &&
		nowMs > lastByteMs_ + kPartialTimeoutMs) {
		// Stale partial sequence: drop it and resynchronize.
		state_ = State::Ground;
		csiParams_.clear();
		linuxF_ = false;
		utf8Buf_.clear();
		utf8Alt_ = false;
		altPending_ = false;
	}
	return out;
}

} // namespace xiewterm
