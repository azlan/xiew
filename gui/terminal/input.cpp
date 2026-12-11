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
		// Bound parameter growth (a trickling sequence must
		// not accumulate without limit); extra param bytes
		// are dropped until the final byte arrives.
		if (csiParams_.size() < 64)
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
	m.ctrl = (bits & 16) != 0; // SGR modifier bit 16 = Ctrl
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
	// Split fields on ';', subfields on ':' (Kitty CSI u form:
	// keycode[:alt[:base]] ; modifiers[:event] ; text). The event
	// subfield (1=press, 2=repeat, 3=release) also applies to the
	// legacy letter/tilde finals when REPORT_EVENT_TYPES is on.
	std::vector<std::vector<int>> fields;
	{
		size_t start = 0;
		while (start <= csiParams_.size()) {
			size_t semi = csiParams_.find(';', start);
			std::string field = csiParams_.substr(start,
				semi == std::string::npos
					? std::string::npos : semi - start);
			std::vector<int> subs;
			size_t s2 = 0;
			while (s2 <= field.size()) {
				size_t colon = field.find(':', s2);
				std::string part = field.substr(s2,
					colon == std::string::npos
						? std::string::npos
						: colon - s2);
				subs.push_back(
					part.empty() ? 0 : std::atoi(part.c_str()));
				if (colon == std::string::npos)
					break;
				s2 = colon + 1;
			}
			fields.push_back(std::move(subs));
			if (semi == std::string::npos)
				break;
			start = semi + 1;
		}
	}
	int first = (!fields.empty() && !fields[0].empty())
		? fields[0][0] : 0;
	int modParam = (fields.size() >= 2 && !fields[1].empty())
		? fields[1][0] : 1;
	int eventType = (fields.size() >= 2 && fields[1].size() >= 2)
		? fields[1][1] : 1;
	if (eventType < 1 || eventType > 3)
		eventType = 1;
	Mods mods = modsFromParam(modParam);
	mods.alt = mods.alt || alt;
	auto emitMapped = [&](xiew::Key k, bool shiftFlag) {
		emitKey(out, k, mods.alt, mods.ctrl, shiftFlag);
		out.back().key.pressed = eventType != 3;
		out.back().key.repeat = eventType == 2;
	};
	if (finalByte == 'u') {
		finishKittyU(out, mods.alt, mods.ctrl, mods.shift, eventType);
		return;
	}
	if (linuxF_ && finalByte >= 'A' && finalByte <= 'E') {
		emitMapped(static_cast<xiew::Key>(
			static_cast<int>(xiew::Key::F1) +
			(finalByte - 'A')), false);
		return;
	}
	switch (finalByte) {
	case 'A': emitMapped(xiew::Key::Up, mods.shift); return;
	case 'B': emitMapped(xiew::Key::Down, mods.shift); return;
	case 'C': emitMapped(xiew::Key::Right, mods.shift); return;
	case 'D': emitMapped(xiew::Key::Left, mods.shift); return;
	case 'H': emitMapped(xiew::Key::Home, mods.shift); return;
	case 'F': emitMapped(xiew::Key::End, mods.shift); return;
	case 'E': emitMapped(xiew::Key::Other, mods.shift); return;
	case 'Z':
		emitMapped(xiew::Key::Tab, true);
		return;
	case 'P': case 'Q': case 'R': case 'S':
		if (first == 0 || first == 1)
			emitMapped(static_cast<xiew::Key>(
				static_cast<int>(xiew::Key::F1) +
				(finalByte - 'P')), mods.shift);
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
		emitMapped(k, mods.shift);
		return;
	}
	default:
		return; // unknown final byte: ignore
	}
}

void InputParser::finishKittyU(std::vector<InputEvent>& out, bool alt,
	bool ctrl, bool shift, int eventType) {
	// Terminal reply to CSI ? u: CSI ?<flags>u.
	if (!csiParams_.empty() && csiParams_[0] == '?') {
		InputEvent ev;
		ev.isKittyQuery = true;
		ev.kittyFlags = std::atoi(csiParams_.c_str() + 1);
		out.push_back(ev);
		return;
	}
	// Re-split field 1 for keycode/alternate subfields.
	std::vector<int> codes;
	{
		std::string field1 = csiParams_.substr(0,
			csiParams_.find(';'));
		size_t start = 0;
		while (start <= field1.size()) {
			size_t colon = field1.find(':', start);
			std::string part = field1.substr(start,
				colon == std::string::npos
					? std::string::npos : colon - start);
			codes.push_back(
				part.empty() ? 0 : std::atoi(part.c_str()));
			if (colon == std::string::npos)
				break;
			start = colon + 1;
		}
	}
	int code = codes.empty() ? 0 : codes[0];
	auto applyEvent = [&](InputEvent& ev) {
		ev.key.pressed = eventType != 3;
		ev.key.repeat = eventType == 2;
	};
	// Modifier keys themselves (REPORT_ALL_KEYS): surface as
	// dedicated events so the frontend can track held state even
	// for a bare modifier tap (legacy terminals send nothing).
	int modKind = -1;
	switch (code) {
	case 57441: case 57447: modKind = 0; break; // Shift L/R
	case 57442: case 57448: modKind = 1; break; // Ctrl L/R
	case 57443: case 57449: case 57453: modKind = 2; break; // Alt (+ISO3)
	case 57444: case 57450: modKind = 3; break; // Super L/R
	default: break;
	}
	if (modKind >= 0) {
		InputEvent ev;
		ev.isKittyModifier = true;
		ev.modifierKind = modKind;
		ev.key.key = xiew::Key::Other;
		ev.key.alt = alt;
		ev.key.ctrl = ctrl;
		ev.key.shift = shift;
		applyEvent(ev);
		out.push_back(ev);
		return;
	}
	auto emitKeyEv = [&](xiew::Key k) {
		emitKey(out, k, alt, ctrl, shift);
		applyEvent(out.back());
	};
	auto emitCharEv = [&](char32_t cp) {
		emitChar(out, cp, alt, ctrl, shift);
		applyEvent(out.back());
	};
	switch (code) {
	case 27: emitKeyEv(xiew::Key::Escape); return;
	case 13: emitKeyEv(xiew::Key::Enter); return;
	case 9: emitKeyEv(xiew::Key::Tab); return;
	case 127: emitKeyEv(xiew::Key::Backspace); return;
	case 57414: emitKeyEv(xiew::Key::Enter); return; // KP_ENTER
	case 57417: emitKeyEv(xiew::Key::Left); return;
	case 57418: emitKeyEv(xiew::Key::Right); return;
	case 57419: emitKeyEv(xiew::Key::Up); return;
	case 57420: emitKeyEv(xiew::Key::Down); return;
	case 57421: emitKeyEv(xiew::Key::PageUp); return;
	case 57422: emitKeyEv(xiew::Key::PageDown); return;
	case 57423: emitKeyEv(xiew::Key::Home); return;
	case 57424: emitKeyEv(xiew::Key::End); return;
	case 57425: emitKeyEv(xiew::Key::Insert); return;
	case 57426: emitKeyEv(xiew::Key::Delete); return;
	default: break;
	}
	if (code >= 57399 && code <= 57408) {
		emitCharEv(static_cast<char32_t>(U'0' + (code - 57399)));
		return;
	}
	switch (code) {
	case 57409: emitCharEv(U'.'); return;
	case 57410: emitCharEv(U'/'); return;
	case 57411: emitCharEv(U'*'); return;
	case 57412: emitCharEv(U'-'); return;
	case 57413: emitCharEv(U'+'); return;
	case 57415: emitCharEv(U'='); return;
	case 57416: emitCharEv(U','); return;
	default: break;
	}
	if (code <= 0) {
		emitKeyEv(xiew::Key::Other);
		return;
	}
	// Printable/Unicode key: prefer the shifted alternate key
	// subfield when Shift is held, else uppercase ASCII letters.
	char32_t cp = static_cast<char32_t>(code);
	if (shift && codes.size() > 1 && codes[1] > 0)
		cp = static_cast<char32_t>(codes[1]);
	else if (shift && cp >= U'a' && cp <= U'z')
		cp = static_cast<char32_t>(cp - U'a' + U'A');
	emitCharEv(cp);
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
