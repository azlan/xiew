// Terminal input parser: translates raw stdin bytes (escape
// sequences, UTF-8, SGR mouse reports) into backend KeyEvents and
// mouse events. Pure byte-stream state machine with an explicit
// clock input, so it is unit-testable without a tty: feed() bytes
// with a millisecond timestamp, and pollTimeout() to resolve a
// lone ESC (vs Alt prefix vs CSI) once the deadline passes.

#ifndef XIEW_TERMINAL_INPUT_H
#define XIEW_TERMINAL_INPUT_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "xiew/key.h"

namespace xiewterm {

struct MouseEvent {
	int button = -1; // 0=left, 1=middle, 2=right, -1=none (motion)
	bool pressed = true; // false on release (SGR 'm')
	bool motion = false; // motion report (button may be held)
	bool wheel = false;
	bool ctrl = false; // Ctrl held (SGR bit 2) — Ctrl+drag shift
	int wheelDir = 0; // +1 = wheel down (scroll down), -1 = wheel up
	int x = 0; // 0-based cell column
	int y = 0; // 0-based cell row
};

struct InputEvent {
	bool isMouse = false;
	xiew::KeyEvent key;
	MouseEvent mouse;
	// Kitty keyboard protocol (CSI u) extras:
	bool isKittyQuery = false; // terminal replied to CSI ? u
	int kittyFlags = 0; // flags from that reply
	bool isKittyModifier = false; // event for a modifier key itself
	int modifierKind = -1; // 0=shift, 1=ctrl, 2=alt, 3=super
};

class InputParser {
public:
	// Feed bytes timestamped nowMs; returns completed events.
	std::vector<InputEvent> feed(const uint8_t* data, size_t len,
		uint64_t nowMs);
	// Flush a lone ESC once its deadline has passed; also drops
	// stale partial sequences so the parser resynchronizes.
	std::vector<InputEvent> pollTimeout(uint64_t nowMs);

private:
	enum class State { Ground, Esc, Csi, Ss3, Utf8 };
	State state_ = State::Ground;
	uint64_t escDeadlineMs_ = 0;
	uint64_t lastByteMs_ = 0;
	bool altPending_ = false; // ESC ESC ... Alt prefix for next key
	std::string csiParams_; // parameter/intermediate bytes of CSI
	bool linuxF_ = false; // saw ESC [ [ (Linux console F1-F5)
	bool pasteMode_ = false;
	std::string utf8Buf_;
	int utf8Expected_ = 0;
	bool utf8Alt_ = false;

	void emitKey(std::vector<InputEvent>& out, xiew::Key k,
		bool alt = false, bool ctrl = false, bool shift = false);
	void emitChar(std::vector<InputEvent>& out, char32_t cp,
		bool alt, bool ctrl, bool shift);
	// Handle one ground byte; returns false if the byte was not
	// consumed and must be reprocessed in the new state.
	bool groundByte(uint8_t b, uint64_t nowMs,
		std::vector<InputEvent>& out, bool altPrefix);
	bool escByte(uint8_t b, uint64_t nowMs,
		std::vector<InputEvent>& out);
	bool csiByte(uint8_t b, uint64_t nowMs,
		std::vector<InputEvent>& out);
	void finishCsi(uint8_t finalByte, std::vector<InputEvent>& out);
	void finishMouseCsi(uint8_t finalByte, std::vector<InputEvent>& out);
	void finishKittyU(std::vector<InputEvent>& out, bool alt, bool ctrl,
		bool shift, int eventType);
};

} // namespace xiewterm

#endif // XIEW_TERMINAL_INPUT_H
