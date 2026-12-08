// Headless tests for the terminal escape-sequence parser
// (gui/terminal/input.cpp): byte strings in, KeyEvents/mouse
// events out. No tty required.

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

#include "terminal/input.h"

using xiew::Key;
using xiewterm::InputEvent;
using xiewterm::InputParser;

static int failures = 0;
static int checks = 0;

#define CHECK(cond, msg)                                                \
	do {                                                            \
		++checks;                                               \
		if (!(cond)) {                                          \
			++failures;                                     \
			std::printf("FAIL: %s\n", msg);                 \
		}                                                       \
	} while (0)

static std::vector<InputEvent> feed(InputParser& p, const std::string& s,
	uint64_t nowMs = 1000) {
	return p.feed(reinterpret_cast<const uint8_t*>(s.data()), s.size(),
		nowMs);
}

static bool isKey(const InputEvent& ev, Key k) {
	return !ev.isMouse && ev.key.key == k && ev.key.pressed;
}
static bool isChar(const InputEvent& ev, char32_t cp) {
	return !ev.isMouse && ev.key.key == Key::Char && ev.key.ch == cp;
}

int main() {
	{ // plain + shifted chars, control bytes, specials
		InputParser p;
		auto ev = feed(p, "a");
		CHECK(ev.size() == 1 && isChar(ev[0], U'a') &&
			!ev[0].key.alt && !ev[0].key.ctrl,
			"plain char a");
		ev = feed(p, "A");
		CHECK(ev.size() == 1 && isChar(ev[0], U'A') &&
			ev[0].key.shift, "shifted char A");
		ev = feed(p, "\x03"); // Ctrl+C
		CHECK(ev.size() == 1 && isChar(ev[0], U'c') &&
			ev[0].key.ctrl, "ctrl+c byte");
		ev = feed(p, "\x7f");
		CHECK(ev.size() == 1 && isKey(ev[0], Key::Backspace),
			"DEL is Backspace");
		ev = feed(p, "\r");
		CHECK(ev.size() == 1 && isKey(ev[0], Key::Enter) &&
			!ev[0].key.ctrl, "CR is Enter");
		ev = feed(p, "\n");
		CHECK(ev.size() == 1 && isKey(ev[0], Key::Enter) &&
			ev[0].key.ctrl, "LF is Ctrl+Enter");
		ev = feed(p, "\t");
		CHECK(ev.size() == 1 && isKey(ev[0], Key::Tab), "Tab");
	}
	{ // SS3 keys
		InputParser p;
		auto ev = feed(p, "\x1bOB");
		CHECK(ev.size() == 1 && isKey(ev[0], Key::Down), "SS3 Down");
		ev = feed(p, "\x1bOP");
		CHECK(ev.size() == 1 && isKey(ev[0], Key::F1), "SS3 F1");
		ev = feed(p, "\x1bOH");
		CHECK(ev.size() == 1 && isKey(ev[0], Key::Home), "SS3 Home");
	}
	{ // CSI arrows + modifiers
		InputParser p;
		CHECK(isKey(feed(p, "\x1b[A")[0], Key::Up), "CSI Up");
		auto ev = feed(p, "\x1b[1;5A"); // Ctrl+Up
		CHECK(ev.size() == 1 && isKey(ev[0], Key::Up) &&
			ev[0].key.ctrl && !ev[0].key.alt, "Ctrl+Up");
		ev = feed(p, "\x1b[1;2D"); // Shift+Left
		CHECK(ev.size() == 1 && isKey(ev[0], Key::Left) &&
			ev[0].key.shift, "Shift+Left");
		ev = feed(p, "\x1b[1;3C"); // Alt+Right
		CHECK(ev.size() == 1 && isKey(ev[0], Key::Right) &&
			ev[0].key.alt, "Alt+Right");
		ev = feed(p, "\x1b[Z"); // Shift+Tab
		CHECK(ev.size() == 1 && isKey(ev[0], Key::Tab) &&
			ev[0].key.shift, "Shift+Tab");
	}
	{ // tilde keys: navigation + F-keys with modifiers
		InputParser p;
		CHECK(isKey(feed(p, "\x1b[5~")[0], Key::PageUp), "PgUp");
		CHECK(isKey(feed(p, "\x1b[6~")[0], Key::PageDown), "PgDn");
		CHECK(isKey(feed(p, "\x1b[3~")[0], Key::Delete), "Delete");
		CHECK(isKey(feed(p, "\x1b[2~")[0], Key::Insert), "Insert");
		CHECK(isKey(feed(p, "\x1b[7~")[0], Key::Home), "Home tilde");
		CHECK(isKey(feed(p, "\x1b[8~")[0], Key::End), "End tilde");
		CHECK(isKey(feed(p, "\x1b[11~")[0], Key::F1), "F1 tilde");
		CHECK(isKey(feed(p, "\x1b[24~")[0], Key::F12), "F12 tilde");
		auto ev = feed(p, "\x1b[6;5~"); // Ctrl+PgDn
		CHECK(ev.size() == 1 && isKey(ev[0], Key::PageDown) &&
			ev[0].key.ctrl, "Ctrl+PgDn");
		ev = feed(p, "\x1b[17;3~"); // Alt+F6
		CHECK(ev.size() == 1 && isKey(ev[0], Key::F6) &&
			ev[0].key.alt, "Alt+F6 tilde");
	}
	{ // Alt prefix: ESC + char, ESC ESC + SS3 (Alt+F1)
		InputParser p;
		auto ev = feed(p, "\x1bm"); // Alt+M
		CHECK(ev.size() == 1 && isChar(ev[0], U'm') &&
			ev[0].key.alt && !ev[0].key.shift, "Alt+M");
		ev = feed(p, "\x1bM"); // Alt+Shift+M
		CHECK(ev.size() == 1 && isChar(ev[0], U'M') &&
			ev[0].key.alt && ev[0].key.shift, "Alt+Shift+M");
		ev = feed(p, "\x1b\x1bOP"); // Alt+F1
		CHECK(ev.size() == 1 && isKey(ev[0], Key::F1) &&
			ev[0].key.alt, "Alt+F1 via double ESC");
	}
	{ // lone ESC resolves only at the deadline
		InputParser p;
		auto ev = feed(p, "\x1b", 1000);
		CHECK(ev.empty(), "lone ESC pending");
		CHECK(p.pollTimeout(1039).empty(), "ESC not yet due");
		ev = p.pollTimeout(1040);
		CHECK(ev.size() == 1 && isKey(ev[0], Key::Escape),
			"lone ESC fires at deadline");
	}
	{ // split CSI across feeds + stale partial resync
		InputParser p;
		CHECK(feed(p, "\x1b[").empty(), "split CSI part 1");
		auto ev = feed(p, "A");
		CHECK(ev.size() == 1 && isKey(ev[0], Key::Up), "split CSI Up");
		InputParser q;
		feed(q, "\x1b[", 1000);
		CHECK(q.pollTimeout(1201).empty(),
			"stale CSI discarded silently");
		ev = feed(q, "x", 1300);
		CHECK(ev.size() == 1 && isChar(ev[0], U'x'),
			"parser resyncs after stale CSI");
	}
	{ // Linux console F1-F5 (ESC [ [ A..E)
		InputParser p;
		CHECK(isKey(feed(p, "\x1b[[A")[0], Key::F1), "linux F1");
		CHECK(isKey(feed(p, "\x1b[[E")[0], Key::F5), "linux F5");
	}
	{ // UTF-8: whole, split, and invalid continuation recovery
		InputParser p;
		auto ev = feed(p, "\xC3\xA9"); // é
		CHECK(ev.size() == 1 && isChar(ev[0], 0xE9), "UTF-8 e-acute");
		InputParser q;
		CHECK(feed(q, "\xC3").empty(), "UTF-8 split part 1");
		ev = feed(q, "\xA9");
		CHECK(ev.size() == 1 && isChar(ev[0], 0xE9), "UTF-8 split");
		InputParser r;
		ev = feed(r, "\xC3\x28"); // bad continuation, then '('
		CHECK(ev.size() == 2 && isChar(ev[0], 0xFFFD) &&
			isChar(ev[1], U'('), "UTF-8 invalid recovery");
	}
	{ // SGR mouse: press/release, wheel up/down, drag motion
		InputParser p;
		auto ev = feed(p, "\x1b[<0;10;5M");
		CHECK(ev.size() == 1 && ev[0].isMouse &&
			ev[0].mouse.button == 0 && ev[0].mouse.pressed &&
			ev[0].mouse.x == 9 && ev[0].mouse.y == 4,
			"SGR left press");
		ev = feed(p, "\x1b[<0;10;5m");
		CHECK(ev.size() == 1 && ev[0].isMouse &&
			!ev[0].mouse.pressed, "SGR left release");
		ev = feed(p, "\x1b[<65;3;3M");
		CHECK(ev.size() == 1 && ev[0].isMouse && ev[0].mouse.wheel &&
			ev[0].mouse.wheelDir == 1, "SGR wheel down");
		ev = feed(p, "\x1b[<64;3;3M");
		CHECK(ev.size() == 1 && ev[0].isMouse && ev[0].mouse.wheel &&
			ev[0].mouse.wheelDir == -1, "SGR wheel up");
		ev = feed(p, "\x1b[<32;12;6M");
		CHECK(ev.size() == 1 && ev[0].isMouse &&
			ev[0].mouse.motion && ev[0].mouse.button == 0 &&
			ev[0].mouse.x == 11 && ev[0].mouse.y == 5,
			"SGR drag motion");
		ev = feed(p, "\x1b[<2;1;1M");
		CHECK(ev.size() == 1 && ev[0].isMouse &&
			ev[0].mouse.button == 2, "SGR right press");
	}
	{ // Kitty CSI u: plain/shifted chars, keypad, functional keys
		InputParser p;
		auto ev = feed(p, "\x1b[97u"); // a
		CHECK(ev.size() == 1 && isChar(ev[0], U'a') &&
			!ev[0].key.alt && !ev[0].key.ctrl, "kitty plain a");
		ev = feed(p, "\x1b[97:65;2u"); // Shift+A (alternate key)
		CHECK(ev.size() == 1 && isChar(ev[0], U'A') &&
			ev[0].key.shift, "kitty Shift+A uses alternate");
		ev = feed(p, "\x1b[99;5u"); // Ctrl+C
		CHECK(ev.size() == 1 && isChar(ev[0], U'c') &&
			ev[0].key.ctrl, "kitty ctrl+c");
		CHECK(isKey(feed(p, "\x1b[13u")[0], Key::Enter),
			"kitty Enter");
		CHECK(isKey(feed(p, "\x1b[127u")[0], Key::Backspace),
			"kitty Backspace");
		CHECK(isKey(feed(p, "\x1b[27u")[0], Key::Escape),
			"kitty Escape");
		ev = feed(p, "\x1b[57400u"); // KP_1
		CHECK(ev.size() == 1 && isChar(ev[0], U'1'), "kitty KP_1");
		CHECK(isKey(feed(p, "\x1b[57414u")[0], Key::Enter),
			"kitty KP_ENTER");
	}
	{ // Kitty modifier-only events (press/release) drive bar state
		InputParser p;
		auto ev = feed(p, "\x1b[57443;3:1u"); // Alt_L press
		CHECK(ev.size() == 1 && ev[0].isKittyModifier &&
			ev[0].modifierKind == 2 && ev[0].key.alt &&
			ev[0].key.pressed && !ev[0].key.repeat,
			"kitty Alt_L press");
		ev = feed(p, "\x1b[57443;1:3u"); // Alt_L release
		CHECK(ev.size() == 1 && ev[0].isKittyModifier &&
			!ev[0].key.alt && !ev[0].key.pressed,
			"kitty Alt_L release");
		ev = feed(p, "\x1b[57441;2:2u"); // Shift_L repeat
		CHECK(ev.size() == 1 && ev[0].isKittyModifier &&
			ev[0].modifierKind == 0 && ev[0].key.shift &&
			ev[0].key.repeat, "kitty Shift_L repeat");
		ev = feed(p, "\x1b[57448;5:1u"); // Right Ctrl press
		CHECK(ev.size() == 1 && ev[0].isKittyModifier &&
			ev[0].modifierKind == 1 && ev[0].key.ctrl,
			"kitty Right Ctrl press");
	}
	{ // Kitty query response is not a key event
		InputParser p;
		auto ev = feed(p, "\x1b[?15u");
		CHECK(ev.size() == 1 && ev[0].isKittyQuery &&
			ev[0].kittyFlags == 15, "kitty query response");
	}
	{ // Event types on legacy letter/tilde forms (flag 2)
		InputParser p;
		auto ev = feed(p, "\x1b[1;5:3A"); // Ctrl+Up release
		CHECK(ev.size() == 1 && !ev[0].isMouse &&
			ev[0].key.key == Key::Up && ev[0].key.ctrl &&
			!ev[0].key.pressed, "legacy Ctrl+Up release");
		ev = feed(p, "\x1b[1;1:2P"); // F1 repeat
		CHECK(ev.size() == 1 && isKey(ev[0], Key::F1) &&
			ev[0].key.repeat, "legacy F1 repeat");
	}
	{ // bracketed paste markers are consumed, content passes through
		InputParser p;
		auto ev = feed(p, "\x1b[200~ab\x1b[201~");
		CHECK(ev.size() == 2 && isChar(ev[0], U'a') &&
			isChar(ev[1], U'b'), "bracketed paste content");
	}
	if (failures) {
		std::printf("%d check(s) failed\n", failures);
		return 1;
	}
	std::printf("all terminal input checks passed (%d checks)\n", checks);
	return 0;
}
