// Platform-independent key descriptions shared by every xiew frontend.
// A frontend (Wayland today, Win32 later) translates its native keyboard
// events into these neutral values; the backend never sees native types.

#ifndef XIEW_KEY_H
#define XIEW_KEY_H

#include <cstdint>

namespace xiew {

enum class Key {
	None,
	Char, // ch holds the Unicode code point
	Backspace,
	Delete,
	Left,
	Right,
	Up,
	Down,
	Home,
	End,
	PageUp,
	PageDown,
	Insert,
	Escape,
	Enter,
	Tab,
	F1,
	F2,
	F3,
	F4,
	F5,
	F6,
	F7,
	F8,
	F9,
	F10,
	F11,
	F12,
	Other
};

struct KeyEvent {
	Key key = Key::None;
	char32_t ch = 0; // valid when key == Key::Char
	bool pressed = true;
	bool ctrl = false;
	bool shift = false;
	bool alt = false;
	bool super = false;
	bool repeat = false; // true for auto-repeat events of a held key
};

} // namespace xiew

#endif // XIEW_KEY_H
