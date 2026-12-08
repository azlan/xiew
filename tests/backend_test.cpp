// Headless backend smoke test: exercises document load/edit/save, hex
// navigation, search, goto, disassembly, and selection without a display.
// Usage: xiew_backend_test <sample.bin>   (creates the sample if missing)

#include <cstdio>
#include <string>
#include <vector>

#include "xiew/editor.h"

namespace {

int failures = 0;

void check(bool condition, const char* what) {
	if (!condition) {
		std::fprintf(stderr, "FAIL: %s\n", what);
		++failures;
	} else {
		std::printf("ok: %s\n", what);
	}
}

xiew::KeyEvent key(xiew::Key k) {
	xiew::KeyEvent event;
	event.key = k;
	return event;
}

xiew::KeyEvent ch(char32_t c) {
	xiew::KeyEvent event;
	event.key = xiew::Key::Char;
	event.ch = c;
	return event;
}

} // namespace

int main(int argc, char** argv) {
	const std::string samplePath =
		argc > 1 ? argv[1] : "xiew_backend_test_sample.bin";

	// Create a deterministic sample: "Hello, xiew!" + bytes 0x00..0x1F.
	{
		std::vector<unsigned char> data;
		const char* text = "Hello, xiew!";
		for (const char* p = text; *p; ++p)
			data.push_back(static_cast<unsigned char>(*p));
		for (int i = 0; i < 32; ++i)
			data.push_back(static_cast<unsigned char>(i));
		// A tiny x86-64 snippet: 55 48 89 e5 5d c3  (push rbp; mov rbp,rsp; pop rbp; ret)
		const unsigned char code[] = { 0x55, 0x48, 0x89, 0xE5, 0x5D, 0xC3 };
		data.insert(data.end(), code, code + sizeof(code));
		FILE* f = std::fopen(samplePath.c_str(), "wb");
		if (!f) {
			std::fprintf(stderr, "cannot create sample file\n");
			return 1;
		}
		std::fwrite(data.data(), 1, data.size(), f);
		std::fclose(f);
	}

	xiew::Editor editor;
	editor.setViewport(16, 24);
	check(editor.openFile(samplePath), "openFile");
	check(editor.size() == 50, "sample size is 50 bytes");
	check(editor.byteAt(0) == 'H', "first byte is 'H'");
	check(editor.cursorOffset() == 0, "cursor starts at 0");
	check(editor.mode() == xiew::Mode::Hex, "starts in hex mode");
	check(!editor.visibleLines().empty(), "visible lines produced");

	// Right arrow moves one byte.
	editor.handleKey(key(xiew::Key::Right));
	check(editor.cursorOffset() == 1, "Right moves to offset 1");

	// Down moves one row (16 bytes).
	editor.handleKey(key(xiew::Key::Down));
	check(editor.cursorOffset() == 17, "Down moves by bytes-per-row");

	// Home goes to the start of the row.
	editor.handleKey(key(xiew::Key::Home));
	check(editor.cursorOffset() == 16, "Home goes to row start");

	// Ctrl+Home / Ctrl+End.
	{
		xiew::KeyEvent e = key(xiew::Key::Home);
		e.ctrl = true;
		editor.handleKey(e);
		check(editor.cursorOffset() == 0, "Ctrl+Home jumps to start");
		xiew::KeyEvent e2 = key(xiew::Key::End);
		e2.ctrl = true;
		editor.handleKey(e2);
		check(editor.cursorOffset() == 49, "Ctrl+End jumps to last byte");
	}

	// Hex editing: type two hex digits to overwrite the byte at cursor.
	editor.handleKey(key(xiew::Key::Home)); // back to offset 48? no: row start 48
	editor.setCursorOffset(0);
	editor.handleKey(ch(U'4'));
	editor.handleKey(ch(U'1')); // 0x41 == 'A'
	check(editor.byteAt(0) == 0x41, "hex digits edit byte to 0x41");
	check(editor.cursorOffset() == 1, "cursor advances after hex edit");
	check(editor.modified(), "document marked modified after edit");

	// Search for "xiew" (78 69 65 77) via F3 dialog.
	editor.handleKey(key(xiew::Key::F3));
	check(editor.dialog() == xiew::Dialog::Search, "F3 opens search dialog");
	for (char c : std::string("78 69 65 77"))
		editor.handleKey(ch(static_cast<char32_t>(c)));
	editor.handleKey(key(xiew::Key::Enter));
	// Text in the sample: "Hello, xiew!" -> "xiew" starts at offset 7.
	check(editor.cursorOffset() == 7, "search finds 'xiew' at offset 7");

	// Goto via F4.
	editor.handleKey(key(xiew::Key::F4));
	for (int i = 0; i < 8; ++i)
		editor.handleKey(key(xiew::Key::Backspace));
	for (char c : std::string("2C"))
		editor.handleKey(ch(static_cast<char32_t>(c)));
	editor.handleKey(key(xiew::Key::Enter));
	check(editor.cursorOffset() == 44, "goto 0x2C lands at offset 44");

	// F2 cycles Hex -> Disasm -> Text -> Hex.
	editor.handleKey(key(xiew::Key::F2));
	check(editor.mode() == xiew::Mode::Disasm, "F2 to disasm mode");
	auto disasmLines = editor.visibleLines();
	check(!disasmLines.empty(), "disasm lines produced");
	editor.handleKey(key(xiew::Key::F2));
	check(editor.mode() == xiew::Mode::Text, "F2 to text mode");
	editor.handleKey(key(xiew::Key::F2));
	check(editor.mode() == xiew::Mode::Hex, "F2 back to hex mode");

	// Selection + copy.
	editor.setCursorOffset(0);
	{
		xiew::KeyEvent e = key(xiew::Key::Right);
		e.shift = true;
		editor.handleKey(e);
		editor.handleKey(e);
		check(editor.isSelected(0) && editor.isSelected(2),
			"shift selection covers bytes");
		xiew::KeyEvent c = ch(U'c');
		c.ctrl = true;
		editor.handleKey(c);
		auto clip = editor.takeClipboardRequest();
		check(clip.has_value() && clip->size() == 8,
			"Ctrl+C copies 3 bytes as hex");
	}

	// Save and reload (F6 = save).
	editor.handleKey(key(xiew::Key::F6));
	check(editor.dialog() == xiew::Dialog::None, "F6 shows no dialog");
	check(!editor.modified(), "F6 saves (modified cleared)");
	{
		xiew::Editor reopened;
		check(reopened.openFile(samplePath), "reopen saved file");
		check(reopened.byteAt(0) == 0x41, "edited byte persisted to disk");
	}

	// Title/statuslines are non-empty.
	check(!editor.titleText().empty(), "title text present");
	check(!editor.statusLine().empty(), "status line present");

	if (failures) {
		std::fprintf(stderr, "%d check(s) failed\n", failures);
		return 1;
	}
	std::printf("all backend checks passed\n");
	return 0;
}
