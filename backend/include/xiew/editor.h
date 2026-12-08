// The xiew editor controller: document state, view modes, cursor and
// selection, searching, dialogs, and keyboard handling. It knows nothing
// about windows, pixels, or any GUI toolkit. A frontend feeds it neutral
// KeyEvents and mouse offsets, sizes the viewport with setViewport(), and
// renders the view models returned here (visibleLines(), statusLine(),
// dialog state). This is the seam that lets the same backend drive a
// future Windows frontend unchanged.

#ifndef XIEW_EDITOR_H
#define XIEW_EDITOR_H

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "xiew/disassembler.h"
#include "xiew/document.h"
#include "xiew/key.h"

namespace xiew {

enum class Mode { Hex, Disasm, Text };

enum class Dialog {
	None,
	Goto,
	Search,
	SaveAs,
	Message,
	Help,
	Quit
};

// One rendered row of the editing area.
struct LineView {
	uint64_t offset = 0; // first byte shown on this row
	size_t length = 0; // bytes shown (bpr in hex/text, instr size in disasm)
	std::string disasm; // disasm mode only: "mnemonic operands"
};

class Editor {
public:
	Editor();

	// --- document ---------------------------------------------------
	bool openFile(const std::string& path);
	const Document& document() const { return doc_; }
	size_t size() const { return doc_.size(); }
	bool modified() const { return doc_.modified(); }
	uint8_t byteAt(size_t offset) const { return doc_.byteAt(offset); }

	// --- viewport (frontend reports its cell geometry) --------------
	void setViewport(int bytesPerRow, int visibleRows);
	int bytesPerRow() const { return bytesPerRow_; }
	int visibleRows() const { return visibleRows_; }
	std::vector<LineView> visibleLines();

	// --- state for rendering ----------------------------------------
	Mode mode() const { return mode_; }
	const char* modeName() const;
	bool asciiFocus() const { return asciiFocus_; }
	bool editEnabled() const { return editEnabled_; }
	bool editorModeReadOnly() const;
	size_t cursorOffset() const { return cursor_; }
	bool isSelected(size_t offset) const;
	bool disasm64() const { return disasm64_; }
	const char* archName() const { return disasm64_ ? "x86-64" : "x86-32"; }

	Dialog dialog() const { return dialog_; }
	std::string dialogTitle() const;
	std::string dialogPrompt() const;
	const std::string& dialogInput() const { return dialogInput_; }
	std::string dialogText() const; // body for Message/Help dialogs

	std::string titleText() const;
	std::string statusLine() const;
	const std::string& message() const { return message_; }
	void setMessage(const std::string& text) { message_ = text; }

	// --- input --------------------------------------------------------
	void handleKey(const KeyEvent& event);

	// Mouse support: the frontend maps pixels to a document offset (or,
	// in disasm mode, to a visible row) and reports it here.
	void setCursorOffset(size_t offset);
	void setAsciiFocus(bool ascii) { asciiFocus_ = ascii; }
	void setCursorRow(int visibleRow);
	void scrollLines(int delta);

	bool quitRequested() const { return quitRequested_; }
	// Text the frontend should put on the clipboard (Ctrl+C), if any.
	std::optional<std::string> takeClipboardRequest();

private:
	// lifecycle / navigation helpers
	void resetAfterOpen();
	void clampCursor();
	void moveBy(long long delta, const KeyEvent& event);
	void ensureVisible();
	void clearSelection() { anchor_.reset(); pendingNibble_ = -1; }
	void requestQuit();

	// dialogs
	void openDialog(Dialog kind, const std::string& initial = "");
	void closeDialog();
	void handleDialogKey(const KeyEvent& event);
	void submitDialog();
	void runSearch(const std::string& input);
	void runGoto(const std::string& input);
	void showMessage(const std::string& text) {
		messageText_ = text;
		openDialog(Dialog::Message);
	}

	void toggleMode();
	void saveOrPrompt();
	bool doSave();

	// character entry
	void handleCharInput(const KeyEvent& event);
	void copySelection();

	// disassembler instruction cache (decoded from offset 0 on demand;
	// fine for v1, a streaming decoder is a documented TODO)
	void clearDisasmCache() { disasmCache_.clear(); }
	void ensureDisasmUpTo(size_t offset);
	void decodeNext(size_t offset);
	size_t instrIndexForOffset(size_t offset);
	void ensureDisasmVisible();

	Document doc_;
	Disassembler disassembler_;

	Mode mode_ = Mode::Hex;
	bool asciiFocus_ = false; // false: hex pane, true: ascii pane
	bool editEnabled_ = true;
	bool disasm64_ = true;

	size_t cursor_ = 0;
	size_t topOffset_ = 0; // first visible byte (hex/text modes)
	size_t topInstr_ = 0; // first visible instruction index (disasm mode)
	int bytesPerRow_ = 16;
	int visibleRows_ = 24;

	std::optional<size_t> anchor_; // selection anchor byte offset
	int pendingNibble_ = -1; // first hex digit typed, awaiting the second

	Dialog dialog_ = Dialog::None;
	std::string dialogInput_;
	std::string messageText_; // body of Message/Help dialogs

	std::string message_; // transient status-bar message
	bool quitRequested_ = false;
	std::optional<std::string> clipboardRequest_;

	// last search (F3 reopens the dialog prefilled with it)
	std::vector<uint8_t> lastSearch_;

	std::vector<Instruction> disasmCache_;
};

} // namespace xiew

#endif // XIEW_EDITOR_H
