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
#include "xiew/executable.h"
#include "xiew/key.h"

namespace xiew {

enum class Mode { Hex, Disasm, Text };

enum class Dialog {
	None,
	Goto,
	Search,
	SaveAs,
	Sections,
	WriteBlock,
	ModeMenu,
	OpenFile,
	Message,
	Help,
	Quit
};

// One rendered row of the editing area.
struct LineView {
	uint64_t offset = 0; // first byte shown on this row (file offset)
	uint64_t address = 0; // VA when the file is an executable, else == offset
	size_t length = 0; // bytes shown (row width in hex/text, instr size in disasm)
	std::string disasm; // disasm mode only: "mnemonic operands"
	std::string opcodes; // disasm mode only: raw bytes hex, e.g. "48 89 E5"
	std::string text; // text mode only: the row's characters ('.' for non-printable)
	std::string sectionName; // containing section, when known
	bool isEntryPoint = false; // disasm mode: row is the executable entry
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

	// Parsed ELF/PE summary of the current document (invalid for raw
	// data). Refreshed on open and after every successful save.
	const ExecutableInfo& executable() const { return executable_; }
	bool hasExecutable() const { return executable_.valid(); }
	// VA of a file offset, when the offset sits inside a mapped section.
	std::optional<uint64_t> addressForOffset(size_t offset) const;
	std::optional<uint64_t> cursorAddress() const {
		return addressForOffset(cursor_);
	}
	// Jumps the cursor to the executable entry point / a section.
	// Return false when there is no such target in the current file.
	bool gotoEntryPoint();
	bool gotoSection(size_t sectionIndex);
	size_t sectionsDialogIndex() const { return sectionsDialogIndex_; }
	// F8 dialog page: 0 = header fields, 1 = section/object table (F6).
	int headerPage() const { return headerPage_; }
	bool inSectionTable() const {
		return dialog_ == Dialog::Sections && headerPage_ == 1;
	}
	bool inImportTable() const {
		return dialog_ == Dialog::Sections && headerPage_ == 2;
	}
	size_t importDialogIndex() const { return importDialogIndex_; }
	const ImportInfo* selectedImport() const;
	bool importDllsOnly() const { return importDllsOnly_; }
	int importSort() const { return importSort_; } // 0 ord, 1 name, 2 dll

	// --- viewport (frontend reports its cell geometry) --------------
	void setViewport(int bytesPerRow, int visibleRows);
	int bytesPerRow() const { return bytesPerRow_; }
	int visibleRows() const { return visibleRows_; }
	std::vector<LineView> visibleLines();

	// --- state for rendering ----------------------------------------
	Mode mode() const { return mode_; }
	const char* modeName() const;
	bool asciiFocus() const { return asciiFocus_; }
	// Kept name for the read/edit gate: true only in F3 edit mode.
	bool editEnabled() const { return editMode_; }
	bool editorModeReadOnly() const { return !editMode_; }
	size_t cursorOffset() const { return cursor_; }
	bool isSelected(size_t offset) const;
	bool disasm64() const { return disasm64_; }
	const char* archName() const { return disasm64_ ? "x86-64" : "x86-32"; }

	Dialog dialog() const { return dialog_; }
	std::string dialogTitle() const;
	std::string dialogPrompt() const;
	const std::string& dialogInput() const { return dialogInput_; }
	std::string dialogText() const; // body for Message/Help dialogs
	// F-key bar labels for the current dialog (empty outside F8).
	// Index 0..11 maps to F1..F12; empty string = unused key.
	struct KeyBarItem {
		int number = 0;
		std::string label;
		bool active = false;
	};
	std::vector<KeyBarItem> dialogKeyBar() const;
	bool inHeaderDialog() const { return dialog_ == Dialog::Sections; }
	// Main-screen (no dialog) F-key bar, Hiew read/edit variants.
	std::vector<KeyBarItem> mainKeyBar() const;
	// Top-bar flag letters for the frontend: F=edit, R=read-only,
	// O=overwrite... kept short; offset display mode follows VA.
	char addressingMode() const { return 'F'; }

	std::string titleText() const;
	// Hiew-style top bar pieces (frontend renders them grey-on-grey):
	std::string topBarLeft() const; // filename/flags/bookmarks
	std::string topBarRight() const; // format + current VA / section
	std::string statusLine() const;
	const std::string& message() const { return message_; }
	void setMessage(const std::string& text) { message_ = text; }

	// --- input --------------------------------------------------------
	// Hiew-style two-level editing model: read mode by default; F3 enters
	// edit mode (F9 saves and leaves it, Esc discards back to the
	// snapshot taken when edit mode was entered).
	void handleKey(const KeyEvent& event);
	bool editMode() const { return editMode_; }
	bool blockActive() const { return anchor_.has_value(); }
	// Held-key auto-repeat for navigation keys. Frontends that do not
	// get compositor repeats call tickRepeat(nowMs) from their event
	// loop (false = use a short poll timeout); keyReleased() clears
	// the held state when the physical key goes up.
	bool tickRepeat(uint64_t nowMs);
	void keyReleased(const KeyEvent& event);
	bool repeatActive() const { return repeatKey_ != Key::None; }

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
	// Shift-clear helper: plain moves keep a '*' block (Hiew: '*',
	// move, '*' again). Only an explicit '*' press or mode/search
	// jumps clear it; ordinary arrows leave the block in place.
	void clearSelectionUnlessBlock() {
		if (!anchor_)
			pendingNibble_ = -1;
	}
	void requestQuit();

	// dialogs
	void openDialog(Dialog kind, const std::string& initial = "");
	void closeDialog();
	void handleDialogKey(const KeyEvent& event);
	void submitDialog();
	void runSearch(const std::string& input);
	void runGoto(const std::string& input);
	void runGotoInput(const std::string& input);
	void showMessage(const std::string& text) {
		messageText_ = text;
		openDialog(Dialog::Message);
	}

	void toggleMode();
	void setMode(Mode mode);
	bool writeBlockTo(const std::string& path);
	void saveOrPrompt();
	bool doSave();
	void enterEditMode();
	void exitEditMode(bool save);
	void openHeaderDialog();
	void pushHistory(size_t offset);
	void repeatSearch();
	void resyncDisasm();
	void refreshExecutableMetadata();
	void invalidateDisasmFrom(size_t offset);
	size_t preferredDisasmStart() const;
	std::optional<size_t> entryFileOffset() const;
	uint64_t displayAddressForOffset(size_t offset) const;

	// character entry
	void handleCharInput(const KeyEvent& event);
	void copySelection();

	// disassembler instruction cache (decoded from offset 0 on demand;
	// fine for v1, a streaming decoder is a documented TODO)
	void clearDisasmCache() { disasmCache_.clear(); }
	void ensureDisasmUpTo(size_t offset);
	void ensureDisasmCount(size_t count);
	void decodeNext(size_t offset);
	size_t instrIndexForOffset(size_t offset);
	void ensureDisasmVisible();
	void moveInstrBy(long long delta, const KeyEvent& event);

	Document doc_;
	Disassembler disassembler_;
	ExecutableInfo executable_;

	Mode mode_ = Mode::Hex;
	bool asciiFocus_ = false; // false: hex pane, true: ascii pane
	bool editMode_ = false; // F3 edit mode (was editEnabled_)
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
	size_t sectionsDialogIndex_ = 0; // selection in the Sections dialog
	int headerPage_ = 0; // F8 dialog: 0 fields, 1 sections (F6), 2 imports (F7)
	size_t importDialogIndex_ = 0;
	bool importDllsOnly_ = false;
	int importSort_ = 0;
	std::string messageText_; // body of Message/Help dialogs

	std::string message_; // transient status-bar message
	bool quitRequested_ = false;
	std::optional<std::string> clipboardRequest_;

	// last search (F7 reopens the dialog prefilled with it)
	std::vector<uint8_t> lastSearch_;
	std::vector<size_t> history_; // Backspace back-jump stack
	std::optional<std::vector<uint8_t>> editSnapshot_;
	size_t blockStart_ = 0; // '*' block anchor (separate from shift anchor)

	std::vector<Instruction> disasmCache_;
	size_t disasmStartOffset_ = 0; // first byte the cache decodes from

	// Held-key repeat (navigation keys only). Set on the initial press
	// via handleKey (with event.repeat cleared by the frontend for the
	// first press); tickRepeat() replays it after a delay.
	Key repeatKey_ = Key::None;
	KeyEvent repeatEvent_;
	uint64_t repeatStartMs_ = 0;
	uint64_t repeatNextMs_ = 0;
	bool repeatCompositor_ = false; // compositor is repeating for us
};

} // namespace xiew

#endif // XIEW_EDITOR_H
