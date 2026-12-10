// The xiew editor controller: document state, view modes, cursor and
// selection, searching, dialogs, and keyboard handling. It knows nothing
// about windows, pixels, or any GUI toolkit. A frontend feeds it neutral
// KeyEvents and mouse offsets, sizes the viewport with setViewport(), and
// renders the view models returned here (visibleLines(), statusLine(),
// dialog state). This is the seam that lets the same backend drive a
// future Windows frontend unchanged.

#ifndef XIEW_EDITOR_H
#define XIEW_EDITOR_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <utility>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

#include "xiew/disassembler.h"
#include "xiew/document.h"
#include "xiew/executable.h"
#include "xiew/key.h"
#include "xiew/version.h"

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
	Files,
	FileFilter,
	XorValue,
	ValueEdit,
	FillBlock,
	ReadBlock,
	InsertBytes,
	OffsetsTable,
	Calculator,
	Replace,
	ReplaceValue,
	CommentEdit,
	NameEdit,
	Names,
	NamesFilter,
	NamesFile,
	Strings,
	StringsFilter,
	StringsStore,
	ImportFilter,
	ExportFilter,
	ResourceStore,
	Assembler,
	Crypt,
	CryptEdit,
	CryptFile,
	MacroManager,
	MacroPrompt,
	MacroFile,
	Xlat,
	XlatChart,
	BlockColor,
	DeviceInput,
	NewFile,
	Message,
	Help,
	Flags,
	HeaderEntryEdit,
	SaveConfirm,
	SaveState,
	Info,
	Base,
	Quit
};

// One row of the F9 Files dialog (Hiew-style directory listing).
struct FileEntry {
	std::string name; // file/dir name (".." for the up entry, full path in history mode)
	bool isDirectory = false;
	bool isUp = false; // synthetic ".." parent entry, pinned first in dir mode
	bool hidden = false; // dotfile (Unix spelling of Hiew's hidden attribute)
	uint64_t size = 0; // bytes; 0 for directories
	std::string attributes; // 4 chars, DOS-style (e.g. ".a..")
	std::string date; // DD-MM-YYYY, empty when unknown / for ".."
	std::string time; // HH:MM:SS
	int64_t modified = 0; // seconds since epoch (sort key; display via date/time)
};

// A named/commented location (Hiew names, ';' comments).
struct NameEntry {
	std::string name;
	std::string comment;
};

// One rendered row of the editing area.
struct LineView {
	uint64_t offset = 0; // first byte shown on this row (file offset)
	uint64_t address = 0; // VA when the file is an executable, else == offset
	uint64_t displayAddress = 0; // address + baseOffset_ (Basing display)
	int64_t displayOffset = 0; // file offset + baseOffset_ (signed)
	size_t length = 0; // bytes shown (row width in hex/text, instr size in disasm)
	std::string disasm; // disasm mode only: "mnemonic operands"
	std::string opcodes; // disasm mode only: raw bytes hex, e.g. "48 89 E5"
	std::string text; // text mode only: the row's characters ('.' for non-printable)
	std::string sectionName; // containing section, when known
	std::vector<int> colors; // per-byte block colour index (0..15) or -1
	bool isEntryPoint = false; // disasm mode: row is the executable entry
	char branchKey = 0; // disasm: assigned branch shortcut ('1'..'9','A'..), 0 if none
	bool branchUp = false; // disasm: branch target is above this instruction
	char destKey = 0; // disasm: key of a visible branch targeting this
	                  // instruction (Hiew's left-hand destination marker)
	// Disasm syntax-coloring view-model (frontend maps kind to color):
	// disasm == mnemonic + " " + operands (+ annotation/comment).
	std::string mnemonic;
	std::string operands; // display operands after name resolution
	std::string comment; // ';' comment for this location, if any
	struct Segment {
		std::string text;
		int kind = 0; // 0 plain/register, 1 immediate, 2 memory, 3 name
	};
	std::vector<Segment> segments; // operand segments in display order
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
	// Ctrl+F5: jump to the image origin (file offset of the
	// image base; 0 when the file has no executable origin).
	bool gotoOrigin();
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
	bool inResourceTable() const {
		return dialog_ == Dialog::Sections && headerPage_ == 6;
	}
	int resourceSort() const { return resourceSort_; } // 0 type, 1 offset, 2 size, 3 directory
	bool resourceShowOffset() const { return resourceShowOffset_; }
	bool importDllsOnly() const { return importDllsOnly_; }
	int importSort() const { return importSort_; } // 0 ord, 1 name, 2 dll

	// F9 Files dialog state (Hiew-style file explorer).
	const std::string& filesDirectory() const { return filesDir_; }
	size_t filesSelectedIndex() const { return filesIndex_; }
	bool filesHistoryMode() const { return filesHistoryMode_; }
	bool filesShowHidden() const { return filesShowHidden_; }
	int filesSort() const { return filesSort_; } // 0 name, 1 ext, 2 time, 3 size, 4 unsorted
	bool filesReverse() const { return filesReverse_; }
	const std::string& filesFilter() const { return filesFilter_; }
	// Entries as currently displayed (hidden/filter/sort applied,
	// ".." pinned first in directory mode).
	std::vector<FileEntry> fileList() const;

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
	bool hasSelectionAnchor() const { return static_cast<bool>(anchor_); }
	// Inclusive [lo, hi] of the current block: the frozen
	// '*' range when closed, else anchor..cursor.
	std::pair<size_t, size_t> anchorRange() const {
		if (blockClosed_)
			return { blockLo_, blockHi_ };
		if (!anchor_)
			return { cursor_, cursor_ };
		return { std::min(*anchor_, cursor_),
			std::max(*anchor_, cursor_) };
	}
	bool isSelected(size_t offset) const;
	bool disasm64() const { return disasmMode_ == 64; }
	// Opcode size for disassembly: 16, 32 or 64 (Ctrl+F1 cycles).
	int disasmMode() const { return disasmMode_; }
	// Disassembler machine (Shift+F1 cycles X86 -> ARM -> ARM64);
	// Ctrl+F1 toggles Thumb within ARM.
	int disasmArch() const { return disasmArch_; }
	bool thumbMode() const { return thumbMode_; }
	// Pointer width of the current machine (for DatRef needles and
	// the offsets table): ARM64=64, ARM=32, x86 follows disasmMode_.
	int effectiveDisasmBits() const {
		return disasmArch_ == 2 ? 64
			: disasmArch_ == 1 ? 32 : disasmMode_;
	}
	const char* archName() const {
		if (disasmArch_ == 1)
			return thumbMode_ ? "ARM-Thumb" : "ARM";
		if (disasmArch_ == 2)
			return "ARM64";
		return disasmMode_ == 64 ? "x86-64"
			: disasmMode_ == 32 ? "x86-32" : "x86-16";
	}
	// Bits-edit mode (edit-mode F4/F5/F6: bit-edit Byte/Word/Dword).
	bool bitsEdit() const { return bitsEdit_; }
	int bitsUnit() const { return bitsUnit_; }
	uint64_t calcValue() const { return calcResult_; }
	// Command-line file list for Ctrl+F11/F12 cycling.
	void setArgFiles(std::vector<std::string> files) {
		argFiles_ = std::move(files);
		argIndex_ = 0;
	}
	const std::vector<std::string>& argFiles() const { return argFiles_; }
	// True when a -v/--version argument was present (frontends
	// print xiew::kVersion and exit before opening anything).
	bool versionRequested() const { return versionRequested_; }
	// Shift+F11 (Hex mode): fixed 16-byte rows instead of the
	// adaptive (window-sized) row width. Frontends consult this
	// in their layout computation.
	bool hexFixedWidth() const { return hexFixedWidth_; }
	// Code-view display toggles (Alt+D/I/T/L, hiew8.ini defaults).
	bool signDisplacement() const { return signDisplacement_; }
	bool signImmediate() const { return signImmediate_; }
	bool shortImmed() const { return shortImmed_; }
	bool highlightCodePart() const { return highlightCodePart_; }
	// Alt+F11 Naked: hide import/export/symbol names in Code view.
	bool naked() const { return naked_; }
	// Alt+F9 ScanStep: true = step by instruction (Code search).
	bool scanStepCommand() const { return scanStepCommand_; }
	// Ctrl+F5 Basing offset added to displayed addresses.
	int64_t baseOffset() const { return baseOffset_; }
	// True once any base has been applied (This/Enter/*XX/
	// SavSta load): based-offset display stays engaged even
	// when the base value itself is 0 (probed vs hiew32).
	bool baseActive() const { return baseActive_; }
	// Parse the argv tail: Hiew-style /o switches (/oc, /oh, /ot,
	// /oep, /oc=oep, ...) are consumed (initial mode / open at
	// entry point, applied on the first successful openFile);
	// -v/-V/--version set versionRequested() and are likewise
	// consumed; everything else becomes the Ctrl+F11/F12 file list.
	void applyCommandLine(const std::vector<std::string>& args);
	// Drive timed macro playback (delayMs > 0); call each loop
	// iteration with a monotonic ms clock. True if events ran.
	bool tickMacros(uint64_t nowMs);
	// Names/comments at an offset (empty when none).
	std::string nameAt(size_t offset) const;
	std::string commentAt(size_t offset) const;
	size_t namesCount() const { return names_.size(); }
	bool searchReverse() const { return searchReverse_; }
	bool searchHexFocus() const { return searchHexFocus_; }
	int replaceFocus() const { return replaceFocus_; }
	bool searchNoCase() const { return searchNoCase_; }
	bool searchBlockScope() const { return searchBlockScope_; }
	int searchParity() const { return searchParity_; } // -1 any, 0 even, 1 odd
	bool displayVa() const { return displayVa_; }
	bool insertMode() const { return insertMode_; } // Ins toggles insert/overwrite
	bool textWrap() const { return textWrap_; }
	bool textTabExpand() const { return textTabExpand_; }
	int textLineFeedMode() const { return lineFeedMode_; } // 0 LF, 1 CRLF, 2 CR
	int xlatIndex() const { return xlatIndex_; }
	std::string xlatGlyph(uint8_t byte) const;
	// DOS/VGA CP437 glyph for a byte (hex ASCII pane): graphics
	// for controls and 0x7F, CP437 table above 0x7F.
	std::string cp437Glyph(uint8_t byte) const;
	// Codepoint for a byte under a single-byte table (1 CP437,
	// 2 Latin1, 3 CP1251); '.' for unmapped/control bytes.
	uint32_t xlatCodepointFor(int table, uint8_t byte) const;
	// Encode UTF-8 search text to bytes under the active Xlat
	// table (unmappable codepoints become '?').
	std::vector<uint8_t> xlatEncodeText(const std::string& utf8) const;
	int xlatCustomCodepage() const { return xlatCustomCodepage_; }
	int xlatChartTable() const { return xlatChartTable_; }
	int blockColorAt(size_t offset) const; // -1 when uncoloured
	int disasmOpcodePad() const { return opcodePad_; } // Ctrl+Left/Right in code view
	size_t bufferCount() const { return bufferOrder_.size(); }

	Dialog dialog() const { return dialog_; }
	std::string dialogTitle() const;
	std::string dialogPrompt() const;
	const std::string& dialogInput() const { return dialogInput_; }
	// Prompt-line cursor (byte index into dialogInput_) and
	// insert/overstrike mode (StringEdit Insert key).
	size_t promptCursor() const { return promptCursor_; }
	bool promptInsert() const { return promptInsert_; }
	// Shift+Ins paste: insert clipboard text at the prompt
	// cursor (no-op without an active prompt dialog).
	void pasteIntoPrompt(const std::string& text);
	std::string dialogText() const; // body for Message/Help dialogs
	std::vector<std::string> helpLines() const; // F1 help by mode/edit state
	// F-key bar labels for the current dialog (empty outside F8).
	// Index 0..11 maps to F1..F12; empty string = unused key.
	struct KeyBarItem {
		int number = 0;
		std::string label;
		bool active = false;
	};
	std::vector<KeyBarItem> dialogKeyBar() const;
	bool inHeaderDialog() const { return dialog_ == Dialog::Sections; }
	// Held modifier whose F-key labels the bottom bar shows.
	// Hiew swaps the bar dynamically while Alt/Ctrl/Shift is held
	// (e.g. Alt: Global/FilBlk/CryBlk/ReLoad/String/Direct/Table…,
	// Ctrl: OpSize/GetBlk/Replac/ReRead/Base/NextRf/Other… in Code).
	enum class BarModifier { None, Alt, Ctrl, Shift };
	// Main-screen (no dialog) F-key bar, Hiew read/edit variants.
	std::vector<KeyBarItem> mainKeyBar(
		BarModifier modifier = BarModifier::None) const;
	// Alt+F1 addressing display: 'V' = virtual address, 'F' = file offset.
	char addressingMode() const { return displayVa_ ? 'V' : 'F'; }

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
	// Repeat timing for tickRepeat(): delayMs until the first repeat,
	// intervalMs between repeats. intervalMs == 0 disables repeat
	// (e.g. a Wayland repeat_info rate of 0 / KDE repeat off). Defaults
	// are 400/55; the Wayland frontend overrides these from the
	// compositor's wl_keyboard.repeat_info (the KDE Plasma keyboard
	// settings), so the user's OS delay/rate apply.
	void setRepeatTiming(uint64_t delayMs, uint64_t intervalMs);
	uint64_t repeatDelayMs() const { return repeatDelayMs_; }
	uint64_t repeatIntervalMs() const { return repeatIntervalMs_; }
	bool repeatActive() const { return repeatKey_ != Key::None; }

	// Mouse support: the frontend maps pixels to a document offset (or,
	// in disasm mode, to a visible row) and reports it here.
	void setCursorOffset(size_t offset);
	// PercentBar mouse navigation: jump to a fraction of the file.
	void gotoPercent(double fraction);
	void setAsciiFocus(bool ascii) { asciiFocus_ = ascii; }
	void setCursorRow(int visibleRow);
	// Set the selection anchor (mouse-drag start) without moving the
	// cursor. Frontends call this on drag motion after moving the
	// cursor (which clears the selection) to extend the selection
	// from the press point, mirroring Shift-selection.
	void setSelectionAnchor(size_t offset);
	void scrollLines(int delta);
	// Ctrl+LButton+Move screen shift (Mouse section): drag
	// delta in cells shifts the view like repeated
	// Ctrl+Right/Ctrl+Left steps (Hex colShift, Text cursor,
	// Code opcode pad).
	void shiftScreen(int deltaCells);

	bool quitRequested() const { return quitRequested_; }
	// Text the frontend should put on the clipboard (Ctrl+C), if any.
	std::optional<std::string> takeClipboardRequest();
	// Error-beep requests (Alt+B toggles beepsEnabled()): true
	// once per message shown while beeps are on. Frontends
	// drain this after each event and beep accordingly.
	bool beepsEnabled() const { return beepsEnabled_; }
	bool takeBeepRequest();

private:
	// lifecycle / navigation helpers
	void resetAfterOpen();
	void clampCursor();
	void moveBy(long long delta, const KeyEvent& event);
	void ensureVisible();
	void clearSelection() {
		anchor_.reset();
		blockClosed_ = false;
		pendingHex_.clear();
	}
	// Current block bounds: frozen '*' range when closed,
	// else live anchor..cursor. False when no block exists.
	bool selectionBounds(size_t* lo, size_t* hi) const;
	// Shift-clear helper: plain moves keep a '*' block (Hiew: '*',
	// move, '*' again). Only an explicit '*' press or mode/search
	// jumps clear it; ordinary arrows leave the block in place.
	void clearSelectionUnlessBlock() {
		if (!anchor_)
			pendingHex_.clear();
	}
	void requestQuit();

	// dialogs
	void openDialog(Dialog kind, const std::string& initial = "");
	void closeDialog();
	void handleDialogKey(const KeyEvent& event);
	void submitDialog();
	void runSearch(const std::string& input);
	// mode: -1 = sniff hex/text (legacy/internal), 0 = text
	// field, 1 = hex field (search dialog focus).
	void runSearchMode(const std::string& input, int mode);
	void toggleSearchField();
	void centerCursor(); // goto/search landing: target row centered
	void runSearchAssembler(const std::string& input);
	void runGoto(const std::string& input);
	void runGotoInput(const std::string& input);
	void showMessage(const std::string& text) {
		messageText_ = text;
		if (beepsEnabled_)
			beepRequest_ = true;
		openDialog(Dialog::Message);
	}

	void toggleMode();
	void setMode(Mode mode);
	bool writeBlockTo(const std::string& path);
	void saveOrPrompt();
	bool doSave();
	void enterEditMode();
	void exitEditMode(bool save);
	// One editable field of a section/directory header entry.
	struct EntryField {
		std::string label;
		size_t fileOffset = 0; // doc offset (dir) or raw-relative (section)
		size_t byteWidth = 4;
		bool isName = false;
		bool isAddr = false; // Gl/Loc display applies
	};
	void openHeaderDialog();
	std::vector<EntryField> entryFields() const;
	void ensureSectionsRaw();
	std::vector<std::array<uint8_t, 40>> peSectionEntries() const;
	void commitEntryBuffer();
	void closeEntryEditor(bool removeNew);
	void applySectionsUpdate();
	void openEntryEditor(int kind, size_t index, bool isNew);
	// F9 Files dialog: (re)load a directory into fileEntries_, and
	// later re-apply the current view options, restoring the
	// selection onto the named entry when it survives.
	void loadFilesDir(const std::string& dir);
	void restoreFilesSelection(const std::string& name, bool isUp);
	void pushHistory(size_t offset);
	// Edit-session undo (edit-mode F3): one entry per typed value /
	// xor / fill / truncate, restored in LIFO order.
	struct ByteChange { size_t offset; uint8_t before; uint8_t after; };
	struct UndoEdit {
		std::vector<ByteChange> changes;
		std::optional<DocumentSnapshot> priorData; // truncate restore
		size_t cursor = 0;
	};
	void recordUndo(UndoEdit edit) { undoStack_.push_back(std::move(edit)); }
	void undoEdit();
	// Hiew DatRef (Hex/Text F6) / Refer (Code F6) reference search.
	bool findDataRef(bool fromCursor);
	bool findCodeRef(bool fromCursor);
	bool followOffsetAtCursor(); // Shift+F10 GoCurs
	bool findOtherByte(); // Ctrl+F7 Other
	size_t localNameKey(size_t offset) const;
	std::string localNameAt(size_t offset) const;
	bool relativeJumpAtCursor(); // Shift+F11 (Text mode)
	void shiftF11(); // Shift+F11: hex width (Hex) / branch (Code)
	void toggleHexLineStart(); // '/' in Hex mode
	std::string screenText(); // Alt+P text screenshot
	void printBlockHexdump(); // Shift+F4 PrtBlk
	bool saveStateToFile(const std::string& path); // Ctrl+F10 SavSta
	bool loadStateFromFile(const std::string& path); // /SAV= support
	void applyXor(const std::string& input);
	std::string valueEditPrefill() const;
	void applyFill(const std::string& input);
	void applyReadBlock(const std::string& path);
	void applyInsertBytes(const std::string& input);
	void applyReplaceAll(const std::string& replacementText);
	void applyReplaceAllMode(const std::string& patternInput, int searchMode,
		const std::vector<uint8_t>& replacement);
	void cycleReplaceField(int dir);
	bool evalCalculatorExpr(const std::string& expr);
	void cycleArgFile(int dir);
	void enterBitsEdit(int unit);
	std::string bitsPattern() const;
	bool findRefToVa(uint64_t targetVa, bool fromCursor);
	// Tier 3: assembler line, Crypt interpreter, keyboard macros.
	bool assembleAtCursor(const std::string& text);
	std::string currentDisasmText() const;
	bool applyCryptProgram();
	int validateCryptProgram() const; // first bad line index, -1 if OK
	struct CryptOp {
		bool isReg = false;
		int regIndex = 0;
		int regSize = 4;
		int regShift = 0;
		uint64_t imm = 0;
	};
	struct CryptCmd {
		std::string mn;
		std::vector<CryptOp> args;
	};
	bool parseCryptCmd(const std::string& line, CryptCmd* out) const;
	bool cryptExecOne(const CryptCmd& cmd, std::string* err);
	void traceCryptLine();
	struct Macro {
		std::string name;
		std::vector<KeyEvent> events;
		int delayMs = 0;
		bool loop = false;
		bool failSr = false;
	};
	void playMacro(int idx);
	bool storeMacroToText(int idx, const std::string& path);
	bool loadMacroFromText(int idx, const std::string& path);
	std::vector<ExportInfo> visibleExports() const;
	std::vector<size_t> importOrder() const; // imports[] indices, sorted+filtered
	std::vector<size_t> resourceOrder() const; // resources[] indices, sorted
	// Block colours (Alt+M): coloured ranges persist in a
	// "<path>.cmarkers" sidecar and per buffer.
	struct BlockColor {
		size_t lo = 0, hi = 0;
		int color = 0;
	};
	void applyBlockColor(int color);
	void clearBlockColors();
	bool saveBlockColors(const std::string& path) const;
	bool loadBlockColors(const std::string& path);
	bool loadNamesFromText(const std::string& path);
	bool saveNamesToText(const std::string& path);
	std::vector<size_t> namesRows() const; // offsets in Names-window order
	struct StringHit { size_t offset; std::string text; };
	void rescanStrings();
	std::vector<StringHit> visibleStrings() const;
	void deleteBlock(); // Shift+F2
	void copyBlock(); // Shift+F5 (overwrite at cursor)
	void moveBlock(); // Shift+F6 (copy + delete)
	// Code-view branch keys: direct-branch target of an instruction
	// and the assignments for the currently visible page.
	struct BranchMark {
		char key = 0; // shortcut key, or 'X' for an external target
		size_t instrOffset = 0;
		size_t target = 0; // file offset (unused when external)
		bool external = false; // absolute target outside the file
	};
	std::optional<uint64_t> branchTargetVa(const Instruction& ins) const;
	std::optional<size_t> branchTarget(const Instruction& ins) const;
	std::vector<BranchMark> visibleBranches();
	// Display name for a VA: user names, then PE imports (IAT slot),
	// PE exports, ELF symbols. Nullopt when the VA has no name.
	std::optional<std::string> resolveVaName(uint64_t va) const;

	// Multi-file buffers (Tab cycling, Alt+F10 Leave): switching
	// files saves/restores per-file document + view state.
	std::string bufferKeyFor(const std::string& path) const;
	void saveBufferState(const std::string& key);
	bool switchToBuffer(const std::string& key);
	bool openOrSwitchToFile(const std::string& path);
	void leaveCurrentBuffer();
	void reloadCurrentFile();

	// Text wrap / line-feed helpers (Text view F2/F6).
	size_t textLineStart(size_t pos) const;
	size_t textLineContentEnd(size_t lineStart) const;
	size_t textNextLineStart(size_t lineStart) const;
	size_t wrappedRowStart(size_t offset) const;
	size_t nextWrappedRowStart(size_t rowStart) const;
	size_t prevWrappedRowStart(size_t rowStart) const;
	size_t prevTextLineStart(size_t lineStart) const;
	// Visual-row helpers dispatching on textWrap_ (Text view is
	// always line-aware; Wrap only continues long lines).
	size_t textRowStartFor(size_t offset) const;
	size_t textNextRowStart(size_t rowStart) const;
	size_t textPrevRowStart(size_t rowStart) const;
	size_t textRowAdvance(size_t rowStart, int rows) const;
	void moveTextRow(int rows, const KeyEvent& event);

	// Shift+F9 offsets table under the cursor.
	std::vector<std::pair<std::string, size_t>> offsetTableRows() const;

	// Per-view bookmark stacks (max 8 each), Hiew '+'/'-'/Alt+digit.
	std::vector<size_t>& bookmarks() {
		return bookmarks_[mode_ == Mode::Hex ? 0
			: mode_ == Mode::Disasm ? 1 : 2];
	}
	int& bookmarkCurrent() {
		return bookmarkCurrent_[mode_ == Mode::Hex ? 0
			: mode_ == Mode::Disasm ? 1 : 2];
	}
	void repeatSearch();
	void resyncDisasm();
	void refreshExecutableMetadata();
	void invalidateDisasmFrom(size_t offset);
	size_t preferredDisasmStart() const;
	std::optional<size_t> entryFileOffset() const;
	uint64_t displayAddressForOffset(size_t offset) const;
	uint64_t basedAddressForOffset(size_t offset) const;
	std::vector<int64_t> buildBaseEntries() const;
	void recordBase(int64_t value);

	// character entry
	void handleCharInput(const KeyEvent& event);
	void copySelection();

	// disassembler instruction cache (decoded from offset 0 on demand;
	// fine for v1, a streaming decoder is a documented TODO)
	void clearDisasmCache() { disasmCache_.clear(); }
	void ensureDisasmUpTo(size_t offset);
	void ensureDisasmCount(size_t count);
	void decodeNext(size_t offset);
	// Decode one instruction at offset from a small windowed
	// read (paged-safe; no contiguous document required).
	Instruction decodeAtOffset(size_t offset, uint64_t addr) const;
	size_t instrIndexForOffset(size_t offset);
	void ensureDisasmVisible();
	void moveInstrBy(long long delta, const KeyEvent& event);

	Document doc_;
	Disassembler disassembler_;
	ExecutableInfo executable_;
	std::unordered_set<size_t> relocOffsets_; // PE fixups (Code highlight)

	Mode mode_ = Mode::Hex;
	bool asciiFocus_ = false; // false: hex pane, true: ascii pane
	bool editMode_ = false; // F3 edit mode (was editEnabled_)
	int disasmMode_ = 64; // opcode size 16/32/64 (Ctrl+F1 cycles)
	int disasmArch_ = 0; // 0=x86, 1=ARM, 2=ARM64 (Shift+F1 toggles x86<->ARM)
	bool thumbMode_ = false; // ARM: Thumb instead of A32 (Ctrl+F1)
	bool bitsEdit_ = false; // edit-mode F4/F5/F6 bit-edit mode
	int bitsUnit_ = 1; // bit-edit unit in bytes: 1/2/4
	size_t bitsPos_ = 0; // bit position within the unit (0 = MSB of first byte)
	std::map<size_t, uint8_t> bitsOriginals_; // byte -> value before bits edits
	uint64_t calcResult_ = 0; // calculator accumulator (Alt+=), stateful
	std::string lastSearchText_; // raw last search input (wildcard repeat)
	std::string replacePatternText_; // Ctrl+F3 search ASCII slot
	std::string replaceSearchHexText_; // Ctrl+F3 search Hex slot
	std::string replaceValueText_; // Ctrl+F3 replacement ASCII slot
	std::string replaceReplHexText_; // Ctrl+F3 replacement Hex slot
	int replaceFocus_ = 0; // 0 search ASCII, 1 search Hex, 2 repl ASCII, 3 repl Hex
	bool replaceSearchHex_ = false; // search section mode (hex field last used)
	bool replaceReplHex_ = false; // replacement section mode
	std::vector<std::string> argFiles_; // command-line files (Ctrl+F11/F12)
	bool versionRequested_ = false; // -v/--version seen by applyCommandLine
	bool hexFixedWidth_ = false; // Shift+F11: fixed 16-byte hex rows
	std::optional<size_t> hexLineReturn_; // '/' Hex line-begin return point
	std::string savPath_; // pending /SAV=<state file> for first openFile
	bool openAtEnd_ = false; // pending /o<mode>=END switch
	std::optional<uint64_t> pendingGoto_; // pending /o<mode>=<offset|VA>
	bool pendingGotoVa_ = false;
	bool filesSubdirSearch_ = false; // /s: Files filter searches subdirs
	std::optional<Mode> initialMode_; // pending /oc|/oh|/ot switch
	bool openAtEntry_ = false; // pending /oep switch
	// Timed macro playback queue (delayMs > 0 macros).
	struct MacroPending {
		uint64_t dueMs = 0;
		KeyEvent event;
	};
	std::vector<MacroPending> macroQueue_;
	Macro macroLoop_; // active looping macro for timed playback
	int macroLoopIter_ = 0;
	bool macroTicking_ = false; // true while tickMacros dispatches
	bool macroArmed_ = false; // queue due times rebased to the clock
	bool macroWasRecording_ = false;
	uint64_t macroLastDue_ = 0;
	size_t argIndex_ = 0;
	bool displayVa_ = true; // Alt+F1: show VA (true) or file offset
	bool insertMode_ = false; // Ins: insert (true) vs overwrite typing/block ops
	bool textWrap_ = false; // Text view F2: wrap long lines
	bool textTabExpand_ = false; // Text view: expand tabs (Auto per file)
	int lineFeedMode_ = 0; // Text F6: 0 LF, 1 CRLF, 2 CR
	int xlatIndex_ = 0; // Alt+F8 table: 0 AsIs 1 CP437 2 Latin1 3 CP1251 4 UnicodeEven 5 UnicodeOdd 6 Utf8
	int xlatDialogIndex_ = 0; // Xlat dialog selection
	size_t helpIndex_ = 0; // Help dialog selected line
	int xlatCustomCodepage_ = 0; // F4 CodePg (Unicode only): 0 none, 1 CP437, 2 Latin1, 3 CP1251
	int xlatChartTable_ = 1; // Xlat chart preview table (single-byte)
	int xlatChartFg_ = 15; // chart foreground colour index (DOS palette)
	int xlatChartBg_ = 1; // chart background colour index
	int asmContext_ = 0; // Assembler dialog: 0 = assemble at cursor, 1 = search
	bool asmReplaceAll_ = false; // assembler prefill selected: first char replaces it
	bool searchFailed_ = false; // set by runSearch miss (macro FailSr)
	// Crypt dialog state (program lines are plain text, parsed on apply).
	std::vector<std::string> cryptProgram_;
	size_t cryptSelect_ = 0;
	size_t cryptIp_ = 0; // execution start line (Plus/Minus)
	int cryptSize_ = 1; // unit size bytes: 1/2/4/8 (F2)
	bool cryptForward_ = true; // F3 direction
	bool cryptFileStore_ = true; // CryptFile dialog mode
	int valueEditBytes_ = 4; // ValueEdit dialog: 4 = Dword, 8 = Qword
	uint64_t cryptRegs_[16] = {};
	// Keyboard macros (9 slots; slot 0 is the recording target).
	Macro macros_[9];
	bool recording_ = false;
	bool playing_ = false;
	size_t macroIndex_ = 0; // manager selection
	int macroPromptKind_ = 0; // MacroPrompt: 0 rename, 1 delay
	bool macroFileStore_ = true;
	int macroFileIndex_ = 0;
	bool searchReverse_ = false; // Alt+F7 / search-dialog F2
	bool searchHexFocus_ = false; // search dialog: false=ASCII, true=Hex field
	bool searchNoCase_ = false; // search dialog: case-insensitive text
	bool searchBlockScope_ = false; // search-dialog F4: limit to block
	int searchParity_ = -1; // search-dialog F6: UTF-16 even/odd, -1 any
	std::vector<UndoEdit> undoStack_; // edit-session undo (edit F3)

	size_t cursor_ = 0;
	size_t topOffset_ = 0; // first visible byte (hex/text modes)
	size_t topInstr_ = 0; // first visible instruction index (disasm mode)
	int bytesPerRow_ = 16;
	int visibleRows_ = 24;

	std::optional<size_t> anchor_; // selection anchor byte offset
	std::string pendingHex_; // hex digits typed for the current edit unit
	std::vector<std::string> gotoHistory_; // F5 entries (PgDn in dialog)
	size_t gotoHistoryIndex_ = 0; // cycling position in the goto dialog
	// Per-view bookmark stacks (Hex/Disasm/Text), max 8 each.
	std::vector<size_t> bookmarks_[3];
	int bookmarkCurrent_[3] = { -1, -1, -1 };

	Dialog dialog_ = Dialog::None;
	std::string dialogInput_;
	size_t promptCursor_ = 0; // byte index into dialogInput_
	bool promptInsert_ = true; // StringEdit insert mode
	size_t sectionsDialogIndex_ = 0; // selection in the Sections dialog
	int headerPage_ = 0; // F8 dialog: 0 fields, 1 sections (F6), 2 imports (F7)
	int64_t baseOffset_ = 0; // Ctrl+F5 Basing constant
	bool baseActive_ = false; // based display mode engaged
	std::vector<int64_t> baseHistory_; // bases in use order (duplicates kept)
	int baseIndex_ = 0; // Base dialog selection
	bool baseEditing_ = false; // Base dialog inline edit active
	std::string baseEditText_;
	size_t oldHdrOffset_ = 0; // OldHdr (page 10) MZ header offset (F11/F12 Prev/Next)
	bool dirShowRva_ = true; // F8 Dir page (9): show RVA vs file offset (F5)
	bool sectionsShowOffset_ = true; // sections page: jump/display by file offset (F6) vs RVA (F5)
	// Sections editing session (PE): raw 40-byte header copies,
	// mutated by Add/Clear/Delete/entry-editor, written back on
	// Update (SaveConfirm). Empty = not editing.
	std::vector<std::array<uint8_t, 40>> sectionsRaw_;
	bool sectionsDirty_ = false;
	// Header entry editor (sections F3/F4, Dir F3) state is
	// declared with the EntryField struct near openHeaderDialog().
	int entryEditKind_ = 0; // 0 = section, 1 = directory
	size_t entryEditIndex_ = 0;
	size_t entryEditField_ = 0;
	std::string entryEditBuffer_;
	bool entryEditGl_ = false; // global (VA) vs local (RVA) display
	bool entryEditIsNew_ = false; // section added via F4 (Esc removes it)
	size_t importDialogIndex_ = 0;
	bool importDllsOnly_ = false;
	int importSort_ = 0;
	bool importDelayOnly_ = false; // import page F8: delay imports only
	int exportSort_ = 0; // export page: 0 ordinal, 1 offset, 2 name
	int resourceSort_ = 3; // resource page: 0 type, 1 offset, 2 size, 3 directory (Hiew opens in directory order)
	bool resourceShowOffset_ = true; // resource page Tab toggle: file offset vs VA
	std::string importFilter_; // import page F9/F10 name/DLL filter
	bool importFilterDll_ = false; // filter applies to DLL when true
	std::string exportFilter_; // export page F9 name filter
	bool tlsView_ = false; // header page: false = exports/symbols, true = TLS
	std::string messageText_; // body of Message/Help dialogs

	// F9 Files dialog state. fileEntries_ holds the raw directory
	// listing; fileList() applies hidden/filter/sort for display.
	std::string filesDir_;
	std::vector<FileEntry> fileEntries_;
	bool filesDirError_ = false; // directory could not be read
	size_t filesIndex_ = 0; // selection into fileList()
	int filesSort_ = 0; // 0 name, 1 ext, 2 time, 3 size, 4 unsorted
	bool filesReverse_ = false;
	bool filesShowHidden_ = true; // Hiew shows dotfiles by default (F2 toggles)
	bool filesHistoryMode_ = false; // F9 inside Files: recent-files list
	std::string filesFilter_; // "*.txt"-style mask (see fileList())
	std::vector<std::string> fileHistory_; // recently opened paths, newest first
	std::vector<std::string> markedHistory_; // FilHis marks (F5/Ctrl+F5)
	bool filesFullPath_ = true; // FilHis F2: full path vs basename rows

	// Names/comments for the current file (per-buffer, persisted to
	// a "<path>.names" text sidecar when saved/loaded explicitly).
	std::map<size_t, NameEntry> names_;
	std::map<size_t, NameEntry> localNames_; // Alt+F12 section-local names
	bool nameEditLocal_ = false; // NameEdit stores local (Alt+F12)
	std::vector<BlockColor> blockColors_;
	int blockColorDialogIndex_ = 0; // Alt+M colour selection
	std::vector<std::string> storedDirs_ = { "", "", "", "" }; // FileList Ctrl+F1..F8
	bool filesKeepState_ = false; // FileList Ctrl+F9 Sta___ toggle (state kept)
	char32_t lastFastChar_ = 0; // FastKey quick-search repeat ('*')
	std::string filesTypePrefix_; // FastKey Tab-completion prefix (Files)
	size_t namesIndex_ = 0; // Names window selection
	int namesSort_ = 0; // 0 local offset, 1 global VA, 2 by name
	bool namesShowComments_ = true; // Names window F2
	bool namesShiftVa_ = false; // Names window F6: show VA column
	std::string namesFilter_; // Names window F9 filter
	bool namesFileStore_ = true; // NamesFile dialog: true=store, false=load

	// Strings dialog (Alt+F6) state + cached scan results.
	size_t stringsMinLen_ = 4;
	int stringsType_ = 0; // 0 ASCII, 1 Unicode even, 2 Unicode odd
	bool stringsShowOffsets_ = true;
	std::string stringsFilter_;
	size_t stringsIndex_ = 0;
	std::vector<StringHit> stringsCache_;

	int opcodePad_ = 0; // Ctrl+Left/Right: extra opcode-column cells
	size_t colShift_ = 0; // Ctrl+Left/Right in Hex/Text: first column shown
	size_t offsetsIndex_ = 0; // Shift+F9 dialog selection
	int offsetsWinSize_ = 4; // Shift+F9 value size under cursor (Tab cycles)
	std::optional<size_t> lastFoundOffset_; // search-dialog F5 GoLast

	// Open-file buffers for Tab cycling / Alt+F10 Leave.
	struct BufferState {
		Document doc;
		size_t cursor = 0;
		Mode mode = Mode::Hex;
		size_t topOffset = 0;
		bool asciiFocus = false;
		std::map<size_t, NameEntry> names;
		std::vector<BlockColor> colors;
	};
	std::map<std::string, BufferState> buffers_;
	std::vector<std::string> bufferOrder_;
	std::string currentBufferKey_;

	std::string message_; // transient status-bar message
	bool quitRequested_ = false;
	bool quitAfterSave_ = false; // Quit dialog Y with no path: quit after SaveAs
	std::optional<std::string> clipboardRequest_;
	bool beepsEnabled_ = true; // Alt+B toggles error beeps
	bool beepRequest_ = false; // drained via takeBeepRequest()
	bool signDisplacement_ = true; // Alt+D (ini default On)
	bool signImmediate_ = false; // Alt+I (ini default Off)
	bool shortImmed_ = true; // Alt+T (ini default On)
	bool highlightCodePart_ = false; // Alt+L
	bool naked_ = false; // Alt+F11: hide import names in Code
	bool scanStepCommand_ = true; // Alt+F9 (ini default Command)

	// last search (F7 reopens the dialog prefilled with it)
	std::vector<uint8_t> lastSearch_;
	std::vector<size_t> history_; // Backspace back-jump stack
	std::optional<DocumentSnapshot> editSnapshot_;
	// '*' block state (Hiew cycle: '*' starts live marking from
	// anchor_, '*' again freezes [blockLo_, blockHi_], '*' a
	// third time clears). anchor_ stays set while frozen;
	// shift-extending reopens the live range from anchor_.
	bool blockClosed_ = false;
	size_t blockLo_ = 0, blockHi_ = 0;

	std::vector<Instruction> disasmCache_;
	size_t disasmStartOffset_ = 0; // first byte the cache decodes from

	// Held-key repeat (navigation keys only). Set on the initial press
	// via handleKey (with event.repeat cleared by the frontend for the
	// first press); tickRepeat() replays it after a delay.
	Key repeatKey_ = Key::None;
	KeyEvent repeatEvent_;
	uint64_t repeatStartMs_ = 0;
	uint64_t repeatNextMs_ = 0;
	uint64_t repeatDelayMs_ = 400;
	uint64_t repeatIntervalMs_ = 55; // 0 = repeat disabled
	bool repeatCompositor_ = false; // compositor is repeating for us
};

} // namespace xiew

#endif // XIEW_EDITOR_H
