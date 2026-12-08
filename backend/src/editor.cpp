// Editor controller: all editing behavior lives here, independent of any
// GUI toolkit. Rendering frontends read the small view-model surface
// (visibleLines/statusLine/dialog state) and feed back KeyEvents.

#include "xiew/editor.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <fstream>

namespace xiew {

namespace {

std::string hexU64(uint64_t value, bool upper) {
	char buffer[32];
	std::snprintf(buffer, sizeof(buffer), upper ? "0x%llX" : "0x%llx",
		static_cast<unsigned long long>(value));
	return buffer;
}

std::string hexOffset(size_t value) {
	char buffer[32];
	std::snprintf(buffer, sizeof(buffer), "%08zX", value);
	return buffer;
}

int hexDigitValue(char32_t ch) {
	if (ch >= U'0' && ch <= U'9')
		return static_cast<int>(ch - U'0');
	if (ch >= U'a' && ch <= U'f')
		return static_cast<int>(ch - U'a') + 10;
	if (ch >= U'A' && ch <= U'F')
		return static_cast<int>(ch - U'A') + 10;
	return -1;
}

bool parseHex(const std::string& text, size_t* value) {
	if (text.empty())
		return false;
	size_t result = 0;
	for (char c : text) {
		int digit = hexDigitValue(static_cast<char32_t>(c));
		if (digit < 0)
			return false;
		result = result * 16 + static_cast<size_t>(digit);
	}
	*value = result;
	return true;
}

std::string hexPattern(const std::vector<uint8_t>& bytes) {
	std::string out;
	char buffer[4];
	for (size_t i = 0; i < bytes.size(); ++i) {
		if (i)
			out += ' ';
		std::snprintf(buffer, sizeof(buffer), "%02X",
			static_cast<unsigned int>(bytes[i]));
		out += buffer;
	}
	return out;
}

bool parseHexPattern(const std::string& text,
	std::vector<uint8_t>* bytes) {
	bytes->clear();
	int high = -1;
	for (char c : text) {
		if (c == ' ' || c == '\t')
			continue;
		int digit = hexDigitValue(static_cast<char32_t>(c));
		if (digit < 0)
			return false;
		if (high < 0) {
			high = digit;
		} else {
			bytes->push_back(static_cast<uint8_t>((high << 4) | digit));
			high = -1;
		}
	}
	return !bytes->empty() && high < 0;
}

} // namespace

Editor::Editor() = default;

bool Editor::openFile(const std::string& path) {
	if (!doc_.load(path))
		return false;
	refreshExecutableMetadata();
	resetAfterOpen();
	return true;
}

void Editor::refreshExecutableMetadata() {
	executable_ = parseExecutable(doc_.data());
	disasm64_ = executable_.is64Bit ||
		(!executable_.valid() && disasm64_);
	disasmCache_.clear();
	// No entry-point anchoring here: code view anchors at the
	// viewport top when entered (see setMode). Keep 0 until then.
	disasmStartOffset_ = 0;
	topInstr_ = 0;
}

std::optional<uint64_t> Editor::addressForOffset(size_t offset) const {
	if (!executable_.valid())
		return std::nullopt;
	return fileOffsetToAddress(executable_, offset);
}

uint64_t Editor::displayAddressForOffset(size_t offset) const {
	if (auto va = addressForOffset(offset))
		return *va;
	// Outside any section (PE/ELF headers): Hiew still shows VAs
	// (imageBase + offset). Fall back to that so the gutter reads
	// .00400000: instead of .00000000: for typical PE files.
	if (executable_.valid() && executable_.imageBase != 0)
		return executable_.imageBase + static_cast<uint64_t>(offset);
	return static_cast<uint64_t>(offset);
}

std::optional<size_t> Editor::entryFileOffset() const {
	if (!executable_.valid() || executable_.entryPoint == 0)
		return std::nullopt;
	return addressToFileOffset(executable_, executable_.entryPoint);
}

size_t Editor::preferredDisasmStart() const {
	if (auto entry = entryFileOffset())
		return *entry;
	if (executable_.valid()) {
		if (const SectionInfo* sec =
			executable_.firstExecutableSection())
			return static_cast<size_t>(sec->fileOffset);
	}
	return 0;
}

bool Editor::gotoEntryPoint() {
	auto entry = entryFileOffset();
	if (!entry)
		return false;
	cursor_ = std::min(*entry, doc_.size() - 1);
	clearSelection();
	// Always re-anchor the disassembly at the entry point so the next
	// code-view entry (or a visible code view) starts there. Plain
	// mode switching anchors at the viewport top instead (setMode).
	disasmStartOffset_ = *entry;
	disasmCache_.clear();
	topInstr_ = 0;
	ensureVisible();
	message_ = "Entry " + hexU64(executable_.entryPoint, true);
	return true;
}

bool Editor::gotoSection(size_t sectionIndex) {
	if (sectionIndex >= executable_.sections.size())
		return false;
	const SectionInfo& sec = executable_.sections[sectionIndex];
	if (sec.fileSize == 0 || sec.fileOffset >= doc_.size())
		return false;
	cursor_ = static_cast<size_t>(sec.fileOffset);
	clearSelection();
	disasmStartOffset_ = cursor_;
	disasmCache_.clear();
	topInstr_ = 0;
	ensureVisible();
	message_ = "Section " + sec.name;
	return true;
}

void Editor::invalidateDisasmFrom(size_t offset) {
	disasmCache_.erase(
		std::remove_if(disasmCache_.begin(), disasmCache_.end(),
			[&](const Instruction& ins) {
				return ins.offset >= offset;
			}),
		disasmCache_.end());
	if (offset < disasmStartOffset_) {
		disasmStartOffset_ = offset;
		disasmCache_.clear();
		topInstr_ = 0;
	}
}

void Editor::resetAfterOpen() {
	cursor_ = 0;
	topOffset_ = 0;
	topInstr_ = 0;
	asciiFocus_ = false;
	anchor_.reset();
	pendingNibble_ = -1;
	editMode_ = false;
	editSnapshot_.reset();
	history_.clear();
	disasmCache_.clear();
	disasmStartOffset_ = 0;
	headerPage_ = 0;
	sectionsDialogIndex_ = 0;
	lastSearch_.clear();
	message_.clear();
	dialog_ = Dialog::None;
	dialogInput_.clear();
	messageText_.clear();
	clipboardRequest_.reset();
	quitRequested_ = false;
}

void Editor::setViewport(int bytesPerRow, int visibleRows) {
	bytesPerRow_ = std::max(1, bytesPerRow);
	visibleRows_ = std::max(0, visibleRows);
	ensureVisible();
}

const char* Editor::modeName() const {
	switch (mode_) {
	case Mode::Hex: return "Hex";
	case Mode::Disasm: return "Disasm";
	case Mode::Text: return "Text";
	}
	return "Hex";
}

std::string Editor::titleText() const {
	if (executable_.valid()) {
		// Hiewix top bar: "PE .00400000" style format + VA marker.
		std::string fmt = executable_.format ==
				ExecutableFormat::Elf ? "ELF" : "PE";
		char buf[64];
		uint64_t va = displayAddressForOffset(cursor_);
		std::snprintf(buf, sizeof(buf), "%s .%08llX", fmt.c_str(),
			static_cast<unsigned long long>(va));
		std::string title = buf;
		if (doc_.modified())
			title += " [+modified]";
		return title;
	}
	std::string name = doc_.path().empty() ? "[noname]" : doc_.path();
	std::string title = name;
	if (doc_.modified())
		title += " [+modified]";
	return title;
}

// Filename (basename) and flag letters for the Hiew-style top bar.
namespace {
std::string baseName(const std::string& path) {
	size_t slash = path.find_last_of("/\\");
	return slash == std::string::npos ? path : path.substr(slash + 1);
}
} // namespace

std::string Editor::topBarLeft() const {
	std::string name = doc_.path().empty() ? "[noname]"
		: baseName(doc_.path());
	std::string out = " " + name;
	// Hiew flags: F = edit mode, R = read-only, O/W in insert/overwrite
	// (xiew is overwrite-only), '+' = modified.
	if (editMode_)
		out += " F";
	if (!editMode_)
		out += " R";
	if (anchor_)
		out += " *";
	if (doc_.modified())
		out += " [+]";
	// Bookmark stack dashes, one per saved location (max 8 shown).
	if (!history_.empty()) {
		out += "  ";
		size_t n = std::min<size_t>(history_.size(), 8);
		for (size_t i = 0; i < n; ++i)
			out += "-";
	}
	return out;
}

std::string Editor::topBarRight() const {
	if (!executable_.valid())
		return modeName();
	std::string fmt = executable_.format == ExecutableFormat::Elf
		? "ELF" : "PE";
	char buf[96];
	uint64_t va = displayAddressForOffset(cursor_);
	std::snprintf(buf, sizeof(buf), "%s .%08llX", fmt.c_str(),
		static_cast<unsigned long long>(va));
	std::string out = buf;
	if (const SectionInfo* sec =
		executable_.sectionForOffset(cursor_)) {
		out += " | ";
		out += sec->name;
	}
	return out;
}

std::string Editor::statusLine() const {
	std::string status = modeName();
	status += " | ";

	char buffer[160];
	uint64_t displayAddr = displayAddressForOffset(cursor_);
	if (mode_ == Mode::Disasm) {
		std::snprintf(buffer, sizeof(buffer), "Offset: %s  Addr: %s",
			hexOffset(cursor_).c_str(),
			hexU64(displayAddr, true).c_str());
	} else {
		std::snprintf(buffer, sizeof(buffer), "Offset: %s  Byte: 0x%02X",
			hexOffset(cursor_).c_str(),
			doc_.empty() ? 0 : static_cast<unsigned int>(
				doc_.byteAt(cursor_)));
	}
	status += buffer;

	if (executable_.valid()) {
		if (const SectionInfo* sec =
			executable_.sectionForOffset(cursor_)) {
			status += "  Sec: ";
			status += sec->name;
		}
		if (displayAddr != cursor_) {
			char addrBuf[32];
			std::snprintf(addrBuf, sizeof(addrBuf), "  VA: %s",
				hexU64(displayAddr, true).c_str());
			status += addrBuf;
		}
	}

	std::snprintf(buffer, sizeof(buffer), "  File: %zu bytes",
		doc_.size());
	status += buffer;
	if (editorModeReadOnly())
		status += "  READ-ONLY";
	if (doc_.modified())
		status += "  [+]";
	if (mode_ == Mode::Disasm)
		status += std::string("  ") + archName();
	if (executable_.valid() && executable_.entryPoint != 0) {
		status += "  Entry: ";
		status += hexU64(executable_.entryPoint, true);
	}
	return status;
}

std::string Editor::dialogTitle() const {
	switch (dialog_) {
	case Dialog::Goto: return "Go to offset";
	case Dialog::Search: return "Search";
	case Dialog::SaveAs: return "Save As";
	case Dialog::Sections: return executable_.description.empty()
		? "Headers" : executable_.description;
	case Dialog::WriteBlock: return "Write block";
	case Dialog::ModeMenu: return "Mode";
	case Dialog::OpenFile: return "Open file";
	case Dialog::Message: return "xiew";
	case Dialog::Help: return "Help";
	case Dialog::Quit: return "Quit";
	case Dialog::None: return "";
	}
	return "";
}

std::string Editor::dialogPrompt() const {
	switch (dialog_) {
	case Dialog::Goto:
		return "Enter hexadecimal offset or VA (Enter=go, Esc=cancel): ";
	case Dialog::Search:
		return "Hex pattern (e.g. DE AD BE EF), Enter=search next: ";
	case Dialog::SaveAs:
		return "File name (Enter=save, Esc=cancel): ";
	case Dialog::WriteBlock:
		return "Write block to file (Enter=write, Esc=cancel): ";
	case Dialog::OpenFile:
		return "Open file (Enter=open, Esc=cancel): ";
	default:
		return "";
	}
}

const ImportInfo* Editor::selectedImport() const {
	if (executable_.imports.empty())
		return nullptr;
	size_t idx = std::min(importDialogIndex_,
		executable_.imports.size() - 1);
	return &executable_.imports[idx];
}

std::vector<Editor::KeyBarItem> Editor::dialogKeyBar() const {
	if (dialog_ != Dialog::Sections)
		return {};
	bool pe = executable_.format == ExecutableFormat::Pecoff;
	if (headerPage_ == 2) {
		// Import table page (Hiewix F8 -> F7).
		return {
			{ 1, "Help", pe },
			{ 2, "", false },
			{ 3, "byOrd", true },
			{ 4, "byName", true },
			{ 5, "byDll", true },
			{ 6, "", false },
			{ 7, "DLLs", true },
			{ 8, "Delay", pe },
			{ 9, "FtName", true },
			{ 10, "FtDll", true },
			{ 11, "Refer", true },
			{ 12, "RefAny", true },
		};
	}
	if (headerPage_ == 1) {
		// Section/object table page (Hiewix F6 inside F8).
		return {
			{ 1, "Help", pe },
			{ 2, "Flags", false },
			{ 3, "Edit", true },
			{ 4, "GoHdr", false },
			{ 5, "Entry", true },
			{ 6, "ObjTbl", true },
			{ 7, "Import", pe },
			{ 8, "OldHdr", pe },
			{ 9, "Export", pe },
			{ 10, "Dir", true },
			{ 11, "Tls", pe },
			{ 12, "Resour", pe },
		};
	}
	return {
		{ 1, "Help", pe },
		{ 2, "Flags", false },
		{ 3, "Edit", true },
		{ 4, "GoHdr", false },
		{ 5, "Entry", true },
		{ 6, "ObjTbl", pe },
		{ 7, "Import", pe },
		{ 8, "OldHdr", pe },
		{ 9, "Export", pe },
		{ 10, "Quit", true },
		{ 11, "Hem", false },
		{ 12, "Resour", pe },
	};
}

void Editor::openHeaderDialog() {
	headerPage_ = 0;
	sectionsDialogIndex_ = 0;
	if (const SectionInfo* current =
		executable_.sectionForOffset(cursor_)) {
		sectionsDialogIndex_ = static_cast<size_t>(
			current - executable_.sections.data());
	}
	openDialog(Dialog::Sections);
}

std::string Editor::dialogText() const {
	if (dialog_ == Dialog::Sections && headerPage_ == 2) {
		if (!executable_.valid())
			return "Not an ELF or PE file.";
		// Import table (Hiewix F8 -> F7): "ordinal Name | DLL".
		// Sort is presentation-only here: the full list is emitted
		// in the active order; selection tracks importDialogIndex_.
		std::vector<size_t> order(executable_.imports.size());
		for (size_t i = 0; i < order.size(); ++i)
			order[i] = i;
		auto& imps = executable_.imports;
		if (importSort_ == 1) {
			std::sort(order.begin(), order.end(),
				[&](size_t a, size_t b) {
					return imps[a].name < imps[b].name;
				});
		} else if (importSort_ == 2) {
			std::sort(order.begin(), order.end(),
				[&](size_t a, size_t b) {
					if (imps[a].dll != imps[b].dll)
						return imps[a].dll < imps[b].dll;
					return imps[a].name < imps[b].name;
				});
		}
		// Ordinal-sorted view stays in descriptor order (already
		// grouped by DLL with ascending hints in practice).
		std::string out;
		char buf[256];
		if (importDllsOnly_) {
			// One row per DLL (first-seen order).
			std::vector<std::string> seen;
			for (size_t idx : order) {
				if (std::find(seen.begin(), seen.end(),
					imps[idx].dll) == seen.end())
					seen.push_back(imps[idx].dll);
			}
			for (size_t i = 0; i < seen.size(); ++i) {
				char marker = i == importDialogIndex_ ? '>' : ' ';
				std::snprintf(buf, sizeof(buf), "%c %s\n",
					marker, seen[i].c_str());
				out += buf;
			}
			if (seen.empty())
				out = "No imports\n";
			return out;
		}
		for (size_t pos = 0; pos < order.size(); ++pos) {
			const ImportInfo& imp = imps[order[pos]];
			char marker = pos == importDialogIndex_ ? '>' : ' ';
			std::string label = imp.byOrdinal
				? "#" + std::to_string(imp.ordinal)
				: imp.name;
			std::snprintf(buf, sizeof(buf), "%c %4llu %-34s | %s\n",
				marker,
				static_cast<unsigned long long>(imp.ordinal),
				label.c_str(), imp.dll.c_str());
			out += buf;
		}
		if (order.empty())
			out = "No imports\n";
		return out;
	}
	if (dialog_ == Dialog::Sections && headerPage_ == 1) {
		if (!executable_.valid())
			return "Not an ELF or PE file.";
		// Section/object table page (Hiewix F8 then F6): one row per
		// section, selected row marked '>'. Full list (frontend
		// scrolls/clips); fields mirror section headers / segments.
		std::string out = executable_.description + "\n\n";
		out += "Name         VA           VirtSize     FileOff      FileSize   Attrs\n";
		char buf[256];
		for (size_t i = 0; i < executable_.sections.size(); ++i) {
			const SectionInfo& sec = executable_.sections[i];
			char marker = i == sectionsDialogIndex_ ? '>' : ' ';
			std::snprintf(buf, sizeof(buf),
				"%c %-12s %08llX     %08llX     %08llX     %08llX   %s%s%s\n",
				marker, sec.name.c_str(),
				static_cast<unsigned long long>(sec.virtualAddress),
				static_cast<unsigned long long>(sec.virtualSize),
				static_cast<unsigned long long>(sec.fileOffset),
				static_cast<unsigned long long>(sec.fileSize),
				sec.executable ? "X" : "-",
				sec.writable ? "W" : "-",
				sec.readable ? "R" : "-");
			out += buf;
		}
		out += "\nUp/Down/PgUp/PgDn select, Enter jump, F8 fields, Esc close";
		return out;
	}
	if (dialog_ == Dialog::Sections) {
		if (!executable_.valid())
			return "Not an ELF or PE file.";
		// Header fields (two columns), like the Hiewix F8 dialog.
		std::string out;
		auto pad = [](const std::string& s, size_t width) {
			return s.size() < width
				? s + std::string(width - s.size(), ' ') : s;
		};
		size_t rows = std::max(executable_.headerLeft.size(),
			executable_.headerRight.size());
		for (size_t i = 0; i < rows; ++i) {
			std::string left, right;
			if (i < executable_.headerLeft.size()) {
				auto& f = executable_.headerLeft[i];
				left = pad(f.label, 26) + f.value;
			}
			if (i < executable_.headerRight.size()) {
				auto& f = executable_.headerRight[i];
				right = pad(f.label, 24) + f.value;
			}
			out += pad(left, 44);
			out += "| ";
			out += right;
			out += "\n";
		}
		char buf[192];
		std::snprintf(buf, sizeof(buf),
			"Entry: %s  ImageBase: %s\n\n",
			hexU64(executable_.entryPoint, true).c_str(),
			hexU64(executable_.imageBase, true).c_str());
		out += buf;
		out += "Name       VA           VirtSize     FileOff      FileSize   Attrs\n";
		for (size_t i = 0; i < executable_.sections.size(); ++i) {
			const SectionInfo& sec = executable_.sections[i];
			char marker = i == sectionsDialogIndex_ ? '>' : ' ';
			std::snprintf(buf, sizeof(buf),
				"%c %-10s %08llX     %08llX     %08llX     %08llX   %s%s%s\n",
				marker, sec.name.c_str(),
				static_cast<unsigned long long>(sec.virtualAddress),
				static_cast<unsigned long long>(sec.virtualSize),
				static_cast<unsigned long long>(sec.fileOffset),
				static_cast<unsigned long long>(sec.fileSize),
				sec.executable ? "X" : "-",
				sec.writable ? "W" : "-",
				sec.readable ? "R" : "-");
			out += buf;
		}
		out += "\nUp/Down select, Enter jump, Esc close";
		return out;
	}
	if (dialog_ == Dialog::ModeMenu) {
		auto mark = [&](Mode m) {
			return mode_ == m ? "> " : "  ";
		};
		return std::string(mark(Mode::Hex)) + "Hex\n" +
			mark(Mode::Disasm) + "Code (disassembly)\n" +
			mark(Mode::Text) + "Text\n\n" +
			"Up/Down + Enter to select, Esc close";
	}
	if (dialog_ == Dialog::Message)
		return messageText_;
	if (dialog_ == Dialog::Help) {
		return
			"Hiew keys (read mode by default; F3 = edit mode)\n"
			"\n"
			"Enter  Cycle Hex / Code / Text mode\n"
			"F3     Enter edit mode (Esc discard, F9 save+exit)\n"
			"F5     Goto offset/VA (+/- relative, .VA), hex default\n"
			"F7     Search hex/text pattern (Tab toggles in dialog)\n"
			"Ctrl+Enter  Repeat last search\n"
			"F8     Headers/sections (ELF/PE); F8 then F5 = entry\n"
			"F9     Save changes (updates timestamp)\n"
			"F6     Xrefs to entry point (code view)\n"
			"F10    Save As\n"
			"Esc    Cancel / discard edit / quit (no timestamp update)\n"
			"*      Mark block (press again to close); [ ] block ends\n"
			"Tab    Edit mode: hex/ascii (code: hex/asm) focus\n"
			"Backspace  Return to previous location\n"
			"/      Resynchronize disassembly at cursor\n"
			"Arrows, PgUp/PgDn, Home, End  Move\n"
			"Ctrl+Home / Ctrl+End  Start / end of file\n"
			"Shift+arrows  Select bytes\n"
			"Alt+1..8  Bookmarks ('+' saves, '-' restores)";
	}
	return "";
}

bool Editor::isSelected(size_t offset) const {
	if (!anchor_)
		return false;
	size_t lo = std::min(*anchor_, cursor_);
	size_t hi = std::max(*anchor_, cursor_);
	return offset >= lo && offset <= hi;
}

void Editor::pushHistory(size_t offset) {
	history_.push_back(offset);
	if (history_.size() > 256)
		history_.erase(history_.begin());
}

void Editor::enterEditMode() {
	if (editMode_ || mode_ == Mode::Disasm)
		return;
	editMode_ = true;
	editSnapshot_ = doc_.snapshot();
	message_ = "EDITMODE";
}

void Editor::exitEditMode(bool save) {
	if (!editMode_)
		return;
	editMode_ = false;
	pendingNibble_ = -1;
	if (save) {
		if (doSave())
			message_ = "Saved (F9)";
	} else if (doc_.restoreSnapshot(editSnapshot_)) {
		refreshExecutableMetadata();
		clampCursor();
		ensureVisible();
		message_ = "Edit discarded";
	} else {
		message_ = "Read mode";
	}
	editSnapshot_.reset();
}

void Editor::repeatSearch() {
	if (lastSearch_.empty()) {
		openDialog(Dialog::Search);
		return;
	}
	std::string pattern = hexPattern(lastSearch_);
	runSearch(pattern);
}

void Editor::resyncDisasm() {
	if (mode_ != Mode::Disasm || doc_.empty())
		return;
	disasmStartOffset_ = cursor_;
	disasmCache_.clear();
	topInstr_ = 0;
	ensureVisible();
	message_ = "Disasm resynced at " + hexOffset(cursor_);
}

std::optional<std::string> Editor::takeClipboardRequest() {
	auto request = clipboardRequest_;
	clipboardRequest_.reset();
	return request;
}

std::vector<LineView> Editor::visibleLines() {
	std::vector<LineView> lines;
	if (doc_.empty() || visibleRows_ <= 0)
		return lines;

	if (mode_ == Mode::Disasm) {
		ensureDisasmVisible();
		auto entry = entryFileOffset();
		for (int row = 0; row < visibleRows_; ++row) {
			size_t index = topInstr_ + static_cast<size_t>(row);
			if (index >= disasmCache_.size())
				break;
			const Instruction& instruction = disasmCache_[index];
			LineView line;
			line.offset = static_cast<uint64_t>(instruction.offset);
			line.address = displayAddressForOffset(instruction.offset);
			line.length = instruction.size;
			line.disasm = instruction.mnemonic;
			if (!instruction.operands.empty())
				line.disasm += " " + instruction.operands;
			{
				char buf[4];
				for (size_t b = 0; b < instruction.size; ++b) {
					if (b)
						line.opcodes += ' ';
					std::snprintf(buf, sizeof(buf), "%02X",
						static_cast<unsigned int>(doc_.byteAt(
							instruction.offset + b)));
					line.opcodes += buf;
				}
			}
			if (const SectionInfo* sec =
				executable_.sectionForOffset(instruction.offset))
				line.sectionName = sec->name;
			line.isEntryPoint = entry && *entry == instruction.offset;
			lines.push_back(std::move(line));
		}
		return lines;
	}

	for (int row = 0; row < visibleRows_; ++row) {
		size_t offset = topOffset_ +
			static_cast<size_t>(row) * static_cast<size_t>(bytesPerRow_);
		if (offset >= doc_.size())
			break;
		LineView line;
		line.offset = offset;
		line.address = displayAddressForOffset(offset);
		line.length = std::min(static_cast<size_t>(bytesPerRow_),
			doc_.size() - offset);
		if (const SectionInfo* sec =
			executable_.sectionForOffset(offset))
			line.sectionName = sec->name;
		if (mode_ == Mode::Text) {
			line.text.reserve(line.length);
			for (size_t i = 0; i < line.length; ++i) {
				uint8_t byte = doc_.byteAt(offset + i);
				line.text.push_back(byte >= 0x20 && byte < 0x7f
					? static_cast<char>(byte) : '.');
			}
		}
		lines.push_back(line);
	}
	return lines;
}

void Editor::ensureDisasmUpTo(size_t offset) {
	if (disasmCache_.empty()) {
		disasmCache_.reserve(1024);
		if (disasmStartOffset_ >= doc_.size())
			disasmStartOffset_ = 0;
		decodeNext(disasmStartOffset_);
	}
	while (!disasmCache_.empty() &&
		disasmCache_.back().offset + disasmCache_.back().size <= offset &&
		disasmCache_.back().offset < doc_.size()) {
		size_t nextOffset = disasmCache_.back().offset +
			disasmCache_.back().size;
		decodeNext(nextOffset);
	}
}

void Editor::ensureDisasmCount(size_t count) {
	if (count == 0 || doc_.empty())
		return;
	if (disasmCache_.empty()) {
		disasmCache_.reserve(1024);
		if (disasmStartOffset_ >= doc_.size())
			disasmStartOffset_ = 0;
		decodeNext(disasmStartOffset_);
	}
	while (disasmCache_.size() < count &&
		disasmCache_.back().offset + disasmCache_.back().size <
			doc_.size()) {
		size_t nextOffset = disasmCache_.back().offset +
			disasmCache_.back().size;
		decodeNext(nextOffset);
	}
}

void Editor::moveInstrBy(long long delta, const KeyEvent& event) {
	if (doc_.empty())
		return;
	if (!event.shift)
		clearSelectionUnlessBlock();
	else if (!anchor_)
		anchor_ = cursor_;
	// Stepping above the anchor (e.g. Up at the entry point after
	// F8+F5): Hiew still moves. Re-anchor decoding at the containing
	// executable section start so earlier instructions become
	// reachable, then step bytes-wise until an instruction start.
	if (delta < 0 && cursor_ == disasmStartOffset_ &&
		disasmStartOffset_ > 0) {
		size_t newStart = disasmStartOffset_;
		if (const SectionInfo* sec =
			executable_.sectionForOffset(disasmStartOffset_)) {
			newStart = static_cast<size_t>(sec->fileOffset);
		}
		if (newStart < disasmStartOffset_) {
			disasmStartOffset_ = newStart;
			disasmCache_.clear();
			topInstr_ = 0;
		} else {
			// No earlier section boundary crossed by one step:
			// fall back to walking one byte back into the cache
			// anchor region by decoding from there.
			disasmStartOffset_ = 0;
			disasmCache_.clear();
			topInstr_ = 0;
		}
	}
	size_t index = instrIndexForOffset(cursor_);
	long long target = static_cast<long long>(index) + delta;
	if (target < 0) {
		// Cursor sits before the first decoded instruction of the
		// (re-anchored) cache but not exactly on a boundary: land
		// on the first instruction at/after the cursor.
		target = 0;
	}
	size_t count = disasmCache_.size();
	if (count == 0)
		return;
	if (target > static_cast<long long>(count - 1)) {
		ensureDisasmCount(static_cast<size_t>(target) + 1);
		count = disasmCache_.size();
		if (target > static_cast<long long>(count - 1))
			target = static_cast<long long>(count - 1);
	}
	cursor_ = disasmCache_[static_cast<size_t>(target)].offset;
	ensureVisible();
}

void Editor::decodeNext(size_t offset) {
	if (offset >= doc_.size())
		return;
	Instruction instruction = disassembler_.decodeAt(
		doc_.data().data() + offset, doc_.size() - offset,
		displayAddressForOffset(offset), disasm64_);
	instruction.offset = offset;
	disasmCache_.push_back(std::move(instruction));
}

size_t Editor::instrIndexForOffset(size_t offset) {
	ensureDisasmUpTo(offset);
	// The cache is contiguous from byte 0. Binary-search the instruction
	// containing offset; fall back to the last decoded one.
	size_t lo = 0;
	size_t hi = disasmCache_.size();
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		const Instruction& instruction = disasmCache_[mid];
		if (offset < instruction.offset) {
			hi = mid;
		} else if (offset >= instruction.offset + instruction.size) {
			lo = mid + 1;
		} else {
			return mid;
		}
	}
	return disasmCache_.empty() ? 0 : disasmCache_.size() - 1;
}

void Editor::ensureDisasmVisible() {
	if (mode_ != Mode::Disasm || visibleRows_ <= 0)
		return;
	size_t index = instrIndexForOffset(cursor_);
	// The first visible instruction is always instruction 0 of the
	// current anchor: decoding is anchored at disasmStartOffset_
	// (viewport top on entering code view, entry point only via
	// explicit gotoEntryPoint/F8+F5). Cursor movement scrolls by
	// adjusting which instruction is at the top only when the cursor
	// would leave the page; in practice topInstr_ stays 0 until the
	// cursor walks past one page, then follows it.
	if (index < topInstr_)
		topInstr_ = index;
	if (index >= topInstr_ + static_cast<size_t>(visibleRows_))
		topInstr_ = index - static_cast<size_t>(visibleRows_) + 1;
	// Decode a full page past the top visible instruction so the view
	// is never blank below the first row.
	ensureDisasmCount(topInstr_ + static_cast<size_t>(visibleRows_));
}

void Editor::clampCursor() {
	if (doc_.empty()) {
		cursor_ = 0;
		return;
	}
	cursor_ = std::min(cursor_, doc_.size() - 1);
}

void Editor::ensureVisible() {
	if (mode_ == Mode::Disasm) {
		ensureDisasmVisible();
		return;
	}
	if (doc_.empty()) {
		topOffset_ = 0;
		return;
	}
	size_t bpr = static_cast<size_t>(bytesPerRow_);
	size_t row = cursor_ / bpr;
	size_t topRow = topOffset_ / bpr;
	if (visibleRows_ <= 0) {
		topOffset_ = row * bpr;
		return;
	}
	size_t lastRow = topRow + static_cast<size_t>(visibleRows_) - 1;
	if (row < topRow)
		topOffset_ = row * bpr;
	else if (row > lastRow)
		topOffset_ = (row - static_cast<size_t>(visibleRows_) + 1) * bpr;
}

void Editor::moveBy(long long delta, const KeyEvent& event) {
	if (doc_.empty())
		return;
	if (!event.shift)
		clearSelectionUnlessBlock();
	if (event.shift && !anchor_)
		anchor_ = cursor_;

	long long target = static_cast<long long>(cursor_) + delta;
	if (target < 0)
		target = 0;
	size_t maxOffset = doc_.size() - 1;
	if (target > static_cast<long long>(maxOffset))
		target = static_cast<long long>(maxOffset);
	cursor_ = static_cast<size_t>(target);
	ensureVisible();
}

void Editor::setCursorOffset(size_t offset) {
	if (doc_.empty()) {
		cursor_ = 0;
		return;
	}
	cursor_ = std::min(offset, doc_.size() - 1);
	clearSelection();
	ensureVisible();
}

void Editor::setCursorRow(int visibleRow) {
	if (mode_ != Mode::Disasm || doc_.empty())
		return;
	ensureDisasmVisible();
	size_t index = topInstr_ + static_cast<size_t>(std::max(0, visibleRow));
	if (index >= disasmCache_.size())
		return;
	cursor_ = disasmCache_[index].offset;
	clearSelection();
	ensureVisible();
}

void Editor::scrollLines(int delta) {
	if (doc_.empty() || visibleRows_ <= 0)
		return;
	if (mode_ == Mode::Disasm) {
		ensureDisasmVisible();
		long long top = static_cast<long long>(topInstr_) + delta;
		if (top < 0)
			top = 0;
		size_t last = disasmCache_.empty() ? 0 : disasmCache_.size() - 1;
		if (top > static_cast<long long>(last))
			top = static_cast<long long>(last);
		topInstr_ = static_cast<size_t>(top);
		ensureDisasmCount(topInstr_ +
			static_cast<size_t>(visibleRows_));
		// Keep the cursor on a visible row after scrolling.
		size_t index = instrIndexForOffset(cursor_);
		if (index >= topInstr_ + static_cast<size_t>(visibleRows_))
			cursor_ = disasmCache_[topInstr_].offset;
		if (index < topInstr_)
			cursor_ = disasmCache_[topInstr_].offset;
		return;
	}

	long long step = static_cast<long long>(bytesPerRow_) *
		static_cast<long long>(delta);
	long long top = static_cast<long long>(topOffset_) + step;
	if (top < 0)
		top = 0;
	size_t maxTop = doc_.size() - 1;
	if (top > static_cast<long long>(maxTop))
		top = static_cast<long long>(maxTop);
	topOffset_ = static_cast<size_t>(top);

	// Keep the cursor within the scrolled viewport.
	size_t bpr = static_cast<size_t>(bytesPerRow_);
	size_t row = cursor_ / bpr;
	size_t topRow = topOffset_ / bpr;
	if (row < topRow) {
		cursor_ = topRow * bpr;
	} else if (row >= topRow + static_cast<size_t>(visibleRows_)) {
		size_t lastRow = topRow + static_cast<size_t>(visibleRows_) - 1;
		size_t end = (lastRow + 1) * bpr;
		cursor_ = end > doc_.size() ? doc_.size() - 1 : end - 1;
	}
	clampCursor();
}

void Editor::toggleMode() {
	if (mode_ == Mode::Hex)
		setMode(Mode::Disasm);
	else if (mode_ == Mode::Disasm)
		setMode(Mode::Text);
	else
		setMode(Mode::Hex);
}

void Editor::setMode(Mode mode) {
	Mode previous = mode_;
	mode_ = mode;
	if (mode_ == Mode::Disasm && previous != Mode::Disasm) {
		// Hiew decodes code view starting from the first offset shown
		// in the current viewport (top of the hex/text screen). The
		// one exception is an explicit gotoEntryPoint() (F8+F5),
		// which pre-anchors disasmStartOffset_ at the entry point
		// while still in hex view; respect that anchor.
		size_t entryAnchor = 0;
		bool haveEntryAnchor = false;
		if (auto entry = entryFileOffset()) {
			entryAnchor = *entry;
			haveEntryAnchor = (disasmStartOffset_ == entryAnchor &&
				disasmCache_.empty() && cursor_ == entryAnchor);
		}
		if (!haveEntryAnchor)
			disasmStartOffset_ = topOffset_;
		disasmCache_.clear();
		topInstr_ = 0;
		if (cursor_ < disasmStartOffset_)
			cursor_ = disasmStartOffset_;
	}
	if (mode_ == Mode::Text)
		asciiFocus_ = true;
	// Hiew switch: keep block anchor across mode changes is wrong;
	// selection clears, cursor stays.
	clearSelection();
	ensureVisible();
}

bool Editor::writeBlockTo(const std::string& path) {
	if (path.empty() || doc_.empty())
		return false;
	size_t lo = cursor_, hi = cursor_;
	if (anchor_) {
		lo = std::min(*anchor_, cursor_);
		hi = std::max(*anchor_, cursor_);
	}
	std::ofstream out(path, std::ios::binary | std::ios::trunc);
	if (!out)
		return false;
	out.write(reinterpret_cast<const char*>(
		doc_.data().data() + lo),
		static_cast<std::streamsize>(hi - lo + 1));
	out.flush();
	return static_cast<bool>(out);
}

std::vector<Editor::KeyBarItem> Editor::mainKeyBar() const {
	if (mode_ == Mode::Disasm) {
		// Hiew code-view bar (read mode shown; most are informational
		// until FilBlk/CryBlk/Strings/OrdLdr land).
		return {
			{ 1, "Global", true }, { 2, "FilBlk", true },
			{ 3, "CryBlk", true }, { 4, "ReLoad", true },
			{ 5, "OrdLdr", true }, { 6, "String", true },
			{ 7, "Direct", true }, { 8, "Table", true },
			{ 9, "1byte", true }, { 10, "Leave", true },
			{ 11, "Hem", false }, { 12, "Names", false },
		};
	}
	if (editMode_) {
		// Hiew edit-mode bar (Save on F9). Labels are short forms.
		return {
			{ 1, "Help", true }, { 2, "PutBlk", true },
			{ 3, "Edit", true }, { 4, "Mode", true },
			{ 5, "Goto", true }, { 6, "Refer", true },
			{ 7, "Search", true }, { 8, "Header", true },
			{ 9, "Save", true }, { 10, "Quit", true },
			{ 11, "Hem", false }, { 12, "Names", false },
		};
	}
	return {
		{ 1, "Help", true }, { 2, "PutBlk", true },
		{ 3, "Edit", true }, { 4, "Mode", true },
		{ 5, "Goto", true }, { 6, "Refer", true },
		{ 7, "Search", true }, { 8, "Header", true },
		{ 9, "Files", true }, { 10, "Quit", true },
		{ 11, "Hem", false }, { 12, "Names", false },
	};
}

// editorModeReadOnly()/editEnabled() are inline in the header (read/edit
// gate). Kept here as a documentation anchor for the old definition site.

bool Editor::doSave() {
	std::string error;
	if (doc_.save(&error)) {
		refreshExecutableMetadata();
		message_ = "Saved";
		return true;
	}
	message_ = error;
	return false;
}

void Editor::saveOrPrompt() {
	if (doc_.path().empty()) {
		openDialog(Dialog::SaveAs);
	} else if (!doSave()) {
		showMessage(message_);
	}
}

void Editor::openDialog(Dialog kind, const std::string& initial) {
	dialog_ = kind;
	dialogInput_ = initial;
}

void Editor::closeDialog() {
	dialog_ = Dialog::None;
	dialogInput_.clear();
}

void Editor::runGoto(const std::string& input) {
	size_t value = 0;
	if (!parseHex(input, &value)) {
		showMessage("Invalid offset: " + input);
		return;
	}
	if (doc_.empty()) {
		message_ = "Empty file";
		return;
	}
	// Executables: a value that maps as a VA goes to that address;
	// otherwise it is a plain file offset. Raw files only know offsets.
	if (executable_.valid()) {
		if (auto off = addressToFileOffset(executable_, value)) {
			cursor_ = std::min(*off, doc_.size() - 1);
			clearSelection();
			ensureVisible();
			message_ = "VA " + hexU64(value, true);
			return;
		}
	}
	cursor_ = std::min(value, doc_.size() - 1);
	clearSelection();
	ensureVisible();
	message_ = "Offset " + hexOffset(cursor_);
}

void Editor::runGotoInput(const std::string& input) {
	// Hiew F5: hex by default, 't' suffix = decimal, '+n'/'-n' relative,
	// '.addr' = virtual address. Store the pre-jump location first so
	// Backspace returns here.
	if (input.empty())
		return;
	pushHistory(cursor_);
	char kind = input[0];
	std::string digits = input;
	long long base = 16;
	if (!digits.empty() && (digits.back() == 't' || digits.back() == 'T')) {
		base = 10;
		digits.pop_back();
	}
	auto parseNum = [&](const std::string& text, size_t* out) -> bool {
		if (text.empty())
			return false;
		size_t result = 0;
		for (char c : text) {
			int digit;
			if (c >= '0' && c <= '9')
				digit = c - '0';
			else if (base == 16 && c >= 'a' && c <= 'f')
				digit = c - 'a' + 10;
			else if (base == 16 && c >= 'A' && c <= 'F')
				digit = c - 'A' + 10;
			else
				return false;
			if (digit >= base)
				return false;
			result = result * static_cast<size_t>(base) +
				static_cast<size_t>(digit);
		}
		*out = result;
		return true;
	};

	if (kind == '+' || kind == '-') {
		size_t delta = 0;
		if (!parseNum(digits.substr(1), &delta)) {
			showMessage("Invalid offset: " + input);
			return;
		}
		long long target = static_cast<long long>(cursor_) +
			(kind == '+' ? static_cast<long long>(delta)
				: -static_cast<long long>(delta));
		if (doc_.empty())
			return;
		if (target < 0)
			target = 0;
		if (target > static_cast<long long>(doc_.size() - 1))
			target = static_cast<long long>(doc_.size() - 1);
		cursor_ = static_cast<size_t>(target);
		clearSelection();
		ensureVisible();
		message_ = "Offset " + hexOffset(cursor_);
		return;
	}
	if (kind == '.') {
		size_t va = 0;
		if (!parseNum(digits.substr(1), &va)) {
			showMessage("Invalid address: " + input);
			return;
		}
		if (executable_.valid()) {
			if (auto off = addressToFileOffset(executable_, va)) {
				cursor_ = std::min(*off, doc_.size() - 1);
				clearSelection();
				ensureVisible();
				message_ = "VA " + hexU64(va, true);
				return;
			}
			showMessage("Address not mapped: " + input);
			return;
		}
		runGoto(digits.substr(1));
		return;
	}
	runGoto(digits);
}

void Editor::runSearch(const std::string& input) {
	std::vector<uint8_t> pattern;
	bool parsedHex = parseHexPattern(input, &pattern);
	if (!parsedHex) {
		// Hiew's F7 accepts a plain text string too. Use the raw input
		// bytes so searching for words works without hex encoding.
		pattern.assign(input.begin(), input.end());
	}
	if (pattern.empty()) {
		showMessage("Invalid search pattern");
		return;
	}
	pushHistory(cursor_);
	lastSearch_ = pattern;

	if (doc_.size() < pattern.size()) {
		message_ = "Not found";
		return;
	}

	size_t start = doc_.empty() ? 0 : std::min(cursor_ + 1, doc_.size());
	auto findFrom = [&](size_t from) -> std::optional<size_t> {
		if (from > doc_.size() - pattern.size())
			return std::nullopt;
		const uint8_t* data = doc_.data().data();
		for (size_t i = from; i + pattern.size() <= doc_.size(); ++i) {
			if (std::equal(pattern.begin(), pattern.end(), data + i))
				return i;
		}
		return std::nullopt;
	};

	auto found = findFrom(start);
	if (!found)
		found = findFrom(0);
	if (!found) {
		message_ = "Not found: " + hexPattern(pattern);
		return;
	}
	cursor_ = *found;
	clearSelection();
	ensureVisible();
	message_ = "Found at " + hexOffset(cursor_);
}

void Editor::submitDialog() {
	Dialog kind = dialog_;
	std::string input = dialogInput_;
	closeDialog();

	switch (kind) {
	case Dialog::Goto:
		runGotoInput(input);
		break;
	case Dialog::Search:
		runSearch(input);
		break;
	case Dialog::SaveAs: {
		std::string error;
		if (doc_.saveAs(input, &error)) {
			refreshExecutableMetadata();
			message_ = "Saved " + input;
		} else {
			showMessage(error);
		}
		break;
	}
	case Dialog::Sections:
		if (headerPage_ == 2) {
			if (const ImportInfo* imp = selectedImport()) {
				size_t target = imp->byOrdinal
					? imp->nameFileOffset
					: imp->nameFileOffset;
				if (target && target < doc_.size()) {
					cursor_ = target;
					mode_ = Mode::Hex;
					clearSelection();
					ensureVisible();
					message_ = "Import " + imp->name;
				} else {
					message_ = "Import has no file bytes";
				}
			}
		} else if (!gotoSection(sectionsDialogIndex_))
			message_ = "Section has no file bytes";
		break;
	case Dialog::WriteBlock:
		if (writeBlockTo(input))
			message_ = "Block written to " + input;
		else
			showMessage("Cannot write block to: " + input);
		break;
	case Dialog::OpenFile:
		if (!input.empty() && openFile(input))
			message_ = "Opened " + input;
		else
			showMessage("Cannot open: " + input);
		break;
	case Dialog::ModeMenu:
		break;
	case Dialog::Quit:
		quitRequested_ = true;
		break;
	default:
		break;
	}
}

void Editor::handleDialogKey(const KeyEvent& event) {
	if (dialog_ == Dialog::Sections) {
		// Hiewix F8 dialog keys (bottom bar): F1 Help, F3 Edit header,
		// F5 Entry, F6 Sections, F7 Import, F8 OldHdr, F9 Export,
		// F10 Quit, F11 Hem, F12 Resour. Esc returns to the editor;
		// Enter jumps to the selected section.
		size_t count = executable_.sections.size();
		switch (event.key) {
		case Key::Escape:
			closeDialog();
			return;
		case Key::Enter:
			submitDialog();
			return;
		case Key::F1:
			openDialog(Dialog::Help);
			return;
		case Key::F3:
			if (headerPage_ == 2) {
				importSort_ = 0;
				importDialogIndex_ = 0;
				return;
			}
			closeDialog();
			if (!doc_.empty()) {
				cursor_ = std::min(executable_.headerOffset,
					doc_.size() - 1);
				mode_ = Mode::Hex;
				ensureVisible();
			}
			enterEditMode();
			return;
		case Key::F5:
			if (headerPage_ == 2) {
				importSort_ = 2;
				importDialogIndex_ = 0;
				return;
			}
			closeDialog();
			gotoEntryPoint();
			return;
		case Key::F2:
			if (headerPage_ == 1 || headerPage_ == 2) {
				headerPage_ = 0;
				return;
			}
			openDialog(Dialog::WriteBlock,
				doc_.path().empty() ? std::string()
					: doc_.path() + ".blk");
			return;
		case Key::F4:
			if (headerPage_ == 2) {
				importSort_ = 1;
				importDialogIndex_ = 0;
				return;
			}
			break;
		case Key::F6:
			if (headerPage_ == 0)
				headerPage_ = 1;
			else if (headerPage_ == 1)
				message_ = "Section table";
			else
				message_ = "Import table";
			return;
		case Key::F7:
			if (headerPage_ == 2) {
				importDllsOnly_ = !importDllsOnly_;
				importDialogIndex_ = 0;
				return;
			}
			headerPage_ = 2;
			importDialogIndex_ = 0;
			return;
		case Key::F8:
			if (headerPage_ == 2) {
				showMessage("Delay imports are merged into the list");
				return;
			}
			if (headerPage_ == 1) {
				headerPage_ = 0;
				return;
			}
			showMessage("Original header view");
			return;
		case Key::F9:
			if (headerPage_ == 2) {
				showMessage("Find in names is not wired yet");
				return;
			}
			if (!executable_.dataDirectories.empty() &&
				executable_.dataDirectories[0] != 0)
				showMessage("Export table present (RVA " +
					hexU64(executable_.dataDirectories[0], true) + ")");
			else
				showMessage("No export directory");
			return;
		case Key::F10:
			closeDialog();
			requestQuit();
			return;
		case Key::F11:
			showMessage(headerPage_ == 2
				? "Find references is not wired yet"
				: headerPage_ == 1
					? "TLS directory not available yet"
					: "HEM plugins are not supported yet");
			return;
		case Key::F12:
			showMessage(headerPage_ == 2
				? "Find any reference is not wired yet"
				: "Resource directory not available yet");
			return;
		case Key::PageUp:
			if (headerPage_ == 2) {
				size_t n = executable_.imports.size();
				size_t page = std::max<size_t>(
					1, static_cast<size_t>(visibleRows_));
				if (n)
					importDialogIndex_ =
						importDialogIndex_ > page
						? importDialogIndex_ - page : 0;
				return;
			}
			if (count) {
				size_t page = std::max<size_t>(
					1, static_cast<size_t>(visibleRows_));
				sectionsDialogIndex_ = sectionsDialogIndex_ > page
					? sectionsDialogIndex_ - page : 0;
			}
			return;
		case Key::PageDown:
			if (headerPage_ == 2) {
				size_t n = executable_.imports.size();
				size_t page = std::max<size_t>(
					1, static_cast<size_t>(visibleRows_));
				if (n)
					importDialogIndex_ = std::min(
						importDialogIndex_ + page, n - 1);
				return;
			}
			if (count) {
				size_t page = std::max<size_t>(
					1, static_cast<size_t>(visibleRows_));
				sectionsDialogIndex_ = std::min(
					sectionsDialogIndex_ + page, count - 1);
			}
			return;
		case Key::Up:
			if (headerPage_ == 2) {
				size_t n = executable_.imports.size();
				if (n)
					importDialogIndex_ =
						(importDialogIndex_ + n - 1) % n;
				return;
			}
			if (count)
				sectionsDialogIndex_ =
					(sectionsDialogIndex_ + count - 1) % count;
			return;
		case Key::Down:
			if (headerPage_ == 2) {
				size_t n = executable_.imports.size();
				if (n)
					importDialogIndex_ =
						(importDialogIndex_ + 1) % n;
				return;
			}
			if (count)
				sectionsDialogIndex_ =
					(sectionsDialogIndex_ + 1) % count;
			return;
		case Key::Char:
			if (headerPage_ == 2) {
				size_t n = executable_.imports.size();
				if (n && event.ch >= U'1' && event.ch <= U'9') {
					size_t idx = static_cast<size_t>(event.ch - U'1');
					if (idx < n)
						importDialogIndex_ = idx;
				}
				return;
			}
			if (count && event.ch >= U'1' && event.ch <= U'9') {
				size_t idx = static_cast<size_t>(event.ch - U'1');
				if (idx < count)
					sectionsDialogIndex_ = idx;
			}
			return;
		default:
			return;
		}
	}
	if (dialog_ == Dialog::ModeMenu) {
		switch (event.key) {
		case Key::Escape:
			closeDialog();
			return;
		case Key::Enter:
			closeDialog();
			setMode(sectionsDialogIndex_ == 0 ? Mode::Hex
				: sectionsDialogIndex_ == 1 ? Mode::Disasm
				: Mode::Text);
			return;
		case Key::Up:
			sectionsDialogIndex_ =
				(sectionsDialogIndex_ + 2) % 3;
			return;
		case Key::Down:
		case Key::Char:
			if (event.key == Key::Char &&
				(event.ch == U'1' || event.ch == U'2' ||
				 event.ch == U'3')) {
				sectionsDialogIndex_ =
					static_cast<size_t>(event.ch - U'1');
				closeDialog();
				setMode(sectionsDialogIndex_ == 0 ? Mode::Hex
					: sectionsDialogIndex_ == 1
						? Mode::Disasm
						: Mode::Text);
				return;
			}
			sectionsDialogIndex_ =
				(sectionsDialogIndex_ + 1) % 3;
			return;
		default:
			return;
		}
	}
	if (dialog_ == Dialog::Message || dialog_ == Dialog::Help) {
		if (event.key == Key::Enter || event.key == Key::Escape ||
			event.key == Key::Char)
			closeDialog();
		return;
	}
	if (dialog_ == Dialog::Quit) {
		if (event.key == Key::Char && (event.ch == U'y' || event.ch == U'Y')) {
			quitRequested_ = true;
			closeDialog();
		} else if (event.key == Key::Escape || event.key == Key::Enter ||
			(event.key == Key::Char &&
				(event.ch == U'n' || event.ch == U'N'))) {
			// Enter means "no" here to avoid accidental data loss.
			closeDialog();
		}
		return;
	}

	switch (event.key) {
	case Key::Escape:
		closeDialog();
		return;
	case Key::Enter:
		submitDialog();
		return;
	case Key::Tab:
		// Hiew search dialog: Tab toggles hex/text entry. We accept
		// both forms in one field, so Tab is a no-op that simply
		// consumes the key instead of cycling focus.
		return;
	case Key::Backspace:
		if (!dialogInput_.empty())
			dialogInput_.pop_back();
		return;
	case Key::Char:
		if (event.ch >= 0x20 && event.ch < 0x7f)
			dialogInput_.push_back(static_cast<char>(event.ch));
		return;
	default:
		return;
	}
}

void Editor::requestQuit() {
	if (doc_.modified())
		openDialog(Dialog::Quit);
	else
		quitRequested_ = true;
}

namespace {

bool isRepeatableNavKey(Key k) {
	switch (k) {
	case Key::Left:
	case Key::Right:
	case Key::Up:
	case Key::Down:
	case Key::PageUp:
	case Key::PageDown:
	case Key::Home:
	case Key::End:
	case Key::Backspace:
		return true;
	default:
		return false;
	}
}

constexpr uint64_t kRepeatDelayMs = 400;
constexpr uint64_t kRepeatIntervalMs = 55;

} // namespace

void Editor::keyReleased(const KeyEvent& event) {
	if (event.key == repeatKey_)
		repeatKey_ = Key::None;
}

bool Editor::tickRepeat(uint64_t nowMs) {
	if (repeatKey_ == Key::None || repeatCompositor_)
		return false;
	if (repeatNextMs_ == UINT64_MAX) {
		// First tick after the press: start the delay clock here so
		// frontends without a press timestamp still get 400ms.
		repeatStartMs_ = nowMs;
		repeatNextMs_ = nowMs + kRepeatDelayMs;
		return false;
	}
	bool fired = false;
	while (nowMs >= repeatNextMs_ && repeatKey_ != Key::None) {
		KeyEvent ev = repeatEvent_;
		ev.pressed = true;
		ev.repeat = true;
		Dialog before = dialog_;
		handleKey(ev);
		// Our own replay must not trip the compositor-repeat flag.
		repeatCompositor_ = false;
		repeatNextMs_ += kRepeatIntervalMs;
		fired = true;
		// A dialog opening mid-hold (e.g. F5 goto) ends the repeat;
		// list dialogs (Sections/ModeMenu) keep repeating.
		if (dialog_ != before && dialog_ != Dialog::Sections &&
			dialog_ != Dialog::ModeMenu)
			repeatKey_ = Key::None;
	}
	return fired;
}

void Editor::handleKey(const KeyEvent& event) {
	// Held-key repeat bookkeeping. The initial press arms the timer;
	// compositor repeats (event.repeat) just pass through and mark
	// the compositor as the repeater so tickRepeat stays out of the
	// way. Releases arrive via keyReleased().
	if (event.pressed && !event.repeat &&
		isRepeatableNavKey(event.key) &&
		!event.ctrl) {
		// Arm in dialogs too (list navigation repeats there); a
		// dialog opening mid-hold cancels via tickRepeat's check.
		repeatKey_ = event.key;
		if (repeatKey_ != Key::None) {
			repeatEvent_ = event;
			repeatCompositor_ = false;
			repeatStartMs_ = 0;
			// Arm on first tick: delay from the first tickRepeat call.
			repeatNextMs_ = UINT64_MAX;
		}
	} else if (event.repeat) {
		repeatCompositor_ = true;
	}
	if (!event.pressed || event.key == Key::None)
		return;
	if (event.key == Key::Char && event.ctrl &&
		(event.ch == U'c' || event.ch == U'C')) {
		copySelection();
		return;
	}

	if (dialog_ != Dialog::None) {
		handleDialogKey(event);
		return;
	}
	message_.clear();

	// Hiew command keys. Read mode is the default; F3 enters edit mode,
	// F9 saves (and leaves edit mode), Esc discards an edit session.
	if (event.ctrl && event.key == Key::Enter) {
		repeatSearch();
		return;
	}
	switch (event.key) {
	case Key::F1:
		openDialog(Dialog::Help);
		return;
	case Key::F2:
		openDialog(Dialog::WriteBlock,
			doc_.path().empty() ? std::string() : doc_.path() + ".blk");
		return;
	case Key::F3:
		enterEditMode();
		return;
	case Key::F4:
		sectionsDialogIndex_ = mode_ == Mode::Hex ? 0
			: mode_ == Mode::Disasm ? 1 : 2;
		openDialog(Dialog::ModeMenu);
		return;
	case Key::F5:
		// Hiew's F8 then F5 idiom: in the headers dialog F5 jumps to
		// the entry point; here F5 is Goto. The headers dialog handles
		// its own F5 in handleDialogKey, so this stays Goto.
		openDialog(Dialog::Goto, hexOffset(cursor_));
		return;
	case Key::F6:
		if (mode_ == Mode::Disasm &&
			executable_.valid() && executable_.entryPoint != 0) {
			if (!gotoEntryPoint())
				showMessage("No code references found (entry only)");
		} else if (mode_ == Mode::Disasm) {
			showMessage("Xrefs: jump to entry point");
			gotoEntryPoint();
		}
		return;
	case Key::F7: {
		std::string initial = lastSearch_.empty()
			? std::string()
			: hexPattern(lastSearch_);
		openDialog(Dialog::Search, initial);
		return;
	}
	case Key::F8:
		if (executable_.valid())
			openHeaderDialog();
		else
			showMessage("Not an ELF or PE file");
		return;
	case Key::F9:
		if (editMode_)
			exitEditMode(true);
		else
			openDialog(Dialog::OpenFile, doc_.path());
		return;
	case Key::F10:
		if (editMode_)
			openDialog(Dialog::SaveAs, doc_.path());
		else
			requestQuit();
		return;
	case Key::F11:
		showMessage("HEM plugins are not supported yet");
		return;
	case Key::F12:
		showMessage("Names window is not supported yet");
		return;
	case Key::Escape:
		if (editMode_)
			exitEditMode(false);
		else
			requestQuit();
		return;
	case Key::Enter:
		// Hiew: Enter in read mode cycles Hex/Code/Text.
		if (!editMode_)
			toggleMode();
		return;
	default:
		break;
	}

	if (doc_.empty())
		return;

	if (event.ctrl && event.key == Key::Home) {
		if (!event.shift)
			clearSelectionUnlessBlock();
		else if (!anchor_)
			anchor_ = cursor_;
		cursor_ = 0;
		ensureVisible();
		return;
	}
	if (event.ctrl && event.key == Key::End) {
		if (!event.shift)
			clearSelectionUnlessBlock();
		else if (!anchor_)
			anchor_ = cursor_;
		cursor_ = doc_.size() - 1;
		ensureVisible();
		return;
	}

	long long bpr = bytesPerRow_;
	if (mode_ == Mode::Disasm) {
		// Code view navigates by instruction, not by byte: Up/Down and
		// Left/Right step one instruction, PgUp/PgDn a page.
		switch (event.key) {
		case Key::Left:
		case Key::Up:
			moveInstrBy(-1, event);
			return;
		case Key::Right:
		case Key::Down:
			moveInstrBy(1, event);
			return;
		case Key::PageUp:
			moveInstrBy(-std::max(1, visibleRows_), event);
			return;
		case Key::PageDown:
			moveInstrBy(std::max(1, visibleRows_), event);
			return;
		case Key::Home:
			if (!event.shift)
				clearSelection();
			else if (!anchor_)
				anchor_ = cursor_;
			cursor_ = disasmCache_.empty() ? cursor_
				: disasmCache_[0].offset;
			ensureVisible();
			return;
		case Key::End:
			if (!event.shift)
				clearSelection();
			else if (!anchor_)
				anchor_ = cursor_;
			ensureDisasmCount(SIZE_MAX);
			if (!disasmCache_.empty())
				cursor_ = disasmCache_.back().offset;
			ensureVisible();
			return;
		case Key::Tab:
			return; // no inline assembler: hex/asm focus is a no-op
		case Key::Backspace:
			if (!history_.empty()) {
				cursor_ = std::min(history_.back(),
					doc_.size() - 1);
				history_.pop_back();
				clearSelection();
				ensureVisible();
			}
			return;
		default:
			break;
		}
	}
	switch (event.key) {
	case Key::Left:
		if (event.shift && !anchor_)
			anchor_ = cursor_;
		moveBy(-1, event);
		return;
	case Key::Right:
		if (event.shift && !anchor_)
			anchor_ = cursor_;
		moveBy(1, event);
		return;
	case Key::Up:
		if (event.shift && !anchor_)
			anchor_ = cursor_;
		moveBy(-bpr, event);
		return;
	case Key::Down:
		if (event.shift && !anchor_)
			anchor_ = cursor_;
		moveBy(bpr, event);
		return;
	case Key::PageUp:
		if (event.shift && !anchor_)
			anchor_ = cursor_;
		moveBy(-bpr * std::max(1, visibleRows_), event);
		return;
	case Key::PageDown:
		if (event.shift && !anchor_)
			anchor_ = cursor_;
		moveBy(bpr * std::max(1, visibleRows_), event);
		return;
	case Key::Home:
		if (event.shift && !anchor_)
			anchor_ = cursor_;
		cursor_ = (cursor_ / static_cast<size_t>(bpr)) *
			static_cast<size_t>(bpr);
		if (!event.shift)
			clearSelectionUnlessBlock();
		ensureVisible();
		return;
	case Key::End: {
		if (event.shift && !anchor_)
			anchor_ = cursor_;
		size_t rowStart = (cursor_ / static_cast<size_t>(bpr)) *
			static_cast<size_t>(bpr);
		cursor_ = std::min(rowStart + static_cast<size_t>(bpr) - 1,
			doc_.size() - 1);
		if (!event.shift)
			clearSelectionUnlessBlock();
		ensureVisible();
		return;
	}
	case Key::Tab:
		// Hiew: Tab switches the edit focus (hex pane <-> ascii pane;
		// in code view between opcode hex and assembler text). xiew has
		// no inline assembler, so in code view Tab is a no-op.
		if (editMode_ && mode_ != Mode::Disasm)
			asciiFocus_ = !asciiFocus_;
		return;
	case Key::Backspace:
		if (editMode_) {
			// In edit mode Backspace steps back one byte (and cancels
			// a half-typed hex pair), matching the old behaviour.
			if (mode_ == Mode::Hex && !asciiFocus_) {
				if (pendingNibble_ >= 0) {
					pendingNibble_ = -1;
				} else if (cursor_ > 0) {
					--cursor_;
					clearSelection();
					ensureVisible();
				}
			} else if (cursor_ > 0) {
				--cursor_;
				clearSelection();
				ensureVisible();
			}
		} else if (!history_.empty()) {
			// Hiew read mode: Backspace returns to the previous
			// location (bookmark stack top).
			cursor_ = std::min(history_.back(), doc_.size() - 1);
			history_.pop_back();
			clearSelection();
			ensureVisible();
		}
		return;
	case Key::Char:
		if (event.ch == U'*' && !event.ctrl && !event.alt) {
			// Hiew block mark: press * to start, move, press * again
			// to close. Uses the same anchor as shift-selection so
			// rendering and Ctrl+C keep working.
			if (!anchor_) {
				anchor_ = cursor_;
				blockStart_ = cursor_;
				message_ = "Block start at " + hexOffset(cursor_);
			} else {
				message_ = "Block marked";
				// Second '*' closes in Hiew; keep the selection
				// visible but remember it is closed so the next
				// '*' starts a new block.
				blockStart_ = cursor_;
			}
			return;
		}
		if (event.ch == U'/' && mode_ == Mode::Disasm &&
			!event.ctrl && !event.alt) {
			resyncDisasm();
			return;
		}
		if (event.ch == U'[' && anchor_) {
			size_t lo = std::min(*anchor_, cursor_);
			cursor_ = lo;
			ensureVisible();
			return;
		}
		if (event.ch == U']' && anchor_) {
			size_t hi = std::max(*anchor_, cursor_);
			cursor_ = hi;
			ensureVisible();
			return;
		}
		if (event.ch == U'+' && !event.ctrl && !event.alt && !editMode_) {
			pushHistory(cursor_);
			message_ = "Bookmark saved";
			return;
		}
		if (event.ch == U'-' && !event.ctrl && !event.alt && !editMode_) {
			if (!history_.empty()) {
				cursor_ = std::min(history_.back(), doc_.size() - 1);
				history_.pop_back();
				clearSelection();
				ensureVisible();
			}
			return;
		}
		if (event.alt && event.ch >= U'1' && event.ch <= U'8') {
			size_t idx = static_cast<size_t>(event.ch - U'1');
			if (idx < history_.size()) {
				cursor_ = std::min(history_[idx], doc_.size() - 1);
				clearSelection();
				ensureVisible();
			}
			return;
		}
		handleCharInput(event);
		return;
	default:
		return;
	}
}

void Editor::handleCharInput(const KeyEvent& event) {
	if (event.ctrl || event.alt || event.super)
		return;
	if (editorModeReadOnly() || doc_.empty())
		return;

	if (mode_ == Mode::Hex && !asciiFocus_) {
		int digit = hexDigitValue(event.ch);
		if (digit < 0)
			return;
		if (pendingNibble_ < 0) {
			pendingNibble_ = digit;
			return;
		}
		uint8_t value = static_cast<uint8_t>((pendingNibble_ << 4) | digit);
		pendingNibble_ = -1;
		if (doc_.setByte(cursor_, value))
			invalidateDisasmFrom(cursor_);
		if (cursor_ + 1 < doc_.size())
			++cursor_;
		ensureVisible();
		return;
	}

	if (event.ch < 0x20 || event.ch > 0x7e)
		return;
	uint8_t value = static_cast<uint8_t>(event.ch);
	if (doc_.setByte(cursor_, value))
		invalidateDisasmFrom(cursor_);
	pendingNibble_ = -1;
	if (cursor_ + 1 < doc_.size())
		++cursor_;
	ensureVisible();
}

void Editor::copySelection() {
	if (doc_.empty())
		return;
	size_t lo = cursor_;
	size_t hi = cursor_;
	if (anchor_) {
		lo = std::min(*anchor_, cursor_);
		hi = std::max(*anchor_, cursor_);
	}
	std::string text;
	char buffer[4];
	for (size_t offset = lo; offset <= hi; ++offset) {
		if (offset != lo)
			text += ' ';
		std::snprintf(buffer, sizeof(buffer), "%02X",
			static_cast<unsigned int>(doc_.byteAt(offset)));
		text += buffer;
	}
	clipboardRequest_ = text;
	message_ = "Copied " + std::to_string(hi - lo + 1) + " byte(s)";
}

} // namespace xiew
