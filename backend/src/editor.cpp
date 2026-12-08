// Editor controller: all editing behavior lives here, independent of any
// GUI toolkit. Rendering frontends read the small view-model surface
// (visibleLines/statusLine/dialog state) and feed back KeyEvents.

#include "xiew/editor.h"

#include <algorithm>
#include <cctype>
#include <cstdio>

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
	disasmStartOffset_ = preferredDisasmStart();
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
	if (mode_ == Mode::Disasm) {
		disasmStartOffset_ = *entry;
		disasmCache_.clear();
		topInstr_ = 0;
	}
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
	if (mode_ == Mode::Disasm) {
		disasmStartOffset_ = cursor_;
		disasmCache_.clear();
		topInstr_ = 0;
	}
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
	disasmCache_.clear();
	disasmStartOffset_ = preferredDisasmStart();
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
	std::string name = doc_.path().empty() ? "[noname]" : doc_.path();
	std::string title = "xiew - Hex Editor";
	if (!doc_.path().empty())
		title += " - " + name;
	if (executable_.valid())
		title += " [" + executable_.description + "]";
	if (doc_.modified())
		title += " [+modified]";
	return title;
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
	case Dialog::Sections: return "Sections";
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
	default:
		return "";
	}
}

std::string Editor::dialogText() const {
	if (dialog_ == Dialog::Sections) {
		if (!executable_.valid())
			return "Not an ELF or PE file.";
		std::string out = executable_.description + "\n";
		char buf[192];
		std::snprintf(buf, sizeof(buf), "Entry: %s  ImageBase: %s\n",
			hexU64(executable_.entryPoint, true).c_str(),
			hexU64(executable_.imageBase, true).c_str());
		out += buf;
		out += "\n";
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
	if (dialog_ == Dialog::Message)
		return messageText_;
	if (dialog_ == Dialog::Help) {
		return
			"Layout: offset | hex bytes | ascii (or disassembly)\n"
			"\n"
			"F2  Hex / Disasm / Text mode (executables start at entry)\n"
			"F3  Search hex pattern\n"
			"F4  Go to offset/VA (hex)\n"
			"F5  Toggle edit mode\n"
			"F6  Save\n"
			"F7  Sections (ELF/PE)\n"
			"F8  Go to entry point\n"
			"F10 Save As\n"
			"Tab Switch hex/ascii focus\n"
			"Arrows, PgUp/PgDn, Home, End  Move\n"
			"Ctrl+Home / Ctrl+End  Start / end of file\n"
			"Shift+arrows  Select bytes\n"
			"Type hex digits (or characters in ascii pane) to edit\n"
			"Ctrl+C copy selection as hex\n"
			"Esc  Close dialog / quit";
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
	if (index < topInstr_)
		topInstr_ = index;
	if (index >= topInstr_ + static_cast<size_t>(visibleRows_))
		topInstr_ = index - static_cast<size_t>(visibleRows_) + 1;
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
		clearSelection();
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
	if (mode_ == Mode::Hex) {
		mode_ = Mode::Disasm;
		if (executable_.valid()) {
			disasmStartOffset_ = preferredDisasmStart();
			disasmCache_.clear();
			topInstr_ = 0;
		}
	} else if (mode_ == Mode::Disasm) {
		mode_ = Mode::Text;
		asciiFocus_ = true;
	} else {
		mode_ = Mode::Hex;
	}
	clearSelection();
	ensureVisible();
}

bool Editor::editorModeReadOnly() const {
	return !editEnabled_ || mode_ == Mode::Disasm;
}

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

void Editor::runSearch(const std::string& input) {
	std::vector<uint8_t> pattern;
	if (!parseHexPattern(input, &pattern)) {
		showMessage("Invalid hex pattern");
		return;
	}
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
		runGoto(input);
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
		if (!gotoSection(sectionsDialogIndex_))
			message_ = "Section has no file bytes";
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
		size_t count = executable_.sections.size();
		switch (event.key) {
		case Key::Escape:
			closeDialog();
			return;
		case Key::Enter:
			submitDialog();
			return;
		case Key::Up:
			if (count)
				sectionsDialogIndex_ =
					(sectionsDialogIndex_ + count - 1) % count;
			return;
		case Key::Down:
			if (count)
				sectionsDialogIndex_ =
					(sectionsDialogIndex_ + 1) % count;
			return;
		case Key::Char:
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

void Editor::handleKey(const KeyEvent& event) {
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

	// Mode-independent commands first.
	switch (event.key) {
	case Key::F1:
		openDialog(Dialog::Help);
		return;
	case Key::F2:
		toggleMode();
		return;
	case Key::F3: {
		std::string initial = lastSearch_.empty()
			? std::string()
			: hexPattern(lastSearch_);
		openDialog(Dialog::Search, initial);
		return;
	}
	case Key::F4:
		openDialog(Dialog::Goto, hexOffset(cursor_));
		return;
	case Key::F5:
		editEnabled_ = !editEnabled_;
		message_ = editEnabled_ ? "Edit mode ON" : "Edit mode OFF (read-only)";
		return;
	case Key::F6:
		saveOrPrompt();
		return;
	case Key::F7:
		if (executable_.valid()) {
			sectionsDialogIndex_ = 0;
			if (const SectionInfo* current =
				executable_.sectionForOffset(cursor_)) {
				sectionsDialogIndex_ = static_cast<size_t>(
					current - executable_.sections.data());
			}
			openDialog(Dialog::Sections);
		} else {
			showMessage("Not an ELF or PE file");
		}
		return;
	case Key::F8:
		if (!gotoEntryPoint())
			showMessage("No entry point in this file");
		return;
	case Key::F10:
		openDialog(Dialog::SaveAs, doc_.path());
		return;
	case Key::Escape:
		requestQuit();
		return;
	default:
		break;
	}

	if (doc_.empty())
		return;

	if (event.ctrl && event.key == Key::Home) {
		if (!event.shift)
			clearSelection();
		else if (!anchor_)
			anchor_ = cursor_;
		cursor_ = 0;
		ensureVisible();
		return;
	}
	if (event.ctrl && event.key == Key::End) {
		if (!event.shift)
			clearSelection();
		else if (!anchor_)
			anchor_ = cursor_;
		cursor_ = doc_.size() - 1;
		ensureVisible();
		return;
	}

	long long bpr = bytesPerRow_;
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
			clearSelection();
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
			clearSelection();
		ensureVisible();
		return;
	}
	case Key::Tab:
		if (mode_ != Mode::Disasm)
			asciiFocus_ = !asciiFocus_;
		return;
	case Key::Backspace:
		if (!editorModeReadOnly()) {
			if (mode_ == Mode::Hex && !asciiFocus_) {
				// Undo the high nibble by stepping back one byte.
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
		}
		return;
	case Key::Char:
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
