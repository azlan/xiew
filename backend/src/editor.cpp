// Editor controller: all editing behavior lives here, independent of any
// GUI toolkit. Rendering frontends read the small view-model surface
// (visibleLines/statusLine/dialog state) and feed back KeyEvents.

#include "xiew/editor.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <sstream>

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

// Signed based-offset display (Hiew Basing): magnitude in
// min-8-digit hex with a sign prefix ('-' for negatives;
// positiveSign for positives, '\0' = no sign char).
std::string formatBasedValue(int64_t value, char positiveSign) {
	uint64_t mag = value < 0
		? static_cast<uint64_t>(-(value + 1)) + 1
		: static_cast<uint64_t>(value);
	char buffer[32];
	std::snprintf(buffer, sizeof(buffer), "%08llX",
		static_cast<unsigned long long>(mag));
	std::string out;
	if (value < 0)
		out += '-';
	else if (positiveSign)
		out += positiveSign;
	out += buffer;
	return out;
}

// Parse a signed Goto-style number (hex default, h/t/o/i
// suffixes, 0x prefix, leading-zero octal) for Base values.
bool parseSignedNumber(const std::string& input, int64_t& out) {
	std::string t = input;
	bool neg = false;
	if (!t.empty() && (t[0] == '-' || t[0] == '+')) {
		neg = t[0] == '-';
		t = t.substr(1);
	}
	long long b = 16;
	bool explicitBase = false;
	if (!t.empty()) {
		char last = t.back();
		if (last == 'h' || last == 'H' || last == 't' ||
			last == 'T' || last == 'o' || last == 'O' ||
			last == 'i' || last == 'I') {
			char lc = static_cast<char>(
				std::tolower(static_cast<unsigned char>(last)));
			b = lc == 'h' ? 16 : lc == 't' ? 10
				: lc == 'o' ? 8 : 2;
			explicitBase = true;
			t.pop_back();
		}
	}
	if (t.size() > 2 && t[0] == '0' &&
		(t[1] == 'x' || t[1] == 'X')) {
		b = 16;
		explicitBase = true;
		t = t.substr(2);
	} else if (!explicitBase && t.size() > 1 && t[0] == '0') {
		bool allOct = true;
		for (char c : t)
			if (c < '0' || c > '7')
				allOct = false;
		if (allOct)
			b = 8;
	}
	if (t.empty())
		return false;
	uint64_t v = 0;
	for (char c : t) {
		int d;
		if (c >= '0' && c <= '9')
			d = c - '0';
		else if (c >= 'a' && c <= 'f')
			d = c - 'a' + 10;
		else if (c >= 'A' && c <= 'F')
			d = c - 'A' + 10;
		else
			return false;
		if (d >= b)
			return false;
		v = v * static_cast<uint64_t>(b) +
			static_cast<uint64_t>(d);
	}
	out = neg ? -static_cast<int64_t>(v) : static_cast<int64_t>(v);
	return true;
}

// RT_* resource type names (pefile RESOURCE_TYPE); unknown ids
// display as "#<id>".
std::string resourceTypeName(uint32_t typeId) {
	switch (typeId) {
	case 1: return "Cursor";
	case 2: return "Bitmap";
	case 3: return "Icon";
	case 4: return "Menu";
	case 5: return "Dialog";
	case 6: return "String";
	case 7: return "FONTDIR";
	case 8: return "FONT";
	case 9: return "ACCELERATOR";
	case 10: return "RCData";
	case 11: return "MESSAGETABLE";
	case 12: return "GrpCursor";
	case 14: return "GrpIcon";
	case 16: return "Version";
	case 17: return "DLGINCLUDE";
	case 19: return "PLUGPLAY";
	case 20: return "VXD";
	case 21: return "ANICURSOR";
	case 22: return "ANIICON";
	case 23: return "HTML";
	case 24: return "Manifest";
	case 201: return "MUI";
	default: return "#" + std::to_string(typeId);
	}
}

// ELF section types (Hiew SecTbl abbreviations, verified
// live); unknown kinds display as "(<id>)".
std::string elfSectionTypeName(uint32_t t) {
	switch (t) {
	case 0: return "NULL";
	case 1: return "PROG";
	case 2: return "SYM";
	case 3: return "STR";
	case 4: return "RELA";
	case 5: return "HASH";
	case 6: return "DYN";
	case 7: return "NOTE";
	case 8: return "BSS";
	case 9: return "REL";
	case 10: return "SHLB";
	case 11: return "DSYM";
	default: return "(" + std::to_string(t) + ")";
	}
}

// ELF program types (Hiew PrgTbl abbreviations, verified
// live); unknown kinds display as "(<id>)".
std::string elfProgramTypeName(uint32_t t) {
	switch (t) {
	case 0: return "NULL";
	case 1: return "LOAD";
	case 2: return "DYN";
	case 3: return "INTP";
	case 4: return "NOTE";
	case 5: return "SHLB";
	case 6: return "PHDR";
	case 7: return "TLS";
	default: return "(" + std::to_string(t) + ")";
	}
}

// IMAGE_REL_BASED_* relocation type names; unknown kinds
// display as "#<id>".
std::string relocTypeName(uint16_t type) {
	switch (type) {
	case 1: return "HIGH";
	case 2: return "LOW";
	case 3: return "HIGHLOW";
	case 4: return "HIGHADJ";
	case 5: return "MIPS_JMP";
	case 6: return "SECTION";
	case 7: return "REL32";
	case 9: return "MIPS_JMP16";
	case 10: return "DIR64";
	case 32: return "ARM_MOV32";
	case 33: return "THUMB_MOV32";
	default: return "#" + std::to_string(type);
	}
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

// uint64_t, not size_t: goto values may be virtual addresses
// (e.g. PE image base 0x140000000), which truncate on 32-bit.
bool parseHex(const std::string& text, uint64_t* value) {
	if (text.empty())
		return false;
	uint64_t result = 0;
	for (char c : text) {
		int digit = hexDigitValue(static_cast<char32_t>(c));
		if (digit < 0)
			return false;
		result = result * 16 + static_cast<uint64_t>(digit);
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

// Parse a simple "[rip + 0x...]" / "[rip - 0x...]" operand bracket.
// On success *begin/*end delimit the brackets in ops and *disp is
// the signed displacement. Indexed forms ([rip + rax*4 - 0x..]) are
// rejected: their effective address is not rip-relative alone.
bool parseRipDisp(const std::string& ops, size_t* begin, size_t* end,
	int64_t* disp) {
	size_t b = ops.find("[rip");
	if (b == std::string::npos)
		return false;
	size_t e = ops.find(']', b);
	if (e == std::string::npos)
		return false;
	std::string inner = ops.substr(b + 1, e - b - 1);
	size_t i = inner.find_first_not_of(" \t");
	if (i == std::string::npos || inner.compare(i, 3, "rip") != 0)
		return false;
	i += 3;
	while (i < inner.size() && (inner[i] == ' ' || inner[i] == '\t'))
		++i;
	if (i >= inner.size() || (inner[i] != '+' && inner[i] != '-'))
		return false;
	bool neg = inner[i++] == '-';
	while (i < inner.size() && (inner[i] == ' ' || inner[i] == '\t'))
		++i;
	// The disassembler formats displacements as bare hex
	// ("[rip+1234]"); legacy Capstone text ("[rip + 0x1234]")
	// is accepted too.
	if (inner.compare(i, 2, "0x") == 0
		|| inner.compare(i, 2, "0X") == 0)
		i += 2;
	uint64_t v = 0;
	size_t digits = 0;
	for (; i < inner.size(); ++i) {
		char c = inner[i];
		int d;
		if (c >= '0' && c <= '9')
			d = c - '0';
		else if (c >= 'a' && c <= 'f')
			d = c - 'a' + 10;
		else if (c >= 'A' && c <= 'F')
			d = c - 'A' + 10;
		else
			break;
		v = v * 16 + static_cast<uint64_t>(d);
		++digits;
	}
	if (digits == 0)
		return false;
	while (i < inner.size() && (inner[i] == ' ' || inner[i] == '\t'))
		++i;
	if (i != inner.size())
		return false;
	*begin = b;
	*end = e;
	*disp = neg ? -static_cast<int64_t>(v) : static_cast<int64_t>(v);
	return true;
}

// --- Hiew search wildcards -------------------------------------------
// Text patterns: '?' any single char, '*' any run, {ABC}/{A-C} char
// class, {!ABC} negated class, leading '!' negates the next unit.
// Hex patterns: '?' is a single-nibble wildcard.
struct WildTok {
	int kind = 0; // 0 literal, 1 any single, 2 any sequence, 3 class
	uint8_t ch = 0;
	bool neg = false;
	bool set[256] = {};
};

bool hasWildMeta(const std::string& in) {
	return in.find_first_of("?*{") != std::string::npos
		|| (!in.empty() && in[0] == '!');
}

std::vector<WildTok> compileWild(const std::string& in) {
	std::vector<WildTok> out;
	auto parseClass = [&](size_t begin, size_t* after) -> WildTok {
		// begin at '{'; *after = index past '}' (or begin+1 if unterminated)
		WildTok t;
		t.kind = 3;
		size_t i = begin + 1;
		if (i < in.size() && in[i] == '!') {
			t.neg = true;
			++i;
		}
		size_t end = in.find('}', i);
		if (end == std::string::npos) {
			*after = begin + 1;
			t.kind = 0;
			t.ch = '{';
			return t;
		}
		for (size_t k = i; k < end;) {
			if (k + 2 < end && in[k + 1] == '-'
				&& static_cast<unsigned char>(in[k])
					<= static_cast<unsigned char>(in[k + 2])) {
				for (int c = static_cast<unsigned char>(in[k]);
					c <= static_cast<unsigned char>(in[k + 2]); ++c)
					t.set[c] = true;
				k += 3;
			} else {
				t.set[static_cast<unsigned char>(in[k++])] = true;
			}
		}
		*after = end + 1;
		return t;
	};
	size_t i = 0;
	if (!in.empty() && in[0] == '!' && in.size() > 1) {
		// Leading '!' negates the following char/class.
		if (in[1] == '{') {
			size_t after = 0;
			WildTok t = parseClass(1, &after);
			t.neg = !t.neg;
			if (t.kind == 3) {
				out.push_back(t);
				i = after;
			}
		} else {
			WildTok t;
			t.kind = 3;
			t.neg = true;
			t.set[static_cast<unsigned char>(in[1])] = true;
			out.push_back(t);
			i = 2;
		}
	}
	for (; i < in.size(); ++i) {
		char c = in[i];
		if (c == '?') {
			WildTok t;
			t.kind = 1;
			out.push_back(t);
		} else if (c == '*') {
			WildTok t;
			t.kind = 2;
			out.push_back(t);
		} else if (c == '{') {
			size_t after = 0;
			out.push_back(parseClass(i, &after));
			if (after > i + 1)
				i = after - 1;
		} else {
			WildTok t;
			t.kind = 0;
			t.ch = static_cast<uint8_t>(c);
			out.push_back(t);
		}
	}
	return out;
}

// Match compiled wildcards at data[0..avail); on success *spanOut is
// the (greedy for '*') matched length.
bool wildMatchAt(const std::vector<WildTok>& toks, const uint8_t* data,
	size_t avail, size_t* spanOut) {
	size_t T = toks.size();
	std::vector<int8_t> memo((T + 1) * (avail + 1), -1);
	std::function<bool(size_t, size_t)> can =
		[&](size_t ti, size_t pos) -> bool {
		int8_t& slot = memo[ti * (avail + 1) + pos];
		if (slot >= 0)
			return slot != 0;
		bool ok = false;
		if (ti == T) {
			ok = true;
		} else if (toks[ti].kind == 2) {
			ok = can(ti + 1, pos)
				|| (pos < avail && can(ti, pos + 1));
		} else if (pos < avail) {
			const WildTok& t = toks[ti];
			bool one = false;
			if (t.kind == 0)
				one = data[pos] == t.ch;
			else if (t.kind == 1)
				one = true;
			else {
				bool in = t.set[data[pos]];
				one = t.neg ? !in : in;
			}
			ok = one && can(ti + 1, pos + 1);
		}
		slot = ok ? 1 : 0;
		return ok;
	};
	if (!can(0, 0))
		return false;
	size_t pos = 0;
	for (size_t ti = 0; ti < T; ++ti) {
		if (toks[ti].kind == 2) {
			for (size_t end = avail;; --end) {
				if (can(ti + 1, end)) {
					pos = end;
					break;
				}
				if (end == pos)
					break;
			}
		} else {
			++pos;
		}
	}
	*spanOut = pos;
	return true;
}

// Hex search pattern with '?' nibble wildcards. Returns false when
// the input is not a well-formed even-length nibble pattern.
bool compileHexNibbles(const std::string& in, std::vector<int>* out) {
	out->clear();
	for (char c : in) {
		if (c == ' ' || c == '\t')
			continue;
		if (c == '?') {
			out->push_back(-1);
			continue;
		}
		int d = hexDigitValue(static_cast<char32_t>(c));
		if (d < 0)
			return false;
		out->push_back(d);
	}
	return out->size() >= 2 && out->size() % 2 == 0;
}

// --- assembler (subset) -------------------------------------------------
std::string lowerAscii(const std::string& s); // defined below with fs helpers

struct RegInfo {
	int index = 0; // canonical encoding index 0..15
	int size = 4; // bytes
	int shift = 0; // bit shift for high-byte regs (ah..bh)
};

std::string trimStr(const std::string& s) {
	size_t b = s.find_first_not_of(" \t");
	if (b == std::string::npos)
		return std::string();
	size_t e = s.find_last_not_of(" \t");
	return s.substr(b, e - b + 1);
}

std::optional<RegInfo> parseRegName(const std::string& raw) {
	std::string s = lowerAscii(trimStr(raw));
	static const char* n64[] = { "rax", "rcx", "rdx", "rbx", "rsp", "rbp",
		"rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15" };
	static const char* n32[] = { "eax", "ecx", "edx", "ebx", "esp", "ebp",
		"esi", "edi", "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d",
		"r15d" };
	static const char* n16[] = { "ax", "cx", "dx", "bx", "sp", "bp",
		"si", "di", "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w",
		"r15w" };
	static const char* n8l[] = { "al", "cl", "dl", "bl", "spl", "bpl",
		"sil", "dil", "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b",
		"r15b" };
	static const char* n8h[] = { "ah", "ch", "dh", "bh" };
	for (int i = 0; i < 16; ++i)
		if (s == n64[i]) return RegInfo{ i, 8, 0 };
	for (int i = 0; i < 16; ++i)
		if (s == n32[i]) return RegInfo{ i, 4, 0 };
	for (int i = 0; i < 16; ++i)
		if (s == n16[i]) return RegInfo{ i, 2, 0 };
	for (int i = 0; i < 16; ++i)
		if (s == n8l[i]) return RegInfo{ i, 1, 0 };
	for (int i = 0; i < 4; ++i)
		if (s == n8h[i]) return RegInfo{ i + 4, 1, 8 };
	return std::nullopt;
}

// Hiew number: hex by default, suffixes h/t/o/i, 0x prefix, leading-0
// octal (all-octal-digit tokens only). Optional leading sign.
bool parseHiewNumber(const std::string& raw, uint64_t* out) {
	std::string t = trimStr(raw);
	bool neg = false;
	if (!t.empty() && (t[0] == '-' || t[0] == '+')) {
		neg = t[0] == '-';
		t = t.substr(1);
	}
	long long base = 16;
	bool baseSet = false;
	if (!t.empty()) {
		char last = t.back();
		if (last == 'h' || last == 'H') { base = 16; baseSet = true; }
		else if (last == 't' || last == 'T') { base = 10; baseSet = true; }
		else if (last == 'o' || last == 'O') { base = 8; baseSet = true; }
		else if (last == 'i' || last == 'I') { base = 2; baseSet = true; }
		if (baseSet)
			t.pop_back();
	}
	if (!baseSet && t.size() > 2 && t[0] == '0'
		&& (t[1] == 'x' || t[1] == 'X')) {
		base = 16;
		baseSet = true;
		t = t.substr(2);
	} else if (!baseSet && t.size() > 1 && t[0] == '0') {
		bool allOctal = true;
		for (char c : t)
			if (c < '0' || c > '7')
				allOctal = false;
		if (allOctal) {
			base = 8;
			baseSet = true;
		}
	}
	if (t.empty())
		return false;
	uint64_t v = 0;
	for (char c : t) {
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
		v = v * static_cast<uint64_t>(base) + static_cast<uint64_t>(digit);
	}
	*out = neg ? (0 - v) : v;
	return true;
}

struct AsmOp {
	int kind = 0; // 0 none, 1 reg, 2 imm, 3 mem
	RegInfo reg;
	uint64_t imm = 0;
	int memSize = 0; // explicit byte/word/dword/qword prefix, 0 if none
	bool hasRip = false;
	int base = -1; // canonical reg index, -1 none, -2 absolute (16-bit)
	int index = -1;
	int scale = 1;
	int64_t disp = 0;
	bool hasDisp = false;
};

bool parseAsmOperand(const std::string& raw, int modeBits, uint64_t addr,
	AsmOp* op, std::string* err) {
	std::string s = trimStr(raw);
	std::string low = lowerAscii(s);
	// Optional size prefix: byte/word/dword/qword [ptr]
	static const std::pair<const char*, int> kSizes[] = {
		{ "qword", 8 }, { "dword", 4 }, { "word", 2 }, { "byte", 1 } };
	for (const auto& kp : kSizes) {
		std::string kw = kp.first;
		if (low.rfind(kw, 0) == 0) {
			std::string rest = trimStr(low.substr(kw.size()));
			if (rest.rfind("ptr", 0) == 0)
				rest = trimStr(rest.substr(3));
			if (!rest.empty() && rest[0] == '[') {
				op->memSize = kp.second;
				s = rest;
				low = rest;
				break;
			}
		}
	}
	if (!s.empty() && s[0] == '[') {
		if (s.back() != ']') {
			*err = "unterminated memory operand";
			return false;
		}
		op->kind = 3;
		std::string inner = s.substr(1, s.size() - 2);
		if (modeBits == 16) {
			uint64_t v = 0;
			if (!parseHiewNumber(inner, &v)) {
				*err = "16-bit addressing not supported (absolute only)";
				return false;
			}
			op->base = -2;
			op->disp = static_cast<int64_t>(v);
			op->hasDisp = true;
			return true;
		}
		// Split by +/- keeping signs; bracket depth is 0 here.
		size_t i = 0;
		int sign = 1;
		bool first = true;
		while (i < inner.size()) {
			if (!first) {
				char c = inner[i];
				if (c != '+' && c != '-') {
					*err = "bad memory operand";
					return false;
				}
				sign = c == '-' ? -1 : 1;
				++i;
			}
			first = false;
			size_t j = i;
			while (j < inner.size() && inner[j] != '+' && inner[j] != '-')
				++j;
			std::string term = trimStr(inner.substr(i, j - i));
			i = j;
			if (term.empty())
				continue;
			std::string lt = lowerAscii(term);
			if (lt == "rip") {
				if (sign < 0 || op->hasRip) {
					*err = "bad rip-relative operand";
					return false;
				}
				op->hasRip = true;
				continue;
			}
			size_t star = lt.find('*');
			if (star != std::string::npos) {
				std::string a = trimStr(lt.substr(0, star));
				std::string b = trimStr(lt.substr(star + 1));
				auto ra = parseRegName(a);
				uint64_t bn = 0;
				if (ra && parseHiewNumber(b, &bn)) {
					op->index = ra->index;
					op->scale = static_cast<int>(bn);
				} else if (auto rb = parseRegName(b)) {
					uint64_t an = 0;
					if (!parseHiewNumber(a, &an)) {
						*err = "bad scaled index";
						return false;
					}
					op->index = rb->index;
					op->scale = static_cast<int>(an);
				} else {
					*err = "bad scaled index";
					return false;
				}
				if (op->scale != 1 && op->scale != 2 && op->scale != 4
					&& op->scale != 8) {
					*err = "scale must be 1/2/4/8";
					return false;
				}
				if (sign < 0) {
					*err = "index register cannot be subtracted";
					return false;
				}
				continue;
			}
			if (auto r = parseRegName(term)) {
				if (r->size < 4) {
					*err = "addressing register must be 32/64-bit";
					return false;
				}
				if (sign < 0) {
					*err = "base register cannot be subtracted";
					return false;
				}
				if (op->base < 0 && op->index < 0) {
					op->base = r->index;
				} else if (op->index < 0) {
					op->index = r->index;
					op->scale = 1;
				} else {
					*err = "too many registers in memory operand";
					return false;
				}
				continue;
			}
			uint64_t v = 0;
			if (!parseHiewNumber(term, &v)) {
				*err = "bad memory term '" + term + "'";
				return false;
			}
			op->disp += sign * static_cast<int64_t>(v);
			op->hasDisp = true;
		}
		if (op->hasRip && (op->base >= 0 || op->index >= 0)) {
			*err = "rip-relative operand cannot have base/index";
			return false;
		}
		return true;
	}
	if (auto r = parseRegName(s)) {
		op->kind = 1;
		op->reg = *r;
		return true;
	}
	if (!s.empty() && s[0] == '\'') {
		if (s.size() < 3 || s.back() != '\'') {
			*err = "unterminated character literal";
			return false;
		}
		uint64_t v = 0;
		for (size_t i = 1; i + 1 < s.size() && i <= 8; ++i)
			v = (v << 8) | static_cast<unsigned char>(s[i]);
		op->kind = 2;
		op->imm = v;
		return true;
	}
	if (!s.empty() && s[0] == '$') {
		std::string rest = trimStr(s.substr(1));
		op->kind = 2;
		if (rest.empty()) {
			op->imm = addr;
			return true;
		}
		if (rest[0] == '+' || rest[0] == '-') {
			bool neg = rest[0] == '-';
			uint64_t v = 0;
			if (!parseHiewNumber(rest.substr(1), &v)) {
				*err = "bad $-relative operand";
				return false;
			}
			op->imm = neg ? addr - v : addr + v;
			return true;
		}
		*err = "bad $-relative operand";
		return false;
	}
	uint64_t v = 0;
	if (parseHiewNumber(s, &v)) {
		op->kind = 2;
		op->imm = v;
		return true;
	}
	*err = "bad operand '" + raw + "'";
	return false;
}

struct RmEnc {
	uint8_t modrm = 0;
	std::vector<uint8_t> tail; // SIB + displacement
	bool rexB = false;
	bool rexX = false;
};

bool assembleLine(const std::string& text, int modeBits, uint64_t addr,
	std::vector<uint8_t>* outBytes, std::string* errOut) {
	*outBytes = std::vector<uint8_t>();
	auto fail = [&](const std::string& m) {
		*errOut = m;
		return false;
	};
	std::string t = trimStr(text);
	if (t.empty())
		return fail("empty line");
	size_t sp = t.find_first_of(" \t");
	std::string mn = lowerAscii(sp == std::string::npos ? t
		: t.substr(0, sp));
	std::string rest = sp == std::string::npos ? std::string()
		: trimStr(t.substr(sp + 1));
	// Split operands on top-level commas.
	std::vector<std::string> operandStrs;
	if (!rest.empty()) {
		size_t begin = 0;
		int depth = 0;
		for (size_t i = 0; i <= rest.size(); ++i) {
			if (i == rest.size() || (rest[i] == ',' && depth == 0)) {
				operandStrs.push_back(trimStr(
					rest.substr(begin, i - begin)));
				begin = i + 1;
				continue;
			}
			if (rest[i] == '[')
				++depth;
			else if (rest[i] == ']')
				--depth;
		}
	}
	std::vector<AsmOp> ops;
	for (const std::string& os : operandStrs) {
		AsmOp op;
		std::string err;
		if (!parseAsmOperand(os, modeBits, addr, &op, &err))
			return fail(err);
		if (op.kind == 1 && op.reg.size == 8 && modeBits != 64)
			return fail("64-bit register in 16/32-bit mode");
		ops.push_back(op);
	}

	std::vector<uint8_t>& out = *outBytes;
	auto emitImm = [&](uint64_t v, int nbytes) {
		for (int i = 0; i < nbytes; ++i)
			out.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xFF));
	};
	// REX/66 prefix emission. rexReg/rmBase/index are canonical
	// indices or -1; byteReg marks spl/bpl/sil/dil/r8b involvement.
	auto emitPrefix = [&](int opSize, int rexReg, int rmBase, int indexReg,
		bool byteReg) {
		if ((modeBits == 64 || modeBits == 32) && opSize == 2)
			out.push_back(0x66);
		else if (modeBits == 16 && opSize == 4)
			out.push_back(0x66);
		if (modeBits != 64)
			return;
		uint8_t rex = 0x40;
		if (opSize == 8)
			rex |= 0x08;
		if (rexReg >= 8)
			rex |= 0x04;
		if (indexReg >= 8)
			rex |= 0x02;
		if (rmBase >= 8)
			rex |= 0x01;
		if (rex != 0x40 || byteReg)
			out.push_back(rex);
	};
	auto encodeRm = [&](const AsmOp& op, int regDigit,
		RmEnc* r) -> bool {
		r->rexB = false;
		r->rexX = false;
		r->tail.clear();
		if (op.kind == 1) {
			r->modrm = static_cast<uint8_t>(0xC0
				| ((regDigit & 7) << 3) | (op.reg.index & 7));
			r->rexB = op.reg.index >= 8;
			return true;
		}
		if (op.kind != 3)
			return fail("expected register/memory operand");
		if (modeBits == 16) {
			if (op.base != -2)
				return fail("16-bit addressing not supported (absolute only)");
			r->modrm = static_cast<uint8_t>((regDigit & 7) << 3 | 6);
			r->tail.push_back(static_cast<uint8_t>(op.disp & 0xFF));
			r->tail.push_back(static_cast<uint8_t>((op.disp >> 8) & 0xFF));
			return true;
		}
		auto dispBytes = [&](int mod) {
			if (mod == 1) {
				r->tail.push_back(static_cast<uint8_t>(op.disp));
			} else if (mod == 2 || op.base < 0 || op.hasRip) {
				uint32_t d32 = static_cast<uint32_t>(op.disp);
				for (int i = 0; i < 4; ++i)
					r->tail.push_back(static_cast<uint8_t>((d32 >> (8 * i)) & 0xFF));
			}
		};
		if (op.hasRip) {
			r->modrm = static_cast<uint8_t>(((regDigit & 7) << 3) | 5);
			dispBytes(2);
			return true;
		}
		auto modFor = [&](int baseIdx) {
			if (!op.hasDisp && baseIdx >= 0 && (baseIdx & 7) != 5)
				return 0;
			if (op.disp >= -128 && op.disp <= 127
				&& !(op.base < 0))
				return 1;
			return 2;
		};
		if (op.index >= 0) {
			int mod = op.base < 0 ? 0 : modFor(op.base);
			r->modrm = static_cast<uint8_t>((mod << 6)
				| ((regDigit & 7) << 3) | 4);
			int scaleBits = op.scale == 1 ? 0 : op.scale == 2 ? 1
				: op.scale == 4 ? 2 : 3;
			uint8_t sib = static_cast<uint8_t>((scaleBits << 6)
				| ((op.index & 7) << 3)
				| (op.base < 0 ? 5 : (op.base & 7)));
			r->tail.push_back(sib);
			r->rexB = op.base >= 8;
			r->rexX = op.index >= 8;
			if (op.base < 0)
				dispBytes(2);
			else
				dispBytes(mod);
			return true;
		}
		if (op.base < 0) {
			// Absolute disp32 via SIB (mod 0, rm 4, SIB base 5).
			r->modrm = static_cast<uint8_t>(((regDigit & 7) << 3) | 4);
			r->tail.push_back(0x25);
			dispBytes(2);
			return true;
		}
		int mod = modFor(op.base);
		r->modrm = static_cast<uint8_t>((mod << 6)
			| ((regDigit & 7) << 3) | (op.base & 7));
		r->rexB = op.base >= 8;
		if ((op.base & 7) == 4) {
			// rsp/r12 need a SIB byte (no index).
			r->tail.push_back(static_cast<uint8_t>(
				((op.base & 7) == 4 && op.base >= 8 ? 0x20 : 0x24)
				| (op.base & 7)));
			// SIB: scale 0, index 4 (none), base &7. The byte above
			// for base 4 is 0x24; for r12 it is 0x24 as well (base 4).
			r->tail.back() = 0x24;
		}
		dispBytes(mod);
		return true;
	};
	auto operandSizeOf = [&](const AsmOp& op, int fallback) -> int {
		if (op.kind == 1)
			return op.reg.size;
		if (op.kind == 3 && op.memSize)
			return op.memSize;
		return fallback;
	};
	// Generic r/m encoding: prefix + opcode + ModRM/SIB/disp + imm.
	auto emitRm = [&](int opSize, int rexRegIdx, const AsmOp& rmOp,
		int regDigit, const std::vector<uint8_t>& opcode,
		const std::vector<uint8_t>& imm = std::vector<uint8_t>()) -> bool {
		RmEnc r;
		if (!encodeRm(rmOp, regDigit, &r))
			return false;
		bool byteReg = opSize == 1
			&& ((rexRegIdx >= 4 && rexRegIdx < 8)
				|| (rmOp.kind == 1 && rmOp.reg.index >= 4
					&& rmOp.reg.index < 8 && rmOp.reg.shift == 0));
		int rmBase = rmOp.kind == 1 ? rmOp.reg.index : rmOp.base;
		emitPrefix(opSize, rexRegIdx, rmBase,
			rmOp.kind == 3 ? rmOp.index : -1, byteReg);
		out.insert(out.end(), opcode.begin(), opcode.end());
		out.push_back(r.modrm);
		out.insert(out.end(), r.tail.begin(), r.tail.end());
		out.insert(out.end(), imm.begin(), imm.end());
		return true;
	};
	auto immBytes = [&](uint64_t v, int nbytes) {
		std::vector<uint8_t> b;
		for (int i = 0; i < nbytes; ++i)
			b.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xFF));
		return b;
	};
	auto fitsInt8 = [&](uint64_t v) {
		return static_cast<int64_t>(v) >= -128
			&& static_cast<int64_t>(v) <= 127;
	};

	// --- fixed encodings -------------------------------------------------
	if (mn == "nop") {
		if (!ops.empty()) return fail("nop takes no operands");
		out.push_back(0x90);
		return true;
	}
	if (mn == "ret" || mn == "retn") {
		if (ops.empty()) { out.push_back(0xC3); return true; }
		if (ops.size() == 1 && ops[0].kind == 2) {
			out.push_back(0xC2);
			emitImm(ops[0].imm, 2);
			return true;
		}
		return fail("bad ret operands");
	}
	if (mn == "leave") { out.push_back(0xC9); return true; }
	if (mn == "hlt") { out.push_back(0xF4); return true; }
	if (mn == "int3") { out.push_back(0xCC); return true; }
	if (mn == "syscall") {
		out.push_back(0x0F);
		out.push_back(0x05);
		return true;
	}
	if (mn == "cdqe" || mn == "cltq") {
		if (modeBits == 64) out.push_back(0x48);
		out.push_back(0x98);
		return true;
	}
	if (mn == "cqo" || mn == "cltd") {
		if (modeBits == 64) out.push_back(0x48);
		out.push_back(0x99);
		return true;
	}
	if (mn == "pushf" || mn == "pushfq" || mn == "pushfd") {
		out.push_back(0x9C);
		return true;
	}
	if (mn == "popf" || mn == "popfq" || mn == "popfd") {
		out.push_back(0x9D);
		return true;
	}
	if (mn == "xlat") {
		out.push_back(0xD7);
		return true;
	}
	if (mn == "cbw" || mn == "cwde") {
		if (modeBits != 16) out.push_back(0x66);
		out.push_back(0x98);
		return true;
	}

	// --- branches ---------------------------------------------------------
	auto relBytes = [&](uint64_t target, int totalLen, int nbytes) {
		int64_t rel = static_cast<int64_t>(target)
			- (static_cast<int64_t>(addr) + totalLen);
		return immBytes(static_cast<uint64_t>(rel), nbytes);
	};
	auto isJcc = mn.rfind("j", 0) == 0 && mn != "jmp";
	if (mn == "call" || mn == "jmp" || isJcc || mn.rfind("loop", 0) == 0
		|| mn == "jrcxz" || mn == "jecxz" || mn == "jcxz") {
		if (ops.size() != 1)
			return fail(mn + " needs one operand");
		const AsmOp& op = ops[0];
		if (op.kind == 2) {
			uint64_t target = op.imm;
			if (mn == "call") {
				out.push_back(0xE8);
				int n = modeBits == 16 ? 2 : 4;
				auto b = relBytes(target, 1 + n, n);
				out.insert(out.end(), b.begin(), b.end());
				return true;
			}
			if (mn == "jmp") {
				out.push_back(0xE9);
				int n = modeBits == 16 ? 2 : 4;
				auto b = relBytes(target, 1 + n, n);
				out.insert(out.end(), b.begin(), b.end());
				return true;
			}
			struct Jcc { const char* name; uint8_t cc; };
			static const Jcc kJcc[] = {
				{ "jo", 0 }, { "jno", 1 }, { "jb", 2 }, { "jae", 3 },
				{ "je", 4 }, { "jz", 4 }, { "jne", 5 }, { "jnz", 5 },
				{ "jbe", 6 }, { "ja", 7 }, { "js", 8 }, { "jns", 9 },
				{ "jp", 0xA }, { "jnp", 0xB }, { "jl", 0xC },
				{ "jge", 0xD }, { "jle", 0xE }, { "jg", 0xF },
				{ "jc", 2 }, { "jnc", 3 },
			};
			for (const Jcc& j : kJcc) {
				if (mn == j.name) {
					out.push_back(0x0F);
					out.push_back(static_cast<uint8_t>(0x80 | j.cc));
					int n = modeBits == 16 ? 2 : 4;
					auto b = relBytes(target, 2 + n, n);
					out.insert(out.end(), b.begin(), b.end());
					return true;
				}
			}
			uint8_t loopOp = mn == "loop" ? 0xE2
				: mn == "loope" || mn == "loopz" ? 0xE1
				: mn == "loopne" || mn == "loopnz" ? 0xE0
				: mn == "jrcxz" ? 0xE3 : mn == "jecxz" ? 0xE3 : 0xE3;
			int64_t rel = static_cast<int64_t>(target)
				- (static_cast<int64_t>(addr) + 2);
			if (rel < -128 || rel > 127)
				return fail("loop target out of range");
			out.push_back(loopOp);
			out.push_back(static_cast<uint8_t>(rel));
			return true;
		}
		if (op.kind == 1 || op.kind == 3) {
			int digit = mn == "call" ? 2 : 4;
			int sz = op.kind == 1 ? op.reg.size
				: (op.memSize ? op.memSize : (modeBits == 16 ? 2 : 4));
			if (mn == "jmp" || mn == "call")
				return emitRm(sz, -1, op, digit, { 0xFF });
			return fail("bad branch operand");
		}
		return fail("bad branch operand");
	}

	// --- push / pop --------------------------------------------------------
	if (mn == "push") {
		if (ops.size() != 1) return fail("push needs one operand");
		const AsmOp& op = ops[0];
		if (op.kind == 1) {
			if (modeBits == 64 && op.reg.index >= 8)
				out.push_back(0x41);
			out.push_back(static_cast<uint8_t>(0x50 | (op.reg.index & 7)));
			return true;
		}
		if (op.kind == 2) {
			if (fitsInt8(op.imm)) {
				out.push_back(0x6A);
				out.push_back(static_cast<uint8_t>(op.imm));
			} else {
				out.push_back(0x68);
				emitImm(op.imm, modeBits == 16 ? 2 : 4);
			}
			return true;
		}
		return emitRm(modeBits == 16 ? 2 : (modeBits == 64 ? 8 : 4),
			-1, op, 6, { 0xFF });
	}
	if (mn == "pop") {
		if (ops.size() != 1) return fail("pop needs one operand");
		const AsmOp& op = ops[0];
		if (op.kind == 1) {
			if (modeBits == 64 && op.reg.index >= 8)
				out.push_back(0x41);
			out.push_back(static_cast<uint8_t>(0x58 | (op.reg.index & 7)));
			return true;
		}
		return emitRm(modeBits == 16 ? 2 : (modeBits == 64 ? 8 : 4),
			-1, op, 0, { 0x8F });
	}

	// --- mov / movzx / movsx / lea ----------------------------------------
	if (mn == "mov" || mn == "movzx" || mn == "movsx" || mn == "lea") {
		if (ops.size() != 2)
			return fail(mn + " needs two operands");
		const AsmOp& d = ops[0];
		const AsmOp& s = ops[1];
		if (mn == "lea") {
			if (d.kind != 1 || s.kind != 3)
				return fail("lea needs reg, mem");
			return emitRm(d.reg.size, d.reg.index, s,
				d.reg.index & 7, { 0x8D });
		}
		if (mn == "movzx" || mn == "movsx") {
			if (d.kind != 1 || (s.kind != 1 && s.kind != 3))
				return fail(mn + " needs reg, reg/mem");
			int srcSize = s.kind == 1 ? s.reg.size
				: (s.memSize ? s.memSize : 1);
			uint8_t op2 = mn == "movzx"
				? (srcSize == 1 ? 0xB6 : 0xB7)
				: (srcSize == 1 ? 0xBE : 0xBF);
			if (srcSize != 1 && srcSize != 2)
				return fail("movzx/movsx source must be byte/word");
			return emitRm(d.reg.size, d.reg.index, s,
				d.reg.index & 7, { 0x0F, op2 });
		}
		if (d.kind == 1 && s.kind == 1) {
			int sz = d.reg.size;
			if (s.reg.size != sz)
				return fail("operand size mismatch");
			return emitRm(sz, s.reg.index, d, s.reg.index & 7, { 0x89 });
		}
		if (d.kind == 1 && s.kind == 3) {
			int sz = d.reg.size;
			return emitRm(sz, d.reg.index, s, d.reg.index & 7, { 0x8B });
		}
		if (d.kind == 3 && s.kind == 1) {
			int sz = s.reg.size;
			return emitRm(sz, s.reg.index, d, s.reg.index & 7, { 0x89 });
		}
		if (d.kind == 1 && s.kind == 2) {
			int sz = d.reg.size;
			if (sz == 8 && modeBits == 64
				&& (s.imm > 0x7FFFFFFFULL && s.imm < 0xFFFFFFFF80000000ULL)) {
				emitPrefix(8, -1, d.reg.index, -1, false);
				out.push_back(static_cast<uint8_t>(
					0xB8 | (d.reg.index & 7)));
				emitImm(s.imm, 8);
				return true;
			}
			int immN = sz == 1 ? 1 : sz == 2 ? 2 : 4;
			uint8_t opc = sz == 1 ? 0xC6 : 0xC7;
			return emitRm(sz, -1, d, 0, { opc }, immBytes(s.imm, immN));
		}
		if (d.kind == 3 && s.kind == 2) {
			int sz = d.memSize ? d.memSize : 4;
			int immN = sz == 1 ? 1 : sz == 2 ? 2 : 4;
			uint8_t opc = sz == 1 ? 0xC6 : 0xC7;
			return emitRm(sz, -1, d, 0, { opc }, immBytes(s.imm, immN));
		}
		return fail("bad mov operands");
	}

	// --- ALU group ----------------------------------------------------------
	struct AluInfo { const char* name; int digit; uint8_t base; uint8_t base3; };
	static const AluInfo kAlu[] = {
		{ "add", 0, 0x01, 0x03 }, { "or", 1, 0x09, 0x0B },
		{ "and", 4, 0x21, 0x23 }, { "sub", 5, 0x29, 0x2B },
		{ "xor", 6, 0x31, 0x33 }, { "cmp", 7, 0x39, 0x3B },
	};
	for (const AluInfo& alu : kAlu) {
		if (mn != alu.name)
			continue;
		if (ops.size() != 2)
			return fail(mn + " needs two operands");
		const AsmOp& d = ops[0];
		const AsmOp& s = ops[1];
		if (d.kind == 1 && s.kind == 1) {
			int sz = d.reg.size;
			// 8-bit forms are the even opcode below the 32-bit one.
			uint8_t opc = static_cast<uint8_t>(sz == 1
				? alu.base - 1 : alu.base);
			return emitRm(sz, s.reg.index, d, s.reg.index & 7, { opc });
		}
		if (d.kind == 1 && s.kind == 3) {
			int sz = d.reg.size;
			uint8_t opc = static_cast<uint8_t>(sz == 1
				? alu.base3 - 1 : alu.base3);
			return emitRm(sz, d.reg.index, s, d.reg.index & 7, { opc });
		}
		if (d.kind == 3 && s.kind == 1) {
			int sz = s.reg.size;
			return emitRm(sz, s.reg.index, d, s.reg.index & 7,
				{ static_cast<uint8_t>(sz == 1 ? alu.base - 1
					: alu.base) });
		}
		if (s.kind == 2 && (d.kind == 1 || d.kind == 3)) {
			int sz = operandSizeOf(d, 4);
			if (fitsInt8(s.imm) && sz != 1) {
				return emitRm(sz, -1, d, alu.digit, { 0x83 },
					immBytes(s.imm, 1));
			}
			int immN = sz == 1 ? 1 : sz == 2 ? 2 : 4;
			uint8_t opc = sz == 1 ? 0x80 : 0x81;
			return emitRm(sz, -1, d, alu.digit, { opc },
				immBytes(s.imm, immN));
		}
		return fail("bad " + mn + " operands");
	}
	if (mn == "test") {
		if (ops.size() != 2)
			return fail("test needs two operands");
		const AsmOp& d = ops[0];
		const AsmOp& s = ops[1];
		if (d.kind == 1 && s.kind == 1)
			return emitRm(d.reg.size, s.reg.index, d,
				s.reg.index & 7,
				{ static_cast<uint8_t>(d.reg.size == 1 ? 0x84 : 0x85) });
		if (s.kind == 2 && (d.kind == 1 || d.kind == 3)) {
			int sz = operandSizeOf(d, 4);
			int immN = sz == 1 ? 1 : sz == 2 ? 2 : 4;
			uint8_t opc = sz == 1 ? 0xF6 : 0xF7;
			return emitRm(sz, -1, d, 0, { opc }, immBytes(s.imm, immN));
		}
		if (d.kind == 3 && s.kind == 1)
			return emitRm(s.reg.size, s.reg.index, d,
				s.reg.index & 7,
				{ static_cast<uint8_t>(s.reg.size == 1 ? 0x84 : 0x85) });
		return fail("bad test operands");
	}

	// --- inc/dec/neg/not/mul/div + shifts + xchg ----------------------------
	struct GrpInfo { const char* name; int digit; };
	auto grpF6F7 = [&](const std::vector<std::pair<std::string, int>>& table,
		const AsmOp& op) -> bool {
		for (const auto& kv : table) {
			if (mn != kv.first)
				continue;
			int sz = operandSizeOf(op, modeBits == 64 ? 8 : 4);
			uint8_t opc = sz == 1 ? 0xF6 : 0xF7;
			return emitRm(sz, -1, op, kv.second, { opc });
		}
		return false;
	};
	if (ops.size() == 1 && (ops[0].kind == 1 || ops[0].kind == 3)) {
		if (mn == "inc" || mn == "dec") {
			int sz = operandSizeOf(ops[0], modeBits == 64 ? 8 : 4);
			return emitRm(sz, -1, ops[0], mn == "inc" ? 0 : 1, { 0xFF });
		}
		if (grpF6F7({ { "neg", 3 }, { "not", 2 }, { "mul", 4 },
			{ "imul", 5 }, { "div", 6 }, { "idiv", 7 } }, ops[0]))
			return true;
	}
	if (ops.size() == 2) {
		struct ShiftInfo { const char* name; int digit; };
		static const ShiftInfo kShifts[] = {
			{ "rol", 0 }, { "ror", 1 }, { "shl", 4 }, { "sal", 4 },
			{ "shr", 5 }, { "sar", 7 },
		};
		for (const ShiftInfo& sh : kShifts) {
			if (mn != sh.name)
				continue;
			const AsmOp& d = ops[0];
			const AsmOp& s = ops[1];
			int sz = operandSizeOf(d, 4);
			uint8_t opc1 = sz == 1 ? 0xF6 : 0xF7; // unused placeholder
			(void)opc1;
			uint8_t base = sz == 1 ? 0xD0 : 0xD0;
			(void)base;
			if (s.kind == 1 && s.reg.index == 1 && s.reg.size == 1) {
				uint8_t opc = sz == 1 ? 0xD2 : 0xD3;
				return emitRm(sz, -1, d, sh.digit, { opc });
			}
			if (s.kind == 2 && s.imm == 1) {
				uint8_t opc = sz == 1 ? 0xD0 : 0xD1;
				return emitRm(sz, -1, d, sh.digit, { opc });
			}
			if (s.kind == 2) {
				uint8_t opc = sz == 1 ? 0xC0 : 0xC1;
				return emitRm(sz, -1, d, sh.digit, { opc },
					immBytes(s.imm, 1));
			}
			return fail("bad shift count");
		}
		if (mn == "xchg" && ops[0].kind == 1 && ops[1].kind == 1) {
			int sz = ops[0].reg.size;
			return emitRm(sz, ops[1].reg.index, ops[0],
				ops[1].reg.index & 7, { 0x87 });
		}
	}
	return fail("unknown mnemonic '" + mn + "'");
}

namespace fs = std::filesystem;

const char* const kXlatNames[] = { "As Is", "CP437", "Latin1", "CP1251",
	"Unicode OEM/Even", "Unicode OEM/Odd", "Utf-8" };
constexpr int kXlatCount = 7;

const char* const kBlockColorNames[16] = {
	"Black", "Blue", "Green", "Cyan", "Red", "Magenta", "Brown",
	"LightGray", "DarkGray", "BrightBlue", "BrightGreen", "BrightCyan",
	"BrightRed", "BrightMagenta", "Yellow", "White",
};


std::string lowerAscii(const std::string& s) {
	std::string out = s;
	for (char& c : out)
		c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
	return out;
}

std::string extensionLower(const std::string& name) {
	size_t dot = name.rfind('.');
	if (dot == std::string::npos || dot == 0)
		return std::string();
	return lowerAscii(name.substr(dot));
}

void formatStamp(std::time_t t, std::string* date, std::string* time) {
	std::tm tmv{};
#if defined(_WIN32)
	if (localtime_s(&tmv, &t) != 0)
		return;
#else
	if (!localtime_r(&t, &tmv))
		return;
#endif
	char buf[32];
	std::snprintf(buf, sizeof(buf), "%02d-%02d-%04d",
		tmv.tm_mday, tmv.tm_mon + 1, tmv.tm_year + 1900);
	*date = buf;
	std::snprintf(buf, sizeof(buf), "%02d:%02d:%02d",
		tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
	*time = buf;
}

// Stat one path into a Files-dialog row. Never throws: missing or
// unreadable entries degrade to size 0 / empty stamps.
FileEntry describePath(const fs::path& p, const std::string& name) {
	FileEntry e;
	e.name = name;
	std::error_code ec;
	e.isDirectory = fs::is_directory(p, ec);
	e.hidden = name.size() > 1 && name[0] == '.';
	std::error_code ec2;
	fs::file_status st = fs::status(p, ec2);
	bool writable = !ec2 && (st.permissions() & fs::perms::owner_write) != fs::perms::none;
	e.attributes = std::string(1, e.isDirectory ? 'd' : '.')
		+ (e.isDirectory ? "." : (writable ? "a" : "."))
		+ (e.hidden ? "h" : ".") + ".";
	if (!e.isDirectory) {
		std::error_code ec3;
		uintmax_t sz = fs::file_size(p, ec3);
		e.size = ec3 ? 0 : static_cast<uint64_t>(sz);
	}
	std::error_code ec4;
	fs::file_time_type ft = fs::last_write_time(p, ec4);
	if (!ec4) {
		auto delta = std::chrono::duration_cast<
			std::chrono::system_clock::duration>(
			ft - fs::file_time_type::clock::now());
		auto sys = std::chrono::system_clock::now() + delta;
		std::time_t tt = std::chrono::system_clock::to_time_t(sys);
		e.modified = static_cast<int64_t>(tt);
		formatStamp(tt, &e.date, &e.time);
	}
	return e;
}

// Hiew-style filter mask: "*.txt" (or "*txt") matches by suffix, a
// trailing '*' matches by prefix, anything else is a case-insensitive
// substring match. Directories always pass (they stay navigable).
bool filterMatches(const std::string& name, const std::string& mask) {
	if (mask.empty())
		return true;
	std::string n = lowerAscii(name);
	std::string m = lowerAscii(mask);
	if (!m.empty() && m[0] == '*')
		return n.size() >= m.size() - 1 &&
			n.compare(n.size() - (m.size() - 1), m.size() - 1,
				m.substr(1)) == 0;
	if (m.back() == '*') {
		std::string pre = m.substr(0, m.size() - 1);
		return n.compare(0, pre.size(), pre) == 0;
	}
	return n.find(m) != std::string::npos;
}

} // namespace

Editor::Editor() {
	for (int i = 0; i < 9; ++i)
		macros_[i].name = "Macro" + std::to_string(i);
	// Hiew defaults (verified live): Macro0 has FailSr on
	// (LS ".S") and a 400 ms playback delay.
	macros_[0].failSr = true;
	macros_[0].delayMs = 400;
}

std::string Editor::bufferKeyFor(const std::string& path) const {
	if (path.empty())
		return std::string();
	std::error_code ec;
	fs::path ap = fs::absolute(fs::path(path), ec);
	return ec ? path : ap.lexically_normal().string();
}

void Editor::saveBufferState(const std::string& key) {
	if (key.empty())
		return;
	buffers_[key] = BufferState{ doc_, cursor_, mode_, topOffset_, asciiFocus_,
		names_, blockColors_ };
	if (std::find(bufferOrder_.begin(), bufferOrder_.end(), key)
		== bufferOrder_.end())
		bufferOrder_.push_back(key);
}

bool Editor::openFile(const std::string& path) {
	std::string newKey = bufferKeyFor(path);
	if (!doc_.path().empty()) {
		std::string curKey = bufferKeyFor(doc_.path());
		if (curKey != newKey)
			saveBufferState(curKey);
	}
	if (!doc_.load(path))
		return false;
	refreshExecutableMetadata();
	resetAfterOpen();
	// Pending /o switches: initial mode, then entry point.
	if (initialMode_) {
		setMode(*initialMode_);
		initialMode_.reset();
	}
	if (openAtEntry_) {
		openAtEntry_ = false;
		gotoEntryPoint();
	}
	if (openAtEnd_) {
		openAtEnd_ = false;
		if (!doc_.empty()) {
			cursor_ = doc_.size() - 1;
			topOffset_ = cursor_;
			ensureVisible();
		}
	}
	if (pendingGoto_) {
		uint64_t value = *pendingGoto_;
		bool asVa = pendingGotoVa_;
		pendingGoto_.reset();
		pendingGotoVa_ = false;
		if (!doc_.empty()) {
			size_t target = static_cast<size_t>(
				std::min<uint64_t>(value, doc_.size() - 1));
			if (asVa && executable_.valid()) {
				if (auto off = addressToFileOffset(
						executable_, value))
					target = *off;
			}
			cursor_ = target;
			topOffset_ = cursor_;
			ensureVisible();
		}
	}
	if (!savPath_.empty()) {
		// /SAV=<state file>: restore cursor/bookmarks saved
		// by Ctrl+F10 when the state names this file. The
		// saved position wins over /oep when both are given.
		loadStateFromFile(savPath_);
		savPath_.clear();
	}
	// Names/comments: fresh set for this file, autoloading the
	// "<path>.names" text sidecar when one exists.
	names_.clear();
	localNames_.clear();
	blockColors_.clear();
	{
		std::string sidecar = doc_.path() + ".names";
		std::error_code ec;
		if (fs::exists(sidecar, ec))
			loadNamesFromText(sidecar);
		std::string colorSidecar = doc_.path() + ".cmarkers";
		if (fs::exists(colorSidecar, ec))
			loadBlockColors(colorSidecar);
	}
	// Register as the current open buffer (Tab cycling / Leave).
	currentBufferKey_ = newKey;
	saveBufferState(newKey);
	// Remember for the Files dialog's FilHis (F9 inside Files) list.
	auto it = std::find(fileHistory_.begin(), fileHistory_.end(), newKey);
	if (it != fileHistory_.end())
		fileHistory_.erase(it);
	fileHistory_.insert(fileHistory_.begin(), newKey);
	if (fileHistory_.size() > 32)
		fileHistory_.resize(32);
	return true;
}

bool Editor::switchToBuffer(const std::string& key) {
	auto it = buffers_.find(key);
	if (it == buffers_.end())
		return openFile(key);
	if (key == currentBufferKey_)
		return true;
	if (!currentBufferKey_.empty())
		saveBufferState(currentBufferKey_);
	doc_ = it->second.doc;
	names_ = it->second.names;
	blockColors_ = it->second.colors;
	cursor_ = it->second.cursor;
	mode_ = it->second.mode;
	topOffset_ = it->second.topOffset;
	asciiFocus_ = it->second.asciiFocus;
	bitsEdit_ = false;
	refreshExecutableMetadata();
	if (mode_ == Mode::Disasm)
		disasmStartOffset_ = preferredDisasmStart();
	editMode_ = false;
	editSnapshot_.reset();
	undoStack_.clear();
	anchor_.reset();
	blockClosed_ = false;
	pendingHex_.clear();
	history_.clear();
	colShift_ = 0;
	hexLineReturn_.reset();
	dialog_ = Dialog::None;
	dialogInput_.clear();
	messageText_.clear();
	clipboardRequest_.reset();
	quitRequested_ = false;
	currentBufferKey_ = key;
	if (std::find(bufferOrder_.begin(), bufferOrder_.end(), key)
		== bufferOrder_.end())
		bufferOrder_.push_back(key);
	clampCursor();
	ensureVisible();
	return true;
}

bool Editor::openOrSwitchToFile(const std::string& path) {
	std::string key = bufferKeyFor(path);
	if (key == currentBufferKey_) {
		closeDialog();
		return true;
	}
	if (buffers_.find(key) != buffers_.end()) {
		if (!switchToBuffer(key))
			return false;
		closeDialog();
		return true;
	}
	// Files Ctrl+F9 Sta___: with keep-state on, the next file
	// opened from Files inherits the current cursor/mode
	// instead of opening fresh at the top.
	bool keepState = filesKeepState_ && !currentBufferKey_.empty();
	size_t prevCursor = cursor_;
	Mode prevMode = mode_;
	if (!openFile(path))
		return false;
	if (keepState && !doc_.empty()) {
		setMode(prevMode);
		cursor_ = std::min(prevCursor, doc_.size() - 1);
		ensureVisible();
	}
	return true;
}

void Editor::leaveCurrentBuffer() {
	// Alt+F10: close the current file buffer, fall to the next one
	// (or an empty editor when none remain).
	std::string leaving = currentBufferKey_;
	if (leaving.empty()) {
		message_ = "No file to leave";
		return;
	}
	size_t idx = 0;
	for (size_t i = 0; i < bufferOrder_.size(); ++i)
		if (bufferOrder_[i] == leaving)
			idx = i;
	buffers_.erase(leaving);
	bufferOrder_.erase(std::remove(bufferOrder_.begin(),
		bufferOrder_.end(), leaving), bufferOrder_.end());
	fileHistory_.erase(std::remove(fileHistory_.begin(),
		fileHistory_.end(), leaving), fileHistory_.end());
	markedHistory_.erase(std::remove(markedHistory_.begin(),
		markedHistory_.end(), leaving), markedHistory_.end());
	currentBufferKey_.clear();
	if (bufferOrder_.empty()) {
		doc_ = Document();
		resetAfterOpen();
		refreshExecutableMetadata();
		message_ = "Buffer closed";
		return;
	}
	std::string next = bufferOrder_[std::min(idx, bufferOrder_.size() - 1)];
	doc_ = Document(); // so switchToBuffer does not re-save the leaving doc
	switchToBuffer(next);
	message_ = "Buffer closed";
}

void Editor::reloadCurrentFile() {
	// Alt+F4 ReLoad / Ctrl+F4 ReRead: discard buffer edits, reload
	// the file from disk.
	if (doc_.path().empty()) {
		message_ = "No file to reload";
		return;
	}
	std::string path = doc_.path();
	if (openFile(path)) {
		saveBufferState(currentBufferKey_);
		message_ = "Reloaded " + path;
	} else {
		showMessage("Cannot reload: " + path);
	}
}

namespace {

struct DocumentByteReader final : ByteReader {
	const Document& doc;
	explicit DocumentByteReader(const Document& d) : doc(d) {}
	size_t size() const override { return doc.size(); }
	uint8_t operator[](size_t i) const override {
		return doc.byteAt(i);
	}
};

} // namespace

void Editor::refreshExecutableMetadata() {
	executable_ = parseExecutable(DocumentByteReader(doc_));
	relocOffsets_.clear();
	for (const RelocationInfo& rel : executable_.relocations)
		if (rel.hasFileOffset)
			relocOffsets_.insert(rel.fileOffset);
	if (executable_.valid()) {
		disasmMode_ = executable_.is64Bit ? 64 : 32;
		// Auto-select the disassembler machine from the file's
		// target arch (Shift+F1 can override afterwards).
		switch (executable_.arch) {
		case Arch::X86:
		case Arch::X86_64:
			disasmArch_ = 0;
			break;
		case Arch::ARM:
			disasmArch_ = 1;
			thumbMode_ = false;
			break;
		case Arch::ARM64:
			disasmArch_ = 2;
			break;
		case Arch::Unknown:
			break;
		}
	}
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
	if (!displayVa_)
		return static_cast<uint64_t>(offset);
	if (auto va = addressForOffset(offset))
		return *va;
	// Outside any section (PE/ELF headers): Hiew still shows VAs
	// (imageBase + offset). Fall back to that so the gutter reads
	// .00400000: instead of .00000000: for typical PE files.
	if (executable_.valid() && executable_.imageBase != 0)
		return executable_.imageBase + static_cast<uint64_t>(offset);
	return static_cast<uint64_t>(offset);
}

uint64_t Editor::basedAddressForOffset(size_t offset) const {
	// Ctrl+F5 Basing: once a base has been applied (even 0),
	// displayed addresses are based *file offsets*; before
	// that they are the usual VA-or-offset values. (Probed
	// vs hiew32: selecting +00000000 keeps based display.)
	if (baseActive_)
		return static_cast<uint64_t>(static_cast<int64_t>(offset) +
			baseOffset_);
	return displayAddressForOffset(offset);
}

std::vector<int64_t> Editor::buildBaseEntries() const {
	// Base dialog list: previously used bases in use order
	// (oldest first, duplicates kept), then the current base
	// when it is not already the last entry, zero-padded at
	// the end to at least 8 rows (hiew32 shows 8 slots).
	// Selection starts on the last entry.
	std::vector<int64_t> entries = baseHistory_;
	if (entries.empty() || entries.back() != baseOffset_)
		entries.push_back(baseOffset_);
	while (entries.size() < 8)
		entries.push_back(0);
	return entries;
}

void Editor::recordBase(int64_t value) {
	baseOffset_ = value;
	baseActive_ = true;
	baseHistory_.push_back(value);
	if (baseHistory_.size() > 32)
		baseHistory_.erase(baseHistory_.begin());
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
	// Align the Hex/Text screen to the entry point (top-left byte),
	// not to the file-start row grid.
	topOffset_ = cursor_;
	colShift_ = 0;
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

bool Editor::gotoOrigin() {
	if (doc_.empty())
		return false;
	size_t target = 0;
	if (executable_.valid() && executable_.imageBase) {
		if (auto off = addressToFileOffset(executable_,
			executable_.imageBase))
			target = *off;
	}
	pushHistory(cursor_);
	cursor_ = std::min(target, doc_.size() - 1);
	clearSelection();
	topOffset_ = cursor_;
	colShift_ = 0;
	disasmStartOffset_ = cursor_;
	disasmCache_.clear();
	topInstr_ = 0;
	ensureVisible();
	message_ = "Origin " + hexOffset(cursor_);
	return true;
}

void Editor::applyCommandLine(const std::vector<std::string>& args) {
	argFiles_.clear();
	argIndex_ = 0;
	versionRequested_ = false;
	savPath_.clear();
	openAtEnd_ = false;
	pendingGoto_.reset();
	pendingGotoVa_ = false;
	filesSubdirSearch_ = false;
	for (const std::string& a : args) {
		bool consumed = false;
		if (a == "-v" || a == "-V" || a == "--version") {
			versionRequested_ = true;
			consumed = true;
		}
		if (!consumed) {
			std::string low = lowerAscii(a);
			if ((low.rfind("/sav=", 0) == 0 ||
					low.rfind("-sav=", 0) == 0) &&
				a.size() > 5) {
				savPath_ = a.substr(5);
				consumed = true;
			} else if (low.rfind("/ini=", 0) == 0 ||
				low.rfind("-ini=", 0) == 0) {
				// /INI=<file>: accepted and consumed.
				// xiew has no ini parser (yet); the
				// token must not become a file argument.
				consumed = true;
			} else if (low == "/s" || low == "-s") {
				// /s: Files-dialog mask searches subdirs too.
				filesSubdirSearch_ = true;
				consumed = true;
			}
		}
		if (!consumed && a.size() >= 2 && (a[0] == '/' || a[0] == '-') &&
			(a[1] == 'o' || a[1] == 'O')) {
			std::string rest = lowerAscii(a.substr(2));
			std::string modePart = rest, actionPart;
			auto eq = rest.find('=');
			if (eq != std::string::npos) {
				modePart = rest.substr(0, eq);
				actionPart = rest.substr(eq + 1);
			}
			bool known = modePart.empty() || modePart == "c" ||
				modePart == "h" || modePart == "t" ||
				modePart == "ep";
			// Action forms after '=': oep | end | number[thoi]
			// | .number[thoi] (VA). Numbers follow the Goto
			// syntax (hex default, t/o/i suffixes, 0x prefix,
			// leading-zero octal).
			uint64_t actionValue = 0;
			bool actionIsVa = false;
			bool actionIsNumber = false;
			if (!actionPart.empty() && actionPart != "oep" &&
				actionPart != "end") {
				std::string t = actionPart;
				if (!t.empty() && t[0] == '.') {
					actionIsVa = true;
					t = t.substr(1);
				}
				long long b = 16;
				bool explicitBase = false;
				if (!t.empty()) {
					char last = t.back();
					if (last == 'h' || last == 't' ||
						last == 'o' || last == 'i') {
						b = last == 'h' ? 16
							: last == 't' ? 10
							: last == 'o' ? 8 : 2;
						explicitBase = true;
						t.pop_back();
					}
				}
				if (t.size() > 2 && t[0] == '0' &&
					(t[1] == 'x' || t[1] == 'X')) {
					b = 16;
					explicitBase = true;
					t = t.substr(2);
				} else if (!explicitBase && t.size() > 1 &&
					t[0] == '0') {
					bool allOct = true;
					for (char c : t)
						if (c < '0' || c > '7')
							allOct = false;
					if (allOct)
						b = 8;
				}
				if (!t.empty()) {
					uint64_t v = 0;
					bool ok = true;
					for (char c : t) {
						int d;
						if (c >= '0' && c <= '9')
							d = c - '0';
						else if (c >= 'a' && c <= 'f')
							d = c - 'a' + 10;
						else if (c >= 'A' && c <= 'F')
							d = c - 'A' + 10;
						else { ok = false; break; }
						if (d >= b) { ok = false; break; }
						v = v * static_cast<uint64_t>(b) +
							static_cast<uint64_t>(d);
					}
					if (ok) {
						actionValue = v;
						actionIsNumber = true;
					}
				}
			}
			if (!actionPart.empty() && actionPart != "oep" &&
				actionPart != "end" && !actionIsNumber)
				known = false;
			if (known) {
				consumed = true;
				if (modePart == "c")
					initialMode_ = Mode::Disasm;
				else if (modePart == "h")
					initialMode_ = Mode::Hex;
				else if (modePart == "t")
					initialMode_ = Mode::Text;
				else if (modePart == "ep")
					openAtEntry_ = true;
				if (actionPart == "oep")
					openAtEntry_ = true;
				else if (actionPart == "end")
					openAtEnd_ = true;
				else if (actionIsNumber) {
					pendingGoto_ = actionValue;
					pendingGotoVa_ = actionIsVa;
				}
			} else if (!modePart.empty() && modePart.size() <= 3 &&
				modePart.find_first_not_of(
					"abcdefghijklmnopqrstuvwxyz") ==
					std::string::npos) {
				// Unknown switch-like /o token (e.g. /ox):
				// consume silently like Hiew instead of
				// treating it as a filename. Tokens with
				// path separators (e.g. /opt/data.bin)
				// stay files.
				consumed = true;
			}
		}
		if (!consumed)
			argFiles_.push_back(a);
	}
}

bool Editor::gotoSection(size_t sectionIndex) {
	if (sectionIndex >= executable_.sections.size())
		return false;
	const SectionInfo& sec = executable_.sections[sectionIndex];
	if (sec.fileSize == 0 || sec.fileOffset >= doc_.size())
		return false;
	cursor_ = static_cast<size_t>(sec.fileOffset);
	clearSelection();
	// Land aligned: the section start is the top-left byte of the
	// Hex/Text screen, not mid-row on the file-start row grid.
	topOffset_ = cursor_;
	colShift_ = 0;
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
	blockClosed_ = false;
	pendingHex_.clear();
	colShift_ = 0;
	hexLineReturn_.reset();
	editMode_ = false;
	editSnapshot_.reset();
	undoStack_.clear();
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
	// Hiew Wrap/Tab "Auto" (hiew8.ini): binary files wrap long
	// lines and don't expand tabs; text files do the opposite.
	// Verified live (F2 label Wrap on text.txt, Unwrap on
	// binaries). F2 still toggles Wrap manually afterwards.
	{
		size_t n = std::min<size_t>(doc_.size(), 4096);
		size_t good = 0;
		for (size_t i = 0; i < n; ++i) {
			uint8_t b = doc_.byteAt(i);
			if ((b >= 0x20 && b < 0x7F) || b == '\t'
				|| b == '\r' || b == '\n')
				++good;
		}
		bool textLike = n > 0 && good * 10 >= n * 9;
		textWrap_ = !textLike;
		textTabExpand_ = textLike;
	}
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

namespace {
const char* formatName(ExecutableFormat f, bool is64Bit = false) {
	switch (f) {
	case ExecutableFormat::Elf: return "ELF";
	case ExecutableFormat::Mz: return "MZ";
	case ExecutableFormat::MachO: return "Mach-O";
	default: return is64Bit ? "PE+" : "PE";
	}
}
} // namespace

std::string Editor::titleText() const {
	if (executable_.valid()) {
		// Hiew top bar: "PE .00400000" style format + VA marker.
		std::string fmt = formatName(executable_.format,
			executable_.is64Bit);
		char buf[64];
		if (baseActive_) {
			// With a base active Hiew shows the signed
			// based cursor offset instead of the VA.
			std::string based = formatBasedValue(
				static_cast<int64_t>(cursor_) + baseOffset_, '+');
			std::snprintf(buf, sizeof(buf), "%s %s", fmt.c_str(),
				based.c_str());
		} else {
			uint64_t va = basedAddressForOffset(cursor_);
			std::snprintf(buf, sizeof(buf), "%s .%08llX", fmt.c_str(),
				static_cast<unsigned long long>(va));
		}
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
	// Hiew shows the full path when it fits the top-bar name
	// field, otherwise just the basename (verified live).
	std::string name = doc_.path().empty() ? "[noname]"
		: doc_.path().size() <= 40 ? doc_.path()
		: baseName(doc_.path());
	std::string out = " " + name;
	// Hiew flags (hiew32.exe top bar "↓FRO --------"): search
	// direction arrow (↑ forward / ↓ backward), F, R/W =
	// read/write mode, O/I = overwrite/insert, and the word
	// EDITMODE in edit mode. Verified live against the original
	// with a CP437-capable font.
	out += searchReverse_ ? " \u2193F" : " \u2191F";
	out += editMode_ ? "W" : "R";
	out += insertMode_ ? "I" : "O";
	if (editMode_)
		out += " EDITMODE";
	// Bookmark slot field for this view: 8 positions ('-' =
	// empty slot, '■' = saved bookmark). Verified live.
	{
		const auto& bm = bookmarks_[mode_ == Mode::Hex ? 0
			: mode_ == Mode::Disasm ? 1 : 2];
		out += " ";
		for (size_t i = 0; i < 8; ++i)
			out += i < bm.size() ? "\u25A0" : "-";
	}
	if (recording_)
		out += " REC";
	if (doc_.modified())
		out += " [+]";
	return out;
}

std::string Editor::topBarRight() const {
	// Hiew top bar (verified against hiew32.exe live): the disasm
	// arch token ("a16"/"a32"/"a64") prefixes the format only in
	// Code view ("a32 PE .00400000", "a64 PE+ …"); Hex/Text show
	// just the format ("PE .00400000"). Raw files show the offset
	// (with the arch token in Code view: "a32 00000000").
	std::string modeTok = disasmArch_ == 2 ? "a64"
		: disasmArch_ == 1 ? "a32"
		: "a" + std::to_string(disasmMode_);
	if (!executable_.valid()) {
		std::string off = baseActive_
			? formatBasedValue(static_cast<int64_t>(cursor_) +
				baseOffset_, '+')
			: hexOffset(static_cast<size_t>(
				basedAddressForOffset(cursor_)));
		return mode_ == Mode::Disasm ? modeTok + " " + off : off;
	}
	std::string fmt = formatName(executable_.format,
		executable_.is64Bit);
	char buf[96];
	uint64_t va = basedAddressForOffset(cursor_);
	char vaBuf[40];
	const char* dot = ".";
	if (baseActive_) {
		// Based display: signed based cursor offset, no dot.
		std::snprintf(vaBuf, sizeof(vaBuf), "%s",
			formatBasedValue(static_cast<int64_t>(cursor_) +
				baseOffset_, '+').c_str());
		dot = "";
	} else if (va >= 0x100000000ull) {
		std::snprintf(vaBuf, sizeof(vaBuf), "%08llX`%08llX",
			static_cast<unsigned long long>(va >> 32),
			static_cast<unsigned long long>(va & 0xFFFFFFFFull));
	} else {
		std::snprintf(vaBuf, sizeof(vaBuf), "%08llX",
			static_cast<unsigned long long>(va));
	}
	if (mode_ == Mode::Disasm) {
		std::snprintf(buf, sizeof(buf), "%s %s %s%s",
			modeTok.c_str(), fmt.c_str(), dot, vaBuf);
	} else {
		std::snprintf(buf, sizeof(buf), "%s %s%s", fmt.c_str(), dot,
			vaBuf);
	}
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
	int64_t basedCursor = static_cast<int64_t>(cursor_) + baseOffset_;
	std::string offsetText = baseActive_
		? formatBasedValue(basedCursor, '\0')
		: hexOffset(cursor_);
	if (mode_ == Mode::Disasm) {
		std::snprintf(buffer, sizeof(buffer), "Offset: %s  Addr: %s",
			offsetText.c_str(),
			hexU64(displayAddr, true).c_str());
	} else {
		std::snprintf(buffer, sizeof(buffer), "Offset: %s  Byte: 0x%02X",
			offsetText.c_str(),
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
	if (bitsEdit_)
		status += "  BITEDIT " + bitsPattern();
	if (!nameAt(cursor_).empty())
		status += "  " + nameAt(cursor_);
	if (!commentAt(cursor_).empty())
		status += "  ;" + commentAt(cursor_);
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
	case Dialog::ResourceStore: return "Store resource";
	case Dialog::ModeMenu: return "Mode";
	case Dialog::OpenFile: return "Open file";
	case Dialog::Files: return filesHistoryMode_
		? "File history" : filesDir_;
	case Dialog::FileFilter: return "Filter";
	case Dialog::XorValue: return "XOR";
	case Dialog::ValueEdit: return valueEditBytes_ == 8 ? "Qword" : "Dword";
	case Dialog::FillBlock: return "Fill block";
	case Dialog::ReadBlock: return "Read block";
	case Dialog::InsertBytes: return "Insert bytes";
	case Dialog::OffsetsTable: return "Offsets under cursor";
	case Dialog::Calculator: return "Calculator";
	case Dialog::Replace: return "Replace";
	case Dialog::ReplaceValue: return "Replace with";
	case Dialog::CommentEdit: return "Comment";
	case Dialog::NameEdit: return "Name";
	case Dialog::Names: return "Names";
	case Dialog::NamesFilter: return "Filter";
	case Dialog::NamesFile: return "Names file";
	case Dialog::Strings: return "Strings";
	case Dialog::StringsFilter: return "Filter";
	case Dialog::StringsStore: return "Store strings";
	case Dialog::ImportFilter: return "Filter";
	case Dialog::ExportFilter: return "Filter";
	case Dialog::Assembler: return "Assembler";
	case Dialog::Crypt: return "Crypt";
	case Dialog::CryptEdit: return "Crypt command";
	case Dialog::CryptFile: return "Crypt program file";
	case Dialog::MacroManager: return "Macros";
	case Dialog::MacroPrompt: return macroPromptKind_ == 1 ? "Macro delay" : "Macro name";
	case Dialog::MacroFile: return "Macro file";
	case Dialog::Xlat: return "Translation table";
	case Dialog::XlatChart: return "Translation chart";
	case Dialog::BlockColor: return "Block color";
	case Dialog::DeviceInput: return "Open device";
	case Dialog::NewFile: return "New file";
	case Dialog::Message: return "xiew";
	case Dialog::Help:
		if (bitsEdit_)
			return "[BitsEdit]";
		if (editMode_)
			return mode_ == Mode::Disasm ? "[CodeEdit]" : "[HexEdit]";
		return mode_ == Mode::Text ? "[Text]"
			: mode_ == Mode::Disasm ? "[Code]" : "[Hex]";
	case Dialog::Flags: return "Flags";
	case Dialog::SaveConfirm: return "Save changes";
	case Dialog::SaveState: return "Save state";
	case Dialog::Info: return "Info";
	case Dialog::Base: return "Base offset";
	case Dialog::HeaderEntryEdit: return "Header entry";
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
		return std::string("[")
			+ (searchReverse_ ? "Backward" : "Forward") + "]["
			+ (searchBlockScope_ ? "Block" : "File") + "]["
			+ (searchNoCase_ ? "noCase" : "Case") + "]["
			+ (searchParity_ == 0 ? "Even"
				: searchParity_ == 1 ? "Odd" : "Any")
			+ "] Enter=search: ";
	case Dialog::SaveAs:
		return "File name (Enter=save, Esc=cancel): ";
	case Dialog::WriteBlock:
		return "Write block to file (Enter=write, Esc=cancel): ";
	case Dialog::ResourceStore:
		return "Save resource to file (Enter=save, Esc=cancel): ";
	case Dialog::OpenFile:
		return "Open file (Enter=open, Esc=cancel): ";
	case Dialog::FileFilter:
		return "File mask (e.g. *.txt), Enter=apply, Esc=cancel: ";
	case Dialog::XorValue:
		return "XOR value (hex bytes, e.g. FF), Enter=apply: ";
	case Dialog::ValueEdit:
		return valueEditBytes_ == 8
			? "Qword value (hex), Enter=apply: "
			: "Dword value (hex), Enter=apply: ";
	case Dialog::FillBlock:
		return "Fill pattern (hex bytes), Enter=fill: ";
	case Dialog::ReadBlock:
		return "Read block from file (Enter=read at cursor): ";
	case Dialog::InsertBytes:
		return "Zero bytes to insert at cursor (hex, t=decimal): ";
	case Dialog::Calculator: {
		char buf[128];
		std::snprintf(buf, sizeof(buf), "Value: %lld (0x%llX)  expr: ",
			static_cast<long long>(calcResult_),
			static_cast<unsigned long long>(calcResult_));
		return buf;
	}
	case Dialog::Replace:
		return "Search (hex or text), Enter=replace...: ";
	case Dialog::ReplaceValue:
		return "Replace with (hex or text), Enter=replace all: ";
	case Dialog::CommentEdit:
		return "Comment for this location: ";
	case Dialog::NameEdit:
		return "Name for this location: ";
	case Dialog::NamesFilter:
		return "Name filter: ";
	case Dialog::NamesFile:
		return namesFileStore_ ? "Store names to file: "
			: "Load names from file: ";
	case Dialog::StringsFilter:
		return "String filter: ";
	case Dialog::StringsStore:
		return "Store strings to file: ";
	case Dialog::ImportFilter:
		return importFilterDll_ ? "DLL filter: " : "Name filter: ";
	case Dialog::ExportFilter:
		return "Export name filter: ";
	case Dialog::Assembler:
		return asmContext_ == 1
			? "Instruction to search (Enter=search, Ctrl+Enter=assemble): "
			: "Assemble at cursor (Enter=assemble): ";
	case Dialog::CryptEdit:
		return "Crypt command: ";
	case Dialog::CryptFile:
		return cryptFileStore_ ? "Store crypt program to file: "
			: "Load crypt program from file: ";
	case Dialog::MacroPrompt:
		return macroPromptKind_ == 1 ? "Delay in ms: " : "Macro name: ";
	case Dialog::MacroFile:
		return macroFileStore_ ? "Store macro to file: "
			: "Load macro from file: ";
	case Dialog::DeviceInput:
		return "Device/path to open: ";
	case Dialog::NewFile:
		return "Create/open file: ";
	case Dialog::SaveState:
		return "State file (Enter=save, Esc=cancel): ";
	case Dialog::Base:
		return "Base offset (hex, Enter=set, Ctrl+F5=current): ";
	default:
		return "";
	}
}

std::vector<size_t> Editor::importOrder() const {
	auto& imps = executable_.imports;
	std::vector<size_t> order(imps.size());
	for (size_t i = 0; i < order.size(); ++i)
		order[i] = i;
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
	if (importDelayOnly_ || !importFilter_.empty()) {
		std::string filter = lowerAscii(importFilter_);
		std::vector<size_t> kept;
		for (size_t idx : order) {
			const ImportInfo& imp = imps[idx];
			if (importDelayOnly_ && !imp.delay)
				continue;
			if (!filter.empty()) {
				std::string hay = lowerAscii(
					importFilterDll_ ? imp.dll : imp.name);
				if (hay.find(filter) == std::string::npos)
					continue;
			}
			kept.push_back(idx);
		}
		order = std::move(kept);
	}
	return order;
}

std::vector<ExportInfo> Editor::visibleExports() const {
	std::vector<ExportInfo> out;
	std::string filter = lowerAscii(exportFilter_);
	for (const ExportInfo& ex : executable_.exports) {
		if (!filter.empty()
			&& lowerAscii(ex.name).find(filter) == std::string::npos)
			continue;
		out.push_back(ex);
	}
	std::sort(out.begin(), out.end(), [&](const ExportInfo& a,
		const ExportInfo& b) {
		if (exportSort_ == 1)
			return a.fileOffset != b.fileOffset
				? a.fileOffset < b.fileOffset : a.ordinal < b.ordinal;
		if (exportSort_ == 2)
			return a.name != b.name
				? lowerAscii(a.name) < lowerAscii(b.name)
				: a.ordinal < b.ordinal;
		return a.ordinal < b.ordinal;
	});
	return out;
}

std::vector<size_t> Editor::resourceOrder() const {
	std::vector<size_t> order;
	order.reserve(executable_.resources.size());
	for (size_t i = 0; i < executable_.resources.size(); ++i)
		order.push_back(i);
	if (resourceSort_ == 3)
		return order; // directory (walk) order, Hiew's default
	auto& res = executable_.resources;
	auto nameKey = [&](size_t i) {
		return res[i].nameIsString
			? lowerAscii(res[i].name)
			: std::string(1, '\0') + std::to_string(res[i].id);
	};
	std::sort(order.begin(), order.end(), [&](size_t a, size_t b) {
		if (resourceSort_ == 1) {
			uint64_t oa = res[a].hasFileOffset ? res[a].fileOffset
				: res[a].dataRva;
			uint64_t ob = res[b].hasFileOffset ? res[b].fileOffset
				: res[b].dataRva;
			return oa != ob ? oa < ob : a < b;
		}
		if (resourceSort_ == 2)
			return res[a].size != res[b].size
				? res[a].size > res[b].size : a < b;
		{
			// byType: unnamed types by id first, then
			// named types by their string name.
			bool na = !res[a].typeName.empty();
			bool nb = !res[b].typeName.empty();
			if (na != nb)
				return !na;
			if (na) {
				if (res[a].typeName != res[b].typeName)
					return res[a].typeName < res[b].typeName;
			} else if (res[a].typeId != res[b].typeId) {
				return res[a].typeId < res[b].typeId;
			}
		}
		if (nameKey(a) != nameKey(b))
			return nameKey(a) < nameKey(b);
		return res[a].lang != res[b].lang
			? res[a].lang < res[b].lang : a < b;
	});
	return order;
}

const ImportInfo* Editor::selectedImport() const {
	std::vector<size_t> order = importOrder();
	if (order.empty())
		return nullptr;
	size_t idx = std::min(importDialogIndex_, order.size() - 1);
	return &executable_.imports[order[idx]];
}

std::vector<Editor::KeyBarItem> Editor::dialogKeyBar() const {
	if (dialog_ == Dialog::Files) {
		// Hiew Files dialog bar; the active flag marks the current
		// sort / hidden / reverse / filter state.
		return {
			{ 1, "Help", true },
			{ 2, "Hidden", filesShowHidden_ },
			{ 3, "byName", filesSort_ == 0 },
			{ 4, "byExt", filesSort_ == 1 },
			{ 5, "byTime", filesSort_ == 2 },
			{ 6, "Size", filesSort_ == 3 },
			{ 7, "Unsort", filesSort_ == 4 },
			{ 8, "Revers", filesReverse_ },
			{ 9, "FilHis", filesHistoryMode_ },
			{ 10, "Filter", !filesFilter_.empty() },
			{ 11, "", false },
			{ 12, "", false },
		};
	}
	if (dialog_ == Dialog::BlockColor) {
		return {
			{ 1, "Help", true }, { 2, "", false }, { 3, "", false },
			{ 4, "", false }, { 5, "", false }, { 6, "", false },
			{ 7, "", false }, { 8, "", false }, { 9, "", false },
			{ 10, "", false }, { 11, "", false }, { 12, "", false },
		};
	}
	if (dialog_ == Dialog::XlatChart) {
		return {
			{ 1, "Help", true }, { 2, "", false }, { 3, "", false },
			{ 4, "", false }, { 5, "", false }, { 6, "", false },
			{ 7, "", false }, { 8, "", false }, { 9, "", false },
			{ 10, "", false }, { 11, "", false }, { 12, "", false },
		};
	}
	if (dialog_ == Dialog::Xlat) {
		return {
			{ 1, "Help", true }, { 2, "", false }, { 3, "", false },
			{ 4, "CodePg", xlatDialogIndex_ >= 4 },
			{ 5, "", false },
			{ 6, "Even/Odd", xlatDialogIndex_ == 4 || xlatDialogIndex_ == 5 },
			{ 7, "", false }, { 8, "Next", true },
			{ 9, "Table", xlatDialogIndex_ <= 3 },
			{ 10, "", false }, { 11, "", false }, { 12, "", false },
		};
	}
	if (dialog_ == Dialog::MacroManager) {
		const Macro& sel = macros_[macroIndex_];
		return {
			{ 1, "Help", sel.loop },
			{ 2, "From0", sel.failSr },
			{ 3, "", false },
			{ 4, "Delay", true },
			{ 5, "Rename", true },
			{ 6, "", false },
			{ 7, "", false },
			{ 8, "Unload", true },
			{ 9, "Store", true },
			{ 10, "Load", true },
			{ 11, "Up", true },
			{ 12, "Down", true },
		};
	}
	if (dialog_ == Dialog::HeaderEntryEdit) {
		return {
			{ 1, "Help", true }, { 2, "", false },
			{ 3, "", false }, { 4, "", false },
			{ 5, "Gl/Loc", entryEditGl_ }, { 6, "", false },
			{ 7, "", false }, { 8, "", false },
			{ 9, "", false }, { 10, "", false },
			{ 11, "", false }, { 12, "", false },
		};
	}
	if (dialog_ == Dialog::Crypt) {
		return {
			{ 1, "Help", true },
			{ 2, "Size", true },
			{ 3, "Direct", !cryptForward_ },
			{ 4, "Clear", true },
			{ 5, "ClrReg", true },
			{ 6, "GoErr", true },
			{ 7, "Exit", true },
			{ 8, "", false },
			{ 9, "Store", true },
			{ 10, "Load", true },
			{ 11, "Trace", true },
			{ 12, "", false },
		};
	}
	if (dialog_ == Dialog::Names) {
		return {
			{ 1, "Help", true },
			{ 2, "Coment", namesShowComments_ },
			{ 3, "Local", namesSort_ == 0 },
			{ 4, "Global", namesSort_ == 1 },
			{ 5, "Names", namesSort_ == 2 },
			{ 6, "Shift", namesShiftVa_ },
			{ 7, "", false },
			{ 8, "Clear", true },
			{ 9, "Filter", !namesFilter_.empty() },
			{ 10, "Load", true },
			{ 11, "Store", true },
			{ 12, "Import", true },
		};
	}
	if (dialog_ == Dialog::Strings) {
		return {
			{ 1, "Help", true },
			{ 2, "Offset", stringsShowOffsets_ },
			{ 3, "", false },
			{ 4, "ReRead", true },
			{ 5, "", false },
			{ 6, "Type", true },
			{ 7, "", false },
			{ 8, "", false },
			{ 9, "Filter", !stringsFilter_.empty() },
			{ 10, "Store", true },
			{ 11, "", false },
			{ 12, "", false },
		};
	}
	if (dialog_ == Dialog::Search || dialog_ == Dialog::Replace) {
		return {
			{ 1, "Help", true },
			{ 2, "Direct", searchReverse_ },
			{ 3, "", false },
			{ 4, "Area", searchBlockScope_ },
			{ 5, "GoLast", true },
			{ 6, "Even", searchParity_ == 0 },
			{ 7, "Asm", false },
			{ 8, "", false }, { 9, "", false },
			{ 10, "", false }, { 11, "", false },
			{ 12, "", false },
		};
	}
	if (dialog_ == Dialog::Sections && headerPage_ == 10) {
		// OldHdr (MZ header) page bar, like the MZ-format page.
		return {
			{ 1, "Help", true }, { 2, "GoOvr", true },
			{ 3, "Edit", true }, { 4, "Image", true },
			{ 5, "Entry", true }, { 6, "NewExe", true },
			{ 7, "", false }, { 8, "NewHdr", true },
			{ 9, "", false }, { 10, "GoHdr", true },
			{ 11, "Prev", true }, { 12, "Next", true },
		};
	}
	if (dialog_ == Dialog::Sections && headerPage_ == 9) {
		// Data directories page (Hiew F8 -> F10 Dir).
		return {
			{ 1, "Help", true }, { 2, "", false },
			{ 3, "Edit", true }, { 4, "", false },
			{ 5, "RVA", dirShowRva_ }, { 6, "", false },
			{ 7, "Clear", true }, { 8, "", false },
			{ 9, "", false }, { 10, "", false },
			{ 11, "", false }, { 12, "", false },
		};
	}
	if (dialog_ != Dialog::Sections) {
		if (dialog_ == Dialog::None)
			return {};
		// All other dialogs: number-only bar (blank labels),
		// matching hiew32's dialog F-key bars.
		return {
			{ 1, "", false }, { 2, "", false }, { 3, "", false },
			{ 4, "", false }, { 5, "", false }, { 6, "", false },
			{ 7, "", false }, { 8, "", false }, { 9, "", false },
			{ 10, "", false }, { 11, "", false }, { 12, "", false },
		};
	}
	if (headerPage_ == 11) {
		// ELF program header table (Hiew F8 -> F4 PrgTbl):
		// number-only bar in the original.
		return {
			{ 1, "", false }, { 2, "", false }, { 3, "", false },
			{ 4, "", false }, { 5, "", false }, { 6, "", false },
			{ 7, "", false }, { 8, "", false }, { 9, "", false },
			{ 10, "", false }, { 11, "", false }, { 12, "", false },
		};
	}
	bool pe = executable_.format == ExecutableFormat::Pecoff;
	if (headerPage_ == 8) {
		// Relocations + load config page (Alt+F11 in F8).
		return {
			{ 1, "Help", true }, { 2, "", false }, { 3, "", false },
			{ 4, "", false }, { 5, "Entry", true }, { 6, "", false },
			{ 7, "", false }, { 8, "Fields", true }, { 9, "", false },
			{ 10, "", false }, { 11, "Reloc", true }, { 12, "", false },
		};
	}
	if (headerPage_ == 6) {
		// PE resources page (Hiew F8 -> F12 Resour).
		return {
			{ 1, "Help", true },
			{ 2, "byType", resourceSort_ == 0 },
			{ 3, "byOffs", resourceSort_ == 1 },
			{ 4, "bySize", resourceSort_ == 2 },
			{ 5, "Entry", true }, { 6, "", false },
			{ 7, "", false }, { 8, "", false },
			{ 9, "Store", true },
			{ 10, "", false }, { 11, "", false }, { 12, "", false },
		};
	}
	if (headerPage_ == 7) {
		// Resource string table page (Hiew F8 Alt+F6 String).
		return {
			{ 1, "Help", true }, { 2, "", false }, { 3, "", false },
			{ 4, "", false }, { 5, "Entry", true }, { 6, "", false },
			{ 7, "", false }, { 8, "", false }, { 9, "", false },
			{ 10, "", false }, { 11, "", false }, { 12, "", false },
		};
	}
	if (headerPage_ == 4) {
		// TLS callbacks inset (Hiew F8 -> F11 Tls): the
		// original's inset bar is numbers-only (blank labels).
		return {
			{ 1, "", false }, { 2, "", false }, { 3, "", false },
			{ 4, "", false }, { 5, "", false }, { 6, "", false },
			{ 7, "", false }, { 8, "", false }, { 9, "", false },
			{ 10, "", false }, { 11, "", false }, { 12, "", false },
		};
	}
	if (headerPage_ == 5) {
		return {
			{ 1, "Help", true }, { 2, "", false }, { 3, "Edit", true },
			{ 4, "PrgTbl", true }, { 5, "Entry", true },
			{ 6, "SecTbl", true }, { 7, "Librar", true },
			{ 8, "SymTbl", true }, { 9, "", false }, { 10, "", false },
			{ 11, "", false }, { 12, "", false },
		};
	}
	if (headerPage_ == 3) {
		if (!pe) {
			return {
				{ 1, "Help", true }, { 2, "", false }, { 3, "Edit", true },
				{ 4, "PrgTbl", true }, { 5, "Entry", true },
				{ 6, "SecTbl", true }, { 7, "Librar", true },
				{ 8, "SymTbl", true },
				{ 9, "Filter", !exportFilter_.empty() },
				{ 10, "", false }, { 11, "", false }, { 12, "", false },
			};
		}
		return {
			{ 1, "Help", true },
			{ 2, "byOrd", exportSort_ == 0 },
			{ 3, "byOffs", exportSort_ == 1 },
			{ 4, "byName", exportSort_ == 2 },
			{ 5, "", false }, { 6, "", false }, { 7, "", false },
			{ 8, "", false },
			{ 9, "FlName", !exportFilter_.empty() },
			{ 10, "", false }, { 11, "", false }, { 12, "", false },
		};
	}
	if (headerPage_ == 2) {
		// Import table page (Hiew F8 -> F7).
		return {
			{ 1, "Help", pe },
			{ 2, "", false },
			{ 3, "byOrd", true },
			{ 4, "byName", true },
			{ 5, "byDll", true },
			{ 6, "", false },
			{ 7, "DLLs", true },
			{ 8, "Delay", importDelayOnly_ },
			{ 9, "FtName", !importFilter_.empty() && !importFilterDll_ },
			{ 10, "FtDll", !importFilter_.empty() && importFilterDll_ },
			{ 11, "Refer", true },
			{ 12, "RefAny", true },
		};
	}
	if (headerPage_ == 1) {
		if (executable_.format == ExecutableFormat::Elf) {
			// ELF SecTbl page bar (verified vs hiew32):
			// 3Edit 6GoLink 7GoInfo, rest blank.
			return {
				{ 1, "Help", true },
				{ 2, "", false },
				{ 3, "Edit", true },
				{ 4, "", false }, { 5, "", false },
				{ 6, "GoLink", true }, { 7, "GoInfo", true },
				{ 8, "", false }, { 9, "", false },
				{ 10, "", false }, { 11, "", false },
				{ 12, "", false },
			};
		}
		// Section table page (Hiew F6 inside F8): editable
		// section entries (Add/Clear/Delete/Update, F5/F6
		// RVA/Offset display mode).
		return {
			{ 1, "Help", true },
			{ 2, "Flags", pe },
			{ 3, "Edit", pe },
			{ 4, "Add", pe },
			{ 5, "RVA", pe && !sectionsShowOffset_ },
			{ 6, "Offset", pe && sectionsShowOffset_ },
			{ 7, "Clear", pe },
			{ 8, "Delete", pe },
			{ 9, "Update", pe && sectionsDirty_ },
			{ 10, "", false },
			{ 11, "Up", true },
			{ 12, "Down", true },
		};
	}
	if (executable_.format == ExecutableFormat::Mz) {
		return {
			{ 1, "Help", true }, { 2, "GoOvr", true },
			{ 3, "Edit", true }, { 4, "Image", true },
			{ 5, "Entry", true }, { 6, "NewExe", true },
			{ 7, "", false }, { 8, "NewHdr", true },
			{ 9, "", false }, { 10, "GoHdr", true },
			{ 11, "Prev", true }, { 12, "Next", true },
		};
	}
	{
		bool legacy = executable_.format == ExecutableFormat::Ne ||
			executable_.format == ExecutableFormat::LeLx ||
			executable_.format == ExecutableFormat::Nlm;
		bool elf = executable_.format == ExecutableFormat::Elf;
		const char* f6Label = executable_.format ==
				ExecutableFormat::Nlm
			? "Exit"
			: elf ? "SecTbl"
			: executable_.format == ExecutableFormat::Ne
				? "SegTbl" : "ObjTbl";
		const char* f7Label = executable_.format ==
				ExecutableFormat::Ne
			? "ModRef"
			: executable_.format == ExecutableFormat::Nlm
				|| elf
				? "Librar" : "Import";
		const char* f8Label = elf ? "SymTbl" : "OldHdr";
		return {
			{ 1, "Help", pe || legacy || elf },
			{ 2, "Flags", false },
			{ 3, "Edit", true },
			{ 4, elf ? "PrgTbl" : "GoHdr", elf },
			{ 5, "Entry", true },
			{ 6, f6Label, pe || legacy || elf },
			{ 7, f7Label, pe || legacy || elf },
			{ 8, f8Label, pe || legacy || elf },
			{ 9, "Export", pe },
			{ 10, "Dir", pe },
			{ 11, "Tls", pe },
			{ 12, "Resour", pe },
		};
	}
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

std::vector<std::array<uint8_t, 40>> Editor::peSectionEntries() const {
	std::vector<std::array<uint8_t, 40>> out;
	if (sectionsDirty_)
		return sectionsRaw_;
	size_t base = executable_.sectionTableOffset;
	for (size_t i = 0; i < executable_.sections.size(); ++i) {
		size_t off = base + i * 40;
		if (off + 40 > doc_.size())
			break;
		std::array<uint8_t, 40> e{};
		for (size_t k = 0; k < 40; ++k)
			e[k] = doc_.byteAt(off + k);
		out.push_back(e);
	}
	return out;
}

void Editor::ensureSectionsRaw() {
	if (!sectionsRaw_.empty() || sectionsDirty_)
		return;
	if (executable_.format != ExecutableFormat::Pecoff)
		return;
	sectionsRaw_ = peSectionEntries();
}

std::vector<Editor::EntryField> Editor::entryFields() const {
	std::vector<EntryField> f;
	if (entryEditKind_ == 0) {
		size_t base = executable_.sectionTableOffset + entryEditIndex_ * 40;
		f = {
			{ "Name", base + 0, 8, true, false },
			{ "Virtual size", base + 8, 4, false, false },
			{ "Virtual address", base + 12, 4, false, true },
			{ "Physical size", base + 16, 4, false, false },
			{ "Physical offset", base + 20, 4, false, false },
			{ "Relocations", base + 24, 4, false, false },
			{ "Linenumbers", base + 28, 4, false, false },
			{ "Relocations count", base + 32, 2, false, false },
			{ "Linenumbers count", base + 34, 2, false, false },
			{ "Attributes", base + 36, 4, false, false },
		};
	} else {
		size_t base = executable_.dataDirOffset + entryEditIndex_ * 8;
		f = {
			{ "RVA", base + 0, 4, false, true },
			{ "Size", base + 4, 4, false, false },
		};
	}
	return f;
}

void Editor::openEntryEditor(int kind, size_t index, bool isNew) {
	entryEditKind_ = kind;
	entryEditIndex_ = index;
	entryEditField_ = 0;
	entryEditBuffer_.clear();
	entryEditIsNew_ = isNew;
	openDialog(Dialog::HeaderEntryEdit);
}

void Editor::commitEntryBuffer() {
	if (entryEditBuffer_.empty())
		return;
	auto fields = entryFields();
	if (entryEditField_ >= fields.size()) {
		entryEditBuffer_.clear();
		return;
	}
	const EntryField& f = fields[entryEditField_];
	if (entryEditKind_ == 0) {
		if (entryEditIndex_ >= sectionsRaw_.size()) {
			entryEditBuffer_.clear();
			return;
		}
		auto& e = sectionsRaw_[entryEditIndex_];
		size_t rel = f.fileOffset -
			(executable_.sectionTableOffset + entryEditIndex_ * 40);
		if (f.isName) {
			for (size_t i = 0; i < 8; ++i)
				e[i] = i < entryEditBuffer_.size()
					? static_cast<uint8_t>(entryEditBuffer_[i]) : 0;
		} else {
			uint64_t v = std::strtoull(
				entryEditBuffer_.c_str(), nullptr, 16);
			if (f.isAddr && entryEditGl_ &&
				v >= executable_.imageBase)
				v -= executable_.imageBase;
			for (size_t i = 0; i < f.byteWidth && rel + i < 40; ++i)
				e[rel + i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFF);
		}
		sectionsDirty_ = true;
	} else {
		if (f.isName) {
			entryEditBuffer_.clear();
			return;
		}
		uint64_t v = std::strtoull(entryEditBuffer_.c_str(), nullptr, 16);
		if (f.isAddr && entryEditGl_ &&
			v >= executable_.imageBase)
			v -= executable_.imageBase;
		std::vector<uint8_t> bytes;
		for (size_t i = 0; i < f.byteWidth; ++i)
			bytes.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xFF));
		if (f.fileOffset + bytes.size() <= doc_.size()) {
			doc_.replaceAt(f.fileOffset, bytes);
			refreshExecutableMetadata();
		}
	}
	entryEditBuffer_.clear();
}

void Editor::closeEntryEditor(bool removeNew) {
	if (removeNew && entryEditIsNew_ && entryEditKind_ == 0 &&
		entryEditIndex_ < sectionsRaw_.size()) {
		sectionsRaw_.erase(sectionsRaw_.begin() +
			static_cast<long>(entryEditIndex_));
		sectionsDirty_ = true;
		if (sectionsDialogIndex_ > entryEditIndex_)
			--sectionsDialogIndex_;
	}
	entryEditIsNew_ = false;
	entryEditBuffer_.clear();
	openDialog(Dialog::Sections);
}

void Editor::applySectionsUpdate() {
	if (executable_.format != ExecutableFormat::Pecoff)
		return;
	size_t base = executable_.sectionTableOffset;
	for (size_t i = 0; i < sectionsRaw_.size(); ++i) {
		size_t off = base + i * 40;
		if (off + 40 > doc_.size())
			break;
		doc_.replaceAt(off, std::vector<uint8_t>(
			sectionsRaw_[i].begin(), sectionsRaw_[i].end()));
	}
	if (doc_.size() >= 0x40) {
		uint32_t neo = static_cast<uint32_t>(doc_.byteAt(0x3C))
			| (static_cast<uint32_t>(doc_.byteAt(0x3D)) << 8)
			| (static_cast<uint32_t>(doc_.byteAt(0x3E)) << 16)
			| (static_cast<uint32_t>(doc_.byteAt(0x3F)) << 24);
		size_t coff = static_cast<size_t>(neo) + 4;
		if (coff + 4 <= doc_.size()) {
			uint16_t n = static_cast<uint16_t>(
				std::min<size_t>(sectionsRaw_.size(), 0xFFFF));
			doc_.replaceAt(coff + 2, std::vector<uint8_t>{
				static_cast<uint8_t>(n & 0xFF),
				static_cast<uint8_t>((n >> 8) & 0xFF) });
		}
	}
	sectionsRaw_.clear();
	sectionsDirty_ = false;
	refreshExecutableMetadata();
}

void Editor::loadFilesDir(const std::string& dir) {
	std::error_code ec;
	fs::path base = fs::absolute(fs::path(dir), ec);
	filesDir_ = (ec ? fs::path(dir) : base.lexically_normal()).string();
	fileEntries_.clear();
	filesDirError_ = false;
	fs::directory_iterator it(fs::path(filesDir_), ec);
	if (ec) {
		filesDirError_ = true;
		filesIndex_ = 0;
		return;
	}
	const fs::directory_iterator end;
	for (; it != end; it.increment(ec)) {
		if (ec)
			break;
		std::string name = it->path().filename().string();
		if (name.empty() || name == "." || name == "..")
			continue;
		fileEntries_.push_back(describePath(it->path(), name));
	}
	// Hiew lands on the first row (".." when present); it does
	// not preselect the currently edited file (verified live).
	filesIndex_ = 0;
}

void Editor::restoreFilesSelection(const std::string& name, bool isUp) {
	std::vector<FileEntry> list = fileList();
	for (size_t i = 0; i < list.size(); ++i) {
		if (list[i].name == name && list[i].isUp == isUp) {
			filesIndex_ = i;
			return;
		}
	}
	filesIndex_ = list.empty() ? 0
		: std::min(filesIndex_, list.size() - 1);
}

std::vector<FileEntry> Editor::fileList() const {
	std::vector<FileEntry> out;
	if (filesHistoryMode_) {
		// FilHis: recently opened files, newest first; the row name
		// is the full path (dialogText truncates it for display).
		for (const std::string& p : fileHistory_) {
			FileEntry e = describePath(fs::path(p), p);
			e.isDirectory = false;
			out.push_back(e);
		}
		return out;
	}
	for (const FileEntry& e : fileEntries_) {
		if (e.hidden && !filesShowHidden_)
			continue;
		if (!e.isDirectory && !filterMatches(e.name, filesFilter_))
			continue;
		out.push_back(e);
	}
	if (filesSubdirSearch_ && !filesFilter_.empty()) {
		// /s: the mask also matches files in subdirectories
		// (relative subpaths as entry names, so Enter opens
		// them via the usual filesDir_/name join). Capped to
		// keep huge trees (e.g. a home dir) responsive.
		std::error_code ec;
		fs::recursive_directory_iterator it(filesDir_,
			fs::directory_options::skip_permission_denied, ec);
		const fs::recursive_directory_iterator end;
		size_t added = 0;
		for (; !ec && it != end && added < 1000; it.increment(ec)) {
			if (ec || !it->is_regular_file(ec) || ec)
				continue;
			fs::path rel = fs::relative(it->path(),
				fs::path(filesDir_), ec);
			if (ec || rel.parent_path().empty())
				continue; // root files already listed
			std::string leaf = it->path().filename().string();
			if (!filterMatches(leaf, filesFilter_))
				continue;
			FileEntry e = describePath(it->path(),
				rel.generic_string());
			if (e.hidden && !filesShowHidden_)
				continue;
			e.isDirectory = false;
			out.push_back(e);
			++added;
		}
	}
	auto byName = [](const FileEntry& a, const FileEntry& b) {
		std::string an = lowerAscii(a.name), bn = lowerAscii(b.name);
		if (an != bn)
			return an < bn;
		return a.name < b.name;
	};
	// Directories first (except for Unsort, which keeps raw
	// directory order within each group), then the chosen key.
	std::stable_sort(out.begin(), out.end(),
		[&](const FileEntry& a, const FileEntry& b) {
			if (a.isDirectory != b.isDirectory)
				return a.isDirectory && !b.isDirectory;
			switch (filesSort_) {
			case 1: { // by extension, then name
				std::string ae = extensionLower(a.name);
				std::string be = extensionLower(b.name);
				if (ae != be)
					return ae < be;
				return byName(a, b);
			}
			case 2: // by time, newest first
				if (a.modified != b.modified)
					return a.modified > b.modified;
				return byName(a, b);
			case 3: // by size, largest first
				if (a.size != b.size)
					return a.size > b.size;
				return byName(a, b);
			case 4: // unsorted: keep directory order
				return false;
			default: // by name
				return byName(a, b);
			}
		});
	if (filesReverse_)
		std::reverse(out.begin(), out.end());
	// ".." is pinned first (when a parent exists), whatever the sort.
	fs::path dir(filesDir_);
	if (dir.has_parent_path() && dir.parent_path() != dir) {
		FileEntry up;
		up.name = "..";
		up.isUp = true;
		up.isDirectory = true;
		out.insert(out.begin(), up);
	}
	return out;
}

std::vector<std::string> Editor::helpLines() const {
	// F1 help pages, transcribed from hiew.txt's per-mode key
	// lists (what hiew32.exe displays), minus the DOS-only F4
	// Mode entry and Alt-P/Ctrl-Alt entries xiew doesn't have.
	if (bitsEdit_) {
		return {
			"Escape            - quit without saving",
			"---- Function keys ----",
			"F2       - Not    - invert current bit",
			"F3       - Undo   - restore original bit under cursor",
			"F9       - Update - save changes",
			"---- Cursors movement ----",
			"Backspace         - restore original previous bit",
		};
	}
	if (editMode_ && mode_ == Mode::Disasm) {
		return {
			"Escape            - quit without saving",
			"Enter             - call assembler",
			"---- Function keys ----",
			"F2       - Asm    - call assembler",
			"F3       - Undo   - restore original byte under cursor",
			"F7       - Crypt  - crypt/deCrypt",
			"F9       - Update - save changes",
			"F10      - Trunc  - truncate file at cursor",
			"Ctrl-F7  - CrySet - crypt initialize",
			"Alt-F2   - NOPs   - filling current command by NOP",
			"Alt-F8   - Table  - select translation table",
			"---- Cursors movement ----",
			"Ctrl-Home         - top of edit buffer",
			"Ctrl-End          - end of edit buffer",
			"Backspace         - restore original previous byte",
		};
	}
	if (editMode_) {
		return {
			"Tab               - switch hex/ascii edit",
			"Escape            - quit without saving",
			"---- Function keys ----",
			"F3       - Undo   - restore original byte under cursor",
			"F4       - Byte   - bit edit byte under cursor",
			"F5       - Word   - bit edit word under cursor",
			"F6       - Dword  - bit edit dword under cursor",
			"F7       - Crypt  - crypt/deCrypt",
			"F9       - Update - save changes",
			"F10      - Trunc  - truncate file at cursor",
			"Ctrl-F7  - CrySet - crypt initialize",
			"Alt-F3   - Dword  - edit dword under cursor",
			"Alt-F4   - Qword  - edit qword under cursor",
			"Alt-F8   - Table  - view translation table",
			"---- Cursors movement ----",
			"Ctrl-Home         - top of edit buffer",
			"Ctrl-End          - end of edit buffer",
			"Backspace         - restore original previous byte",
		};
	}
	if (mode_ == Mode::Text) {
		return {
			"Enter             - switch mode to HEX",
			"Tab               - next file from file history",
			"Escape            - quit without saving timestamp",
			"Alt-=             - Calculator",
			"Ctrl-Backspace    - file history",
			"Ctrl-Enter        - search next",
			"---- Function keys ----",
			"F2       - Wrap   - wrap/unwrap long lines",
			"F5       - Goto   - go to new offset",
			"F6       - LnFeed - select \"Line Feed\" character(s)",
			"F7       - Search - search",
			"F8       - Table  - select translation table",
			"F9       - Files  - file list",
			"F10      - Quit   - quit with saving timestamp",
			"F11      - Hem    - hiew external modules manager",
			"Alt-F4   - ReLoad - reload file",
			"Alt-F6   - String - strings collection",
			"Alt-F7   - Direct - toggle search direction",
			"Alt-F10  - Leave  - leave current file",
			"Ctrl-F3  - Replac - search & replace",
			"Ctrl-F4  - ReRead - re-read file in buffer",
			"Ctrl-F6  - Tab    - tab on/off",
			"Ctrl-F7  - Other  - find other byte",
			"Ctrl-F9  - FilArg - file list from **argv",
			"Ctrl-F10 - SavSta - save current state (position,search,etc...)",
			"Ctrl-F11 - PrvFil - previous file from **argv",
			"Ctrl-F12 - NxtFil - next file from **argv",
			"Shift-F7 - NextSr - search next",
			"---- Cursors movement ----",
			"Ctrl-Right        - move right by 20 characters",
			"Ctrl-Left         - move left by 20 characters",
			"Ctrl-Home         - top of file",
			"Ctrl-End          - end of file",
			"Ctrl-PgDn         - shift screen up by 1 line",
			"Ctrl-PgUp         - shift screen down by 1 line",
		};
	}
	if (mode_ == Mode::Disasm) {
		return {
			"Enter             - switch mode to TEXT",
			"Escape            - quit without saving timestamp",
			"Ctrl-Backspace    - file history",
			"Tab               - next file from file history",
			"Alt-=             - Calculator",
			"Ctrl-Left         - decrease opcode show length",
			"Ctrl-Right        - increase opcode show length",
			"Ctrl-Enter        - search next",
			"/                 - current offset at top",
			"Semicolon         - add comment for current command",
			"---- Function keys ----",
			"F2       - PutBlk - write block",
			"F3       - Edit   - edit",
			"F5       - Goto   - go to new offset",
			"F6       - Refer  - find reference on current position",
			"F7       - Search - search",
			"F8       - Header - show/edit EXE-header",
			"F9       - Files  - file list",
			"F10      - Quit   - quit with saving timestamp",
			"F11      - Hem    - hiew external modules manager",
			"F12      - Names  - names manager",
			"Alt-F1   - Global - toggle global/local offset",
			"Alt-F2   - FilBlk - fill block",
			"Alt-F4   - ReLoad - reload file",
			"Alt-F6   - String - strings collection",
			"Alt-F7   - Direct - toggle search direction",
			"Alt-F8   - Table  - select translation table",
			"Alt-F10  - Leave  - leave current file",
			"Alt-F12  - AddNam - add name for local offset under cursor",
			"Ctrl-F1  - OpSize - toggle opcode size",
			"Ctrl-F2  - GetBlk - read block",
			"Ctrl-F3  - Replac - search & replace",
			"Ctrl-F4  - ReRead - re-read file in buffer",
			"Ctrl-F5  - Base   - new base",
			"Ctrl-F6  - NextRf - next reference",
			"Ctrl-F7  - Other  - find other byte",
			"Ctrl-F9  - FilArg - file list from **argv",
			"Ctrl-F10 - SavSta - save current state (position,search,etc...)",
			"Ctrl-F11 - PrvFil - previous file from **argv",
			"Ctrl-F12 - NxtFil - next file from **argv",
			"Shift-F1 - DisAsm - toggle disassembler machine",
			"Shift-F2 - DelBlk - delete marked block",
			"Shift-F3 - Insert - insert bytes at current position",
			"Shift-F4 - PrtBlk - save marked block as decode",
			"Shift-F5 - CpyBlk - copy marked block",
			"Shift-F6 - MovBlk - move marked block",
			"Shift-F7 - NextSr - search next",
			"Shift-F9 - OffTbl - table of offsets under cursor",
			"Shift-F10- GoCurs - go to offset under cursor",
			"Shift-F12- AddNam - add name at current offset",
			"---- Cursors movement ----",
			"Ctrl-Home         - top of file",
			"Ctrl-End          - end of file",
			"Ctrl-PgDn         - move screen up by 1 line",
			"Ctrl-PgUp         - move screen down by 1 line",
			"---- Jumps/calls ----",
			"1-9,A-Z           - jump to target",
			"0                 - return to previous position",
		};
	}
	return {
		"Enter             - switch mode to CODE",
		"Escape            - quit without saving timestamp",
		"Tab               - next file from file history",
		"Alt-=             - Calculator",
		"Ctrl-Backspace    - file history",
		"Ctrl-Enter        - search next",
		"Semicolon         - add comment",
		"---- Function keys ----",
		"F2       - PutBlk - write block",
		"F3       - Edit   - edit",
		"F5       - Goto   - go to new offset",
		"F6       - DatRef - find reference in code",
		"F7       - Search - search",
		"F8       - Header - show/edit EXE-header",
		"F9       - Files  - file list",
		"F10      - Quit   - quit with saving timestamp",
		"F11      - Hem    - hiew external modules manager",
		"F12      - Names  - names manager",
		"Alt-F1   - Global - toggle global/local offset",
		"Alt-F2   - FilBlk - fill block",
		"Alt-F3   - CryBlk - crypt block",
		"Alt-F4   - ReLoad - reload file",
		"Alt-F6   - String - strings collection",
		"Alt-F7   - Direct - toggle search direction",
		"Alt-F8   - Table  - select translation table",
		"Alt-F10  - Leave  - leave current file",
		"Alt-F12  - AddNam - add name for local offset under cursor",
		"Ctrl-F2  - GetBlk - read block",
		"Ctrl-F3  - Replac - search & replace",
		"Ctrl-F4  - ReRead - re-read file in buffer",
		"Ctrl-F5  - Base   - new base",
		"Ctrl-F7  - Other  - find other byte",
		"Ctrl-F9  - FilArg - file list from **argv",
		"Ctrl-F10 - SavSta - save current state (position,search,etc...)",
		"Ctrl-F11 - PrvFil - previous file from **argv",
		"Ctrl-F12 - NxtFil - next file from **argv",
		"Shift-F2 - DelBlk - delete marked block",
		"Shift-F3 - Insert - insert bytes at current position",
		"Shift-F4 - PrtBlk - save marked block as hexdump",
		"Shift-F5 - CpyBlk - copy marked block",
		"Shift-F6 - MovBlk - move marked block",
		"Shift-F7 - NextSr - search next",
		"Shift-F9 - OffTbl - table of offsets under cursor",
		"Shift-F10- GoCurs - go to offset under cursor",
		"Shift-F11- HexWid - hex width fixed/adaptive (Hex), jump under cursor (Code/Text)",
		"Shift-F12- AddNam - add name at current offset",
		"Alt-M             - color marking",
		"Alt-P             - copy screen as text",
		"---- Cursors movement ----",
		"Ctrl-Right        - move screen right",
		"Ctrl-Left         - move screen left",
		"Ctrl-Home         - top of file",
		"Ctrl-End          - end of file",
		"Ctrl-PgDn         - move screen up",
		"Ctrl-PgUp         - move screen down",
	};
}

std::string Editor::dialogText() const {
	if (dialog_ == Dialog::OffsetsTable) {
		uint64_t value = 0;
		size_t width = static_cast<size_t>(std::max(1, offsetsWinSize_));
		for (size_t i = 0; i < width && cursor_ + i < doc_.size(); ++i)
			value |= static_cast<uint64_t>(doc_.byteAt(cursor_ + i)) << (8 * i);
		std::string out = "Value at cursor (" + std::to_string(width)
			+ " bytes): " + hexU64(value, true) + "\n\n";
		auto rows = offsetTableRows();
		for (size_t i = 0; i < rows.size(); ++i) {
			char buf[128];
			std::snprintf(buf, sizeof(buf), "%c %-24s %s\n",
				i == offsetsIndex_ ? '>' : ' ',
				rows[i].first.c_str(),
				hexOffset(rows[i].second).c_str());
			out += buf;
		}
		out += "\nEnter go, Ctrl+Enter go reverse mode, Tab size, Esc close";
		return out;
	}
	if (dialog_ == Dialog::Names) {
		auto rows = namesRows();
		if (rows.empty())
			return "(no names)\n";
		std::string out;
		size_t sel = std::min(namesIndex_, rows.size() - 1);
		for (size_t i = 0; i < rows.size(); ++i) {
			const NameEntry& e = names_.at(rows[i]);
			std::string offText = namesShiftVa_
				? hexU64(displayAddressForOffset(rows[i]), true)
				: hexOffset(rows[i]);
			char buf[384];
			std::snprintf(buf, sizeof(buf), "%c %-14s %-28s %s\n",
				i == sel ? '>' : ' ', offText.c_str(),
				e.name.c_str(),
				namesShowComments_ ? e.comment.c_str() : "");
			out += buf;
		}
		out += "\nEnter jump, F2 comments, F3/F4/F5 sort, F6 VA, Esc close";
		return out;
	}
	if (dialog_ == Dialog::Strings) {
		auto hits = visibleStrings();
		if (hits.empty())
			return "(no strings)\n";
		std::string out;
		size_t sel = std::min(stringsIndex_, hits.size() - 1);
		for (size_t i = 0; i < hits.size(); ++i) {
			std::string text = hits[i].text;
			if (text.size() > 64)
				text.resize(64);
			char buf[256];
			std::snprintf(buf, sizeof(buf), "%c %s%s\n",
				i == sel ? '>' : ' ',
				stringsShowOffsets_
					? (hexOffset(hits[i].offset) + " ").c_str() : "",
				text.c_str());
			out += buf;
		}
		out += "\nEnter go/find refer, +/- min length, F6 type, Esc close";
		return out;
	}
	if (dialog_ == Dialog::Crypt) {
		// Hiew Crypt panel (verified live): "[ Size/Dir ]"
		// header, program lines at left (numbered in the
		// original; ours keeps >/IP markers), register dump
		// at the right in rax..r15 order as hi`lo values.
		const char* sizeName = cryptSize_ == 1 ? "Byte"
			: cryptSize_ == 2 ? "Word"
			: cryptSize_ == 4 ? "Dword" : "Qword";
		std::string out = std::string("[ ") + sizeName + "/"
			+ (cryptForward_ ? "Forward" : "Backward") + " ]\n";
		static const int kDispReg[16] = {
			0, 3, 1, 2, 6, 7, 5, 4, 8, 9, 10, 11, 12, 13, 14, 15,
		};
		static const char* kDispName[16] = {
			"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
			"r8 ", "r9 ", "r10", "r11", "r12", "r13", "r14", "r15",
		};
		size_t lines = std::max<size_t>(cryptProgram_.size(), 16);
		for (size_t i = 0; i < lines; ++i) {
			std::string left;
			if (i < cryptProgram_.size()) {
				char pfx[8];
				std::snprintf(pfx, sizeof(pfx), "%c%c ",
					i == cryptSelect_ ? '>' : ' ',
					i == cryptIp_ ? '*' : ' ');
				left = pfx + cryptProgram_[i];
			} else if (cryptProgram_.empty() && i == 0) {
				left = ">  1";
			}
			if (left.size() < 36)
				left += std::string(36 - left.size(), ' ');
			char buf[128];
			if (i < 16) {
				uint64_t v = cryptRegs_[kDispReg[i]];
				std::snprintf(buf, sizeof(buf), "%s=%08llX`%08llX",
					kDispName[i],
					static_cast<unsigned long long>(v >> 32),
					static_cast<unsigned long long>(v & 0xFFFFFFFFull));
			} else {
				buf[0] = '\0';
			}
			out += left + buf + "\n";
		}
		return out;
	}
	if (dialog_ == Dialog::MacroManager) {
		// Hiew macro list (verified live): "# LS Keys
		// Delay(ms) Name" — LS flags are L (loop, Alt+F1)
		// and S (fail-on-search-fail, Alt+F2), '.' when off.
		// Default slot names print blank.
		std::string out = "# LS Keys Delay(ms) Name\n";
		for (int i = 0; i < 9; ++i) {
			const Macro& m = macros_[i];
			std::string label = m.name ==
				"Macro" + std::to_string(i) ? std::string() : m.name;
			char buf[256];
			std::snprintf(buf, sizeof(buf), "%c %d %c%c %4zu %8d %s\n",
				static_cast<size_t>(i) == macroIndex_ ? '>' : ' ', i,
				m.loop ? 'L' : '.', m.failSr ? 'S' : '.',
				m.events.size(), m.delayMs, label.c_str());
			out += buf;
		}
		return out;
	}
	if (dialog_ == Dialog::XlatChart) {
		auto glyphUtf8 = [&](uint8_t byte) {
			uint32_t cp = xlatCodepointFor(xlatChartTable_, byte);
			std::string g;
			if (cp < 0x80) {
				g.push_back(static_cast<char>(cp));
			} else if (cp < 0x800) {
				g.push_back(static_cast<char>(0xC0 | (cp >> 6)));
				g.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
			} else {
				g.push_back(static_cast<char>(0xE0 | (cp >> 12)));
				g.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
				g.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
			}
			return g;
		};
		std::string out = std::string("Table: ") +
			kXlatNames[xlatChartTable_] + "\n\n";
		char buf[256];
		std::snprintf(buf, sizeof(buf),
			"fg: %s  bg: %s (arrows = colours, PgUp/PgDn = table)\n\n",
			kBlockColorNames[xlatChartFg_ & 15],
			kBlockColorNames[xlatChartBg_ & 15]);
		out += buf;
		for (int row = 0; row < 16; ++row) {
			std::snprintf(buf, sizeof(buf), "%02X: ", row * 16);
			out += buf;
			for (int col = 0; col < 16; ++col) {
				out += glyphUtf8(
					static_cast<uint8_t>(row * 16 + col));
				out += ' ';
			}
			out += "\n";
		}
		out += "\nEsc close";
		return out;
	}
	if (dialog_ == Dialog::Xlat) {
		std::string out;
		for (int i = 0; i < kXlatCount; ++i) {
			char buf[128];
			std::snprintf(buf, sizeof(buf), "%c %s\n",
				i == xlatDialogIndex_ ? '>' : ' ', kXlatNames[i]);
			out += buf;
		}
		if (xlatDialogIndex_ >= 4 && xlatDialogIndex_ <= 5) {
			static const char* const kCpNames[] = {
				"None", "CP437", "Latin1", "CP1251" };
			out += std::string("\nCodepage: ") +
				kCpNames[xlatCustomCodepage_] + "\n";
		}
		out += "\nEnter select, F4 codepage (unicode), "
			"F6 even/odd unicode, F8 next, F9 chart, Esc close";
		return out;
	}
	if (dialog_ == Dialog::BlockColor) {
		std::string out;
		for (int i = 0; i < 16; ++i) {
			char buf[64];
			std::snprintf(buf, sizeof(buf), "%c %s\n",
				i == blockColorDialogIndex_ ? '>' : ' ',
				kBlockColorNames[i]);
			out += buf;
		}
		out += "\nEnter assign colour, Esc close";
		return out;
	}
	if (dialog_ == Dialog::Files) {
		// F9 Files dialog (Hiew): name | size | Attr | Date | Time.
		// Selected row carries a leading '>' marker (the frontend
		// strips it and paints the row black-on-white...Hiew-style).
		if (filesDirError_)
			return "Cannot read directory: " + filesDir_ + "\n";
		std::vector<FileEntry> list = fileList();
		if (list.empty())
			return filesHistoryMode_ ? "No file history\n"
				: "(empty directory)\n";
		auto row = [&](const FileEntry& e, bool selected) {
			std::string name = e.name;
			if (filesHistoryMode_ && !filesFullPath_) {
				size_t slash = name.find_last_of("/\\");
				if (slash != std::string::npos)
					name = name.substr(slash + 1);
			}
			if (name.size() > 30)
				name = name.substr(name.size() - 30);
			bool marked = filesHistoryMode_
				&& std::find(markedHistory_.begin(),
					markedHistory_.end(), e.name)
					!= markedHistory_.end();
			std::string sizeText;
			std::string attr = e.attributes;
			std::string date = e.date;
			std::string time = e.time;
			if (e.isUp) {
				sizeText = ">UP--DIR<";
				// The ".." row carries the column titles
				// in its Attr/Date/Time fields (hiew32 style).
				attr = "Attr";
				date = "---Date---";
				time = "--Time--";
			} else if (e.isDirectory) {
				sizeText = ">SUB--DIR<";
			} else {
				sizeText = std::to_string(e.size);
			}
			char buf[256];
			std::snprintf(buf, sizeof(buf), "%c %-30s %12s %-4s %-10s %s\n",
				selected ? '>' : (marked ? '*' : ' '),
				name.c_str(), sizeText.c_str(),
				attr.c_str(), date.c_str(), time.c_str());
			return std::string(buf);
		};
		std::string out;
		for (size_t i = 0; i < list.size(); ++i)
			out += row(list[i], i == filesIndex_);
		return out;
	}
	if (dialog_ == Dialog::Sections && headerPage_ == 10) {
		// OldHdr: MZ (DOS header) fields page for PE files,
		// computed from the stub bytes at oldHdrOffset_
		// (F11/F12 Prev/Next walk paragraph-aligned MZ
		// signatures, e.g. overlay stubs).
		size_t base = oldHdrOffset_;
		auto f16 = [&](size_t o) -> uint16_t {
			return doc_.size() > base + o + 1
				? static_cast<uint16_t>(doc_.byteAt(base + o) |
					(doc_.byteAt(base + o + 1) << 8)) : 0;
		};
		auto f32 = [&](size_t o) -> uint32_t {
			return static_cast<uint32_t>(f16(o)) |
				(static_cast<uint32_t>(f16(o + 2)) << 16);
		};
		auto hx = [](uint32_t v, int w) {
			char b[24];
			std::snprintf(b, sizeof(b), "%0*X", w, v);
			return std::string(b);
		};
		std::string out = "MZ header at " + hexOffset(base) + "\n";
		char buf[128];
		auto line = [&](const char* label, const std::string& v) {
			std::snprintf(buf, sizeof(buf), "%-26s %s\n", label,
				v.c_str());
			out += buf;
		};
		line("Signature", hx(f16(0), 4));
		line("Bytes on last page", hx(f16(2), 4));
		line("Pages in file", hx(f16(4), 4));
		line("Relocations count", hx(f16(6), 4));
		line("Paragraphs in header", hx(f16(8), 4));
		line("Minimum memory", hx(f16(10), 4));
		line("Maximum memory", hx(f16(12), 4));
		line("SS:SP setting", hx(f16(14), 4) + ":" + hx(f16(16), 4));
		line("Checksum", hx(f16(18), 4));
		line("CS:IP setting", hx(f16(22), 4) + ":" + hx(f16(20), 4));
		line("Relocations table address", hx(f16(24), 4));
		line("Overlay number", hx(f16(26), 4));
		line("Overlay length", hx(f32(28), 8));
		line("NewExe offset", hx(f32(60), 8));
		line("Entry point",
			hx(static_cast<uint32_t>(f16(8)) * 16 +
				static_cast<uint32_t>(f16(22)) * 16 + f16(20), 8));
		return out;
	}
	if (dialog_ == Dialog::Sections && headerPage_ == 9) {
		// Data directories page (Hiew F8 -> F10 Dir):
		// "Name RVA Size" rows (F5 toggles RVA/Offset display).
		static const char* kDirNames[16] = {
			"Export", "Import", "Resource", "Exception",
			"Security", "Fixups", "Debug", "Description",
			"MIPS GP", "TLS", "Load config", "Bound Import",
			"Import Table", "Delay Import", "COM Runtime",
			"(reserved)",
		};
		std::string out = "Name             RVA      Size\n";
		char buf[128];
		for (size_t i = 0; i < 16; ++i) {
			uint64_t rva = i < executable_.dataDirectories.size()
				? executable_.dataDirectories[i] : 0;
			uint32_t sz = i < executable_.dataDirSizes.size()
				? executable_.dataDirSizes[i] : 0;
			uint64_t shown = rva;
			if (!dirShowRva_) {
				shown = 0;
				if (rva) {
					if (auto off = addressToFileOffset(
						executable_, executable_.imageBase + rva))
						shown = *off;
				}
			}
			std::snprintf(buf, sizeof(buf), "%c %-14s %08llX %08X\n",
				i == sectionsDialogIndex_ ? '>' : ' ',
				kDirNames[i], static_cast<unsigned long long>(shown),
				sz);
			out += buf;
		}
		return out;
	}
	if (dialog_ == Dialog::Sections && headerPage_ >= 3) {
		char buf[384];
		if (headerPage_ == 11) {
			// ELF PrgTbl page: "Num Type Flg Offset
			// VirtAddr PhysAddr" (flags R.W.X with '.'
			// placeholders; 64-bit values hi`lo).
			if (executable_.elfPrograms.empty())
				return "No program headers\n";
			bool is64 = executable_.is64Bit;
			auto addr = [&](uint64_t v) {
				char ab[32];
				if (is64)
					std::snprintf(ab, sizeof(ab),
						"%08llX`%08llX",
						static_cast<unsigned long long>(v >> 32),
						static_cast<unsigned long long>(v & 0xFFFFFFFFull));
				else
					std::snprintf(ab, sizeof(ab), "%08llX",
						static_cast<unsigned long long>(v));
				return std::string(ab);
			};
			std::string out;
			std::snprintf(buf, sizeof(buf),
				"%c %2s %-4s %-3s %17s %17s %17s\n", ' ',
				"Num", "Type", "Flg", is64 ? "Offset" : "Offset",
				"VirtAddr", "PhysAddr");
			out += buf;
			for (size_t i = 0; i < executable_.elfPrograms.size(); ++i) {
				const ElfProgramInfo& p =
					executable_.elfPrograms[i];
				char flg[4] = {
					(p.flags & 4) ? 'R' : '.',
					(p.flags & 2) ? 'W' : '.',
					(p.flags & 1) ? 'X' : '.', '\0' };
				std::snprintf(buf, sizeof(buf),
					"%c %2zu %-4s %s %s %s %s\n",
					i == sectionsDialogIndex_ ? '>' : ' ',
					i, elfProgramTypeName(p.type).c_str(), flg,
					addr(p.offset).c_str(),
					addr(p.vaddr).c_str(),
					addr(p.paddr).c_str());
				out += buf;
			}
			return out;
		}
		if (headerPage_ == 6) {
			// Hiew Resour page: "Type | Size | ID | Name"
			// (ID = full language id, Name = resource id or
			// its string name; named types show as-is).
			auto order = resourceOrder();
			if (order.empty())
				return "No resources\n";
			std::string out;
			std::snprintf(buf, sizeof(buf),
				"%c %-13s| %9s| %4s|%s\n", ' ', "Type",
				"Size", "ID", "Name");
			out += buf;
			for (size_t pos = 0; pos < order.size(); ++pos) {
				const ResourceInfo& r =
					executable_.resources[order[pos]];
				std::string typeLabel = !r.typeName.empty()
					? r.typeName
					: resourceTypeName(r.typeId);
				if (typeLabel.size() > 12)
					typeLabel.resize(12);
				std::string nameLabel = r.nameIsString
					? r.name : std::to_string(r.id);
				uint32_t langId = r.lang | (r.sublang << 10);
				// Hiew quirk (verified): a DLL's Manifest
				// size drops the trailing CRLF (and up to
				// two preceding spaces); EXE manifests
				// print the raw entry size.
				uint32_t dispSize = r.size;
				if (r.typeId == 24 && executable_.isDynamic &&
					r.hasFileOffset && r.size >= 2 &&
					r.fileOffset + r.size <= doc_.size() &&
					doc_.byteAt(r.fileOffset + r.size - 2) == 0x0D &&
					doc_.byteAt(r.fileOffset + r.size - 1) == 0x0A) {
					dispSize -= 2;
					int stripped = 0;
					while (dispSize > 0 && stripped < 2 &&
						doc_.byteAt(r.fileOffset + dispSize - 1) == ' ') {
						--dispSize;
						++stripped;
					}
				}
				std::snprintf(buf, sizeof(buf),
					"%c %-13s| %9u| %4u|%s\n",
					pos == sectionsDialogIndex_ ? '>' : ' ',
					typeLabel.c_str(), dispSize, langId,
					nameLabel.c_str());
				out += buf;
			}
			return out;
		}
		if (headerPage_ == 7) {
			if (executable_.resourceStrings.empty())
				return "No resource strings\n";
			std::string out = "Resource strings\n\n";
			for (size_t i = 0;
				i < executable_.resourceStrings.size(); ++i) {
				const ResourceStringInfo& rs =
					executable_.resourceStrings[i];
				std::snprintf(buf, sizeof(buf), "%c %5u %s\n",
					i == sectionsDialogIndex_ ? '>' : ' ',
					rs.id, rs.text.c_str());
				out += buf;
			}
			out += "\nEnter jump to string block, Esc close";
			return out;
		}
		if (headerPage_ == 8) {
			// Load config + base relocations (xiew plus:
			// Hiew has no such page). Alt+F11 toggles here.
			const LoadConfigInfo& lc = executable_.loadConfig;
			if (!lc.present && executable_.relocations.empty())
				return "No relocations or load config\n";
			std::string out = "Relocations + load config\n\n";
			if (lc.present) {
				auto va = [](uint64_t v) {
					return hexU64(v, true);
				};
				out += "Load config\n";
				out += "  SecurityCookie   " +
					va(lc.securityCookie) + "\n";
				out += "  SEHandlerTable   " +
					va(lc.seHandlerTable) + "  count " +
					std::to_string(lc.seHandlerCount) + "\n";
				out += "  GuardCFCheck     " +
					va(lc.guardCFCheckFunctionPointer) + "\n";
				out += "  GuardCFDispatch  " +
					va(lc.guardCFDispatchFunctionPointer) + "\n";
				out += "  GuardCFFuncTable " +
					va(lc.guardCFFunctionTable) + "  count " +
					std::to_string(lc.guardCFFunctionCount) + "\n";
				std::snprintf(buf, sizeof(buf),
					"  GuardFlags       %08X\n", lc.guardFlags);
				out += buf;
			} else {
				out += "No load config directory\n";
			}
			out += "\nRelocations (" +
				std::to_string(executable_.relocations.size()) +
				")\n";
			out += "  Target VA        Type        Off FileOff\n";
			for (size_t i = 0;
				i < executable_.relocations.size(); ++i) {
				const RelocationInfo& rel =
					executable_.relocations[i];
				std::string addr = rel.hasFileOffset
					? hexOffset(rel.fileOffset)
					: std::string("--------");
				std::snprintf(buf, sizeof(buf),
					"%c %016llX %-11s %03X %s\n",
					i == sectionsDialogIndex_ ? '>' : ' ',
					static_cast<unsigned long long>(rel.address),
					relocTypeName(rel.type).c_str(),
					rel.offset, addr.c_str());
				out += buf;
			}
			out += "\nEnter jump, F8 fields, Esc close";
			return out;
		}
		if (headerPage_ == 4) {
			// TLS callbacks inset: bare VA rows (8-digit
			// for PE32, 16-digit for PE32+).
			if (executable_.tlsCallbacks.empty())
				return "No TLS callbacks\n";
			std::string out = "Tls callbacks\n";
			for (size_t i = 0; i < executable_.tlsCallbacks.size(); ++i) {
				std::snprintf(buf, sizeof(buf),
					executable_.is64Bit ? "%c %016llX\n"
						: "%c %08llX\n",
					i == sectionsDialogIndex_ ? '>' : ' ',
					static_cast<unsigned long long>(
						executable_.tlsCallbacks[i]));
				out += buf;
			}
			return out;
		}
		if (headerPage_ == 5) {
			if (executable_.neededLibs.empty())
				return "No DT_NEEDED libraries\n";
			std::string out = "Needed libraries\n\n";
			for (size_t i = 0; i < executable_.neededLibs.size(); ++i) {
				std::snprintf(buf, sizeof(buf), "%c %-36s %s\n",
					i == sectionsDialogIndex_ ? '>' : ' ',
					executable_.neededLibs[i].first.c_str(),
					hexOffset(executable_.neededLibs[i].second).c_str());
				out += buf;
			}
			out += "\nEnter jump to string, Esc close";
			return out;
		}
		// Page 3: PE exports or ELF symbols.
		if (executable_.format == ExecutableFormat::Elf) {
			std::string filter = lowerAscii(exportFilter_);
			std::string out = "Symbols\n\n";
			size_t shown = 0;
			for (const SymbolInfo& sym : executable_.symbols) {
				if (!filter.empty()
					&& lowerAscii(sym.name).find(filter)
						== std::string::npos)
					continue;
				std::snprintf(buf, sizeof(buf), "%c %-40s %016llX %08llX\n",
					shown == sectionsDialogIndex_ ? '>' : ' ',
					sym.name.c_str(),
					static_cast<unsigned long long>(sym.address),
					static_cast<unsigned long long>(sym.size));
				out += buf;
				++shown;
			}
			if (shown == 0)
				return "No symbols\n";
			out += "\nEnter jump, Esc close";
			return out;
		}
		auto exs = visibleExports();
		if (exs.empty())
			return "No exports\n";
		// Hiew export rows: "ordinal[=] .VA Name[ = DLL.Func]"
		// ('=' after the ordinal marks a forwarder).
		std::string out = "Exports\n\n";
		for (size_t i = 0; i < exs.size(); ++i) {
			std::string suffix;
			if (!exs[i].forwarder.empty())
				suffix = " = " + exs[i].forwarder;
			std::snprintf(buf, sizeof(buf), "%c %llu%s .%08llX %s%s\n",
				i == sectionsDialogIndex_ ? '>' : ' ',
				static_cast<unsigned long long>(exs[i].ordinal),
				exs[i].forwarder.empty() ? "" : "=",
				static_cast<unsigned long long>(exs[i].address),
				exs[i].name.c_str(), suffix.c_str());
			out += buf;
		}
		out += "\nEnter jump, F2/F3/F4 sort, F9 filter, Esc close";
		return out;
	}
	if (dialog_ == Dialog::Sections && headerPage_ == 2) {
		if (!executable_.valid())
			return "Not an ELF or PE file.";
		// Import table (Hiew F8 -> F7): "ordinal Name | DLL" in
		// the active sort/filter order (see importOrder()).
		std::vector<size_t> order = importOrder();
		auto& imps = executable_.imports;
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
			std::snprintf(buf, sizeof(buf), "%c %5llu %-64s %s\n",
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
		if (executable_.format == ExecutableFormat::Pecoff) {
			// Hiew section table: Number Name VirtSize RVA
			// PhysSize Offset Flags (raw header values).
			auto rows = peSectionEntries();
			auto rd32 = [](const std::array<uint8_t, 40>& e,
				size_t o) -> uint32_t {
				return static_cast<uint32_t>(e[o])
					| (static_cast<uint32_t>(e[o + 1]) << 8)
					| (static_cast<uint32_t>(e[o + 2]) << 16)
					| (static_cast<uint32_t>(e[o + 3]) << 24);
			};
			std::string out;
			char buf[256];
			std::snprintf(buf, sizeof(buf),
				"%c %2s %-12s %8s %8s %8s %8s %8s\n",
				' ', "Number", "Name", "VirtSize", "RVA",
				"PhysSize", "Offset", "Flags");
			out += buf;
			for (size_t i = 0; i < rows.size(); ++i) {
				const auto& e = rows[i];
				std::string name;
				for (size_t k = 0; k < 8 && e[k]; ++k)
					name += cp437Glyph(e[k]);
				std::snprintf(buf, sizeof(buf),
					"%c %2zu %-12s %08X %08X %08X %08X %08X\n",
					i == sectionsDialogIndex_ ? '>' : ' ',
					i + 1, name.c_str(),
					rd32(e, 8), rd32(e, 12), rd32(e, 16),
					rd32(e, 20), rd32(e, 36));
				out += buf;
			}
			out += sectionsShowOffset_ ? "Offset out\n" : "RVA out\n";
			return out;
		}
		if (executable_.format == ExecutableFormat::Elf) {
			// ELF SecTbl page: "Num Name Type Flg
			// VirtAddr Offset" over every raw section
			// header (flags X.A.W, '.' = off).
			if (executable_.elfSections.empty())
				return "No section headers\n";
			bool is64 = executable_.is64Bit;
			auto addr = [&](uint64_t v) {
				char ab[32];
				if (is64)
					std::snprintf(ab, sizeof(ab),
						"%08llX`%08llX",
						static_cast<unsigned long long>(v >> 32),
						static_cast<unsigned long long>(v & 0xFFFFFFFFull));
				else
					std::snprintf(ab, sizeof(ab), "%08llX",
						static_cast<unsigned long long>(v));
				return std::string(ab);
			};
			std::string out;
			char buf[256];
			std::snprintf(buf, sizeof(buf),
				"%c %2s %-24s %-4s %-3s %17s %17s\n", ' ',
				"Num", "Name", "Type", "Flg", "VirtAddr",
				"Offset");
			out += buf;
			for (size_t i = 0; i < executable_.elfSections.size(); ++i) {
				const ElfSectionInfo& sec =
					executable_.elfSections[i];
				char flg[4] = {
					(sec.flags & 0x4) ? 'X' : '.',
					(sec.flags & 0x2) ? 'A' : '.',
					(sec.flags & 0x1) ? 'W' : '.', '\0' };
				std::snprintf(buf, sizeof(buf),
					"%c %2zu %-24s %-4s %s %s %s\n",
					i == sectionsDialogIndex_ ? '>' : ' ',
					i, sec.name.c_str(),
					elfSectionTypeName(sec.type).c_str(), flg,
					addr(sec.address).c_str(),
					addr(sec.offset).c_str());
				out += buf;
			}
			out += sectionsShowOffset_ ? "Offset out\n"
				: "VirtAddr out\n";
			return out;
		}
		// Other formats: section list from parsed segments.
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
		// Header fields (two columns), like the Hiew F8 dialog.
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
			if (!executable_.headerRight.empty()) {
				out += pad(left, 44);
				out += "| ";
				out += right;
			} else {
				out += left;
			}
			out += "\n";
		}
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
	if (dialog_ == Dialog::Replace) {
		// Hiew replace panel: search toggles + dual fields,
		// separator, replacement dual fields.
		std::string dir = searchReverse_ ? "Backward" : "Forward";
		std::string area = searchBlockScope_ ? "Block" : "File";
		std::string cse = searchNoCase_ ? "noCase" : "Case";
		std::string par = searchParity_ == 0 ? "Even"
			: searchParity_ == 1 ? "Odd" : "Any";
		auto slot = [&](int f) -> std::string {
			if (f == replaceFocus_)
				return dialogInput_;
			return f == 0 ? replacePatternText_
				: f == 1 ? replaceSearchHexText_
				: f == 2 ? replaceValueText_
				: replaceReplHexText_;
		};
		std::string sep(26, '-');
		sep += " Replace ";
		sep += std::string(26, '-');
		return "[" + dir + "] [" + area + "] [" + cse + "] [" + par
			+ "]\nASCII: " + slot(0)
			+ "\n  Hex: " + slot(1)
			+ "\n" + sep
			+ "\nASCII: " + slot(2)
			+ "\n  Hex: " + slot(3) + "\n";
	}
	if (dialog_ == Dialog::Search) {
		// Hiew dual-field search panel: state toggles line,
		// then synchronized ASCII/Hex field lines.
		std::string dir = searchReverse_ ? "Backward" : "Forward";
		std::string area = searchBlockScope_ ? "Block" : "File";
		std::string cse = searchNoCase_ ? "noCase" : "Case";
		std::string par = searchParity_ == 0 ? "Even"
			: searchParity_ == 1 ? "Odd" : "Any";
		std::string asciiText, hexText;
		if (searchHexFocus_) {
			hexText = dialogInput_;
			std::vector<uint8_t> bytes;
			if (parseHexPattern(dialogInput_, &bytes)) {
				for (uint8_t b : bytes)
					asciiText += cp437Glyph(b);
			} else {
				asciiText = dialogInput_;
			}
		} else {
			asciiText = dialogInput_;
			hexText = hasWildMeta(dialogInput_)
				? std::string()
				: hexPattern(xlatEncodeText(dialogInput_));
		}
		return "[" + dir + "] [" + area + "] [" + cse + "] ["
			+ par + "]\nASCII: " + asciiText
			+ "\n  Hex: " + hexText + "\n";
	}
	if (dialog_ == Dialog::Flags) {
		// F8 -> F2 Flags inset: decoded COFF/DLL characteristics
		// and loader flags (hiew32 style).
		if (executable_.format != ExecutableFormat::Pecoff)
			return "No PE flags\n";
		static const struct { uint16_t bit; const char* name; } kBits[] = {
			{ 0x8000, "Bytes reversed (hi)" },
			{ 0x4000, "Up only" },
			{ 0x2000, "DLL" },
			{ 0x1000, "System file" },
			{ 0x0800, "Net run from swap" },
			{ 0x0400, "Removable run from swap" },
			{ 0x0200, "Debug stripped" },
			{ 0x0100, "32 bit machine" },
			{ 0x0080, "Bytes reversed (lo)" },
			{ 0x0040, "Reserved" },
			{ 0x0020, "Large address aware" },
			{ 0x0010, "Aggressively trimmed" },
			{ 0x0008, "Symbols stripped" },
			{ 0x0004, "Line numbers stripped" },
			{ 0x0002, "Executable" },
			{ 0x0001, "Relocations stripped" },
		};
		std::string out;
		char buf[128];
		std::snprintf(buf, sizeof(buf), "%04X =Characteristics\n",
			executable_.coffCharacteristics);
		out += buf;
		for (const auto& b : kBits) {
			if (executable_.coffCharacteristics & b.bit) {
				std::snprintf(buf, sizeof(buf), "%04X:%s\n",
					b.bit, b.name);
				out += buf;
			}
		}
		std::snprintf(buf, sizeof(buf), "%04X =DLL flag\n",
			executable_.dllCharacteristics);
		out += buf;
		std::snprintf(buf, sizeof(buf), "%08X =Loader flag\n",
			executable_.loaderFlags);
		out += buf;
		if (!out.empty() && out.back() == '\n')
			out.pop_back();
		return out;
	}
	if (dialog_ == Dialog::SaveConfirm)
		return "Save changes to disk ?\n(Y)es or (N)o ?";
	if (dialog_ == Dialog::HeaderEntryEdit) {
		auto fields = entryFields();
		std::string out;
		char buf[256];
		for (size_t i = 0; i < fields.size(); ++i) {
			const EntryField& f = fields[i];
			bool selected = i == entryEditField_;
			std::string value;
			if (selected && !entryEditBuffer_.empty()) {
				value = entryEditBuffer_;
			} else if (f.isName) {
				if (entryEditKind_ == 0 &&
					entryEditIndex_ < sectionsRaw_.size()) {
					for (size_t k = 0; k < 8 &&
						sectionsRaw_[entryEditIndex_][k]; ++k)
						value += cp437Glyph(
							sectionsRaw_[entryEditIndex_][k]);
				}
			} else {
				uint64_t v = 0;
				if (entryEditKind_ == 0) {
					if (entryEditIndex_ < sectionsRaw_.size()) {
						size_t rel = f.fileOffset -
							(executable_.sectionTableOffset +
								entryEditIndex_ * 40);
						for (size_t k = 0; k < f.byteWidth &&
							rel + k < 40; ++k)
							v |= static_cast<uint64_t>(
								sectionsRaw_[entryEditIndex_][rel + k])
								<< (8 * k);
					}
				} else {
					for (size_t k = 0; k < f.byteWidth &&
						f.fileOffset + k < doc_.size(); ++k)
						v |= static_cast<uint64_t>(
							doc_.byteAt(f.fileOffset + k)) << (8 * k);
				}
				if (f.isAddr && entryEditGl_)
					v += executable_.imageBase;
				std::snprintf(buf, sizeof(buf), "%0*llX/%llu",
					static_cast<int>(f.byteWidth * 2),
					static_cast<unsigned long long>(v),
					static_cast<unsigned long long>(v));
				value = buf;
			}
			std::snprintf(buf, sizeof(buf), "%c %08zX: %-24s %s\n",
				selected ? '>' : ' ', f.fileOffset,
				f.label.c_str(), value.c_str());
			out += buf;
		}
		if (!out.empty() && out.back() == '\n')
			out.pop_back();
		return out;
	}
	if (dialog_ == Dialog::Base) {
		auto entries = buildBaseEntries();
		std::string out;
		for (size_t i = 0; i < entries.size(); ++i) {
			bool sel = static_cast<int>(i) == baseIndex_;
			out += sel ? "> " : "  ";
			if (sel && baseEditing_)
				out += baseEditText_;
			else
				out += formatBasedValue(entries[i], '+');
			out += "\n";
		}
		out += baseEditing_
			? "Enter=set base, Esc=cancel edit"
			: "Enter=select base, Ctrl+F5=this(current), F6=restore VA, type to edit";
		return out;
	}
	if (dialog_ == Dialog::Info) {
		// Ctrl+Alt info screen: xiew version, current file,
		// cursor position, format, buffer count, beeps state
		// and the last message shown.
		std::string out = "xiew " + std::string(kVersion) +
			" (Hiew clone)\n";
		out += "File: " + (doc_.path().empty()
			? std::string("(none)") : doc_.path()) + "\n";
		char buf[256];
		std::snprintf(buf, sizeof(buf), "Size: %zu bytes%s\n",
			doc_.size(), modified() ? " (modified)" : "");
		out += buf;
		std::snprintf(buf, sizeof(buf), "Cursor: %s",
			hexOffset(cursor_).c_str());
		out += buf;
		if (auto va = cursorAddress())
			out += " (VA " + hexU64(*va, true) + ")";
		out += "\n";
		out += std::string("Mode: ") +
			(mode_ == Mode::Hex ? "Hex"
				: mode_ == Mode::Disasm ? "Code" : "Text") +
			(editMode_ ? " (edit)" : " (read)") + "\n";
		out += executable_.valid()
			? "Format: " + executable_.description + "\n"
			: "Format: not an executable\n";
		std::snprintf(buf, sizeof(buf), "Buffers: %zu open\n",
			bufferOrder_.size());
		out += buf;
		out += beepsEnabled_ ? "Beeps: on\n" : "Beeps: off\n";
		if (!messageText_.empty())
			out += "Last message: " + messageText_ + "\n";
		else if (!message_.empty())
			out += "Last message: " + message_ + "\n";
		out += "\nEsc/Enter close";
		return out;
	}
	if (dialog_ == Dialog::Message)
		return messageText_;
	if (dialog_ == Dialog::Help) {
		auto lines = helpLines();
		std::string out;
		size_t sel = lines.empty() ? 0
			: std::min(helpIndex_, lines.size() - 1);
		for (size_t i = 0; i < lines.size(); ++i) {
			out += (i == sel ? "> " : "  ") + lines[i] + "\n";
		}
		if (!out.empty() && out.back() == '\n')
			out.pop_back();
		return out;
	}
	return "";
}

bool Editor::selectionBounds(size_t* lo, size_t* hi) const {
	if (blockClosed_) {
		*lo = blockLo_;
		*hi = blockHi_;
		return true;
	}
	if (!anchor_)
		return false;
	*lo = std::min(*anchor_, cursor_);
	*hi = std::max(*anchor_, cursor_);
	return true;
}

bool Editor::isSelected(size_t offset) const {
	size_t lo = 0, hi = 0;
	return selectionBounds(&lo, &hi) && offset >= lo && offset <= hi;
}

void Editor::pushHistory(size_t offset) {
	history_.push_back(offset);
	if (history_.size() > 256)
		history_.erase(history_.begin());
}

void Editor::enterEditMode() {
	if (editMode_)
		return;
	editMode_ = true;
	bitsEdit_ = false;
	editSnapshot_ = doc_.snapshot();
	undoStack_.clear();
	message_ = "EDITMODE";
}

void Editor::enterBitsEdit(int unit) {
	// Edit-mode F4/F5/F6: bit-edit the byte/word/dword at the cursor
	// (Hiew BitsEdit mode), not a typing unit.
	if (mode_ == Mode::Text) {
		message_ = "Bit edit is not available in Text view";
		return;
	}
	bitsEdit_ = true;
	bitsUnit_ = unit;
	bitsPos_ = 0;
	bitsOriginals_.clear();
	message_ = unit == 1 ? "Bit edit: Byte"
		: unit == 2 ? "Bit edit: Word" : "Bit edit: Dword";
}

std::string Editor::bitsPattern() const {
	std::string out;
	size_t unit = static_cast<size_t>(std::max(1, bitsUnit_));
	for (size_t i = 0; i < unit; ++i) {
		if (i)
			out += " ";
		uint8_t byte = cursor_ + i < doc_.size()
			? doc_.byteAt(cursor_ + i) : 0;
		for (int b = 7; b >= 0; --b) {
			size_t pos = i * 8 + static_cast<size_t>(7 - b);
			bool cur = pos == bitsPos_;
			if (cur)
				out += "[";
			out += ((byte >> b) & 1) ? "1" : "0";
			if (cur)
				out += "]";
		}
	}
	return out;
}

void Editor::undoEdit() {
	if (undoStack_.empty()) {
		message_ = "Nothing to undo";
		return;
	}
	UndoEdit edit = std::move(undoStack_.back());
	undoStack_.pop_back();
	if (edit.priorData) {
		doc_.restoreSnapshot(*edit.priorData);
	} else {
		for (auto it = edit.changes.rbegin(); it != edit.changes.rend(); ++it)
			doc_.setByte(it->offset, it->before);
	}
	// Reparse headers and drop the disassembly cache: the
	// restored bytes may cover header fields or code that
	// was decoded from the post-edit state.
	refreshExecutableMetadata();
	cursor_ = edit.cursor;
	clampCursor();
	ensureVisible();
	message_ = "Undo";
}

void Editor::exitEditMode(bool save) {
	if (!editMode_)
		return;
	editMode_ = false;
	pendingHex_.clear();
	undoStack_.clear();
	if (save) {
		if (doSave())
			message_ = "Saved (F9)";
	} else if (editSnapshot_ && doc_.restoreSnapshot(*editSnapshot_)) {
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
	if (lastSearchText_.empty() && lastSearch_.empty()) {
		openDialog(Dialog::Search);
		return;
	}
	runSearch(lastSearchText_.empty() ? hexPattern(lastSearch_)
		: lastSearchText_);
}

bool Editor::findDataRef(bool fromCursor) {
	// Hiew DatRef (Hex/Text F6): find the cursor's address stored as
	// little-endian data (VA for executables, file offset otherwise).
	if (doc_.empty())
		return false;
	uint64_t needleValue;
	size_t width;
	if (auto va = addressForOffset(cursor_)) {
		needleValue = *va;
		width = effectiveDisasmBits() == 64 ? 8
			: effectiveDisasmBits() == 32 ? 4 : 2;
	} else {
		needleValue = cursor_;
		width = needleValue > 0xFFFFFFFFULL ? 8 : 4;
	}
	std::vector<uint8_t> needle;
	for (size_t i = 0; i < width; ++i)
		needle.push_back(static_cast<uint8_t>(needleValue >> (8 * i)));
	if (doc_.size() < width) {
		message_ = "No data references found";
		return false;
	}
	size_t start = fromCursor ? cursor_ + 1 : 0;
	for (size_t pass = 0; pass < 2; ++pass) {
		size_t begin = pass == 0 ? start : 0;
		size_t end = pass == 0 ? doc_.size() - width + 1 : start;
		for (size_t pos = begin; pos < end && pos + width <= doc_.size(); ++pos) {
			if (pos == cursor_)
				continue;
			bool match = true;
			for (size_t i = 0; i < width; ++i)
				if (doc_.byteAt(pos + i) != needle[i]) {
					match = false;
					break;
				}
			if (match) {
				pushHistory(cursor_);
				cursor_ = pos;
				clearSelection();
				ensureVisible();
				message_ = "Data ref at " + hexOffset(pos);
				return true;
			}
		}
	}
	message_ = "No data references found";
	return false;
}

bool Editor::findCodeRef(bool fromCursor) {
	return findRefToVa(displayAddressForOffset(cursor_), fromCursor);
}

bool Editor::findRefToVa(uint64_t targetVa, bool fromCursor) {
	// Hiew Refer (Code F6): next call/jmp (rel8/rel32 forms) to the
	// target address. Best-effort byte scan, like Hiew's own.
	if (doc_.empty())
		return false;
	uint64_t target = targetVa;
	auto vaAt = [&](size_t off) { return displayAddressForOffset(off); };
	auto scan = [&](size_t begin, size_t end) -> std::optional<size_t> {
		for (size_t pos = begin; pos < end && pos < doc_.size(); ++pos) {
			uint8_t op = doc_.byteAt(pos);
			auto rel32 = [&](size_t at) {
				uint32_t u = static_cast<uint32_t>(doc_.byteAt(at))
					| static_cast<uint32_t>(doc_.byteAt(at + 1)) << 8
					| static_cast<uint32_t>(doc_.byteAt(at + 2)) << 16
					| static_cast<uint32_t>(doc_.byteAt(at + 3)) << 24;
				return static_cast<int32_t>(u);
			};
			std::optional<uint64_t> dest;
			if ((op == 0xE8 || op == 0xE9) && pos + 5 <= doc_.size())
				dest = vaAt(pos) + 5 + rel32(pos + 1);
			else if (op == 0x0F && pos + 6 <= doc_.size()
				&& doc_.byteAt(pos + 1) >= 0x80
				&& doc_.byteAt(pos + 1) <= 0x8F)
				dest = vaAt(pos) + 6 + rel32(pos + 2);
			else if ((op == 0xEB || (op >= 0x70 && op <= 0x7F)
				|| (op >= 0xE0 && op <= 0xE3))
				&& pos + 2 <= doc_.size())
				dest = vaAt(pos) + 2
					+ static_cast<int8_t>(doc_.byteAt(pos + 1));
			if (dest && *dest == target)
				return pos;
		}
		return std::nullopt;
	};
	size_t start = fromCursor ? cursor_ + 1 : 0;
	auto found = scan(start, doc_.size());
	if (!found && start > 0)
		found = scan(0, start);
	if (!found) {
		message_ = "No code references found";
		return false;
	}
	pushHistory(cursor_);
	cursor_ = *found;
	mode_ = Mode::Disasm;
	if (const SectionInfo* sec = executable_.sectionForOffset(cursor_))
		disasmStartOffset_ = static_cast<size_t>(sec->fileOffset);
	else
		disasmStartOffset_ = preferredDisasmStart();
	disasmCache_.clear();
	topInstr_ = 0;
	clearSelection();
	ensureVisible();
	message_ = "Code ref at " + hexOffset(cursor_);
	return true;
}

bool Editor::followOffsetAtCursor() {
	// Shift+F10 GoCurs: interpret the value at the cursor as an offset/VA
	// and jump to it.
	if (doc_.empty())
		return false;
	size_t widths[3] = { effectiveDisasmBits() == 64 ? size_t(8) : size_t(4), 4, 2 };
	for (size_t width : widths) {
		if (cursor_ + width > doc_.size())
			continue;
		uint64_t value = 0;
		for (size_t i = 0; i < width; ++i)
			value |= static_cast<uint64_t>(
				doc_.byteAt(cursor_ + i)) << (8 * i);
		std::optional<size_t> target;
		if (executable_.valid()) {
			if (auto off = addressToFileOffset(executable_, value))
				target = *off;
		}
		if (!target && value < doc_.size())
			target = static_cast<size_t>(value);
		if (target && *target != cursor_) {
			pushHistory(cursor_);
			cursor_ = std::min(*target, doc_.size() - 1);
			clearSelection();
			ensureVisible();
			message_ = "Followed to " + hexOffset(cursor_);
			return true;
		}
	}
	message_ = "No offset to follow at cursor";
	return false;
}

bool Editor::findOtherByte() {
	// Ctrl+F7 Other: find the next byte whose value differs
	// from the byte at the cursor, in the current search
	// direction (Alt+F7 toggles), wrapping around the file.
	if (doc_.empty())
		return false;
	uint8_t current = doc_.byteAt(cursor_);
	size_t size = doc_.size();
	for (size_t step = 1; step < size; ++step) {
		size_t pos = searchReverse_
			? (cursor_ + size - step) % size
			: (cursor_ + step) % size;
		if (doc_.byteAt(pos) != current) {
			pushHistory(cursor_);
			cursor_ = pos;
			clearSelection();
			ensureVisible();
			message_ = "Other byte at " + hexOffset(cursor_);
			return true;
		}
	}
	showMessage("Other byte not found");
	return false;
}

bool Editor::relativeJumpAtCursor() {
	// Shift+F11 (Text mode; Code mode follows the branch at
	// the cursor instead, Hex mode toggles the hex width):
	// interpret the signed little-endian value at the cursor
	// as a relative displacement and jump by it.
	if (doc_.empty())
		return false;
	size_t widths[3] = { effectiveDisasmBits() == 64 ? size_t(8) : size_t(4), 4, 2 };
	for (size_t width : widths) {
		if (cursor_ + width > doc_.size())
			continue;
		uint64_t value = 0;
		for (size_t i = 0; i < width; ++i)
			value |= static_cast<uint64_t>(
				doc_.byteAt(cursor_ + i)) << (8 * i);
		int64_t disp = 0;
		if (width == 8) {
			disp = static_cast<int64_t>(value);
		} else {
			disp = static_cast<int64_t>(value);
			if (value & (uint64_t(1) << (width * 8 - 1)))
				disp -= static_cast<int64_t>(uint64_t(1) << (width * 8));
		}
		int64_t target = static_cast<int64_t>(cursor_) + disp;
		if (target < 0 ||
			target >= static_cast<int64_t>(doc_.size()) ||
			target == static_cast<int64_t>(cursor_))
			continue;
		pushHistory(cursor_);
		cursor_ = static_cast<size_t>(target);
		clearSelection();
		ensureVisible();
		message_ = "Jumped to " + hexOffset(cursor_);
		return true;
	}
	message_ = "No relative jump at cursor";
	return false;
}

void Editor::shiftF11() {
	if (mode_ == Mode::Hex) {
		// Hiew 8.89: Shift+F11 in Hex mode switches the hex
		// width between adaptive (window-sized) and fixed.
		hexFixedWidth_ = !hexFixedWidth_;
		message_ = hexFixedWidth_ ? "Hex width: fixed 16"
			: "Hex width: adaptive";
		return;
	}
	if (mode_ == Mode::Disasm) {
		for (const BranchMark& mark : visibleBranches()) {
			if (mark.instrOffset == cursor_ && !mark.external) {
				pushHistory(cursor_);
				cursor_ = mark.target;
				clearSelection();
				ensureVisible();
				message_ = "Jumped to " + hexOffset(cursor_);
				return;
			}
		}
		message_ = "No branch at cursor";
		return;
	}
	relativeJumpAtCursor();
}

void Editor::toggleHexLineStart() {
	// '/' in Hex mode (Hiew 8.89): jump to the start of the
	// current row; pressing it again returns to the old cursor.
	if (doc_.empty())
		return;
	size_t rowStart = cursor_;
	for (const LineView& line : visibleLines()) {
		if (cursor_ >= line.offset &&
			cursor_ < line.offset + std::max<size_t>(line.length, 1)) {
			rowStart = static_cast<size_t>(line.offset);
			break;
		}
	}
	if (hexLineReturn_ && cursor_ == rowStart &&
		*hexLineReturn_ != rowStart) {
		size_t back = *hexLineReturn_;
		hexLineReturn_.reset();
		cursor_ = std::min(back, doc_.size() - 1);
		ensureVisible();
		return;
	}
	if (cursor_ == rowStart)
		return;
	hexLineReturn_ = cursor_;
	pushHistory(cursor_);
	cursor_ = rowStart;
	ensureVisible();
}

std::string Editor::screenText() {
	std::string out = topBarLeft();
	std::string right = topBarRight();
	while (!right.empty() && right.front() == ' ')
		right.erase(right.begin());
	if (!right.empty())
		out += "  " + right;
	out += '\n';
	for (const LineView& line : visibleLines()) {
		out += hexOffset(static_cast<size_t>(line.offset));
		out += ": ";
		if (mode_ == Mode::Disasm) {
			if (!line.opcodes.empty())
				out += line.opcodes + " ";
			out += line.disasm;
		} else if (mode_ == Mode::Text) {
			out += line.text;
		} else {
			for (size_t i = 0; i < line.length; ++i) {
				if (i)
					out += ' ';
				char buf[4];
				std::snprintf(buf, sizeof(buf), "%02X",
					static_cast<unsigned int>(doc_.byteAt(
						static_cast<size_t>(line.offset) + i)));
				out += buf;
			}
			out += "  ";
			for (size_t i = 0; i < line.length; ++i)
				out += cp437Glyph(doc_.byteAt(
					static_cast<size_t>(line.offset) + i));
		}
		out += '\n';
	}
	out += statusLine();
	out += '\n';
	return out;
}

void Editor::printBlockHexdump() {
	// Shift+F4 PrtBlk: save the marked block as a hexdump
	// (delivered via the clipboard request, like Ctrl+C).
	if (!anchor_) {
		message_ = "No block marked (Shift+F4 prints a marked block)";
		return;
	}
	size_t lo = cursor_, hi = cursor_;
	if (!selectionBounds(&lo, &hi))
		return;
	std::string out;
	char buf[16];
	for (size_t base = lo; base <= hi;) {
		size_t rowEnd = std::min(hi, base + 15);
		std::snprintf(buf, sizeof(buf), "%08zX: ", base);
		out += buf;
		for (size_t off = base; off <= rowEnd; ++off) {
			std::snprintf(buf, sizeof(buf), "%02X ",
				static_cast<unsigned int>(doc_.byteAt(off)));
			out += buf;
		}
		for (size_t off = rowEnd + 1; off <= base + 15; ++off)
			out += "   ";
		out += " ";
		for (size_t off = base; off <= rowEnd; ++off)
			out += cp437Glyph(doc_.byteAt(off));
		out += '\n';
		if (rowEnd == hi)
			break;
		base = rowEnd + 1;
	}
	clipboardRequest_ = out;
	message_ = "Block hexdump copied (" +
		std::to_string(hi - lo + 1) + " bytes)";
}

namespace {

std::string escapeStateText(const std::string& s) {
	std::string out;
	for (char c : s) {
		if (c == '\\')
			out += "\\\\";
		else if (c == '\n')
			out += "\\n";
		else if (c == '\r')
			out += "\\r";
		else
			out += c;
	}
	return out;
}

std::string unescapeStateText(const std::string& s) {
	std::string out;
	for (size_t i = 0; i < s.size(); ++i) {
		if (s[i] == '\\' && i + 1 < s.size()) {
			char n = s[++i];
			if (n == 'n')
				out += '\n';
			else if (n == 'r')
				out += '\r';
			else
				out += n;
		} else {
			out += s[i];
		}
	}
	return out;
}

bool parseHexSize(const std::string& s, size_t& value) {
	try {
		size_t pos = 0;
		unsigned long long v = std::stoull(s, &pos, 16);
		if (pos != s.size())
			return false;
		value = static_cast<size_t>(v);
		return true;
	} catch (...) {
		return false;
	}
}

void appendHexList(std::string& out, const std::vector<size_t>& values) {
	for (size_t i = 0; i < values.size(); ++i) {
		if (i)
			out += ',';
		char buf[24];
		std::snprintf(buf, sizeof(buf), "%zX", values[i]);
		out += buf;
	}
}

std::vector<size_t> parseHexList(const std::string& s) {
	std::vector<size_t> values;
	size_t start = 0;
	while (start <= s.size()) {
		size_t comma = s.find(',', start);
		std::string part = s.substr(start,
			comma == std::string::npos ? std::string::npos
				: comma - start);
		size_t v = 0;
		if (parseHexSize(part, v))
			values.push_back(v);
		if (comma == std::string::npos)
			break;
		start = comma + 1;
	}
	return values;
}

} // namespace

bool Editor::saveStateToFile(const std::string& path) {
	// Ctrl+F10 SavSta state file (xiew text format v1):
	// current file's cursor, mode, view bookmarks and last
	// search text. Loaded back with /SAV=<path> (see
	// loadStateFromFile); unrelated files are ignored.
	std::ofstream out(path, std::ios::trunc);
	if (!out)
		return false;
	out << "# xiew state v1\n";
	out << "file=" << doc_.path() << "\n";
	char buf[64];
	std::snprintf(buf, sizeof(buf), "%zX", cursor_);
	out << "cursor=" << buf << "\n";
	std::snprintf(buf, sizeof(buf), "%zX", topOffset_);
	out << "top=" << buf << "\n";
	out << "mode=" << (mode_ == Mode::Hex ? 0
		: mode_ == Mode::Disasm ? 1 : 2) << "\n";
	out << "ascii=" << (asciiFocus_ ? 1 : 0) << "\n";
	out << "search=" << escapeStateText(lastSearchText_) << "\n";
	{
		char bbuf[32];
		if (baseOffset_ < 0) {
			uint64_t mag = static_cast<uint64_t>(
				-(baseOffset_ + 1)) + 1;
			std::snprintf(bbuf, sizeof(bbuf), "-%llX",
				static_cast<unsigned long long>(mag));
		} else {
			std::snprintf(bbuf, sizeof(bbuf), "%llX",
				static_cast<unsigned long long>(baseOffset_));
		}
		out << "base=" << bbuf << "\n";
	}
	out << "basehist=";
	for (size_t i = 0; i < baseHistory_.size(); ++i) {
		if (i)
			out << ",";
		int64_t v = baseHistory_[i];
		char bbuf[32];
		if (v < 0) {
			uint64_t mag = static_cast<uint64_t>(-(v + 1)) + 1;
			std::snprintf(bbuf, sizeof(bbuf), "-%llX",
				static_cast<unsigned long long>(mag));
		} else {
			std::snprintf(bbuf, sizeof(bbuf), "%llX",
				static_cast<unsigned long long>(v));
		}
		out << bbuf;
	}
	out << "\n";
	for (int i = 0; i < 3; ++i) {
		std::string list;
		appendHexList(list, bookmarks_[i]);
		out << "bookmarks" << i << "=" << list << "\n";
		out << "current" << i << "=" << bookmarkCurrent_[i] << "\n";
	}
	out.flush();
	return static_cast<bool>(out);
}

bool Editor::loadStateFromFile(const std::string& path) {
	std::ifstream in(path);
	if (!in)
		return false;
	std::string fileValue;
	std::optional<size_t> cursor, top;
	std::optional<int> modeValue, asciiValue;
	std::optional<std::string> search;
	std::optional<int64_t> baseValue;
	std::optional<std::vector<int64_t>> baseHistory;
	std::vector<size_t> bookmarks[3];
	std::optional<int> currents[3];
	std::string line;
	while (std::getline(in, line)) {
		if (!line.empty() && line.back() == '\r')
			line.pop_back();
		size_t eq = line.find('=');
		if (eq == std::string::npos)
			continue;
		std::string key = line.substr(0, eq);
		std::string value = line.substr(eq + 1);
		size_t parsed = 0;
		if (key == "file")
			fileValue = value;
		else if (key == "cursor" && parseHexSize(value, parsed))
			cursor = parsed;
		else if (key == "top" && parseHexSize(value, parsed))
			top = parsed;
		else if (key == "mode") {
			try { modeValue = std::stoi(value); } catch (...) {}
		} else if (key == "ascii") {
			try { asciiValue = std::stoi(value); } catch (...) {}
		} else if (key == "search")
			search = unescapeStateText(value);
		else if (key == "base") {
			bool neg = !value.empty() && value[0] == '-';
			size_t mag = 0;
			if (parseHexSize(neg ? value.substr(1) : value, mag))
				baseValue = neg ? -static_cast<int64_t>(mag)
					: static_cast<int64_t>(mag);
		} else if (key == "basehist") {
			std::vector<int64_t> values;
			size_t start = 0;
			while (start <= value.size()) {
				size_t comma = value.find(',', start);
				std::string part = value.substr(start,
					comma == std::string::npos
						? std::string::npos
						: comma - start);
				bool neg = !part.empty() && part[0] == '-';
				size_t mag = 0;
				if (parseHexSize(neg ? part.substr(1) : part, mag))
					values.push_back(neg
						? -static_cast<int64_t>(mag)
						: static_cast<int64_t>(mag));
				if (comma == std::string::npos)
					break;
				start = comma + 1;
			}
			baseHistory = values;
		}
		else if (key.rfind("bookmarks", 0) == 0 &&
			key.size() == 10 && key[9] >= '0' && key[9] <= '2')
			bookmarks[key[9] - '0'] = parseHexList(value);
		else if (key.rfind("current", 0) == 0 &&
			key.size() == 8 && key[7] >= '0' && key[7] <= '2') {
			try {
				currents[key[7] - '0'] = std::stoi(value);
			} catch (...) {}
		}
	}
	if (fileValue.empty() || doc_.path().empty() ||
		bufferKeyFor(fileValue) != bufferKeyFor(doc_.path()))
		return false;
	if (modeValue && *modeValue >= 0 && *modeValue <= 2)
		mode_ = *modeValue == 0 ? Mode::Hex
			: *modeValue == 1 ? Mode::Disasm : Mode::Text;
	if (asciiValue)
		asciiFocus_ = *asciiValue != 0;
	for (int i = 0; i < 3; ++i) {
		bookmarks_[i] = bookmarks[i];
		if (currents[i]) {
			int cur = *currents[i];
			bookmarkCurrent_[i] = bookmarks_[i].empty() ? -1
				: std::max(-1, std::min(cur,
					static_cast<int>(bookmarks_[i].size()) - 1));
		}
	}
	if (search)
		lastSearchText_ = *search;
	if (baseValue) {
		baseOffset_ = *baseValue;
		baseActive_ = true;
	}
	if (baseHistory) {
		baseHistory_ = *baseHistory;
		baseActive_ = true;
	}
	if (!doc_.empty() && cursor)
		cursor_ = std::min(*cursor, doc_.size() - 1);
	if (top)
		topOffset_ = *top;
	ensureVisible();
	return true;
}

size_t Editor::localNameKey(size_t offset) const {
	if (const SectionInfo* sec = executable_.sectionForOffset(offset))
		return offset >= sec->fileOffset
			? offset - static_cast<size_t>(sec->fileOffset) : offset;
	return offset;
}

std::string Editor::localNameAt(size_t offset) const {
	auto it = localNames_.find(localNameKey(offset));
	return it == localNames_.end() ? std::string() : it->second.name;
}

std::string Editor::nameAt(size_t offset) const {
	auto it = names_.find(offset);
	if (it != names_.end() && !it->second.name.empty())
		return it->second.name;
	return localNameAt(offset);
}

std::string Editor::commentAt(size_t offset) const {
	auto it = names_.find(offset);
	return it == names_.end() ? std::string() : it->second.comment;
}

std::vector<size_t> Editor::namesRows() const {
	std::vector<size_t> rows;
	std::string filter = lowerAscii(namesFilter_);
	for (const auto& kv : names_) {
		const NameEntry& e = kv.second;
		if (e.name.empty() && e.comment.empty())
			continue;
		if (!namesShowComments_ && e.name.empty())
			continue;
		if (!filter.empty()
			&& lowerAscii(e.name).find(filter) == std::string::npos
			&& lowerAscii(e.comment).find(filter) == std::string::npos)
			continue;
		rows.push_back(kv.first);
	}
	if (namesSort_ == 1) {
		std::sort(rows.begin(), rows.end(), [&](size_t a, size_t b) {
			uint64_t va = addressForOffset(a).value_or(a);
			uint64_t vb = addressForOffset(b).value_or(b);
			return va != vb ? va < vb : a < b;
		});
	} else if (namesSort_ == 2) {
		std::sort(rows.begin(), rows.end(), [&](size_t a, size_t b) {
			std::string na = lowerAscii(names_.at(a).name);
			std::string nb = lowerAscii(names_.at(b).name);
			return na != nb ? na < nb : a < b;
		});
	}
	return rows;
}

namespace {
// Parse a names-file offset token: hex default, t/o/i/h suffixes,
// 0x prefix, leading '.' marks a VA, and "local`global" pairs take
// the local part. Returns false on malformed tokens.
bool parseNameOffsetToken(const std::string& raw, bool* isVa, size_t* out) {
	std::string tok = raw;
	*isVa = false;
	size_t tick = tok.find('`');
	std::string vaPart;
	if (tick != std::string::npos) {
		vaPart = tok.substr(tick + 1);
		tok = tok.substr(0, tick);
	}
	if (!tok.empty() && tok[0] == '.') {
		*isVa = true;
		tok = tok.substr(1);
	}
	auto parseNum = [&](const std::string& text) -> std::optional<uint64_t> {
		std::string t = text;
		long long base = 16;
		if (!t.empty()) {
			char last = t.back();
			if (last == 't' || last == 'T') { base = 10; t.pop_back(); }
			else if (last == 'o' || last == 'O') { base = 8; t.pop_back(); }
			else if (last == 'i' || last == 'I') { base = 2; t.pop_back(); }
			else if (last == 'h' || last == 'H') { base = 16; t.pop_back(); }
		}
		if (t.size() > 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X')) {
			base = 16;
			t = t.substr(2);
		}
		if (t.empty())
			return std::nullopt;
		uint64_t v = 0;
		for (char c : t) {
			int digit;
			if (c >= '0' && c <= '9')
				digit = c - '0';
			else if (base == 16 && c >= 'a' && c <= 'f')
				digit = c - 'a' + 10;
			else if (base == 16 && c >= 'A' && c <= 'F')
				digit = c - 'A' + 10;
			else
				return std::nullopt;
			if (digit >= base)
				return std::nullopt;
			v = v * static_cast<uint64_t>(base) + static_cast<uint64_t>(digit);
		}
		return v;
	};
	if (!tok.empty()) {
		auto v = parseNum(tok);
		if (!v)
			return false;
		*out = static_cast<size_t>(*v);
		return true;
	}
	if (!vaPart.empty()) {
		auto v = parseNum(vaPart);
		if (!v)
			return false;
		*isVa = true;
		*out = static_cast<size_t>(*v);
		return true;
	}
	return false;
}
} // namespace

bool Editor::loadNamesFromText(const std::string& path) {
	std::ifstream in(path);
	if (!in) {
		showMessage("Cannot load names from: " + path);
		return false;
	}
	std::string line;
	size_t loaded = 0;
	size_t lineCount = 0;
	while (std::getline(in, line)) {
		if (++lineCount > 1000000)
			break;
		if (line.size() > 8192)
			continue;
		if (!line.empty() && line.back() == '\r')
			line.pop_back();
		size_t b = line.find_first_not_of(" \t");
		if (b == std::string::npos || line[b] == ';' || line[b] == '#')
			continue;
		size_t sp = line.find_first_of(" \t", b);
		if (sp == std::string::npos)
			continue;
		std::string tok = line.substr(b, sp - b);
		bool isVa = false;
		size_t value = 0;
		if (!parseNameOffsetToken(tok, &isVa, &value))
			continue;
		size_t off = value;
		if (isVa && executable_.valid()) {
			if (auto mapped = addressToFileOffset(executable_, value))
				off = *mapped;
		}
		if (off >= doc_.size())
			continue;
		std::string rest = line.substr(
			line.find_first_not_of(" \t", sp));
		if (!rest.empty() && rest[0] == '*') {
			names_[off].comment = rest.substr(1);
		} else if (!rest.empty() && rest[0] == ';') {
			names_[off].comment = rest.substr(1);
		} else {
			size_t sp2 = rest.find_first_of(" \t");
			if (sp2 == std::string::npos) {
				names_[off].name = rest;
			} else {
				names_[off].name = rest.substr(0, sp2);
				std::string tail = rest.substr(
					rest.find_first_not_of(" \t", sp2));
				if (!tail.empty() && tail[0] == '*')
					names_[off].comment = tail.substr(1);
				else if (!tail.empty() && tail[0] == ';')
					names_[off].comment = tail.substr(1);
				else if (!tail.empty())
					names_[off].comment = tail;
			}
		}
		++loaded;
	}
	message_ = "Loaded " + std::to_string(loaded) + " name(s)";
	return true;
}

bool Editor::saveNamesToText(const std::string& path) {
	std::ofstream out(path, std::ios::trunc);
	if (!out) {
		message_ = "Cannot store names to: " + path;
		return false;
	}
	for (const auto& kv : names_) {
		if (!kv.second.name.empty())
			out << hexOffset(kv.first) << " " << kv.second.name << "\n";
		if (!kv.second.comment.empty())
			out << hexOffset(kv.first) << " *" << kv.second.comment << "\n";
	}
	out.flush();
	return static_cast<bool>(out);
}

void Editor::rescanStrings() {
	stringsCache_.clear();
	if (doc_.empty())
		return;
	auto printable = [](uint8_t b) { return b >= 0x20 && b < 0x7f; };
	if (stringsType_ == 0) {
		size_t i = 0;
		while (i < doc_.size()) {
			if (!printable(doc_.byteAt(i))) {
				++i;
				continue;
			}
			size_t begin = i;
			while (i < doc_.size() && printable(doc_.byteAt(i)))
				++i;
			if (i - begin >= stringsMinLen_) {
				std::string text;
				for (size_t k = begin; k < i; ++k)
					text.push_back(static_cast<char>(doc_.byteAt(k)));
				stringsCache_.push_back({ begin, text });
			}
		}
		return;
	}
	// Unicode: UTF-16LE printable chars with a zero high byte,
	// starting at even (type 1) or odd (type 2) offsets.
	size_t first = stringsType_ == 1 ? 0 : 1;
	for (size_t i = first; i + 1 < doc_.size(); i += 2) {
		auto isChar = [&](size_t at) {
			return printable(doc_.byteAt(at))
				&& doc_.byteAt(at + 1) == 0;
		};
		if (!isChar(i))
			continue;
		size_t begin = i;
		std::string text;
		while (i + 1 < doc_.size() && isChar(i)) {
			text.push_back(static_cast<char>(doc_.byteAt(i)));
			i += 2;
		}
		if (text.size() >= stringsMinLen_)
			stringsCache_.push_back({ begin, text });
	}
}

std::vector<Editor::StringHit> Editor::visibleStrings() const {
	if (stringsFilter_.empty())
		return stringsCache_;
	std::vector<StringHit> out;
	std::string f = lowerAscii(stringsFilter_);
	for (const StringHit& h : stringsCache_)
		if (lowerAscii(h.text).find(f) != std::string::npos)
			out.push_back(h);
	return out;
}

uint32_t Editor::xlatCodepointFor(int table, uint8_t byte) const {
	if (byte < 0x80)
		return (byte >= 0x20 && byte < 0x7F)
			? static_cast<uint32_t>(byte) : static_cast<uint32_t>('.');
	if (table == 1) { // CP437
		static const uint32_t kCp437[128] = {
			0x00C7, 0x00FC, 0x00E9, 0x00E2, 0x00E4, 0x00E0, 0x00E5, 0x00E7,
			0x00EA, 0x00EB, 0x00E8, 0x00EF, 0x00EE, 0x00EC, 0x00C4, 0x00C5,
			0x00C9, 0x00E6, 0x00C6, 0x00F4, 0x00F6, 0x00F2, 0x00FB, 0x00F9,
			0x00FF, 0x00D6, 0x00DC, 0x00A2, 0x00A3, 0x00A5, 0x20A7, 0x0192,
			0x00E1, 0x00ED, 0x00F3, 0x00FA, 0x00F1, 0x00D1, 0x00AA, 0x00BA,
			0x00BF, 0x2310, 0x00AC, 0x00BD, 0x00BC, 0x00A1, 0x00AB, 0x00BB,
			0x2591, 0x2592, 0x2593, 0x2502, 0x2524, 0x2561, 0x2562, 0x2556,
			0x2555, 0x2563, 0x2551, 0x2557, 0x255D, 0x255C, 0x255B, 0x2510,
			0x2514, 0x2534, 0x252C, 0x251C, 0x2500, 0x253C, 0x255E, 0x255F,
			0x255A, 0x2554, 0x2569, 0x2566, 0x2560, 0x2550, 0x256C, 0x2567,
			0x2568, 0x2564, 0x2565, 0x2559, 0x2558, 0x2552, 0x2553, 0x256B,
			0x256A, 0x2518, 0x250C, 0x2588, 0x2584, 0x258C, 0x2590, 0x2580,
			0x03B1, 0x00DF, 0x0393, 0x03C0, 0x03A3, 0x03C3, 0x00B5, 0x03C4,
			0x03A6, 0x0398, 0x03A9, 0x03B4, 0x221E, 0x03C6, 0x03B5, 0x2229,
			0x2261, 0x00B1, 0x2265, 0x2264, 0x2320, 0x2321, 0x00F7, 0x2248,
			0x00B0, 0x2219, 0x00B7, 0x221A, 0x207F, 0x00B2, 0x25A0, 0x00A0,
		};
		return kCp437[byte - 0x80];
	}
	if (table == 2) // Latin1
		return byte;
	if (table == 3) { // CP1251 (subset: Cyrillic A-Ya sequential + Yo/yo)
		if (byte == 0xA8)
			return 0x0401;
		if (byte == 0xB8)
			return 0x0451;
		if (byte >= 0xC0)
			return 0x0410 + (byte - 0xC0);
		return static_cast<uint32_t>('.');
	}
	return byte; // As Is / others: identity above 0x7F
}

std::string Editor::xlatGlyph(uint8_t byte) const {
	auto ascii = [&]() {
		return byte >= 0x20 && byte < 0x7f
			? std::string(1, static_cast<char>(byte))
			: std::string(".");
	};
	if (xlatIndex_ == 0 || xlatIndex_ >= 4)
		return ascii();
	std::string out;
	auto enc = [&](uint32_t cp) {
		if (cp < 0x80) {
			out.push_back(static_cast<char>(cp));
		} else if (cp < 0x800) {
			out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
			out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
		} else {
			out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
			out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
			out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
		}
	};
	enc(xlatCodepointFor(xlatIndex_, byte));
	return out;
}

std::string Editor::cp437Glyph(uint8_t byte) const {
	// DOS/VGA CP437 font mapping used by Hiew's hex ASCII pane
	// (verified against hiew32.exe): graphics for the C0
	// controls, CP437 table above 0x7F, ⌂ for DEL.
	static const uint32_t kLow[32] = {
		0x0020, 0x263A, 0x263B, 0x2665, 0x2666, 0x2663, 0x2660,
		0x2022, 0x25D8, 0x25CB, 0x25D9, 0x2642, 0x2640, 0x266A,
		0x266B, 0x263C, 0x25BA, 0x25C4, 0x2195, 0x203C, 0x00B6,
		0x00A7, 0x25AC, 0x21A8, 0x2191, 0x2193, 0x2192, 0x2190,
		0x221F, 0x2194, 0x25B2, 0x25BC,
	};
	uint32_t cp;
	if (byte < 0x20)
		cp = kLow[byte];
	else if (byte == 0x7F)
		cp = 0x2302;
	else if (byte < 0x80)
		cp = byte;
	else
		cp = xlatCodepointFor(1, byte);
	std::string out;
	if (cp < 0x80) {
		out.push_back(static_cast<char>(cp));
	} else if (cp < 0x800) {
		out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
		out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
	} else {
		out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
		out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
		out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
	}
	return out;
}

std::vector<uint8_t> Editor::xlatEncodeText(const std::string& utf8) const {
	std::vector<uint8_t> out;
	if (xlatIndex_ == 0 || xlatIndex_ == 6) {
		out.assign(utf8.begin(), utf8.end());
		return out;
	}
	// Decode UTF-8 into codepoints (invalid bytes pass through
	// as their Latin-1 codepoint).
	std::vector<uint32_t> cps;
	for (size_t i = 0; i < utf8.size();) {
		uint8_t b = static_cast<uint8_t>(utf8[i]);
		if (b < 0x80) {
			cps.push_back(b);
			++i;
			continue;
		}
		int need = b >= 0xF0 ? 3 : b >= 0xE0 ? 2 : b >= 0xC0 ? 1 : -1;
		bool ok = need > 0 && i + static_cast<size_t>(need) < utf8.size();
		uint32_t cp = 0;
		if (ok) {
			cp = b & (need == 3 ? 0x07 : need == 2 ? 0x0F : 0x1F);
			for (int k = 1; k <= need; ++k) {
				uint8_t cb = static_cast<uint8_t>(utf8[i + k]);
				if ((cb & 0xC0) != 0x80) {
					ok = false;
					break;
				}
				cp = (cp << 6) | (cb & 0x3F);
			}
		}
		if (ok) {
			cps.push_back(cp);
			i += static_cast<size_t>(need) + 1;
		} else {
			cps.push_back(b);
			++i;
		}
	}
	if (xlatIndex_ >= 1 && xlatIndex_ <= 3) {
		std::map<uint32_t, uint8_t> rev;
		for (int b = 0x20; b < 0x7F; ++b)
			rev[static_cast<uint32_t>(b)] = static_cast<uint8_t>(b);
		for (int b = 0x80; b < 256; ++b) {
			uint32_t cp = xlatCodepointFor(xlatIndex_,
				static_cast<uint8_t>(b));
			if (!rev.count(cp))
				rev[cp] = static_cast<uint8_t>(b);
		}
		for (uint32_t cp : cps) {
			auto it = rev.find(cp);
			out.push_back(it == rev.end()
				? static_cast<uint8_t>('?') : it->second);
		}
		return out;
	}
	// Unicode tables: UTF-16LE units (surrogate pairs above BMP).
	for (uint32_t cp : cps) {
		if (cp <= 0xFFFF) {
			out.push_back(static_cast<uint8_t>(cp & 0xFF));
			out.push_back(static_cast<uint8_t>(cp >> 8));
		} else {
			uint32_t v = cp - 0x10000;
			uint32_t hi = 0xD800 + (v >> 10);
			uint32_t lo = 0xDC00 + (v & 0x3FF);
			out.push_back(static_cast<uint8_t>(hi & 0xFF));
			out.push_back(static_cast<uint8_t>(hi >> 8));
			out.push_back(static_cast<uint8_t>(lo & 0xFF));
			out.push_back(static_cast<uint8_t>(lo >> 8));
		}
	}
	return out;
}

size_t Editor::textLineStart(size_t pos) const {
	if (doc_.empty())
		return 0;
	size_t i = std::min(pos, doc_.size());
	while (i > 0) {
		uint8_t prev = doc_.byteAt(i - 1);
		bool term = false;
		if (lineFeedMode_ == 0)
			term = prev == '\n';
		else if (lineFeedMode_ == 2)
			term = prev == '\r';
		else
			term = prev == '\n'
				|| (prev == '\r'
					&& (i >= doc_.size() || doc_.byteAt(i) != '\n'));
		if (term)
			break;
		--i;
	}
	return i;
}

size_t Editor::textLineContentEnd(size_t lineStart) const {
	size_t i = lineStart;
	while (i < doc_.size()) {
		uint8_t b = doc_.byteAt(i);
		if (lineFeedMode_ == 0) {
			if (b == '\r' && i + 1 < doc_.size()
				&& doc_.byteAt(i + 1) == '\n')
				return i;
			if (b == '\n')
				return i;
		} else if (lineFeedMode_ == 2) {
			if (b == '\r')
				return i;
		} else {
			if (b == '\r' || b == '\n')
				return i;
		}
		++i;
	}
	return doc_.size();
}

size_t Editor::textNextLineStart(size_t lineStart) const {
	size_t t = textLineContentEnd(lineStart);
	if (t >= doc_.size())
		return doc_.size() + 1;
	if (lineFeedMode_ == 1 || lineFeedMode_ == 0) {
		if (doc_.byteAt(t) == '\r' && t + 1 < doc_.size()
			&& doc_.byteAt(t + 1) == '\n')
			return t + 2;
	}
	return t + 1;
}

size_t Editor::wrappedRowStart(size_t offset) const {
	if (doc_.empty())
		return 0;
	size_t ls = textLineStart(offset);
	size_t ce = textLineContentEnd(ls);
	if (ce <= ls)
		return ls;
	size_t bpr = static_cast<size_t>(std::max(1, bytesPerRow_));
	size_t rel = std::min(offset, ce) - ls;
	if (rel >= ce - ls)
		rel = ce - ls - 1;
	return ls + (rel / bpr) * bpr;
}

size_t Editor::nextWrappedRowStart(size_t rowStart) const {
	if (rowStart >= doc_.size())
		return rowStart + 1;
	size_t ls = textLineStart(rowStart);
	size_t ce = textLineContentEnd(ls);
	size_t bpr = static_cast<size_t>(std::max(1, bytesPerRow_));
	if (rowStart + bpr < ce)
		return rowStart + bpr;
	return textNextLineStart(ls);
}

size_t Editor::prevWrappedRowStart(size_t rowStart) const {
	if (rowStart == 0 || doc_.empty())
		return 0;
	size_t bpr = static_cast<size_t>(std::max(1, bytesPerRow_));
	size_t ls = textLineStart(rowStart);
	if (rowStart > ls) {
		size_t chunk = (rowStart - ls) / bpr;
		return chunk ? ls + (chunk - 1) * bpr : ls;
	}
	size_t pls = textLineStart(ls - 1);
	size_t pce = textLineContentEnd(pls);
	if (pce <= pls)
		return pls;
	return pls + ((pce - pls - 1) / bpr) * bpr;
}

size_t Editor::prevTextLineStart(size_t lineStart) const {
	if (lineStart == 0 || doc_.empty())
		return 0;
	return textLineStart(lineStart - 1);
}

size_t Editor::textRowStartFor(size_t offset) const {
	return textWrap_ ? wrappedRowStart(offset) : textLineStart(offset);
}

size_t Editor::textNextRowStart(size_t rowStart) const {
	return textWrap_ ? nextWrappedRowStart(rowStart)
		: textNextLineStart(rowStart);
}

size_t Editor::textPrevRowStart(size_t rowStart) const {
	return textWrap_ ? prevWrappedRowStart(rowStart)
		: prevTextLineStart(rowStart);
}

size_t Editor::textRowAdvance(size_t rowStart, int rows) const {
	size_t cur = rowStart;
	if (doc_.empty())
		return cur;
	if (rows > 0) {
		for (int i = 0; i < rows; ++i) {
			size_t nr = textNextRowStart(cur);
			if (nr <= cur || nr >= doc_.size())
				break;
			cur = nr;
		}
	} else {
		for (int i = 0; i < -rows; ++i) {
			size_t pr = textPrevRowStart(cur);
			if (pr >= cur)
				break;
			cur = pr;
		}
	}
	return cur;
}

void Editor::moveTextRow(int rows, const KeyEvent& event) {
	if (doc_.empty())
		return;
	if (!event.shift)
		clearSelectionUnlessBlock();
	if (event.shift) {
		if (!anchor_)
			anchor_ = cursor_;
		blockClosed_ = false; // shift-extending reopens a frozen block
	}
	size_t curRow = textRowStartFor(cursor_);
	size_t col = cursor_ - curRow;
	size_t target = textRowAdvance(curRow, rows);
	size_t ls = textLineStart(target);
	size_t ce = textLineContentEnd(ls);
	size_t maxOff = ce > ls ? ce - 1 : ls;
	cursor_ = std::min(target + col, maxOff);
	clampCursor();
	ensureVisible();
}


int Editor::blockColorAt(size_t offset) const {
	for (const BlockColor& b : blockColors_)
		if (offset >= b.lo && offset <= b.hi)
			return b.color;
	return -1;
}

bool Editor::saveBlockColors(const std::string& path) const {
	// Hiew binary .cmarkers format (ref hiew_en.txt): 16-byte
	// header (sign[13]="HiewCMarkers\0", unused, version
	// 8.0x32), then 12-byte records: u64le offset, u8 color,
	// u24le length. Writing the real format keeps the file
	// valid for Hiew itself instead of clobbering it as text.
	std::ofstream out(path, std::ios::binary | std::ios::trunc);
	if (!out)
		return false;
	char header[16] = {};
	std::memcpy(header, "HiewCMarkers", 12);
	header[14] = 8;
	header[15] = 0x32;
	out.write(header, 16);
	std::vector<BlockColor> sorted = blockColors_;
	std::sort(sorted.begin(), sorted.end(),
		[](const BlockColor& a, const BlockColor& b) { return a.lo < b.lo; });
	for (const BlockColor& b : sorted) {
		char rec[12] = {};
		uint64_t off = static_cast<uint64_t>(b.lo);
		uint32_t len = static_cast<uint32_t>(b.hi - b.lo + 1);
		for (int i = 0; i < 8; ++i)
			rec[i] = static_cast<char>((off >> (8 * i)) & 0xFF);
		rec[8] = static_cast<char>(b.color);
		for (int i = 0; i < 3; ++i)
			rec[9 + i] = static_cast<char>((len >> (8 * i)) & 0xFF);
		out.write(rec, 12);
	}
	out.flush();
	return static_cast<bool>(out);
}

bool Editor::loadBlockColors(const std::string& path) {
	{
		// Sidecars autoload on every open: never slurp an
		// unbounded file (hostile/oversized sidecar defense).
		std::error_code sec;
		auto sz = fs::file_size(path, sec);
		if (sec || sz > 64ull * 1024 * 1024)
			return false;
	}
	std::ifstream in(path, std::ios::binary);
	if (!in)
		return false;
	std::string data((std::istreambuf_iterator<char>(in)),
		std::istreambuf_iterator<char>());
	blockColors_.clear();
	if (data.size() >= 16 &&
		data.compare(0, 12, "HiewCMarkers") == 0) {
		for (size_t pos = 16; pos + 12 <= data.size(); pos += 12) {
			if (blockColors_.size() >= 1000000)
				break;
			auto byteAt = [&](size_t i) -> uint64_t {
				return static_cast<uint8_t>(data[pos + i]);
			};
			uint64_t off = 0;
			for (int i = 0; i < 8; ++i)
				off |= byteAt(i) << (8 * i);
			int color = static_cast<int>(byteAt(8));
			uint32_t len = static_cast<uint32_t>(byteAt(9) |
				(byteAt(10) << 8) | (byteAt(11) << 16));
			if (len == 0 || color < 0 || color >= 16)
				continue;
			uint64_t hi64 = off + len - 1;
			if (hi64 >= doc_.size())
				continue;
			blockColors_.push_back({ static_cast<size_t>(off),
				static_cast<size_t>(hi64), color });
		}
	} else {
		// Legacy xiew text format: "<lo hex> <hi hex> <color>".
		std::istringstream lines(data);
		std::string line;
		size_t lineCount = 0;
		while (std::getline(lines, line)) {
			if (++lineCount > 1000000)
				break;
			unsigned long long lo = 0, hi = 0;
			int color = -1;
			if (std::sscanf(line.c_str(), "%llX %llX %d",
					&lo, &hi, &color) == 3
				&& color >= 0 && color < 16 && hi >= lo
				&& hi < doc_.size())
				blockColors_.push_back(
					{ static_cast<size_t>(lo),
						static_cast<size_t>(hi), color });
		}
	}
	std::sort(blockColors_.begin(), blockColors_.end(),
		[](const BlockColor& a, const BlockColor& b) { return a.lo < b.lo; });
	return true;
}

void Editor::applyBlockColor(int color) {
	size_t lo = 0, hi = 0;
	if (!selectionBounds(&lo, &hi)) {
		message_ = "Mark a block first";
		return;
	}
	blockColors_.erase(std::remove_if(blockColors_.begin(),
		blockColors_.end(), [&](const BlockColor& b) {
			return b.lo <= hi && b.hi >= lo;
		}), blockColors_.end());
	blockColors_.push_back({ lo, hi, color });
	std::sort(blockColors_.begin(), blockColors_.end(),
		[](const BlockColor& a, const BlockColor& b) { return a.lo < b.lo; });
	if (!doc_.path().empty())
		saveBlockColors(doc_.path() + ".cmarkers");
	message_ = std::string("Block color: ")
		+ kBlockColorNames[std::max(0, std::min(15, color))];
}

void Editor::clearBlockColors() {
	blockColors_.clear();
	if (!doc_.path().empty())
		saveBlockColors(doc_.path() + ".cmarkers");
}

std::vector<std::pair<std::string, size_t>> Editor::offsetTableRows() const {
	std::vector<std::pair<std::string, size_t>> rows;
	if (doc_.empty())
		return rows;
	uint64_t value = 0;
	size_t width = static_cast<size_t>(std::max(1, offsetsWinSize_));
	for (size_t i = 0; i < width && cursor_ + i < doc_.size(); ++i)
		value |= static_cast<uint64_t>(doc_.byteAt(cursor_ + i)) << (8 * i);
	if (value < doc_.size())
		rows.push_back({ "Offset " + hexOffset(static_cast<size_t>(value)),
			static_cast<size_t>(value) });
	if (executable_.valid()) {
		if (auto off = addressToFileOffset(executable_, value))
			rows.push_back({ "VA " + hexU64(value, true), *off });
	}
	if (rows.empty())
		rows.push_back({ "No valid offset", cursor_ });
	return rows;
}

void Editor::deleteBlock() {
	size_t lo = 0, hi = 0;
	if (!selectionBounds(&lo, &hi)) {
		message_ = "No block marked";
		return;
	}
	doc_.eraseRange(lo, hi - lo + 1);
	clearBlockColors();
	refreshExecutableMetadata();
	clearSelection();
	cursor_ = doc_.empty() ? 0
		: std::min(lo, doc_.size() - 1);
	ensureVisible();
	message_ = "Block deleted";
}

void Editor::copyBlock() {
	size_t lo = 0, hi = 0;
	if (!selectionBounds(&lo, &hi)) {
		message_ = "No block marked";
		return;
	}
	std::vector<uint8_t> bytes(hi - lo + 1);
	doc_.readRange(lo, bytes.data(), bytes.size());
	if (insertMode_)
		doc_.insertBytesAt(cursor_, bytes);
	else
		doc_.replaceAt(cursor_, bytes);
	refreshExecutableMetadata();
	invalidateDisasmFrom(cursor_);
	ensureVisible();
	message_ = "Block copied at " + hexOffset(cursor_);
}

void Editor::moveBlock() {
	size_t lo = 0, hi = 0;
	if (!selectionBounds(&lo, &hi)) {
		message_ = "No block marked";
		return;
	}
	if (cursor_ >= lo && cursor_ <= hi) {
		message_ = "Cannot move block into itself";
		return;
	}
	std::vector<uint8_t> bytes(hi - lo + 1);
	doc_.readRange(lo, bytes.data(), bytes.size());
	size_t len = bytes.size();
	size_t dest = cursor_;
	doc_.eraseRange(lo, len);
	if (dest > lo)
		dest -= len;
	doc_.insertBytesAt(dest, bytes);
	clearBlockColors();
	refreshExecutableMetadata();
	clearSelection();
	cursor_ = dest;
	ensureVisible();
	message_ = "Block moved";
}

std::string Editor::valueEditPrefill() const {
	// Current dword/qword at the cursor as big-endian hex
	// (zero-padded past EOF), the Dword/Qword prompt prefill.
	uint64_t v = 0;
	for (int k = valueEditBytes_ - 1; k >= 0; --k) {
		size_t at = cursor_ + static_cast<size_t>(k);
		v = (v << 8) | (at < doc_.size() ? doc_.byteAt(at) : 0);
	}
	char buf[24];
	std::snprintf(buf, sizeof(buf),
		valueEditBytes_ == 8 ? "%016llX" : "%08llX",
		static_cast<unsigned long long>(v));
	return buf;
}

void Editor::applyXor(const std::string& input) {
	std::vector<uint8_t> pattern;
	if (!parseHexPattern(input, &pattern) || pattern.empty()) {
		showMessage("Invalid XOR pattern (hex bytes expected)");
		return;
	}
	size_t lo = cursor_, hi = cursor_;
	selectionBounds(&lo, &hi); // no-op without a block
	if (doc_.empty())
		return;
	UndoEdit undo;
	undo.cursor = cursor_;
	for (size_t off = lo; off <= hi; ++off) {
		uint8_t before = doc_.byteAt(off);
		uint8_t after = static_cast<uint8_t>(
			before ^ pattern[(off - lo) % pattern.size()]);
		if (after != before) {
			undo.changes.push_back({ off, before, after });
			doc_.setByte(off, after);
		}
	}
	if (editMode_ && !undo.changes.empty())
		recordUndo(std::move(undo));
	invalidateDisasmFrom(lo);
	message_ = "XOR applied";
}

void Editor::applyFill(const std::string& input) {
	// Alt+F2: fill the marked block with a repeating pattern; in
	// code view without a block, NOP the current instruction.
	if (!anchor_ && mode_ == Mode::Disasm && !doc_.empty()) {
		Instruction ins = decodeAtOffset(cursor_,
			displayAddressForOffset(cursor_));
		size_t len = std::max<size_t>(ins.size, 1);
		UndoEdit undo;
		undo.cursor = cursor_;
		for (size_t i = 0; i < len && cursor_ + i < doc_.size(); ++i) {
			uint8_t before = doc_.byteAt(cursor_ + i);
			if (before != 0x90) {
				undo.changes.push_back({ cursor_ + i, before, 0x90 });
				doc_.setByte(cursor_ + i, 0x90);
			}
		}
		if (editMode_ && !undo.changes.empty())
			recordUndo(std::move(undo));
		invalidateDisasmFrom(cursor_);
		message_ = "Instruction NOPed";
		return;
	}
	std::vector<uint8_t> pattern;
	if (!parseHexPattern(input, &pattern) || pattern.empty())
		pattern.assign(input.begin(), input.end());
	if (pattern.empty()) {
		showMessage("Empty fill pattern");
		return;
	}
	size_t lo = 0, hi = 0;
	if (!selectionBounds(&lo, &hi)) {
		message_ = "Mark a block first (Alt+F2 fills it)";
		return;
	}
	UndoEdit undo;
	undo.cursor = hi;
	for (size_t off = lo; off <= hi; ++off) {
		uint8_t before = doc_.byteAt(off);
		uint8_t after = pattern[(off - lo) % pattern.size()];
		if (after != before) {
			undo.changes.push_back({ off, before, after });
			doc_.setByte(off, after);
		}
	}
	if (editMode_ && !undo.changes.empty())
		recordUndo(std::move(undo));
	invalidateDisasmFrom(lo);
	message_ = "Block filled";
}

void Editor::applyReadBlock(const std::string& path) {
	// Ctrl+F2: read a file into the document at the cursor
	// (overwrite, extending past EOF; insert mode inserts).
	{
		std::error_code sec;
		auto sz = fs::file_size(path, sec);
		if (!sec && sz > 512ull * 1024 * 1024) {
			showMessage("Block file too large: " + path);
			return;
		}
	}
	std::ifstream in(path, std::ios::binary);
	if (!in) {
		showMessage("Cannot read block from: " + path);
		return;
	}
	std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(in)),
		std::istreambuf_iterator<char>());
	if (bytes.empty()) {
		message_ = "Read block file is empty";
		return;
	}
	if (insertMode_)
		doc_.insertBytesAt(cursor_, bytes);
	else
		doc_.replaceAt(cursor_, bytes);
	refreshExecutableMetadata();
	invalidateDisasmFrom(cursor_);
	clampCursor();
	ensureVisible();
	message_ = "Block read (" + std::to_string(bytes.size()) + " bytes)";
}

void Editor::applyInsertBytes(const std::string& input) {
	// Shift+F3: insert N zero bytes at the cursor (hex, 't' = decimal).
	std::string text = input;
	long long base = 16;
	if (!text.empty() && (text.back() == 't' || text.back() == 'T')) {
		base = 10;
		text.pop_back();
	}
	size_t count = 0;
	bool ok = !text.empty();
	for (char c : text) {
		int digit = 0;
		if (c >= '0' && c <= '9')
			digit = c - '0';
		else if (base == 16 && c >= 'a' && c <= 'f')
			digit = c - 'a' + 10;
		else if (base == 16 && c >= 'A' && c <= 'F')
			digit = c - 'A' + 10;
		else
			ok = false;
		if (!ok || digit >= base)
			ok = false;
		count = count * static_cast<size_t>(base) + static_cast<size_t>(digit);
		if (count > (16u << 20)) { // cap check below; stop before wrap
			ok = false;
			break;
		}
	}
	if (!ok || count == 0 || count > (16u << 20)) {
		showMessage("Invalid byte count: " + input);
		return;
	}
	if (editMode_) {
		UndoEdit undo;
		undo.priorData = doc_.snapshot();
		undo.cursor = cursor_;
		recordUndo(std::move(undo));
	}
	doc_.insertBytesAt(cursor_, std::vector<uint8_t>(count, 0));
	clearBlockColors();
	refreshExecutableMetadata();
	invalidateDisasmFrom(cursor_);
	ensureVisible();
	message_ = "Inserted " + std::to_string(count) + " zero byte(s)";
}

bool Editor::evalCalculatorExpr(const std::string& expr) {
	// Hiew calculator (Alt+=): 64-bit integer expressions with
	// brackets, multi-base numbers, packed strings and @code reads
	// of the value under the cursor. Result persists in calcResult_.
	struct Fail {};
	auto fail = []() -> uint64_t { throw Fail{}; };
	std::string s = expr;
	size_t pos = 0;
	auto skipws = [&]() {
		while (pos < s.size() && std::isspace(static_cast<unsigned char>(s[pos])))
			++pos;
	};
	std::function<uint64_t()> parseExpr;
	auto toSigned = [](uint64_t v) -> int64_t {
		int64_t r;
		std::memcpy(&r, &v, sizeof(r));
		return r;
	};
	auto readAt = [&](size_t width, bool signExtend) -> uint64_t {
		if (cursor_ + width > doc_.size())
			return fail();
		uint64_t v = 0;
		for (size_t i = 0; i < width; ++i)
			v |= static_cast<uint64_t>(doc_.byteAt(cursor_ + i)) << (8 * i);
		if (signExtend && width < 8 && width > 0
			&& (v & (1ULL << (width * 8 - 1))))
			v |= ~0ULL << (width * 8);
		return v;
	};
	std::function<uint64_t()> parsePrimary = [&]() -> uint64_t {
		skipws();
		if (pos >= s.size())
			return fail();
		char c = s[pos];
		if (c == '(') {
			++pos;
			uint64_t v = parseExpr();
			skipws();
			if (pos >= s.size() || s[pos] != ')')
				return fail();
			++pos;
			return v;
		}
		if (c == '"') {
			++pos;
			uint64_t v = 0;
			size_t n = 0;
			while (pos < s.size() && s[pos] != '"') {
				if (++n > 8)
					return fail();
				v = (v << 8) | static_cast<unsigned char>(s[pos++]);
			}
			if (pos >= s.size())
				return fail();
			++pos;
			return v;
		}
		if (c == '@') {
			++pos;
			if (pos >= s.size())
				return fail();
			char code = s[pos++];
			switch (code) {
			case 'b': return readAt(1, true);
			case 'B': return readAt(1, false);
			case 'w': return readAt(2, true);
			case 'W': return readAt(2, false);
			case 'd': return readAt(4, true);
			case 'D': return readAt(4, false);
			case 'q': return readAt(8, true);
			case 'Q': return readAt(8, false);
			case 'o': return cursor_;
			case 'O': return displayAddressForOffset(cursor_);
			default: return fail();
			}
		}
		if (std::isdigit(static_cast<unsigned char>(c))) {
			size_t begin = pos;
			while (pos < s.size()
				&& std::isalnum(static_cast<unsigned char>(s[pos])))
				++pos;
			std::string tok = s.substr(begin, pos - begin);
			long long base = 16;
			bool baseSet = false;
			if (!tok.empty()) {
				char last = tok.back();
				if (last == 'h' || last == 'H') { base = 16; baseSet = true; }
				else if (last == 't' || last == 'T') { base = 10; baseSet = true; }
				else if (last == 'o' || last == 'O') { base = 8; baseSet = true; }
				else if (last == 'i' || last == 'I') { base = 2; baseSet = true; }
				if (baseSet)
					tok.pop_back();
			}
			if (!baseSet && tok.size() > 2 && tok[0] == '0'
				&& (tok[1] == 'x' || tok[1] == 'X')) {
				base = 16;
				baseSet = true;
				tok = tok.substr(2);
			} else if (!baseSet && tok.size() > 1 && tok[0] == '0') {
				bool allOctal = true;
				for (char ch2 : tok)
					if (ch2 < '0' || ch2 > '7')
						allOctal = false;
				if (allOctal) {
					base = 8;
					baseSet = true;
				}
			}
			if (tok.empty())
				return fail();
			uint64_t v = 0;
			for (char ch2 : tok) {
				int digit;
				if (ch2 >= '0' && ch2 <= '9')
					digit = ch2 - '0';
				else if (base == 16 && ch2 >= 'a' && ch2 <= 'f')
					digit = ch2 - 'a' + 10;
				else if (base == 16 && ch2 >= 'A' && ch2 <= 'F')
					digit = ch2 - 'A' + 10;
				else
					return fail();
				if (digit >= base)
					return fail();
				v = v * static_cast<uint64_t>(base)
					+ static_cast<uint64_t>(digit);
			}
			return v;
		}
		return fail();
	};
	auto precedence = [&](const std::string& op) -> int {
		if (op == "||") return 1;
		if (op == "&&") return 2;
		if (op == "|") return 3;
		if (op == "^") return 4;
		if (op == "&") return 5;
		if (op == "==" || op == "!=") return 6;
		if (op == "<" || op == ">" || op == "<=" || op == ">=") return 7;
		if (op == "<<" || op == ">>") return 8;
		if (op == "+" || op == "-") return 9;
		if (op == "*" || op == "/" || op == "%") return 10;
		return 0;
	};
	auto peekOp = [&]() -> std::string {
		skipws();
		if (pos >= s.size())
			return std::string();
		if (pos + 1 < s.size()) {
			std::string two = s.substr(pos, 2);
			if (precedence(two) > 0)
				return two;
		}
		char c = s[pos];
		std::string one(1, c);
		if (precedence(one) > 0)
			return one;
		return std::string();
	};
	std::function<uint64_t(int)> parseBinary =
		[&](int minPrec) -> uint64_t {
		skipws();
		uint64_t lhs;
		if (pos < s.size() && s[pos] == '~') {
			++pos;
			lhs = ~parseBinary(11);
		} else if (pos < s.size() && s[pos] == '!') {
			++pos;
			lhs = parseBinary(11) == 0 ? 1 : 0;
		} else if (pos < s.size() && s[pos] == '-') {
			++pos;
			lhs = 0 - parseBinary(11);
		} else if (pos < s.size() && s[pos] == '+') {
			++pos;
			lhs = parseBinary(11);
		} else {
			lhs = parsePrimary();
		}
		for (;;) {
			skipws();
			std::string op = peekOp();
			int prec = precedence(op);
			if (prec < minPrec || prec == 0)
				break;
			pos += op.size();
			uint64_t rhs = parseBinary(prec + 1);
			if (op == "||") lhs = (lhs || rhs) ? 1 : 0;
			else if (op == "&&") lhs = (lhs && rhs) ? 1 : 0;
			else if (op == "|") lhs |= rhs;
			else if (op == "^") lhs ^= rhs;
			else if (op == "&") lhs &= rhs;
			else if (op == "==") lhs = lhs == rhs ? 1 : 0;
			else if (op == "!=") lhs = lhs != rhs ? 1 : 0;
			else if (op == "<") lhs = toSigned(lhs) < toSigned(rhs) ? 1 : 0;
			else if (op == ">") lhs = toSigned(lhs) > toSigned(rhs) ? 1 : 0;
			else if (op == "<=") lhs = toSigned(lhs) <= toSigned(rhs) ? 1 : 0;
			else if (op == ">=") lhs = toSigned(lhs) >= toSigned(rhs) ? 1 : 0;
			else if (op == "<<") lhs <<= (rhs & 63);
			else if (op == ">>") lhs = static_cast<uint64_t>(
				toSigned(lhs) >> (rhs & 63));
			else if (op == "+") lhs += rhs;
			else if (op == "-") lhs -= rhs;
			else if (op == "*") lhs *= rhs;
			else if (op == "/") {
				int64_t a = toSigned(lhs), b = toSigned(rhs);
				if (b == 0)
					fail();
				lhs = (a == INT64_MIN && b == -1)
					? static_cast<uint64_t>(a)
					: static_cast<uint64_t>(a / b);
			} else if (op == "%") {
				int64_t a = toSigned(lhs), b = toSigned(rhs);
				if (b == 0)
					fail();
				lhs = (a == INT64_MIN && b == -1) ? 0
					: static_cast<uint64_t>(a % b);
			}
		}
		return lhs;
	};
	parseExpr = [&]() -> uint64_t { return parseBinary(1); };

	skipws();
	if (pos >= s.size())
		return true; // empty expression keeps the current value
	try {
		uint64_t result = parseExpr();
		skipws();
		if (pos != s.size())
			fail();
		calcResult_ = result;
	} catch (const Fail&) {
		message_ = "Calculator error";
		return false;
	}
	{
		std::string bin;
		uint64_t v = calcResult_;
		if (v == 0)
			bin = "0";
		else {
			std::string rev;
			while (v) {
				rev.push_back((v & 1) ? '1' : '0');
				v >>= 1;
			}
			bin.assign(rev.rbegin(), rev.rend());
		}
		char buf[160];
		std::snprintf(buf, sizeof(buf), "= %lld (0x%llX, 0b%s)",
			static_cast<long long>(toSigned(calcResult_)),
			static_cast<unsigned long long>(calcResult_), bin.c_str());
		message_ = buf;
	}
	return true;
}

void Editor::cycleArgFile(int dir) {
	if (argFiles_.empty()) {
		message_ = "No command-line files";
		return;
	}
	int n = static_cast<int>(argFiles_.size());
	int idx = static_cast<int>(argIndex_) + (dir < 0 ? -1 : 1);
	idx = ((idx % n) + n) % n;
	argIndex_ = static_cast<size_t>(idx);
	if (!openOrSwitchToFile(argFiles_[argIndex_]))
		message_ = "Cannot open: " + argFiles_[argIndex_];
}

std::string Editor::currentDisasmText() const {
	if (doc_.empty() || cursor_ >= doc_.size())
		return std::string();
	Instruction ins = decodeAtOffset(cursor_,
		displayAddressForOffset(cursor_));
	std::string out = ins.mnemonic;
	if (!ins.operands.empty())
		out += " " + ins.operands;
	return out;
}

bool Editor::assembleAtCursor(const std::string& text) {
	std::vector<uint8_t> bytes;
	std::string err;
	uint64_t va = cursor_;
	if (executable_.valid()) {
		if (auto mapped = addressForOffset(cursor_))
			va = *mapped;
	}
	if (!assembleLine(text, disasmMode_, va, &bytes, &err)) {
		showMessage("Assembler: " + err);
		return false;
	}
	if (editMode_) {
		UndoEdit undo;
		undo.priorData = doc_.snapshot();
		undo.cursor = cursor_;
		recordUndo(std::move(undo));
	}
	doc_.replaceAt(cursor_, bytes);
	invalidateDisasmFrom(cursor_);
	ensureVisible();
	message_ = "Assembled " + std::to_string(bytes.size()) + " byte(s)";
	return true;
}

namespace {
const std::pair<const char*, Key> kKeyNames[] = {
	{ "None", Key::None }, { "Char", Key::Char },
	{ "Backspace", Key::Backspace }, { "Delete", Key::Delete },
	{ "Left", Key::Left }, { "Right", Key::Right }, { "Up", Key::Up },
	{ "Down", Key::Down }, { "Home", Key::Home }, { "End", Key::End },
	{ "PageUp", Key::PageUp }, { "PageDown", Key::PageDown },
	{ "Insert", Key::Insert }, { "Escape", Key::Escape },
	{ "Enter", Key::Enter }, { "Tab", Key::Tab },
	{ "F1", Key::F1 }, { "F2", Key::F2 }, { "F3", Key::F3 },
	{ "F4", Key::F4 }, { "F5", Key::F5 }, { "F6", Key::F6 },
	{ "F7", Key::F7 }, { "F8", Key::F8 }, { "F9", Key::F9 },
	{ "F10", Key::F10 }, { "F11", Key::F11 }, { "F12", Key::F12 },
	{ "Other", Key::Other },
};
const char* keyNameOf(Key k) {
	for (const auto& kv : kKeyNames)
		if (kv.second == k)
			return kv.first;
	return "Other";
}
std::optional<Key> keyFromName(const std::string& name) {
	for (const auto& kv : kKeyNames)
		if (name == kv.first)
			return kv.second;
	return std::nullopt;
}
} // namespace

void Editor::playMacro(int idx) {
	if (idx < 0 || idx > 8 || playing_)
		return;
	Macro macro = macros_[idx];
	if (macro.events.empty()) {
		message_ = "Macro is empty";
		return;
	}
	if (macro.delayMs > 0) {
		// Timed playback: queue events spaced delayMs apart;
		// tickMacros(nowMs) rebases and dispatches them.
		macroQueue_.clear();
		for (size_t i = 0; i < macro.events.size(); ++i) {
			MacroPending p;
			p.dueMs = static_cast<uint64_t>(i) *
				static_cast<uint64_t>(macro.delayMs);
			p.event = macro.events[i];
			macroQueue_.push_back(p);
		}
		macroLoop_ = macro;
		macroLoopIter_ = 0;
		macroArmed_ = false;
		macroWasRecording_ = recording_;
		recording_ = false;
		playing_ = true;
		return;
	}
	playing_ = true;
	bool wasRecording = recording_;
	recording_ = false;
	bool aborted = false;
	int iter = 0;
	do {
		for (const KeyEvent& ev : macro.events) {
			searchFailed_ = false;
			handleKey(ev);
			if (macro.failSr && searchFailed_) {
				if (dialog_ == Dialog::Message)
					closeDialog();
				message_ = "Macro aborted: search failed";
				aborted = true;
				break;
			}
			if (quitRequested_) {
				aborted = true;
				break;
			}
		}
		++iter;
	} while (!aborted && macro.loop && iter < 100);
	if (!aborted && macro.loop)
		message_ = "Macro loop limit reached";
	playing_ = false;
	recording_ = wasRecording;
}

bool Editor::tickMacros(uint64_t nowMs) {
	if (macroQueue_.empty())
		return false;
	if (!macroArmed_) {
		macroArmed_ = true;
		for (MacroPending& p : macroQueue_)
			p.dueMs += nowMs;
	}
	bool ran = false;
	auto finishPlayback = [&]() {
		macroQueue_.clear();
		macroArmed_ = false;
		playing_ = false;
		recording_ = macroWasRecording_;
	};
	while (!macroQueue_.empty() &&
		macroQueue_.front().dueMs <= nowMs) {
		MacroPending p = macroQueue_.front();
		macroQueue_.erase(macroQueue_.begin());
		macroLastDue_ = p.dueMs;
		searchFailed_ = false;
		macroTicking_ = true;
		handleKey(p.event);
		macroTicking_ = false;
		ran = true;
		if (macroLoop_.failSr && searchFailed_) {
			if (dialog_ == Dialog::Message)
				closeDialog();
			message_ = "Macro aborted: search failed";
			finishPlayback();
			return ran;
		}
		if (quitRequested_) {
			finishPlayback();
			return ran;
		}
	}
	if (macroQueue_.empty()) {
		++macroLoopIter_;
		if (macroLoop_.loop && macroLoopIter_ < 100) {
			uint64_t base = macroLastDue_;
			for (size_t i = 0; i < macroLoop_.events.size(); ++i) {
				MacroPending p;
				p.dueMs = base +
					static_cast<uint64_t>(i + 1) *
						static_cast<uint64_t>(
							macroLoop_.delayMs);
				p.event = macroLoop_.events[i];
				macroQueue_.push_back(p);
			}
		} else {
			if (macroLoop_.loop)
				message_ = "Macro loop limit reached";
			finishPlayback();
		}
	}
	return ran;
}

bool Editor::storeMacroToText(int idx, const std::string& path) {
	if (idx < 0 || idx > 8)
		return false;
	std::ofstream out(path, std::ios::trunc);
	if (!out) {
		message_ = "Cannot store macro to: " + path;
		return false;
	}
	const Macro& m = macros_[idx];
	out << "name: " << m.name << "\n";
	out << "delay: " << m.delayMs << "\n";
	out << "loop: " << (m.loop ? 1 : 0) << "\n";
	out << "failsr: " << (m.failSr ? 1 : 0) << "\n";
	out << "events:\n";
	for (const KeyEvent& ev : m.events) {
		out << "K " << keyNameOf(ev.key) << " "
			<< static_cast<long long>(ev.ch) << " "
			<< (ev.ctrl ? 1 : 0) << " " << (ev.shift ? 1 : 0) << " "
			<< (ev.alt ? 1 : 0) << "\n";
	}
	out.flush();
	if (!out) {
		message_ = "Cannot store macro to: " + path;
		return false;
	}
	message_ = "Macro stored";
	return true;
}

bool Editor::loadMacroFromText(int idx, const std::string& path) {
	if (idx < 0 || idx > 8)
		return false;
	std::ifstream in(path);
	if (!in) {
		showMessage("Cannot load macro from: " + path);
		return false;
	}
	Macro m;
	m.name = "Macro" + std::to_string(idx);
	std::string line;
	while (std::getline(in, line)) {
		if (!line.empty() && line.back() == '\r')
			line.pop_back();
		if (line.rfind("name: ", 0) == 0) {
			m.name = line.substr(6);
		} else if (line.rfind("delay: ", 0) == 0) {
			m.delayMs = std::atoi(line.c_str() + 7);
		} else if (line.rfind("loop: ", 0) == 0) {
			m.loop = line.find("1", 6) != std::string::npos;
		} else if (line.rfind("failsr: ", 0) == 0) {
			m.failSr = line.find("1", 8) != std::string::npos;
		} else if (line.rfind("K ", 0) == 0) {
			std::string keyName;
			long long cp = 0;
			int ct = 0, sh = 0, al = 0;
			std::string rest = line.substr(2);
			size_t sp1 = rest.find(' ');
			if (sp1 == std::string::npos)
				continue;
			keyName = rest.substr(0, sp1);
			auto kk = keyFromName(keyName);
			if (!kk)
				continue;
			std::string tail = rest.substr(sp1 + 1);
			char* endp = nullptr;
			cp = std::strtoll(tail.c_str(), &endp, 10);
			if (endp)
				std::sscanf(endp, "%d %d %d", &ct, &sh, &al);
			KeyEvent ev;
			ev.key = *kk;
			ev.ch = static_cast<char32_t>(cp);
			ev.ctrl = ct != 0;
			ev.shift = sh != 0;
			ev.alt = al != 0;
			ev.repeat = false;
			m.events.push_back(ev);
		}
	}
	macros_[idx] = std::move(m);
	message_ = "Macro loaded";
	return true;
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

bool Editor::takeBeepRequest() {
	bool requested = beepRequest_;
	beepRequest_ = false;
	return requested;
}

void Editor::pasteIntoPrompt(const std::string& text) {
	if (dialog_ == Dialog::None || dialogPrompt().empty())
		return;
	std::string clean;
	for (size_t i = 0; i < text.size(); ++i) {
		unsigned char u = static_cast<unsigned char>(text[i]);
		if (u == '\r' || u == '\n' || u == '\t') {
			clean += ' ';
			if (u == '\r' && i + 1 < text.size() &&
				text[i + 1] == '\n')
				++i; // CRLF counts as one space
		} else if (u >= 0x20 && u != 0x7F) {
			clean += text[i];
		}
	}
	if (clean.empty())
		return;
	if (promptCursor_ > dialogInput_.size())
		promptCursor_ = dialogInput_.size();
	dialogInput_.insert(promptCursor_, clean);
	promptCursor_ += clean.size();
}

std::vector<LineView> Editor::visibleLines() {
	std::vector<LineView> lines;
	if (doc_.empty() || visibleRows_ <= 0)
		return lines;

	if (mode_ == Mode::Disasm) {
		ensureDisasmVisible();
		auto entry = entryFileOffset();
		std::vector<BranchMark> branches = visibleBranches();
		// Alt+L highlight: contiguous valid-instruction run
		// containing the cursor instruction.
		size_t hlLo = static_cast<size_t>(-1), hlHi = 0;
		if (highlightCodePart_) {
			size_t ci = instrIndexForOffset(cursor_);
			if (ci < disasmCache_.size() &&
				disasmCache_[ci].valid) {
				size_t loI = ci, hiI = ci;
				while (loI > 0 && disasmCache_[loI - 1].valid &&
					disasmCache_[loI - 1].offset +
						disasmCache_[loI - 1].size ==
					disasmCache_[loI].offset)
					--loI;
				while (hiI + 1 < disasmCache_.size() &&
					disasmCache_[hiI + 1].valid &&
					disasmCache_[hiI].offset +
						disasmCache_[hiI].size ==
					disasmCache_[hiI + 1].offset)
					++hiI;
				hlLo = disasmCache_[loI].offset;
				hlHi = disasmCache_[hiI].offset +
					disasmCache_[hiI].size;
			}
		}
		for (int row = 0; row < visibleRows_; ++row) {
			size_t index = topInstr_ + static_cast<size_t>(row);
			if (index >= disasmCache_.size())
				break;
			const Instruction& instruction = disasmCache_[index];
			LineView line;
			line.offset = static_cast<uint64_t>(instruction.offset);
			line.address = displayAddressForOffset(instruction.offset);
			line.displayAddress = basedAddressForOffset(
				instruction.offset);
			line.displayOffset = static_cast<int64_t>(
				instruction.offset) + baseOffset_;
			line.length = instruction.size;
			// Resolve display names in operands like Hiew: a direct
			// jmp/call to an IAT slot (or to a thunk that jumps
			// through one, e.g. `jmp atexit`) shows the import name
			// instead of the raw address; RIP-relative references
			// to named slots show [name].
			std::string dispOps = instruction.operands;
			std::vector<std::pair<size_t, size_t>> nameSpans;
			{
				size_t b = dispOps.find_first_not_of(" \t");
				size_t e = dispOps.find_last_not_of(" \t");
				// Direct target in Hiew display form
				// (".0004000C5") or legacy Capstone form
				// ("0x4000c5"): parse from the first hex digit.
				size_t numStart = b;
				if (b != std::string::npos && dispOps[b] == '.'
					&& b + 1 < dispOps.size()
					&& std::isdigit(static_cast<unsigned char>(
						dispOps[b + 1])))
					numStart = b + 1;
				else if (b != std::string::npos
					&& (dispOps.compare(b, 2, "0x") == 0
						|| dispOps.compare(b, 2, "0X") == 0))
					numStart = b + 2;
				bool direct = numStart != std::string::npos
					&& numStart < dispOps.size()
					&& std::isxdigit(static_cast<unsigned char>(
						dispOps[numStart]));
				if (direct) {
					std::string token = dispOps.substr(
						numStart, e - numStart + 1);
					// 64-bit targets print hi`lo; the
					// backtick is not part of the value.
					token.erase(std::remove(token.begin(),
						token.end(), '`'), token.end());
					char* endp = nullptr;
					unsigned long long parsed =
						std::strtoull(token.c_str(), &endp, 16);
					if (endp && *endp == '\0') {
						uint64_t target = parsed;
						if (auto nm = resolveVaName(target)) {
							dispOps = *nm;
							nameSpans.push_back({ 0, dispOps.size() });
						} else {
							std::optional<size_t> toff;
							if (executable_.valid())
								toff = addressToFileOffset(
									executable_, target);
							else if (target < doc_.size())
								toff = static_cast<size_t>(target);
							if (toff && *toff < doc_.size()) {
								Instruction th = decodeAtOffset(
									*toff, target);
								size_t bb = 0, ee = 0;
								int64_t disp = 0;
								if (th.valid
									&& (th.mnemonic == "jmp"
										|| th.mnemonic == "call")
									&& parseRipDisp(th.operands,
										&bb, &ee, &disp)) {
									uint64_t eff = target + th.size
										+ static_cast<uint64_t>(disp);
									if (auto nm = resolveVaName(eff)) {
										dispOps = *nm;
										nameSpans.push_back(
											{ 0, dispOps.size() });
									}
								}
							}
						}
					}
				}
				if (dispOps == instruction.operands) {
					size_t bb = 0, ee = 0;
					int64_t disp = 0;
					if (parseRipDisp(dispOps, &bb, &ee, &disp)) {
						uint64_t insnVa = instruction.offset;
						if (executable_.valid()) {
							if (auto va = fileOffsetToAddress(
								executable_, instruction.offset))
								insnVa = *va;
						}
						uint64_t eff = insnVa + instruction.size
							+ static_cast<uint64_t>(disp);
						if (auto nm = resolveVaName(eff)) {
							// Hiew shows the bare name, no
							// brackets and no size letter.
							size_t from = bb;
							if (bb >= 2 && dispOps[bb - 1] == ','
								&& (dispOps[bb - 2] == 'b'
									|| dispOps[bb - 2] == 'w'
									|| dispOps[bb - 2] == 'd'
									|| dispOps[bb - 2] == 'q')
								&& (bb == 2
									|| dispOps[bb - 3] == ' '))
								from = bb - 2;
							dispOps.replace(from,
								ee - from + 1, *nm);
							nameSpans.push_back(
								{ from, from + nm->size() });
						} else {
							// Unnamed: Hiew shows the
							// absolute target address.
							char vbuf[40];
							std::string va;
							if (eff >= 0x100000000ull) {
								std::snprintf(vbuf,
									sizeof(vbuf),
									"%08llX`%08llX",
									static_cast<unsigned long long>(eff >> 32),
									static_cast<unsigned long long>(eff & 0xFFFFFFFFull));
								va = vbuf;
							} else {
								std::snprintf(vbuf,
									sizeof(vbuf),
									"%09llX",
									static_cast<unsigned long long>(eff));
								va = vbuf;
							}
							dispOps.replace(bb, ee - bb + 1,
								"[" + va + "]");
						}
					}
				}
			}
			// Segment the display operands for syntax coloring:
			// resolved names, [memory] spans, immediates, plain text.
			line.mnemonic = instruction.mnemonic;
			line.operands = dispOps;
			{
				auto addSeg = [&](size_t b, size_t e, int kind) {
					if (e > b && b < dispOps.size())
						line.segments.push_back(
							{ dispOps.substr(b, e - b), kind });
				};
				size_t i = 0;
				while (i < dispOps.size()) {
					bool inName = false;
					for (const auto& sp : nameSpans) {
						if (i >= sp.first && i < sp.second) {
							addSeg(i, sp.second, 3);
							i = sp.second;
							inName = true;
							break;
						}
					}
					if (inName)
						continue;
					char c = dispOps[i];
					if (c == '[') {
						size_t close = dispOps.find(']', i);
						size_t end = close == std::string::npos
							? dispOps.size() : close + 1;
						addSeg(i, end, 2);
						i = end;
						continue;
					}
					if (std::isdigit(static_cast<unsigned char>(c))
						|| (c == '-' && i + 1 < dispOps.size()
							&& std::isdigit(static_cast<unsigned char>(
								dispOps[i + 1])))
						|| (c == '.' && i + 1 < dispOps.size()
							&& std::isdigit(static_cast<unsigned char>(
								dispOps[i + 1])))) {
						size_t j = i + (c == '-' || c == '.' ? 1 : 0);
						while (j < dispOps.size()
							&& std::isalnum(static_cast<unsigned char>(
								dispOps[j])))
							++j;
						addSeg(i, j, 1);
						i = j;
						continue;
					}
					size_t j = i + 1;
					while (j < dispOps.size()) {
						char cj = dispOps[j];
						if (cj == '['
							|| std::isdigit(static_cast<unsigned char>(cj))
							|| (cj == '.' && j + 1 < dispOps.size()
								&& std::isdigit(static_cast<unsigned char>(
									dispOps[j + 1]))))
							break;
						bool atName = false;
						for (const auto& sp : nameSpans)
							if (j == sp.first)
								atName = true;
						if (atName)
							break;
						++j;
					}
					addSeg(i, j, 0);
					i = j;
				}
			}
			line.disasm = instruction.mnemonic;
			if (!dispOps.empty())
				line.disasm += " " + dispOps;
			for (const BranchMark& mark : branches) {
				if (mark.instrOffset == instruction.offset) {
					line.branchKey = mark.key;
					line.branchUp = mark.target < instruction.offset;
					if (mark.external) {
						// Hiew: " --X" for targets
						// outside the file.
						line.disasm += " --X";
					} else {
						// Hiew annotates branches " --<dir><key>".
						line.disasm += std::string(" --")
							+ (line.branchUp ? u8"\u2191" : u8"\u2193")
							+ mark.key;
					}
					break;
				}
			}
			// Destination marker: the first visible branch (in key
			// assignment order) that targets this instruction puts
			// its key at the left of the mnemonic, like Hiew.
			for (const BranchMark& mark : branches) {
				if (!mark.external
					&& mark.target == instruction.offset) {
					line.destKey = mark.key;
					break;
				}
			}
			{
				// Continuous hex, no inter-byte spaces (Hiew
				// code view); frontends pad to a fixed column.
				char buf[4];
				for (size_t b = 0; b < instruction.size; ++b) {
					std::snprintf(buf, sizeof(buf), "%02X",
						static_cast<unsigned int>(doc_.byteAt(
							instruction.offset + b)));
					line.opcodes += buf;
				}
			}
			if (!commentAt(instruction.offset).empty()) {
				line.comment = commentAt(instruction.offset);
				line.disasm += " ;" + line.comment;
			} else if (disasmArch_ == 0 && nameSpans.empty()
				&& instruction.mnemonic != "ret"
				&& instruction.mnemonic != "retn"
				&& instruction.mnemonic != "retf"
				&& instruction.mnemonic != "iret"
				&& instruction.mnemonic != "call"
				&& instruction.mnemonic != "jmp"
				&& (instruction.mnemonic.empty()
					|| instruction.mnemonic[0] != 'j')
				&& instruction.mnemonic.rfind("loop", 0) != 0) {
				// Hiew also shows an immediate as a quoted
				// string of its big-endian field bytes
				// ("push 012345678 ;'..4Vx'"), CP437 glyphs.
				// Shown when the field is wider than a byte
				// and the value exceeds 9, or any field byte
				// is >= 0x7F (verified live for imm8/16/32).
				std::string immComment;
				if (instruction.immSize > 0
					&& instruction.immOffset + instruction.immSize
						<= instruction.size
					&& instruction.offset + instruction.immOffset
						+ instruction.immSize <= doc_.size()) {
					uint64_t raw = 0;
					bool anyHi = false;
					for (size_t k = 0; k < instruction.immSize; ++k) {
						uint8_t byte = doc_.byteAt(
							instruction.offset +
							instruction.immOffset + k);
						raw |= static_cast<uint64_t>(byte) << (8 * k);
						if (byte >= 0x7F)
							anyHi = true;
					}
					if (anyHi || (instruction.immSize >= 2 && raw > 9)) {
						immComment = "'";
						for (size_t k = instruction.immSize; k-- > 0;)
							immComment += cp437Glyph(doc_.byteAt(
								instruction.offset +
								instruction.immOffset + k));
						immComment += "'";
					}
				}
				int depth = 0;
				for (size_t i = 0; immComment.empty() &&
					i < dispOps.size(); ++i) {
					char c = dispOps[i];
					if (c == '[') { ++depth; continue; }
					if (c == ']') { if (depth > 0) --depth; continue; }
					if (depth > 0
						|| !std::isxdigit(static_cast<unsigned char>(c)))
						continue;
					if (i > 0 && dispOps[i - 1] == '.')
						continue; // dotted branch target
					size_t j = i;
					while (j < dispOps.size()
						&& std::isxdigit(static_cast<unsigned char>(
							dispOps[j])))
						++j;
					size_t len = j - i;
					if (len >= 7 && len <= 9) {
						unsigned long long v =
							std::strtoull(
								dispOps.substr(i, len).c_str(),
								nullptr, 16);
						if (v <= 0xFFFFFFFFull) {
							immComment = "'";
							for (int shift = 24; shift >= 0;
								shift -= 8)
								immComment += cp437Glyph(
									static_cast<uint8_t>(
										(v >> shift) & 0xFF));
							immComment += "'";
							break;
						}
					}
					i = j - 1;
				}
				if (!immComment.empty()) {
					line.comment = immComment;
					line.disasm += " ;" + line.comment;
				}
			} else if (instruction.mnemonic == "ret" ||
				instruction.mnemonic == "retn" ||
				instruction.mnemonic == "retf" ||
				instruction.mnemonic == "iret") {
				// Hiew function-end marker: a caret/dash
				// separator comment filling to the right edge
				// (frontends clip at the window width).
				line.comment = " ";
				for (int i = 0; i < 80; ++i)
					line.comment += "-^";
				line.disasm += " ;" + line.comment;
			}
			if (const SectionInfo* sec =
				executable_.sectionForOffset(instruction.offset))
				line.sectionName = sec->name;
			line.colors.assign(instruction.size, -1);
			for (size_t i = 0; i < line.colors.size()
				&& instruction.offset + i < doc_.size(); ++i)
				line.colors[i] = blockColorAt(instruction.offset + i);
			// Fixup highlighting (Hiew ColorFixup=0x13: blue
			// background): relocation bytes with no user block
			// color get color index 1.
			for (size_t i = 0; i < line.colors.size()
				&& instruction.offset + i < doc_.size(); ++i)
				if (line.colors[i] < 0 && relocOffsets_.count(
					instruction.offset + i))
					line.colors[i] = 1;
			if (hlLo != static_cast<size_t>(-1) &&
				instruction.offset >= hlLo &&
				instruction.offset < hlHi) {
				for (size_t i = 0; i < line.colors.size(); ++i)
					if (line.colors[i] < 0)
						line.colors[i] = 13;
			}
			line.isEntryPoint = entry && *entry == instruction.offset;
			lines.push_back(std::move(line));
		}
		return lines;
	}

	// Text decoding per the active Xlat table (byte glyphs, UTF-16LE
	// units for Unicode tables, UTF-8 sequences for the Utf-8 table).
	auto decodeRange = [&](size_t off, size_t len) -> std::string {
		std::string out;
		size_t end = std::min(doc_.size(), off + len);
		auto appendUtf8 = [&](uint32_t cp) {
			if (cp < 0x80) {
				out.push_back(static_cast<char>(cp));
			} else if (cp < 0x800) {
				out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
				out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
			} else {
				out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
				out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
				out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
			}
		};
		if (xlatIndex_ == 4 || xlatIndex_ == 5) {
			size_t want = xlatIndex_ == 4 ? 0 : 1;
			size_t p = off;
			if ((p & 1) != want)
				++p;
			for (; p + 1 < doc_.size() && p < end; p += 2) {
				uint32_t cp = doc_.byteAt(p)
					| (static_cast<uint32_t>(doc_.byteAt(p + 1)) << 8);
				// Custom codepage (F4, Unicode only): remap
				// single-byte codepoints through the chosen
				// single-byte table.
				if (xlatCustomCodepage_ >= 1 &&
					xlatCustomCodepage_ <= 3 &&
					cp >= 0x80 && cp <= 0xFF)
					cp = xlatCodepointFor(xlatCustomCodepage_,
						static_cast<uint8_t>(cp));
				if (cp >= 0x20 && cp != 0xFFFE && cp != 0xFFFF
					&& !(cp >= 0xD800 && cp <= 0xDFFF))
					appendUtf8(cp);
				else
					out.push_back('.');
			}
			return out;
		}
		if (xlatIndex_ == 6) {
			size_t i = off;
			while (i < end) {
				uint8_t b = doc_.byteAt(i);
				if (b < 0x80) {
					out.push_back(b >= 0x20 && b < 0x7f
						? static_cast<char>(b) : '.');
					++i;
					continue;
				}
				int need = b >= 0xF0 ? 4 : b >= 0xE0 ? 3
					: b >= 0xC0 ? 2 : 0;
				bool ok = need > 0 && i + static_cast<size_t>(need) <= end;
				if (ok) {
					for (int k = 1; k < need; ++k) {
						uint8_t cb = doc_.byteAt(i + static_cast<size_t>(k));
						if ((cb & 0xC0) != 0x80)
							ok = false;
					}
				}
				if (ok) {
					for (int k = 0; k < need; ++k)
						out.push_back(static_cast<char>(doc_.byteAt(i + static_cast<size_t>(k))));
					i += static_cast<size_t>(need);
				} else {
					out.push_back('.');
					++i;
				}
			}
			return out;
		}
		for (size_t i = 0; i < len && off + i < doc_.size(); ++i)
			out += xlatGlyph(doc_.byteAt(off + i));
		return out;
	};

	// Text view is always line-aware (rows are text lines per the
	// LnFeed mode); Wrap only continues long lines onto extra
	// rows, otherwise they are cut at the row width. Verified
	// against hiew32.exe live.
	if (mode_ == Mode::Text) {
		size_t cur = textRowStartFor(topOffset_);
		while (static_cast<int>(lines.size()) < visibleRows_
			&& cur <= doc_.size()) {
			size_t ls = textLineStart(cur);
			size_t ce = textLineContentEnd(ls);
			size_t len = ce > cur
				? std::min(static_cast<size_t>(bytesPerRow_), ce - cur) : 0;
			LineView line;
			line.offset = cur;
			line.address = displayAddressForOffset(cur);
			line.displayAddress = basedAddressForOffset(cur);
			line.displayOffset = static_cast<int64_t>(cur) +
				baseOffset_;
			line.length = len;
			line.colors.assign(len, -1);
			for (size_t i = 0; i < len; ++i)
				line.colors[i] = blockColorAt(cur + i);
			if (const SectionInfo* sec =
				executable_.sectionForOffset(cur))
				line.sectionName = sec->name;
			line.text = decodeRange(cur, len);
			lines.push_back(std::move(line));
			if (cur >= doc_.size())
				break;
			size_t nr = textNextRowStart(cur);
			if (nr <= cur)
				break;
			cur = nr;
		}
		return lines;
	}

	for (int row = 0; row < visibleRows_; ++row) {
		// Ctrl+Left/Right horizontal screen shift: rows start
		// colShift_ bytes into each row and show correspondingly fewer.
		size_t rowStart = topOffset_ +
			static_cast<size_t>(row) * static_cast<size_t>(bytesPerRow_);
		size_t offset = rowStart + std::min(colShift_,
			static_cast<size_t>(std::max(0, bytesPerRow_ - 1)));
		if (offset >= doc_.size())
			break;
		LineView line;
		line.offset = offset;
		line.address = displayAddressForOffset(offset);
		line.displayAddress = basedAddressForOffset(offset);
		line.displayOffset = static_cast<int64_t>(offset) +
			baseOffset_;
		line.length = std::min(static_cast<size_t>(bytesPerRow_) - colShift_,
			doc_.size() - offset);
		line.colors.assign(line.length, -1);
		for (size_t i = 0; i < line.length; ++i)
			line.colors[i] = blockColorAt(offset + i);
		if (const SectionInfo* sec =
			executable_.sectionForOffset(offset))
			line.sectionName = sec->name;
		if (mode_ == Mode::Text)
			line.text = decodeRange(offset, line.length);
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
	else {
		if (!anchor_)
			anchor_ = cursor_;
		blockClosed_ = false; // shift-extending reopens a frozen block
	}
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

Instruction Editor::decodeAtOffset(size_t offset, uint64_t addr) const {
	uint8_t buf[64];
	size_t avail = doc_.size() > offset
		? doc_.readRange(offset, buf, sizeof(buf)) : 0;
	Instruction ins = disassembler_.decodeArch(buf, avail, addr,
		static_cast<DisasmArch>(disasmArch_), disasmMode_, thumbMode_,
		signImmediate_, signDisplacement_, shortImmed_);
	ins.offset = offset;
	return ins;
}

void Editor::decodeNext(size_t offset) {
	if (offset >= doc_.size())
		return;
	// Hiew packs runs of single-byte NOPs (0x90) and INT3s
	// (0xCC) into rows of at most 15 bytes ("nop" / "int 3").
	// (x86 only: in ARM/ARM64 a 0x90 byte is part of a word.)
	if (disasmArch_ == 0 && (doc_.byteAt(offset) == 0x90
		|| doc_.byteAt(offset) == 0xCC)) {
		uint8_t pad = doc_.byteAt(offset);
		size_t len = 1;
		while (len < 15 && offset + len < doc_.size()
			&& doc_.byteAt(offset + len) == pad)
			++len;
		Instruction packed;
		packed.offset = offset;
		packed.size = len;
		packed.mnemonic = pad == 0xCC ? "int" : "nop";
		if (pad == 0xCC)
			packed.operands = "3";
		packed.valid = true;
		disasmCache_.push_back(std::move(packed));
		return;
	}
	uint8_t windowBuf[64];
	size_t avail = doc_.readRange(offset, windowBuf, sizeof(windowBuf));
	Instruction instruction = disassembler_.decodeArch(
		windowBuf, avail,
		displayAddressForOffset(offset),
		static_cast<DisasmArch>(disasmArch_), disasmMode_, thumbMode_,
		signImmediate_, signDisplacement_, shortImmed_);
	instruction.offset = offset;
	disasmCache_.push_back(std::move(instruction));
}

size_t Editor::instrIndexForOffset(size_t offset) {
	if (offset < disasmStartOffset_) {
		// Cursor landed before the decode anchor (e.g. following a
		// branch key --1 to an address above the entry-point anchor
		// the cache was decoded from). Re-anchor decoding at the
		// offset so the instruction is actually reachable/visible;
		// without this the page stays on the old anchor and the
		// jump looks like nothing happened.
		disasmStartOffset_ = offset;
		disasmCache_.clear();
		topInstr_ = 0;
	}
	ensureDisasmUpTo(offset);
	if (!disasmCache_.empty() && offset < disasmCache_[0].offset)
		return 0; // before the current decode anchor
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

void Editor::centerCursor() {
	// Hiew goto/search landing: the target row is placed in the
	// middle of the viewport (verified live in hiew32.exe; the
	// cursor highlight sits mid-screen after F5 goto).
	if (doc_.empty() || visibleRows_ <= 0) {
		ensureVisible();
		return;
	}
	int half = std::max(0, visibleRows_ / 2);
	if (mode_ == Mode::Disasm) {
		ensureDisasmVisible();
		size_t index = instrIndexForOffset(cursor_);
		topInstr_ = index > static_cast<size_t>(half)
			? index - static_cast<size_t>(half) : 0;
		ensureDisasmCount(topInstr_ +
			static_cast<size_t>(visibleRows_));
		return;
	}
	if (mode_ == Mode::Text) {
		topOffset_ = textRowAdvance(textRowStartFor(cursor_), -half);
		return;
	}
	size_t bpr = static_cast<size_t>(std::max(1, bytesPerRow_));
	size_t row = cursor_ / bpr;
	size_t topRow = row > static_cast<size_t>(half)
		? row - static_cast<size_t>(half) : 0;
	topOffset_ = topRow * bpr;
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
	if (mode_ == Mode::Text) {
		if (visibleRows_ <= 0) {
			topOffset_ = textRowStartFor(cursor_);
			return;
		}
		size_t cursorRow = textRowStartFor(cursor_);
		size_t topRow = textRowStartFor(topOffset_);
		if (cursorRow < topRow) {
			topOffset_ = cursorRow;
		} else {
			size_t cur = topRow;
			int rows = 0;
			while (cur < cursorRow && rows < visibleRows_) {
				size_t nr = textNextRowStart(cur);
				if (nr <= cur)
					break;
				cur = nr;
				++rows;
			}
			if (cur < cursorRow) {
				size_t t = cursorRow;
				for (int i = 0; i < visibleRows_ - 1; ++i) {
					size_t pr = textPrevRowStart(t);
					if (pr >= t)
						break;
					t = pr;
				}
				topOffset_ = t;
			}
		}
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
	// Keep the cursor inside the horizontally shifted window.
	size_t col = cursor_ % bpr;
	size_t vis = bpr - std::min(colShift_, bpr - 1);
	if (col < colShift_)
		colShift_ = col;
	else if (col >= colShift_ + vis)
		colShift_ = col - vis + 1;
}

void Editor::moveBy(long long delta, const KeyEvent& event) {
	if (doc_.empty())
		return;
	if (!event.shift)
		clearSelectionUnlessBlock();
	if (event.shift) {
		if (!anchor_)
			anchor_ = cursor_;
		blockClosed_ = false; // shift-extending reopens a frozen block
	}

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
	message_.clear(); // mouse action dismisses the status message
	if (doc_.empty()) {
		cursor_ = 0;
		return;
	}
	cursor_ = std::min(offset, doc_.size() - 1);
	clearSelection();
	ensureVisible();
}

void Editor::setSelectionAnchor(size_t offset) {
	if (!doc_.empty()) {
		anchor_ = std::min(offset, doc_.size() - 1);
		blockClosed_ = false; // mouse drag starts a live selection
	}
}

void Editor::gotoPercent(double fraction) {
	if (doc_.empty())
		return;
	double f = std::max(0.0, std::min(1.0, fraction));
	setCursorOffset(static_cast<size_t>(
		f * static_cast<double>(doc_.size() - 1)));
}

std::optional<uint64_t> Editor::branchTargetVa(
	const Instruction& ins) const {
	if (!ins.valid || doc_.empty())
		return std::nullopt;
	const std::string& m = ins.mnemonic;
	bool isBranch = m == "call" || m == "jmp"
		|| (!m.empty() && m[0] == 'j')
		|| m.rfind("loop", 0) == 0
		// ARM/ARM64 direct branches: b, bl, b.<cond>, cbz, cbnz,
		// tbz, tbnz (the latter take a register/bit before '#').
		|| m == "b" || m == "bl" || m.rfind("b.", 0) == 0
		|| m == "cbz" || m == "cbnz" || m == "tbz" || m == "tbnz";
	if (!isBranch)
		return std::nullopt;
	// Direct branches only: the first operand is an absolute
	// target in Hiew display form (".0004000C5"), legacy Capstone
	// form ("0x4000c5"), or ARM form ("#0x..."). Indirect/memory
	// operands are displacements, not targets.
	const std::string& ops = ins.operands;
	size_t b = ops.find_first_not_of(" \t");
	if (b == std::string::npos)
		return std::nullopt;
	if (m == "cbz" || m == "cbnz" || m == "tbz" || m == "tbnz") {
		// Target is the last '#' operand (register/bit precede it).
		size_t hash = ops.find_last_of('#');
		if (hash == std::string::npos)
			return std::nullopt;
		b = hash + 1;
	} else if (ops[b] == '#')
		++b;
	if (b < ops.size() && ops[b] == '.')
		++b;
	if (ops.compare(b, 2, "0x") == 0 || ops.compare(b, 2, "0X") == 0)
		b += 2;
	if (b >= ops.size()
		|| !std::isxdigit(static_cast<unsigned char>(ops[b])))
		return std::nullopt;
	uint64_t va = 0;
	size_t i = b;
	for (; i < ops.size(); ++i) {
		char c = ops[i];
		if (c == '`')
			continue; // 64-bit hi`lo separator
		int digit;
		if (c >= '0' && c <= '9')
			digit = c - '0';
		else if (c >= 'a' && c <= 'f')
			digit = c - 'a' + 10;
		else if (c >= 'A' && c <= 'F')
			digit = c - 'A' + 10;
		else
			break;
		va = va * 16 + static_cast<uint64_t>(digit);
	}
	// The token must end here (rejects register names like "eax"
	// whose hex-looking prefix would otherwise parse).
	if (i < ops.size()
		&& std::isalnum(static_cast<unsigned char>(ops[i])))
		return std::nullopt;
	return va;
}

std::optional<size_t> Editor::branchTarget(const Instruction& ins) const {
	auto va = branchTargetVa(ins);
	if (!va)
		return std::nullopt;
	if (executable_.valid()) {
		if (auto off = addressToFileOffset(executable_, *va)) {
			if (*off < doc_.size())
				return *off;
		}
		return std::nullopt;
	}
	if (*va < doc_.size())
		return static_cast<size_t>(*va);
	return std::nullopt;
}

std::optional<std::string> Editor::resolveVaName(uint64_t va) const {
	// User naming (per-buffer Names) wins, then import/export/symbol
	// tables parsed from the executable. Alt+F11 Naked hides the
	// latter (raw addresses instead), keeping user names.
	std::optional<size_t> off;
	if (executable_.valid())
		off = addressToFileOffset(executable_, va);
	else if (va < doc_.size())
		off = static_cast<size_t>(va);
	if (off) {
		auto it = names_.find(*off);
		if (it != names_.end() && !it->second.name.empty())
			return it->second.name;
	}
	if (naked_)
		return std::nullopt;
	for (const ImportInfo& imp : executable_.imports)
		if (imp.address == va && !imp.name.empty())
			return imp.name;
	for (const ExportInfo& ex : executable_.exports)
		if (ex.address == va && !ex.name.empty())
			return ex.name;
	for (const SymbolInfo& sym : executable_.symbols)
		if (sym.address == va && !sym.name.empty())
			return sym.name;
	return std::nullopt;
}

std::vector<Editor::BranchMark> Editor::visibleBranches() {
	std::vector<BranchMark> out;
	if (mode_ != Mode::Disasm || doc_.empty() || visibleRows_ <= 0)
		return out;
	ensureDisasmVisible();
	static const char* kKeys = "123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
	size_t ki = 0;
	for (size_t idx = topInstr_;
		idx < disasmCache_.size()
		&& idx < topInstr_ + static_cast<size_t>(visibleRows_)
		&& ki < 35;
		++idx) {
		const Instruction& ins = disasmCache_[idx];
		if (auto t = branchTarget(ins)) {
			out.push_back({ kKeys[ki++], ins.offset, *t, false });
		} else if (branchTargetVa(ins)) {
			// Absolute target outside the file: Hiew marks
			// it "--X" and assigns no shortcut key.
			out.push_back({ 'X', ins.offset, 0, true });
		}
	}
	return out;
}

void Editor::setCursorRow(int visibleRow) {
	message_.clear(); // mouse action dismisses the status message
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
	message_.clear(); // mouse action dismisses the status message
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

	if (mode_ == Mode::Text) {
		size_t newTop = textRowAdvance(textRowStartFor(topOffset_),
			delta);
		size_t curRow = textRowStartFor(cursor_);
		size_t col = cursor_ - curRow;
		topOffset_ = newTop;
		size_t lastRow = textRowAdvance(newTop,
			std::max(0, visibleRows_ - 1));
		auto clampToRow = [&](size_t rs) {
			size_t ls = textLineStart(rs);
			size_t ce = textLineContentEnd(ls);
			size_t maxOff = ce > ls ? ce - 1 : ls;
			return std::min(rs + col, maxOff);
		};
		if (curRow < newTop)
			cursor_ = clampToRow(newTop);
		else if (curRow > lastRow)
			cursor_ = clampToRow(lastRow);
		clampCursor();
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

void Editor::shiftScreen(int deltaCells) {
	if (doc_.empty() || deltaCells == 0)
		return;
	message_.clear(); // mouse action dismisses the status message
	if (mode_ == Mode::Disasm) {
		opcodePad_ = std::max(0, std::min(40,
			opcodePad_ + deltaCells));
		return;
	}
	if (mode_ == Mode::Text) {
		moveBy(deltaCells, KeyEvent());
		return;
	}
	// Hex: shift colShift_ by the drag delta (bytes), moving
	// the cursor with it clamped inside its row, mirroring
	// Ctrl+Right/Ctrl+Left.
	size_t bpr = static_cast<size_t>(bytesPerRow_);
	if (bpr == 0)
		return;
	long long ns = static_cast<long long>(colShift_) + deltaCells;
	ns = std::max(0LL, std::min(ns, static_cast<long long>(bpr) - 1));
	long long actual = ns - static_cast<long long>(colShift_);
	if (actual == 0)
		return;
	colShift_ = static_cast<size_t>(ns);
	size_t rowStart = (cursor_ / bpr) * bpr;
	size_t rowEnd = std::min(rowStart + bpr, doc_.size()) - 1;
	long long nc = static_cast<long long>(cursor_) + actual;
	cursor_ = static_cast<size_t>(std::max(
		static_cast<long long>(rowStart),
		std::min(nc, static_cast<long long>(rowEnd))));
	ensureVisible();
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
		if (!disassembler_.available())
			message_ = "Capstone library not loaded "
				"(Code view shows .byte rows)";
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
	selectionBounds(&lo, &hi); // no-op without a block
	std::ofstream out(path, std::ios::binary | std::ios::trunc);
	if (!out)
		return false;
	{
		std::array<uint8_t, 64 * 1024> buf;
		for (size_t off = lo; off <= hi;) {
			size_t chunk = std::min(buf.size(), hi - off + 1);
			size_t got = doc_.readRange(off, buf.data(), chunk);
			if (got == 0)
				break;
			out.write(reinterpret_cast<const char*>(buf.data()),
				static_cast<std::streamsize>(got));
			off += got;
		}
	}
	out.flush();
	return static_cast<bool>(out);
}

std::vector<Editor::KeyBarItem> Editor::mainKeyBar(
	BarModifier modifier) const {
	// Bars copied from Hiew 8.x screenshots (hiewdocs demos):
	// read Hex/Text F6 = DatRef, read Code F6 = Refer, and the
	// completely different edit-mode bar (Undo/Byte/Word/Dword/
	// Crypt/Xor/Update/Trunc, with Asm on F2 only in code view).
	// While Alt/Ctrl/Shift is held, Hiew swaps in that modifier's
	// F-key labels (label sets from hiew.txt [Hex]/[Code]/[Text]/
	// [HexEdit]/[CodeEdit], checked against Hiew 8.44 screenshots:
	// Code Alt F5 = OrdLdr, F9 = 1byte).
	if (editMode_) {
		bool code = mode_ == Mode::Disasm;
		if (modifier == BarModifier::Alt) {
			if (code)
				return {
					{ 1, "", false }, { 2, "NOPs", true },
					{ 3, "", false }, { 4, "", false },
					{ 5, "", false }, { 6, "", false },
					{ 7, "", false }, { 8, "Table", true },
					{ 9, "", false }, { 10, "", false },
					{ 11, "", false }, { 12, "", false },
				};
			return {
				{ 1, "", false }, { 2, "", false },
				{ 3, "Dword", true }, { 4, "Qword", true },
				{ 5, "", false }, { 6, "", false },
				{ 7, "", false }, { 8, "Table", true },
				{ 9, "", false }, { 10, "", false },
				{ 11, "", false }, { 12, "", false },
			};
		}
		if (modifier == BarModifier::Ctrl) {
			return {
				{ 1, "", false }, { 2, "", false },
				{ 3, "", false }, { 4, "", false },
				{ 5, "", false }, { 6, "", false },
				{ 7, "CrySet", true }, { 8, "", false },
				{ 9, "", false }, { 10, "", false },
				{ 11, "", false }, { 12, "", false },
			};
		}
		if (modifier == BarModifier::Shift) {
			return {
				{ 1, "", false }, { 2, "", false },
				{ 3, "", false }, { 4, "", false },
				{ 5, "", false }, { 6, "", false },
				{ 7, "", false }, { 8, "", false },
				{ 9, "", false }, { 10, "", false },
				{ 11, "", false }, { 12, "", false },
			};
		}
		return {
			{ 1, "Help", true }, { 2, code ? "Asm" : "", code },
			{ 3, "Undo", true }, { 4, "Byte", bitsEdit_ && bitsUnit_ == 1 },
			{ 5, "Word", bitsEdit_ && bitsUnit_ == 2 },
			{ 6, "Dword", bitsEdit_ && bitsUnit_ == 4 },
			{ 7, "Crypt", true }, { 8, "Xor", true },
			{ 9, "Update", true }, { 10, "Trunc", true },
			{ 11, "", false }, { 12, "", false },
		};
	}
	bool code = mode_ == Mode::Disasm;
	bool text = mode_ == Mode::Text;
	switch (modifier) {
	case BarModifier::Alt:
		if (code)
			return {
				{ 1, "Global", true }, { 2, "FilBlk", true },
				{ 3, "", false }, { 4, "ReLoad", true },
				{ 5, "OrdLdr", false }, { 6, "String", true },
				{ 7, "Direct", true }, { 8, "Table", true },
				{ 9, "1byte", !scanStepCommand_ }, { 10, "Leave", true },
				{ 11, "Naked", naked_ }, { 12, "AddNam", true },
			};
		return {
			{ 1, "Global", true }, { 2, "FilBlk", true },
			{ 3, "CryBlk", true }, { 4, "ReLoad", true },
			{ 5, "", false }, { 6, "String", true },
			{ 7, "Direct", true }, { 8, "Table", true },
			{ 9, "", false }, { 10, "Leave", true },
			{ 11, "", false }, { 12, "AddNam", true },
		};
	case BarModifier::Ctrl:
		if (code)
			return {
				{ 1, "OpSize", true }, { 2, "GetBlk", true },
				{ 3, "Replac", true }, { 4, "ReRead", true },
				{ 5, "Base", true }, { 6, "NextRf", true },
				{ 7, "Other", true }, { 8, "", false },
				{ 9, "FilArg", true }, { 10, "SavSta", true },
				{ 11, "PrvFil", true }, { 12, "NxtFil", true },
			};
		return {
			{ 1, "", false }, { 2, "GetBlk", true },
			{ 3, "Replac", true }, { 4, "ReRead", true },
			{ 5, "Base", true }, { 6, text ? "Tab" : "", text },
			{ 7, "Other", true }, { 8, "", false },
			{ 9, "FilArg", true }, { 10, "SavSta", true },
			{ 11, "PrvFil", true }, { 12, "NxtFil", true },
		};
	case BarModifier::Shift:
		if (code)
			return {
				{ 1, "DisAsm", true }, { 2, "DelBlk", true },
				{ 3, "Insert", true }, { 4, "PrtBlk", true },
				{ 5, "CpyBlk", true }, { 6, "MovBlk", true },
				{ 7, "NextSr", true }, { 8, "", false },
				{ 9, "OffTbl", true }, { 10, "GoCurs", true },
				{ 11, "", false }, { 12, "AddNam", true },
			};
		return {
			{ 1, "", false }, { 2, "DelBlk", true },
			{ 3, "Insert", true }, { 4, "PrtBlk", true },
			{ 5, "CpyBlk", true }, { 6, "MovBlk", true },
			{ 7, "NextSr", true }, { 8, "", false },
			{ 9, "OffTbl", true }, { 10, "GoCurs", true },
			{ 11, "Jump", true }, { 12, "AddNam", true },
		};
	case BarModifier::None:
		break;
	}
	if (text) {
		// Hiew Text read bar: F2 toggles Wrap (label names the
		// action), F6 LnFeed, F8 Table; F12 blank (verified
		// against hiew32.exe 8.44 live).
		return {
			{ 1, "Help", true },
			{ 2, textWrap_ ? "Unwrap" : "Wrap", true },
			{ 3, "", false }, { 4, "Mode", true },
			{ 5, "Goto", true }, { 6, "LnFeed", true },
			{ 7, "Search", true }, { 8, "Table", true },
			{ 9, "Files", true }, { 10, "Quit", true },
			{ 11, "Hem", false }, { 12, "", false },
		};
	}
	return {
		{ 1, "Help", true }, { 2, "PutBlk", true },
		{ 3, "Edit", true }, { 4, "Mode", true },
		{ 5, "Goto", true }, { 6, code ? "Refer" : "DatRef", true },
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
	promptCursor_ = dialogInput_.size();
	if (kind == Dialog::Help)
		helpIndex_ = 0;
}

void Editor::closeDialog() {
	dialog_ = Dialog::None;
	dialogInput_.clear();
	asmReplaceAll_ = false;
}

void Editor::runGoto(const std::string& input) {
	uint64_t value = 0;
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
			centerCursor();
			message_ = "VA " + hexU64(value, true);
			return;
		}
	}
	cursor_ = static_cast<size_t>(std::min<uint64_t>(value,
		static_cast<uint64_t>(doc_.size() - 1)));
	clearSelection();
	centerCursor();
	message_ = "Offset " + hexOffset(cursor_);
}

void Editor::runGotoInput(const std::string& input) {
	// Hiew F5: hex by default, 't' suffix = decimal, '+n'/'-n' relative,
	// '.addr' = virtual address. Store the pre-jump location first so
	// Backspace returns here.
	if (input.empty())
		return;
	pushHistory(cursor_);
	if (gotoHistory_.empty() || gotoHistory_.back() != input)
		gotoHistory_.push_back(input);
	if (gotoHistory_.size() > 64)
		gotoHistory_.erase(gotoHistory_.begin());
	gotoHistoryIndex_ = gotoHistory_.size();
	// Hiew 8.90: '$' in Goto stands for the calculator result
	// (Alt+= state). Substitute it as a 0x-hex number before
	// parsing so $, +$, .$ etc. all work through the normal
	// absolute/relative/VA paths below.
	std::string effective = input;
	if (effective.find('$') != std::string::npos) {
		std::string hex = hexU64(calcResult_, false);
		std::string replaced;
		for (char c : effective) {
			if (c == '$')
				replaced += hex;
			else
				replaced += c;
		}
		effective = replaced;
	}
	char kind = effective[0];
	std::string digits = effective;
	// Hiew number syntax: hex by default; suffixes h=hex, t=decimal,
	// o=octal, i=binary; prefix 0x=hex, leading 0 (all octal digits)
	// = octal.
	long long base = 16;
	bool baseSet = false;
	if (!digits.empty()) {
		char last = digits.back();
		if (last == 'h' || last == 'H') { base = 16; baseSet = true; }
		else if (last == 't' || last == 'T') { base = 10; baseSet = true; }
		else if (last == 'o' || last == 'O') { base = 8; baseSet = true; }
		else if (last == 'i' || last == 'I') { base = 2; baseSet = true; }
		if (baseSet)
			digits.pop_back();
	}
	auto parseNum = [&](const std::string& raw, uint64_t* out) -> bool {
		std::string text = raw;
		long long b = base;
		bool set = baseSet;
		if (!set && text.size() > 2 && text[0] == '0'
			&& (text[1] == 'x' || text[1] == 'X')) {
			b = 16;
			set = true;
			text = text.substr(2);
		} else if (!set && text.size() > 1 && text[0] == '0') {
			bool allOctal = true;
			for (char c : text)
				if (c < '0' || c > '7')
					allOctal = false;
			if (allOctal) {
				b = 8;
				set = true;
			}
		}
		if (text.empty())
			return false;
		uint64_t result = 0;
		for (char c : text) {
			int digit;
			if (c >= '0' && c <= '9')
				digit = c - '0';
			else if (b == 16 && c >= 'a' && c <= 'f')
				digit = c - 'a' + 10;
			else if (b == 16 && c >= 'A' && c <= 'F')
				digit = c - 'A' + 10;
			else
				return false;
			if (digit >= b)
				return false;
			result = result * static_cast<uint64_t>(b) +
				static_cast<uint64_t>(digit);
		}
		*out = result;
		return true;
	};

	if (kind == '*') {
		// Basing: *XX sets the base so the current offset
		// displays as XX (base = XX - cursor).
		uint64_t want = 0;
		if (!parseNum(digits.substr(1), &want)) {
			showMessage("Invalid base: " + input);
			return;
		}
		recordBase(static_cast<int64_t>(want) -
			static_cast<int64_t>(cursor_));
		message_ = "New base " +
			hexU64(static_cast<uint64_t>(baseOffset_), false);
		return;
	}
	if (kind == '+' || kind == '-') {
		uint64_t delta = 0;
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
		centerCursor();
		message_ = "Offset " + hexOffset(cursor_);
		return;
	}
	if (kind == '.') {
		uint64_t va = 0;
		if (!parseNum(digits.substr(1), &va)) {
			showMessage("Invalid address: " + input);
			return;
		}
		if (executable_.valid()) {
			if (auto off = addressToFileOffset(executable_, va)) {
				cursor_ = std::min(*off, doc_.size() - 1);
				clearSelection();
				centerCursor();
				message_ = "VA " + hexU64(va, true);
				return;
			}
			showMessage("Address not mapped: " + input);
			return;
		}
		char buf[32];
		std::snprintf(buf, sizeof(buf), "%08llX",
			static_cast<unsigned long long>(va));
		runGoto(buf);
		return;
	}
	{
		uint64_t value = 0;
		if (!parseNum(digits, &value)) {
			showMessage("Invalid offset: " + input);
			return;
		}
		char buf[32];
		std::snprintf(buf, sizeof(buf), "%08llX",
			static_cast<unsigned long long>(value));
		runGoto(buf);
	}
}

void Editor::runSearch(const std::string& input) {
	runSearchMode(input, -1);
}

void Editor::runSearchMode(const std::string& input, int mode) {
	searchFailed_ = false;
	lastSearchText_ = input;
	// Pattern compilation: the dialog Hex field forces hex
	// nibbles, the ASCII field forces text/wildcards; internal
	// repeats (mode -1) sniff hex first, then text wildcards,
	// then plain hex, then raw text bytes.
	std::vector<int> nibbles;
	bool hexMode = false;
	if (mode == 1) {
		hexMode = compileHexNibbles(input, &nibbles);
		if (!hexMode) {
			showMessage("Invalid search pattern");
			return;
		}
	} else if (mode == -1) {
		hexMode = compileHexNibbles(input, &nibbles);
	}
	std::vector<WildTok> wild;
	bool useWild = false;
	std::vector<uint8_t> pattern;
	size_t minLen = 0;
	if (hexMode) {
		minLen = nibbles.size() / 2;
		lastSearch_.clear();
		for (size_t i = 0; i + 1 < nibbles.size(); i += 2) {
			int hiN = nibbles[i] < 0 ? 0 : nibbles[i];
			int loN = nibbles[i + 1] < 0 ? 0 : nibbles[i + 1];
			lastSearch_.push_back(
				static_cast<uint8_t>((hiN << 4) | loN));
			pattern.push_back(lastSearch_.back());
		}
	} else if (hasWildMeta(input)) {
		if (xlatIndex_ >= 1 && xlatIndex_ <= 3) {
			auto enc = xlatEncodeText(input);
			wild = compileWild(std::string(
				reinterpret_cast<const char*>(enc.data()),
				enc.size()));
		} else {
			wild = compileWild(input);
		}
		useWild = true;
		for (const WildTok& t : wild)
			if (t.kind != 2)
				++minLen;
		if (wild.empty()) {
			showMessage("Invalid search pattern");
			return;
		}
		lastSearch_.assign(input.begin(), input.end());
	} else {
		bool parsedHex = mode != 0
			&& parseHexPattern(input, &pattern);
		if (!parsedHex)
			pattern = xlatEncodeText(input);
		if (pattern.empty()) {
			showMessage("Invalid search pattern");
			return;
		}
		minLen = pattern.size();
		lastSearch_ = pattern;
	}

	if (doc_.size() < minLen) {
		searchFailed_ = true;
		showMessage("Target not found");
		return;
	}
	// Search scope (dialog F4): whole file, or the marked block.
	size_t lo = 0, hi = doc_.size();
	if (searchBlockScope_) {
		size_t blo = 0, bhi = 0;
		if (selectionBounds(&blo, &bhi)) {
			lo = blo;
			hi = bhi + 1;
		}
	}
	// Case-insensitive text search (dialog noCase toggle):
	// match against a folded copy of document/pattern.
	// Paged documents search through byteAt/readRange
	// instead (no whole-file fold copy or haystack).
	bool paged = doc_.isPaged();
	auto foldByte = [](uint8_t b) {
		return (b >= 'A' && b <= 'Z')
			? static_cast<uint8_t>(b + 32) : b;
	};
	std::vector<uint8_t> foldedDoc;
	const std::vector<uint8_t>* hay = nullptr;
	if (!paged) {
		hay = &doc_.data();
		if (searchNoCase_ && !hexMode) {
			foldedDoc = doc_.data();
			for (uint8_t& b : foldedDoc)
				b = foldByte(b);
			hay = &foldedDoc;
		}
	}
	if (searchNoCase_ && !hexMode) {
		if (useWild) {
			for (WildTok& t : wild) {
				if (t.kind == 0) {
					t.ch = foldByte(t.ch);
				} else if (t.kind == 3) {
					bool ns[256] = {};
					for (int b = 0; b < 256; ++b)
						if (t.set[b])
							ns[foldByte(
								static_cast<uint8_t>(b))] = true;
					for (int b = 0; b < 256; ++b)
						t.set[b] = ns[b];
				}
			}
		} else {
			for (uint8_t& b : pattern)
				b = foldByte(b);
		}
	}
	auto matchesAt = [&](size_t pos, size_t* spanOut) {
		if (searchParity_ >= 0 && pos % 2 != static_cast<size_t>(searchParity_))
			return false;
		if (hexMode) {
			if (pos + minLen > hi)
				return false;
			for (size_t i = 0; i < nibbles.size(); ++i) {
				if (nibbles[i] < 0)
					continue;
				uint8_t byte = doc_.byteAt(pos + i / 2);
				int nib = (i % 2 == 0) ? (byte >> 4) : (byte & 0xF);
				if (nib != nibbles[i])
					return false;
			}
			*spanOut = minLen;
			return true;
		}
		if (useWild) {
			if (paged) {
				// Windowed wildcard match: read a
				// window at pos and let wildMatchAt
				// work on it, doubling the window
				// (a '*' span may reach further) until
				// the match is decided or the window
				// covers the rest of the search area.
				size_t availTotal = hi - pos;
				size_t win = std::min<size_t>(availTotal, 64 * 1024);
				std::vector<uint8_t> window;
				while (true) {
					window.resize(win);
					doc_.readRange(pos, window.data(), win);
					if (wildMatchAt(wild, window.data(), win,
							spanOut))
						return true;
					if (win >= availTotal)
						return false;
					win = std::min(availTotal, win * 2);
				}
			}
			return wildMatchAt(wild, hay->data() + pos,
				hi - pos, spanOut);
		}
		if (pos + pattern.size() > hi)
			return false;
		*spanOut = pattern.size();
		if (paged) {
			for (size_t i = 0; i < pattern.size(); ++i) {
				uint8_t b = doc_.byteAt(pos + i);
				if (searchNoCase_)
					b = foldByte(b);
				if (b != pattern[i])
					return false;
			}
			return true;
		}
		return std::equal(pattern.begin(), pattern.end(),
			hay->begin() + static_cast<long>(pos));
	};
	// Alt+F9 ScanStep: in Code view with command stepping,
	// candidates advance instruction-by-instruction through
	// the decoded cache (byte stepping otherwise).
	auto instrStepFwd = [&](size_t pos) -> size_t {
		if (!scanStepCommand_ || mode_ != Mode::Disasm ||
			pos >= doc_.size())
			return 1;
		ensureDisasmUpTo(pos);
		size_t loI = 0, hiI = disasmCache_.size();
		while (loI < hiI) {
			size_t mid = (loI + hiI) / 2;
			if (disasmCache_[mid].offset < pos)
				loI = mid + 1;
			else
				hiI = mid;
		}
		if (loI < disasmCache_.size() &&
			disasmCache_[loI].offset == pos)
			return std::max<size_t>(disasmCache_[loI].size, 1);
		return 1;
	};
	auto instrStepBwd = [&](size_t pos) -> size_t {
		if (!scanStepCommand_ || mode_ != Mode::Disasm ||
			pos == 0 || pos >= doc_.size())
			return 1;
		ensureDisasmUpTo(pos);
		size_t loI = 0, hiI = disasmCache_.size();
		while (loI < hiI) {
			size_t mid = (loI + hiI) / 2;
			if (disasmCache_[mid].offset <= pos)
				loI = mid + 1;
			else
				hiI = mid;
		}
		if (loI == 0)
			return 1;
		const Instruction& ins = disasmCache_[loI - 1];
		if (pos == ins.offset) {
			if (loI >= 2) {
				const Instruction& prev = disasmCache_[loI - 2];
				return std::max<size_t>(pos - prev.offset, 1);
			}
			return 1;
		}
		return std::max<size_t>(pos - ins.offset, 1);
	};
	std::optional<size_t> found;
	size_t foundSpan = 0;
	if (!searchReverse_) {
		size_t start = std::min(std::max(cursor_ + 1, lo), hi);
		for (size_t pass = 0; pass < 2 && !found; ++pass) {
			size_t begin = pass == 0 ? start : lo;
			size_t end = pass == 0 ? hi : start;
			for (size_t pos = begin; pos < end;
				pos += instrStepFwd(pos)) {
				size_t span = 0;
				if (matchesAt(pos, &span)) {
					found = pos;
					foundSpan = span;
					break;
				}
			}
		}
	} else {
		// Backwards from just before the cursor, wrapping to the end.
		long long startPos = static_cast<long long>(cursor_) - 1;
		for (int pass = 0; pass < 2 && !found; ++pass) {
			long long begin = pass == 0 ? startPos
				: static_cast<long long>(hi) - 1;
			long long end = pass == 0
				? static_cast<long long>(lo) - 1 : startPos;
			for (long long pos = begin; pos > end;
				pos -= static_cast<long long>(instrStepBwd(
					pos <= 0 ? size_t(0)
						: static_cast<size_t>(pos)))) {
				if (pos < 0)
					continue;
				size_t span = 0;
				if (matchesAt(static_cast<size_t>(pos), &span)) {
					found = static_cast<size_t>(pos);
					foundSpan = span;
					break;
				}
			}
		}
	}
	if (!found) {
		searchFailed_ = true;
		// Hiew: red "Target not found" popup, and the cursor
		// ends at the file end (forward) or start (backward),
		// with no dangling match selection.
		clearSelection();
		if (!doc_.empty())
			cursor_ = searchReverse_ ? 0 : doc_.size() - 1;
		showMessage("Target not found");
		return;
	}
	pushHistory(cursor_);
	cursor_ = *found;
	lastFoundOffset_ = *found;
	// Hiew highlights the whole match in Text view (selection
	// covers it); in Hex/Code only the cursor cell is boxed.
	if (mode_ == Mode::Text && foundSpan > 1) {
		anchor_ = *found + foundSpan - 1;
		blockClosed_ = false;
	}
	else
		clearSelection();
	centerCursor();
	message_ = "Found at " + hexOffset(cursor_);
}

void Editor::toggleSearchField() {
	// Search dialog Tab/Up/Down: switch ASCII <-> Hex field,
	// converting the pattern between text and hex pairs. In
	// unicode parity modes it also toggles case (hiew.txt).
	if (!searchHexFocus_) {
		if (!hasWildMeta(dialogInput_))
			dialogInput_ = hexPattern(
				xlatEncodeText(dialogInput_));
		searchHexFocus_ = true;
	} else {
		std::vector<uint8_t> bytes;
		if (parseHexPattern(dialogInput_, &bytes)) {
			std::string text;
			for (uint8_t b : bytes)
				text += cp437Glyph(b);
			dialogInput_ = text;
		}
		searchHexFocus_ = false;
	}
	if (searchParity_ >= 0)
		searchNoCase_ = !searchNoCase_;
}

void Editor::cycleReplaceField(int dir) {
	auto& cur = (replaceFocus_ == 0 ? replacePatternText_
		: replaceFocus_ == 1 ? replaceSearchHexText_
		: replaceFocus_ == 2 ? replaceValueText_
		: replaceReplHexText_);
	cur = dialogInput_;
	int from = replaceFocus_;
	if (from == 1) {
		std::vector<uint8_t> b;
		if (parseHexPattern(replaceSearchHexText_, &b)) {
			std::string t;
			for (uint8_t x : b)
				t += cp437Glyph(x);
			replacePatternText_ = t;
		}
		replaceSearchHex_ = true;
	} else if (from == 3) {
		std::vector<uint8_t> b;
		if (parseHexPattern(replaceReplHexText_, &b)) {
			std::string t;
			for (uint8_t x : b)
				t += cp437Glyph(x);
			replaceValueText_ = t;
		}
		replaceReplHex_ = true;
	} else if (from == 0) {
		replaceSearchHex_ = false;
	} else if (from == 2) {
		replaceReplHex_ = false;
	}
	int to = (replaceFocus_ + dir) % 4;
	if (to < 0)
		to += 4;
	if (to == 1 && !hasWildMeta(replacePatternText_))
		replaceSearchHexText_ = hexPattern(
			xlatEncodeText(replacePatternText_));
	if (to == 3 && !hasWildMeta(replaceValueText_))
		replaceReplHexText_ = hexPattern(
			xlatEncodeText(replaceValueText_));
	replaceFocus_ = to;
	dialogInput_ = (to == 0 ? replacePatternText_
		: to == 1 ? replaceSearchHexText_
		: to == 2 ? replaceValueText_
		: replaceReplHexText_);
	if (searchParity_ >= 0)
		searchNoCase_ = !searchNoCase_;
}

void Editor::runSearchAssembler(const std::string& input) {
	searchFailed_ = false;
	// Search-dialog F7: call the assembler to search for an
	// instruction. Best-effort: decode at each offset and compare
	// "mnemonic operands" (case-insensitive) with the typed text.
	std::string want = lowerAscii(input);
	// Collapse whitespace runs.
	std::string norm;
	bool lastSpace = true;
	for (char c : want) {
		if (std::isspace(static_cast<unsigned char>(c))) {
			if (!lastSpace)
				norm.push_back(' ');
			lastSpace = true;
		} else {
			norm.push_back(c);
			lastSpace = false;
		}
	}
	while (!norm.empty() && norm.back() == ' ')
		norm.pop_back();
	if (norm.empty() || doc_.empty()) {
		showMessage("Invalid instruction pattern");
		return;
	}
	std::string mnemonic = norm.substr(0, norm.find(' '));
	auto candidateAt = [&](size_t pos) -> std::string {
		Instruction ins = decodeAtOffset(pos,
			displayAddressForOffset(pos));
		if (!ins.valid)
			return std::string();
		std::string cand = lowerAscii(ins.mnemonic);
		std::string ops = lowerAscii(ins.operands);
		std::string opsNorm;
		bool lastSp = true;
		for (char c : ops) {
			if (std::isspace(static_cast<unsigned char>(c))) {
				if (!lastSp)
					opsNorm.push_back(' ');
				lastSp = true;
			} else {
				opsNorm.push_back(c);
				lastSp = false;
			}
		}
		while (!opsNorm.empty() && opsNorm.back() == ' ')
			opsNorm.pop_back();
		if (!opsNorm.empty())
			cand += " " + opsNorm;
		return cand;
	};
	std::optional<size_t> found;
	size_t n = doc_.size();
	for (size_t step = 1; step <= n && !found; ++step) {
		size_t pos = searchReverse_
			? (cursor_ + n - step % n) % n
			: (cursor_ + step) % n;
		std::string cand = candidateAt(pos);
		bool mnemonicOnly = norm.find(' ') == std::string::npos;
		if (!cand.empty() && (cand == norm
			|| (mnemonicOnly
				&& cand.compare(0, mnemonic.size(), mnemonic) == 0
				&& (cand.size() == mnemonic.size()
					|| cand[mnemonic.size()] == ' '))))
			found = pos;
	}
	if (!found) {
		searchFailed_ = true;
		message_ = "Instruction not found: " + input;
		return;
	}
	pushHistory(cursor_);
	cursor_ = *found;
	lastFoundOffset_ = *found;
	mode_ = Mode::Disasm;
	disasmStartOffset_ = preferredDisasmStart();
	disasmCache_.clear();
	topInstr_ = 0;
	clearSelection();
	ensureVisible();
	message_ = "Found at " + hexOffset(cursor_);
}

bool Editor::parseCryptCmd(const std::string& line, CryptCmd* out) const {
	out->mn.clear();
	out->args.clear();
	std::string t = trimStr(line);
	if (t.empty())
		return true;
	size_t sp = t.find_first_of(" \t");
	out->mn = lowerAscii(sp == std::string::npos ? t : t.substr(0, sp));
	std::string rest = sp == std::string::npos ? std::string()
		: trimStr(t.substr(sp + 1));
	std::vector<std::string> parts;
	if (!rest.empty()) {
		size_t begin = 0;
		for (size_t i = 0; i <= rest.size(); ++i) {
			if (i == rest.size() || rest[i] == ',') {
				parts.push_back(trimStr(rest.substr(begin, i - begin)));
				begin = i + 1;
			}
		}
	}
	for (const std::string& p : parts) {
		CryptOp op;
		if (auto r = parseRegName(p)) {
			op.isReg = true;
			op.regIndex = r->index;
			op.regSize = r->size;
			op.regShift = r->shift;
		} else if (parseHiewNumber(p, &op.imm)) {
			op.isReg = false;
		} else {
			return false;
		}
		out->args.push_back(op);
	}
	const std::string& mn = out->mn;
	auto isReg = [&](size_t i) { return out->args[i].isReg; };
	if (mn == "mov" || mn == "xor" || mn == "add" || mn == "sub"
		|| mn == "rol" || mn == "ror" || mn == "and" || mn == "or")
		return out->args.size() == 2 && isReg(0);
	if (mn == "xchg")
		return out->args.size() == 2 && isReg(0) && isReg(1);
	if (mn == "neg")
		return out->args.size() == 1 && isReg(0);
	if (mn == "mul" || mn == "div" || mn == "idiv")
		return out->args.size() == 1;
	if (mn == "loop")
		return out->args.size() == 1 && !isReg(0);
	return false;
}

int Editor::validateCryptProgram() const {
	for (size_t i = 0; i < cryptProgram_.size(); ++i) {
		CryptCmd cmd;
		if (!parseCryptCmd(cryptProgram_[i], &cmd))
			return static_cast<int>(i);
		if (cmd.mn == "loop") {
			uint64_t target = cmd.args.empty() ? 0 : cmd.args[0].imm;
			if (target < 1 || target > cryptProgram_.size())
				return static_cast<int>(i);
		}
	}
	return -1;
}

bool Editor::cryptExecOne(const CryptCmd& cmd, std::string* err) {
	auto maskFor = [](const CryptOp& op) -> uint64_t {
		if (op.regSize >= 8)
			return ~0ULL;
		return (1ULL << (op.regSize * 8)) - 1;
	};
	auto getOp = [&](const CryptOp& op) -> uint64_t {
		if (!op.isReg)
			return op.imm;
		return (cryptRegs_[op.regIndex] >> op.regShift) & maskFor(op);
	};
	auto setReg = [&](const CryptOp& op, uint64_t v) {
		uint64_t mask = maskFor(op) << op.regShift;
		cryptRegs_[op.regIndex] =
			(cryptRegs_[op.regIndex] & ~mask) | ((v << op.regShift) & mask);
	};
	const std::string& mn = cmd.mn;
	if (mn == "mov") {
		setReg(cmd.args[0], getOp(cmd.args[1]));
	} else if (mn == "xor") {
		setReg(cmd.args[0], getOp(cmd.args[0]) ^ getOp(cmd.args[1]));
	} else if (mn == "add") {
		setReg(cmd.args[0], getOp(cmd.args[0]) + getOp(cmd.args[1]));
	} else if (mn == "sub") {
		setReg(cmd.args[0], getOp(cmd.args[0]) - getOp(cmd.args[1]));
	} else if (mn == "and") {
		setReg(cmd.args[0], getOp(cmd.args[0]) & getOp(cmd.args[1]));
	} else if (mn == "or") {
		setReg(cmd.args[0], getOp(cmd.args[0]) | getOp(cmd.args[1]));
	} else if (mn == "rol" || mn == "ror") {
		int bits = cmd.args[0].regSize * 8;
		uint64_t v = getOp(cmd.args[0]);
		unsigned sh = static_cast<unsigned>(getOp(cmd.args[1]) & (bits - 1));
		uint64_t mask = bits >= 64 ? ~0ULL : ((1ULL << bits) - 1);
		v &= mask;
		if (sh) {
			v = mn == "rol"
				? ((v << sh) | (v >> (bits - sh))) & mask
				: ((v >> sh) | (v << (bits - sh))) & mask;
		}
		setReg(cmd.args[0], v);
	} else if (mn == "xchg") {
		uint64_t a = getOp(cmd.args[0]);
		uint64_t b = getOp(cmd.args[1]);
		setReg(cmd.args[0], b);
		setReg(cmd.args[1], a);
	} else if (mn == "neg") {
		setReg(cmd.args[0], 0 - getOp(cmd.args[0]));
	} else if (mn == "mul") {
		uint64_t res = static_cast<uint32_t>(cryptRegs_[0])
			* static_cast<uint32_t>(getOp(cmd.args[0]));
		cryptRegs_[0] = res;
		cryptRegs_[2] = res >> 32;
	} else if (mn == "div" || mn == "idiv") {
		uint64_t op = getOp(cmd.args[0]);
		if (op == 0) {
			*err = "division by zero in Crypt";
			return false;
		}
		if (mn == "div") {
			uint64_t divisor = op;
			cryptRegs_[2] = cryptRegs_[0] % divisor;
			cryptRegs_[0] /= divisor;
		} else {
			int64_t divisor = static_cast<int64_t>(op);
			int64_t a = static_cast<int64_t>(cryptRegs_[0]);
			int64_t q = divisor == -1 && a == INT64_MIN ? a : a / divisor;
			int64_t r = divisor == -1 && a == INT64_MIN ? 0 : a % divisor;
			cryptRegs_[0] = static_cast<uint64_t>(q);
			cryptRegs_[2] = static_cast<uint64_t>(r);
		}
	} else if (mn == "loop") {
		// Handled by the apply loop (pc control), not here.
	} else {
		*err = "unknown Crypt command '" + mn + "'";
		return false;
	}
	return true;
}

bool Editor::applyCryptProgram() {
	int bad = validateCryptProgram();
	if (bad >= 0) {
		message_ = "Crypt error on line " + std::to_string(bad + 1);
		return false;
	}
	if (doc_.empty())
		return false;
	std::vector<CryptCmd> cmds;
	for (const std::string& line : cryptProgram_) {
		CryptCmd cmd;
		parseCryptCmd(line, &cmd);
		cmds.push_back(std::move(cmd));
	}
	size_t lo = cursor_, hi = cursor_;
	if (!selectionBounds(&lo, &hi)) {
		hi = std::min(cursor_ + static_cast<size_t>(cryptSize_) - 1,
			doc_.size() - 1);
	}
	std::memset(cryptRegs_, 0, sizeof(cryptRegs_));
	size_t unit = static_cast<size_t>(std::max(1, cryptSize_));
	size_t unitMask = unit >= 8 ? ~0ULL : ((1ULL << (unit * 8)) - 1);
	std::vector<size_t> positions;
	if (cryptForward_) {
		for (size_t p = lo; p <= hi; p += unit)
			positions.push_back(p);
	} else {
		long long end = static_cast<long long>(hi);
		while (end >= static_cast<long long>(lo)) {
			size_t p = end - static_cast<long long>(unit) + 1
				< static_cast<long long>(lo)
				? lo : static_cast<size_t>(end - unit + 1);
			positions.push_back(p);
			if (p == lo)
				break;
			end = static_cast<long long>(p) - 1;
		}
	}
	size_t startPc = cryptIp_ < cmds.size() ? cryptIp_ : 0;
	// Snapshot for atomic failure (restore on error below)
	// and for edit-mode undo on success.
	DocumentSnapshot beforeApply = doc_.snapshot();
	bool anyChanged = false;
	for (size_t pos : positions) {
		size_t len = std::min(unit, hi - pos + 1);
		len = std::min(len, doc_.size() - pos);
		uint64_t value = 0;
		for (size_t i = 0; i < len; ++i)
			value |= static_cast<uint64_t>(doc_.byteAt(pos + i)) << (8 * i);
		cryptRegs_[0] = (cryptRegs_[0] & ~unitMask) | (value & unitMask);
		size_t pc = startPc;
		size_t steps = 0;
		std::string err;
		while (pc < cmds.size()) {
			const CryptCmd& cmd = cmds[pc];
			if (cmd.mn.empty()) {
				++pc;
				continue;
			}
			if (cmd.mn == "loop") {
				pc = cmd.args.empty() || cmd.args[0].imm == 0
					? cmds.size()
					: static_cast<size_t>(cmd.args[0].imm - 1);
			} else {
				if (!cryptExecOne(cmd, &err)) {
					doc_.restoreSnapshot(beforeApply);
					message_ = err;
					return false;
				}
				++pc;
			}
			if (++steps > 1000000) {
				doc_.restoreSnapshot(beforeApply);
				message_ = "Crypt execution aborted (step limit)";
				return false;
			}
		}
		uint64_t outVal = cryptRegs_[0] & unitMask;
		for (size_t i = 0; i < len; ++i) {
			uint8_t nb = static_cast<uint8_t>((outVal >> (8 * i)) & 0xFF);
			if (nb != static_cast<uint8_t>((value >> (8 * i)) & 0xFF))
				anyChanged = true;
			doc_.setByte(pos + i, nb);
		}
	}
	if (editMode_ && anyChanged) {
		UndoEdit undo;
		undo.priorData = beforeApply;
		undo.cursor = cursor_;
		recordUndo(std::move(undo));
	}
	invalidateDisasmFrom(lo);
	message_ = "Crypt applied";
	return true;
}

void Editor::traceCryptLine() {
	if (cryptProgram_.empty()) {
		message_ = "Crypt program is empty";
		return;
	}
	if (cryptSelect_ >= cryptProgram_.size())
		cryptSelect_ = cryptProgram_.size() - 1;
	CryptCmd cmd;
	if (!parseCryptCmd(cryptProgram_[cryptSelect_], &cmd)
		|| cmd.mn == "loop") {
		message_ = cmd.mn == "loop"
			? "Trace: loop jumps to line "
				+ std::to_string(cmd.args.empty() ? 0 : cmd.args[0].imm)
			: "Trace: line " + std::to_string(cryptSelect_ + 1)
				+ " has an error";
		if (cmd.mn == "loop" && !cmd.args.empty())
			cryptIp_ = static_cast<size_t>(cmd.args[0].imm - 1);
		return;
	}
	size_t lo = cursor_, hiTmp = cursor_;
	selectionBounds(&lo, &hiTmp); // lo = block start if any
	size_t len = std::min(static_cast<size_t>(cryptSize_),
		doc_.size() - lo);
	uint64_t value = 0;
	for (size_t i = 0; i < len; ++i)
		value |= static_cast<uint64_t>(doc_.byteAt(lo + i)) << (8 * i);
	size_t unitMask = cryptSize_ >= 8 ? ~0ULL
		: ((1ULL << (cryptSize_ * 8)) - 1);
	cryptRegs_[0] = (cryptRegs_[0] & ~unitMask) | (value & unitMask);
	std::string err;
	if (!cryptExecOne(cmd, &err)) {
		message_ = err;
		return;
	}
	uint64_t outVal = cryptRegs_[0] & unitMask;
	if (editMode_) {
		UndoEdit undo;
		undo.cursor = cursor_;
		for (size_t i = 0; i < len; ++i) {
			uint8_t nb = static_cast<uint8_t>((outVal >> (8 * i)) & 0xFF);
			uint8_t before = static_cast<uint8_t>((value >> (8 * i)) & 0xFF);
			if (before != nb)
				undo.changes.push_back({ lo + i, before, nb });
		}
		if (!undo.changes.empty())
			recordUndo(std::move(undo));
	}
	for (size_t i = 0; i < len; ++i)
		doc_.setByte(lo + i,
			static_cast<uint8_t>((outVal >> (8 * i)) & 0xFF));
	invalidateDisasmFrom(lo);
	char buf[160];
	std::snprintf(buf, sizeof(buf),
		"rax=%llX rcx=%llX rdx=%llX rbx=%llX",
		static_cast<unsigned long long>(cryptRegs_[0]),
		static_cast<unsigned long long>(cryptRegs_[1]),
		static_cast<unsigned long long>(cryptRegs_[2]),
		static_cast<unsigned long long>(cryptRegs_[3]));
	message_ = buf;
}

void Editor::applyReplaceAll(const std::string& replacementText) {
	std::vector<uint8_t> replacement;
	if (!parseHexPattern(replacementText, &replacement))
		replacement = xlatEncodeText(replacementText);
	applyReplaceAllMode(replacePatternText_, -1, replacement);
}

void Editor::applyReplaceAllMode(const std::string& patternInput,
	int searchMode, const std::vector<uint8_t>& replacement) {
	// Ctrl+F3 replace: fixed-length pattern (hex nibbles with '?'
	// wildcards, plain hex, or wildcard text without '*') replaced
	// by the given bytes, honoring scope/parity settings.
	// searchMode: -1 sniff (legacy), 0 = ASCII field, 1 = Hex field.
	const std::string& input = patternInput;
	std::vector<int> nibbles;
	bool hexMode = false;
	if (searchMode == 1) {
		hexMode = compileHexNibbles(input, &nibbles);
		if (!hexMode) {
			showMessage("Invalid search pattern");
			return;
		}
	} else if (searchMode == -1) {
		hexMode = compileHexNibbles(input, &nibbles);
	}
	std::vector<WildTok> wild;
	bool useWild = false;
	std::vector<uint8_t> pattern;
	size_t fixedLen = 0;
	if (hexMode) {
		fixedLen = nibbles.size() / 2;
	} else if (hasWildMeta(input)) {
		if (xlatIndex_ >= 1 && xlatIndex_ <= 3) {
			auto enc = xlatEncodeText(input);
			wild = compileWild(std::string(
				reinterpret_cast<const char*>(enc.data()),
				enc.size()));
		} else {
			wild = compileWild(input);
		}
		for (const WildTok& t : wild) {
			if (t.kind == 2) {
				showMessage("'*' wildcards are not supported in replace");
				return;
			}
			++fixedLen;
		}
		useWild = true;
		if (wild.empty()) {
			showMessage("Invalid search pattern");
			return;
		}
	} else {
		bool parsedHex = searchMode != 0 &&
			parseHexPattern(input, &pattern);
		if (!parsedHex)
			pattern = xlatEncodeText(input);
		if (pattern.empty()) {
			showMessage("Invalid search pattern");
			return;
		}
		fixedLen = pattern.size();
	}

	size_t lo = 0, hi = doc_.size();
	if (searchBlockScope_) {
		size_t blo = 0, bhi = 0;
		if (selectionBounds(&blo, &bhi)) {
			lo = blo;
			hi = bhi + 1;
		}
	}
	auto matchesAt = [&](size_t pos) {
		if (searchParity_ >= 0 && pos % 2 != static_cast<size_t>(searchParity_))
			return false;
		if (pos + fixedLen > hi)
			return false;
		if (hexMode) {
			for (size_t i = 0; i < nibbles.size(); ++i) {
				if (nibbles[i] < 0)
					continue;
				uint8_t byte = doc_.byteAt(pos + i / 2);
				int nib = (i % 2 == 0) ? (byte >> 4) : (byte & 0xF);
				if (nib != nibbles[i])
					return false;
			}
			return true;
		}
		if (useWild) {
			// No '*' tokens (rejected above): the match
			// has fixed length, so a window of fixedLen
			// bytes decides it — no whole-document access.
			std::vector<uint8_t> win(fixedLen);
			doc_.readRange(pos, win.data(), win.size());
			size_t span = 0;
			return wildMatchAt(wild, win.data(), win.size(),
				&span) && span == fixedLen;
		}
		for (size_t i = 0; i < pattern.size(); ++i)
			if (doc_.byteAt(pos + i) != pattern[i])
				return false;
		return true;
	};
	std::vector<size_t> hits;
	for (size_t pos = lo; pos + fixedLen <= hi;) {
		if (matchesAt(pos)) {
			hits.push_back(pos);
			pos += std::max<size_t>(fixedLen, 1);
		} else {
			++pos;
		}
	}
	if (hits.empty()) {
		message_ = "Not found: " + input;
		return;
	}
	if (doc_.isPaged()) {
		// Structural piece edits from the last hit backwards
		// (offsets stay valid); never materializes the file.
		if (editMode_) {
			UndoEdit undo;
			undo.priorData = doc_.snapshot();
			undo.cursor = cursor_;
			recordUndo(std::move(undo));
		}
		for (auto it = hits.rbegin(); it != hits.rend(); ++it) {
			doc_.eraseRange(*it, fixedLen);
			if (!replacement.empty())
				doc_.insertBytesAt(*it, replacement);
		}
		clearBlockColors();
		refreshExecutableMetadata();
		clampCursor();
		ensureVisible();
		message_ = "Replaced " + std::to_string(hits.size())
			+ " occurrence(s)";
		return;
	}
	std::vector<uint8_t> out;
	out.reserve(doc_.size() + hits.size() * replacement.size());
	auto appendRange = [&](size_t from, size_t to) {
		std::array<uint8_t, 64 * 1024> buf;
		for (size_t off = from; off < to;) {
			size_t chunk = std::min(buf.size(), to - off);
			size_t got = doc_.readRange(off, buf.data(), chunk);
			if (got == 0)
				break;
			out.insert(out.end(), buf.data(), buf.data() + got);
			off += got;
		}
	};
	size_t prevEnd = 0;
	for (size_t hit : hits) {
		appendRange(prevEnd, hit);
		out.insert(out.end(), replacement.begin(), replacement.end());
		prevEnd = hit + fixedLen;
	}
	appendRange(prevEnd, doc_.size());
	if (editMode_) {
		UndoEdit undo;
		undo.priorData = doc_.snapshot();
		undo.cursor = cursor_;
		recordUndo(std::move(undo));
	}
	doc_.setData(out);
	clearBlockColors();
	refreshExecutableMetadata();
	clampCursor();
	ensureVisible();
	message_ = "Replaced " + std::to_string(hits.size())
		+ " occurrence(s)";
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
		runSearchMode(input, searchHexFocus_ ? 1 : 0);
		break;
	case Dialog::FileFilter:
		// Apply the mask and return to the Files listing.
		filesFilter_ = input;
		filesIndex_ = 0;
		openDialog(Dialog::Files);
		break;
	case Dialog::XorValue:
		applyXor(input);
		break;
	case Dialog::ValueEdit: {
		// Alt+F3/F4 in edit mode (verified live): write the
		// entered hex value as a little-endian dword/qword
		// at the cursor and advance past it.
		std::string digits;
		for (char c : input)
			if (c != ' ' && c != '\t')
				digits += c;
		if (digits.size() > 2 && digits[0] == '0' &&
			(digits[1] == 'x' || digits[1] == 'X'))
			digits = digits.substr(2);
		uint64_t v = 0;
		bool ok = !digits.empty();
		for (char c : digits) {
			int d;
			if (c >= '0' && c <= '9')
				d = c - '0';
			else if (c >= 'a' && c <= 'f')
				d = c - 'a' + 10;
			else if (c >= 'A' && c <= 'F')
				d = c - 'A' + 10;
			else {
				ok = false;
				break;
			}
			v = (v << 4) | static_cast<uint64_t>(d);
		}
		if (ok && !doc_.empty()) {
			size_t at = cursor_;
			int n = std::min<int>(valueEditBytes_,
				static_cast<int>(doc_.size() - at));
			UndoEdit undo;
			undo.cursor = cursor_;
			for (int k = 0; k < n; ++k) {
				uint8_t nv = static_cast<uint8_t>(v >> (8 * k));
				uint8_t before = doc_.byteAt(at + static_cast<size_t>(k));
				if (before != nv) {
					undo.changes.push_back(
						{ at + static_cast<size_t>(k), before, nv });
					doc_.setByte(at + static_cast<size_t>(k), nv);
				}
			}
			if (!undo.changes.empty())
				recordUndo(std::move(undo));
			invalidateDisasmFrom(at);
			cursor_ = std::min(at + static_cast<size_t>(valueEditBytes_),
				doc_.size() - 1);
			ensureVisible();
		}
		break;
	}
	case Dialog::FillBlock:
		applyFill(input);
		break;
	case Dialog::ReadBlock:
		applyReadBlock(input);
		break;
	case Dialog::InsertBytes:
		applyInsertBytes(input);
		break;
	case Dialog::Calculator:
		if (evalCalculatorExpr(input))
			openDialog(Dialog::Calculator);
		else
			showMessage(message_.empty() ? "Calculator error" : message_);
		break;
	case Dialog::Replace: {
		// Single-panel replace (Hiew style): save the focused
		// field, execute, and stay open (count in message_).
		if (replaceFocus_ == 0)
			replacePatternText_ = input;
		else if (replaceFocus_ == 1)
			replaceSearchHexText_ = input;
		else if (replaceFocus_ == 2)
			replaceValueText_ = input;
		else
			replaceReplHexText_ = input;
		std::vector<uint8_t> repl;
		if (replaceReplHex_) {
			if (!parseHexPattern(replaceReplHexText_, &repl))
				repl = xlatEncodeText(replaceReplHexText_);
		} else {
			repl = xlatEncodeText(replaceValueText_);
		}
		applyReplaceAllMode(
			replaceSearchHex_ ? replaceSearchHexText_
				: replacePatternText_,
			replaceSearchHex_ ? 1 : 0, repl);
		if (dialog_ != Dialog::Message) {
			std::string cur = replaceFocus_ == 0
				? replacePatternText_
				: replaceFocus_ == 1 ? replaceSearchHexText_
				: replaceFocus_ == 2 ? replaceValueText_
				: replaceReplHexText_;
			openDialog(Dialog::Replace, cur);
		}
		break;
	}
	case Dialog::ReplaceValue:
		applyReplaceAll(input);
		break;
	case Dialog::CommentEdit: {
		if (input.empty())
			names_[cursor_].comment.clear();
		else
			names_[cursor_].comment = input;
		if (names_[cursor_].name.empty() && names_[cursor_].comment.empty())
			names_.erase(cursor_);
		message_ = "Comment saved";
		break;
	}
	case Dialog::NameEdit: {
		if (nameEditLocal_) {
			size_t key = localNameKey(cursor_);
			if (input.empty())
				localNames_[key].name.clear();
			else
				localNames_[key].name = input;
			if (localNames_[key].name.empty() &&
				localNames_[key].comment.empty())
				localNames_.erase(key);
		} else {
			if (input.empty())
				names_[cursor_].name.clear();
			else
				names_[cursor_].name = input;
			if (names_[cursor_].name.empty() && names_[cursor_].comment.empty())
				names_.erase(cursor_);
		}
		message_ = "Name saved";
		break;
	}
	case Dialog::NamesFilter:
		namesFilter_ = input;
		namesIndex_ = 0;
		openDialog(Dialog::Names);
		break;
	case Dialog::NamesFile:
		if (namesFileStore_) {
			if (saveNamesToText(input))
				message_ = "Names stored";
		} else {
			if (loadNamesFromText(input))
				message_ = "Names loaded";
		}
		break;
	case Dialog::StringsFilter:
		stringsFilter_ = input;
		stringsIndex_ = 0;
		openDialog(Dialog::Strings);
		break;
	case Dialog::StringsStore: {
		std::ofstream out(input, std::ios::trunc);
		if (!out) {
			showMessage("Cannot store strings to: " + input);
			break;
		}
		for (const StringHit& hit : visibleStrings())
			out << hexOffset(hit.offset) << " " << hit.text << "\n";
		out.flush();
		message_ = out ? "Strings stored" : "Cannot store strings";
		break;
	}
	case Dialog::CryptEdit:
		if (cryptProgram_.empty()) {
			cryptProgram_.push_back(input);
			cryptSelect_ = 0;
		} else {
			cryptProgram_[std::min(cryptSelect_,
				cryptProgram_.size() - 1)] = input;
		}
		openDialog(Dialog::Crypt);
		break;
	case Dialog::CryptFile:
		if (cryptFileStore_) {
			std::ofstream out(input, std::ios::trunc);
			if (!out) {
				showMessage("Cannot store crypt program to: " + input);
				break;
			}
			for (const std::string& line : cryptProgram_)
				out << line << "\n";
			out.flush();
			message_ = "Crypt program stored";
		} else {
			std::ifstream in(input);
			if (!in) {
				showMessage("Cannot load crypt program from: " + input);
				break;
			}
			cryptProgram_.clear();
			std::string line;
			while (std::getline(in, line) &&
				cryptProgram_.size() < 32) {
				if (!line.empty() && line.back() == '\r')
					line.pop_back();
				// Tolerate real Hiew .cry files: skip
				// blank lines, ';' comments and the
				// [HiewCrypt x.yz] header line (<=32
				// commands, per hiew_en.txt).
				size_t first = line.find_first_not_of(" \t");
				if (first == std::string::npos)
					continue;
				if (line[first] == ';' || line[first] == '[')
					continue;
				cryptProgram_.push_back(line);
			}
			cryptSelect_ = 0;
			cryptIp_ = 0;
			message_ = "Crypt program loaded";
		}
		openDialog(Dialog::Crypt);
		break;
	case Dialog::MacroPrompt:
		if (macroPromptKind_ == 1) {
			int v = std::atoi(input.c_str());
			macros_[macroIndex_].delayMs = std::max(0, std::min(v, 60000));
		} else {
			macros_[macroIndex_].name = input;
		}
		openDialog(Dialog::MacroManager);
		break;
	case Dialog::MacroFile:
		if (macroFileStore_)
			storeMacroToText(macroFileIndex_, input);
		else
			loadMacroFromText(macroFileIndex_, input);
		openDialog(Dialog::MacroManager);
		break;
	case Dialog::DeviceInput:
		if (!openOrSwitchToFile(input))
			showMessage("Cannot open: " + input);
		break;
	case Dialog::NewFile: {
		std::error_code ec;
		if (!fs::exists(input, ec)) {
			std::ofstream create(input, std::ios::app);
			if (!create) {
				showMessage("Cannot create: " + input);
				break;
			}
		}
		if (!openOrSwitchToFile(input))
			showMessage("Cannot open: " + input);
		break;
	}
	case Dialog::ImportFilter:
		importFilter_ = input;
		openDialog(Dialog::Sections);
		break;
	case Dialog::ExportFilter:
		exportFilter_ = input;
		openDialog(Dialog::Sections);
		break;
	case Dialog::SaveAs: {
		std::string error;
		if (doc_.saveAs(input, &error)) {
			// Re-register the buffer under the new path
			// key; otherwise reopening the new path finds
			// no buffer and reloads from disk, silently
			// discarding edits made after the Save-As.
			std::string newKey = bufferKeyFor(input);
			if (!currentBufferKey_.empty() &&
				newKey != currentBufferKey_) {
				buffers_.erase(currentBufferKey_);
				for (std::string& k : bufferOrder_)
					if (k == currentBufferKey_)
						k = newKey;
				// Dedupe if another buffer already had
				// this key in the order list.
				bool seen = false;
				bufferOrder_.erase(
					std::remove_if(bufferOrder_.begin(),
						bufferOrder_.end(),
						[&](const std::string& k) {
							if (k != newKey)
								return false;
							if (seen)
								return true;
							seen = true;
							return false;
						}),
					bufferOrder_.end());
				currentBufferKey_ = newKey;
			}
			if (currentBufferKey_.empty()) {
				currentBufferKey_ = newKey;
				bufferOrder_.push_back(newKey);
			}
			saveBufferState(newKey);
			refreshExecutableMetadata();
			message_ = "Saved " + input;
			if (quitAfterSave_) {
				quitAfterSave_ = false;
				quitRequested_ = true;
			}
		} else {
			showMessage(error);
		}
		break;
	}
	case Dialog::SaveState:
		if (saveStateToFile(input))
			message_ = "State saved to " + input;
		else
			showMessage("Cannot save state: " + input);
		break;
	case Dialog::Base: {
		// Parse like Goto numbers (hex default, t/o/i/h
		// suffixes, 0x prefix, leading-zero octal) with an
		// optional leading '-'/'+'.
		std::string t = input;
		bool neg = false;
		if (!t.empty() && (t[0] == '-' || t[0] == '+')) {
			neg = t[0] == '-';
			t = t.substr(1);
		}
		long long b = 16;
		bool explicitBase = false;
		if (!t.empty()) {
			char last = t.back();
			if (last == 'h' || last == 'H' || last == 't' ||
				last == 'T' || last == 'o' || last == 'O' ||
				last == 'i' || last == 'I') {
				char lc = static_cast<char>(
					std::tolower(static_cast<unsigned char>(last)));
				b = lc == 'h' ? 16 : lc == 't' ? 10
					: lc == 'o' ? 8 : 2;
				explicitBase = true;
				t.pop_back();
			}
		}
		if (t.size() > 2 && t[0] == '0' &&
			(t[1] == 'x' || t[1] == 'X')) {
			b = 16;
			explicitBase = true;
			t = t.substr(2);
		} else if (!explicitBase && t.size() > 1 && t[0] == '0') {
			bool allOct = true;
			for (char c : t)
				if (c < '0' || c > '7')
					allOct = false;
			if (allOct)
				b = 8;
		}
		uint64_t v = 0;
		bool ok = !t.empty();
		for (char c : t) {
			int d;
			if (c >= '0' && c <= '9')
				d = c - '0';
			else if (c >= 'a' && c <= 'f')
				d = c - 'a' + 10;
			else if (c >= 'A' && c <= 'F')
				d = c - 'A' + 10;
			else { ok = false; break; }
			if (d >= b) { ok = false; break; }
			v = v * static_cast<uint64_t>(b) +
				static_cast<uint64_t>(d);
		}
		if (!ok) {
			showMessage("Invalid base: " + input);
			break;
		}
		baseOffset_ = neg ? -static_cast<int64_t>(v)
			: static_cast<int64_t>(v);
		message_ = "New base " +
			std::string(neg ? "-" : "") + hexU64(v, false);
		break;
	}
	case Dialog::Sections:
		if (headerPage_ >= 3) {
			std::optional<size_t> target;
			if (headerPage_ == 4) {
				if (sectionsDialogIndex_ < executable_.tlsCallbacks.size())
					target = addressToFileOffset(executable_,
						executable_.tlsCallbacks[sectionsDialogIndex_]);
			} else if (headerPage_ == 5) {
				if (sectionsDialogIndex_ < executable_.neededLibs.size())
					target = executable_.neededLibs[sectionsDialogIndex_].second;
			} else if (headerPage_ == 6) {
				auto order = resourceOrder();
				if (sectionsDialogIndex_ < order.size()) {
					const ResourceInfo& r = executable_
						.resources[order[sectionsDialogIndex_]];
					if (r.hasFileOffset)
						target = r.fileOffset;
				}
			} else if (headerPage_ == 7) {
				if (sectionsDialogIndex_ <
					executable_.resourceStrings.size())
					target = executable_.resourceStrings[
						sectionsDialogIndex_].fileOffset;
			} else if (headerPage_ == 8) {
				if (sectionsDialogIndex_ <
						executable_.relocations.size() &&
					executable_.relocations[
						sectionsDialogIndex_].hasFileOffset)
					target = executable_.relocations[
						sectionsDialogIndex_].fileOffset;
			} else if (headerPage_ == 11) {
				if (sectionsDialogIndex_ <
					executable_.elfPrograms.size())
					target = static_cast<size_t>(
						executable_.elfPrograms[
							sectionsDialogIndex_].offset);
			} else if (executable_.format == ExecutableFormat::Elf) {
				std::string filter = lowerAscii(exportFilter_);
				size_t seen = 0;
				for (const SymbolInfo& sym : executable_.symbols) {
					if (!filter.empty()
						&& lowerAscii(sym.name).find(filter)
							== std::string::npos)
						continue;
					if (seen++ == sectionsDialogIndex_) {
						target = addressToFileOffset(executable_, sym.address);
						break;
					}
				}
			} else {
				auto exs = visibleExports();
				if (sectionsDialogIndex_ < exs.size()
					&& exs[sectionsDialogIndex_].fileOffset)
					target = exs[sectionsDialogIndex_].fileOffset;
			}
			if (target && *target < doc_.size()) {
				pushHistory(cursor_);
				cursor_ = *target;
				topOffset_ = cursor_;
				colShift_ = 0;
				// TLS callback jumps land in Code view
				// (verified vs hiew32).
				if (headerPage_ == 4)
					mode_ = Mode::Disasm;
				disasmStartOffset_ = cursor_;
				disasmCache_.clear();
				topInstr_ = 0;
				clearSelection();
				ensureVisible();
				message_ = "Jumped to " + hexOffset(cursor_);
			} else {
				message_ = "No file bytes for this entry";
			}
		} else if (headerPage_ == 2) {
			if (const ImportInfo* imp = selectedImport()) {
				// Jump to the real import table entry (ILT/IAT slot),
				// not the hint/name string it points to.
				size_t target = imp->lookupFileOffset;
				if (!target && imp->address) {
					if (auto off = addressToFileOffset(executable_,
						imp->address))
						target = *off;
				}
				if (!target)
					target = imp->nameFileOffset;
				if (target && target < doc_.size()) {
					cursor_ = target;
					topOffset_ = cursor_;
					colShift_ = 0;
					mode_ = Mode::Hex;
					clearSelection();
					ensureVisible();
					message_ = "Import " + imp->name;
				} else {
					message_ = "Import has no file bytes";
				}
			}
		} else if (headerPage_ == 9) {
			size_t idx = sectionsDialogIndex_;
			std::optional<size_t> target;
			if (idx < executable_.dataDirectories.size()) {
				uint64_t rva = executable_.dataDirectories[idx];
				if (rva)
					target = addressToFileOffset(executable_,
						executable_.imageBase + rva);
				if (!target)
					target = executable_.dataDirOffset + idx * 8;
			}
			if (target && *target < doc_.size()) {
				pushHistory(cursor_);
				cursor_ = *target;
				topOffset_ = cursor_;
				colShift_ = 0;
				clearSelection();
				ensureVisible();
				message_ = "Jumped to " + hexOffset(cursor_);
			} else {
				message_ = "Directory has no file bytes";
			}
		} else if (headerPage_ == 1 &&
			executable_.format == ExecutableFormat::Elf) {
			// ELF SecTbl Enter: jump by file offset
			// ("Offset out") or by virtual address.
			size_t idx = sectionsDialogIndex_;
			std::optional<size_t> target;
			if (idx < executable_.elfSections.size()) {
				const ElfSectionInfo& sec =
					executable_.elfSections[idx];
				if (sectionsShowOffset_)
					target = static_cast<size_t>(sec.offset);
				else {
					target = addressToFileOffset(executable_,
						sec.address);
					if (!target)
						target = static_cast<size_t>(sec.offset);
				}
			}
			if (target && *target < doc_.size()) {
				pushHistory(cursor_);
				cursor_ = *target;
				topOffset_ = cursor_;
				colShift_ = 0;
				clearSelection();
				ensureVisible();
				message_ = "Jumped to " + hexOffset(cursor_);
			} else {
				message_ = "Section has no file bytes";
			}
		} else if (headerPage_ == 1 &&
			executable_.format == ExecutableFormat::Pecoff) {
			// Jump by the F5/F6 display mode (RVA vs file offset).
			auto rows = peSectionEntries();
			size_t idx = sectionsDialogIndex_;
			std::optional<size_t> target;
			if (idx < rows.size()) {
				auto rd32 = [](const std::array<uint8_t, 40>& e,
					size_t o) -> uint32_t {
					return static_cast<uint32_t>(e[o])
						| (static_cast<uint32_t>(e[o + 1]) << 8)
						| (static_cast<uint32_t>(e[o + 2]) << 16)
						| (static_cast<uint32_t>(e[o + 3]) << 24);
				};
				if (sectionsShowOffset_) {
					target = rd32(rows[idx], 20);
				} else {
					target = addressToFileOffset(executable_,
						executable_.imageBase + rd32(rows[idx], 12));
					if (!target)
						target = rd32(rows[idx], 20);
				}
			}
			if (target && *target < doc_.size()) {
				pushHistory(cursor_);
				cursor_ = *target;
				topOffset_ = cursor_;
				colShift_ = 0;
				clearSelection();
				ensureVisible();
				message_ = "Jumped to " + hexOffset(cursor_);
			} else {
				message_ = "Section has no file bytes";
			}
		} else if (headerPage_ == 0) {
			// Fields page: Enter has no action (orig).
		} else if (!gotoSection(sectionsDialogIndex_))
			message_ = "Section has no file bytes";
		break;
	case Dialog::WriteBlock:
		if (writeBlockTo(input))
			message_ = "Block written to " + input;
		else
			showMessage("Cannot write block to: " + input);
		break;
	case Dialog::ResourceStore: {
		bool ok = false;
		auto order = resourceOrder();
		if (!input.empty() && headerPage_ == 6 &&
			sectionsDialogIndex_ < order.size()) {
			const ResourceInfo& r = executable_
				.resources[order[sectionsDialogIndex_]];
			if (r.hasFileOffset) {
				size_t begin = r.fileOffset;
				size_t end = std::min(doc_.size(),
					begin + static_cast<size_t>(r.size));
				if (begin < end) {
					std::ofstream out(input,
						std::ios::binary | std::ios::trunc);
					if (out) {
						std::array<uint8_t, 64 * 1024> buf;
						for (size_t off = begin; off < end;) {
							size_t chunk = std::min(
								buf.size(), end - off);
							size_t got = doc_.readRange(
								off, buf.data(), chunk);
							if (got == 0)
								break;
							out.write(reinterpret_cast<
								const char*>(buf.data()),
								static_cast<std::streamsize>(got));
							off += got;
						}
						out.flush();
						ok = static_cast<bool>(out);
					}
				}
			}
		}
		openDialog(Dialog::Sections);
		message_ = ok ? "Resource stored to " + input
			: "Cannot store resource to: " + input;
		break;
	}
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
	// NE/LE/LX/NLM header views: Ctrl+F1..F12 jump to the named
	// header table (SegTbl/RsrTbl/ResNam/... per hiew.txt).
	if (dialog_ == Dialog::Sections && event.ctrl &&
		event.key >= Key::F1 && event.key <= Key::F12) {
		int fk = static_cast<int>(event.key) -
			static_cast<int>(Key::F1) + 1;
		for (const HeaderTableRef& t : executable_.headerTables) {
			if (t.fkey == fk) {
				if (!doc_.empty() && t.fileOffset < doc_.size()) {
					closeDialog();
					pushHistory(cursor_);
					cursor_ = t.fileOffset;
					topOffset_ = cursor_;
					colShift_ = 0;
					clearSelection();
					ensureVisible();
					message_ = "Jumped to " + t.label + " " +
						hexOffset(cursor_);
				}
				return;
			}
		}
		// No header table bound to this Ctrl+F-key: silent
		// no-op (must not fall through to the plain action).
		return;
	}
	if (dialog_ == Dialog::Sections && headerPage_ >= 3 &&
		headerPage_ != 9 && headerPage_ != 10) {
		// Export/symbol (3), TLS (4), and needed-library (5) pages:
		// plain list navigation; Enter jumps via submitDialog().
		size_t n = 0;
		if (headerPage_ == 4) {
			n = executable_.tlsCallbacks.size();
		} else if (headerPage_ == 5) {
			n = executable_.neededLibs.size();
		} else if (headerPage_ == 6) {
			n = executable_.resources.size();
		} else if (headerPage_ == 7) {
			n = executable_.resourceStrings.size();
		} else if (headerPage_ == 8) {
			n = executable_.relocations.size();
		} else if (headerPage_ == 11) {
			n = executable_.elfPrograms.size();
		} else if (executable_.format == ExecutableFormat::Elf) {
			std::string filter = lowerAscii(exportFilter_);
			for (const SymbolInfo& sym : executable_.symbols)
				if (filter.empty()
					|| lowerAscii(sym.name).find(filter)
						!= std::string::npos)
					++n;
		} else {
			n = visibleExports().size();
		}
		if (event.alt && event.key == Key::F6 &&
			executable_.format == ExecutableFormat::Pecoff) {
			headerPage_ = 7; // String: resource string table
			sectionsDialogIndex_ = 0;
			return;
		}
		if (event.alt && event.key == Key::F11 &&
			executable_.format == ExecutableFormat::Pecoff) {
			headerPage_ = headerPage_ == 8 ? 0 : 8; // Reloc/Cfg
			sectionsDialogIndex_ = 0;
			return;
		}
		if (event.key == Key::Tab && headerPage_ == 6) {
			resourceShowOffset_ = !resourceShowOffset_;
			return;
		}
		// Bound modified combos were handled above (Alt+F6 /
		// Alt+F11); any other modified F-key is a silent no-op.
		if ((event.ctrl || event.alt || event.shift) &&
			event.key >= Key::F1 && event.key <= Key::F12)
			return;
		switch (event.key) {
		case Key::Escape:
			closeDialog();
			return;
		case Key::Enter:
			submitDialog();
			return;
		case Key::Up:
			if (n)
				sectionsDialogIndex_ =
					(sectionsDialogIndex_ + n - 1) % n;
			return;
		case Key::Down:
			if (n)
				sectionsDialogIndex_ = (sectionsDialogIndex_ + 1) % n;
			return;
		case Key::PageUp: {
			size_t page = std::max<size_t>(1,
				static_cast<size_t>(visibleRows_));
			sectionsDialogIndex_ = sectionsDialogIndex_ > page
				? sectionsDialogIndex_ - page : 0;
			return;
		}
		case Key::PageDown: {
			size_t page = std::max<size_t>(1,
				static_cast<size_t>(visibleRows_));
			if (n)
				sectionsDialogIndex_ =
					std::min(sectionsDialogIndex_ + page, n - 1);
			return;
		}
		case Key::Home:
			sectionsDialogIndex_ = 0;
			return;
		case Key::End:
			if (n)
				sectionsDialogIndex_ = n - 1;
			return;
		case Key::F2:
			if (headerPage_ == 3
				&& executable_.format == ExecutableFormat::Pecoff)
				exportSort_ = 0;
			else if (headerPage_ == 6)
				resourceSort_ = 0; // byType
			return;
		case Key::F3:
			if (headerPage_ == 3
				&& executable_.format == ExecutableFormat::Pecoff)
				exportSort_ = 1;
			else if (headerPage_ == 6)
				resourceSort_ = 1; // byOffs
			return;
		case Key::F4:
			if (headerPage_ == 3
				&& executable_.format == ExecutableFormat::Pecoff)
				exportSort_ = 2;
			else if (headerPage_ == 6)
				resourceSort_ = 2; // bySize
			else if (executable_.format == ExecutableFormat::Elf &&
				headerPage_ != 11) {
				headerPage_ = 11; // PrgTbl
				sectionsDialogIndex_ = 0;
			}
			return;
		case Key::F5:
			closeDialog();
			gotoEntryPoint();
			return;
		case Key::F6:
			headerPage_ = 1;
			sectionsDialogIndex_ = 0;
			return;
		case Key::F7:
			if (executable_.format == ExecutableFormat::Elf ||
				executable_.format == ExecutableFormat::Ne ||
				executable_.format == ExecutableFormat::LeLx ||
				executable_.format == ExecutableFormat::Nlm) {
				headerPage_ = 5;
			} else {
				headerPage_ = 2;
				importDialogIndex_ = 0;
			}
			sectionsDialogIndex_ = 0;
			return;
		case Key::F8:
			headerPage_ = executable_.format == ExecutableFormat::Elf
				? 3 : 0;
			sectionsDialogIndex_ = 0;
			return;
		case Key::F9:
			if (headerPage_ == 3)
				openDialog(Dialog::ExportFilter, exportFilter_);
			else if (headerPage_ == 6) {
				// Store: save the selected resource's bytes.
				auto order = resourceOrder();
				if (sectionsDialogIndex_ < order.size()) {
					const ResourceInfo& r = executable_
						.resources[order[sectionsDialogIndex_]];
					std::string base = r.nameIsString &&
						!r.name.empty()
						? r.name
						: "resource" + std::to_string(r.id);
					for (char& c : base) {
						if (c == '/' || c == '\\' || c == ':' ||
							c == '*' || c == '?' || c == '"' ||
							c == '<' || c == '>' || c == '|')
							c = '_';
					}
					openDialog(Dialog::ResourceStore,
						base + ".bin");
				}
			}
			return;
		case Key::F10:
			closeDialog();
			requestQuit();
			return;
		case Key::F12:
			if (headerPage_ == 7)
				headerPage_ = 6; // Resour
			return;
		default:
			return;
		}
	}
	if (dialog_ == Dialog::HeaderEntryEdit) {
		// Section/directory entry editor (Hiew's magenta field
		// editor): Up/Down/Tab move between fields (committing
		// the typed value), hex digits edit the value, F5 Gl/Loc
		// toggles VA display, Enter commits + closes, Esc
		// commits + closes (discards a just-added section).
		auto fields = entryFields();
		if (fields.empty())
			return;
		auto moveField = [&](int dir) {
			commitEntryBuffer();
			if (dir > 0)
				entryEditField_ = std::min(
					entryEditField_ + 1, fields.size() - 1);
			else
				entryEditField_ = entryEditField_ > 0
					? entryEditField_ - 1 : 0;
		};
		switch (event.key) {
		case Key::Escape:
			commitEntryBuffer();
			closeEntryEditor(entryEditIsNew_);
			return;
		case Key::Enter:
			commitEntryBuffer();
			closeEntryEditor(false);
			return;
		case Key::Tab:
		case Key::Down:
			moveField(1);
			return;
		case Key::Up:
			moveField(-1);
			return;
		case Key::F5:
			entryEditGl_ = !entryEditGl_;
			entryEditBuffer_.clear();
			return;
		case Key::Backspace:
			if (!entryEditBuffer_.empty()) {
				size_t i = entryEditBuffer_.size() - 1;
				while (i > 0 && (static_cast<uint8_t>(
					entryEditBuffer_[i]) & 0xC0) == 0x80)
					--i;
				entryEditBuffer_.resize(i);
			}
			return;
		case Key::Char: {
			uint32_t cp = static_cast<uint32_t>(event.ch);
			if (cp < 0x20 || cp == 0x7F)
				return;
			const EntryField& f = fields[std::min(
				entryEditField_, fields.size() - 1)];
			if (f.isName) {
				if (cp >= 0x20 && cp < 0x7F &&
					entryEditBuffer_.size() < 8)
					entryEditBuffer_.push_back(
						static_cast<char>(cp));
			} else if (cp < 0x80 && std::isxdigit(
				static_cast<unsigned char>(cp))) {
				char c = static_cast<char>(cp);
				if (c >= 'a' && c <= 'f')
					c = static_cast<char>(c - 'a' + 'A');
				entryEditBuffer_.push_back(c);
				size_t maxd = f.byteWidth * 2;
				if (entryEditBuffer_.size() > maxd)
					entryEditBuffer_.erase(
						entryEditBuffer_.begin());
			}
			return;
		}
		default:
			return;
		}
	}
	if (dialog_ == Dialog::SaveConfirm) {
		if (event.key == Key::Char &&
			(event.ch == U'y' || event.ch == U'Y')) {
			applySectionsUpdate();
			openDialog(Dialog::Sections);
		} else if (event.key == Key::Char &&
			(event.ch == U'n' || event.ch == U'N')) {
			sectionsRaw_.clear();
			sectionsDirty_ = false;
			openDialog(Dialog::Sections);
		} else if (event.key == Key::Escape) {
			openDialog(Dialog::Sections);
		}
		return;
	}
	if (dialog_ == Dialog::Sections) {
		// Hiew F8 dialog keys (bottom bar): F1 Help, F3 Edit header,
		// F5 Entry, F6 Sections, F7 Import, F8 OldHdr, F9 Export,
		// F10 Quit, F11 Hem, F12 Resour. Esc returns to the editor;
		// Enter jumps to the selected section.
		size_t count = headerPage_ == 0 ? 0
			: executable_.format == ExecutableFormat::Elf &&
				headerPage_ == 1
			? executable_.elfSections.size()
			: executable_.sections.size();
		bool isMz = executable_.format == ExecutableFormat::Mz;
		auto mzJump = [&](size_t target) {
			closeDialog();
			pushHistory(cursor_);
			cursor_ = std::min(target, doc_.size() - 1);
			topOffset_ = cursor_;
			colShift_ = 0;
			clearSelection();
			ensureVisible();
		};
		auto mzNewExeOff = [&]() -> std::optional<size_t> {
			if (doc_.size() < 64)
				return std::nullopt;
			uint32_t neo = static_cast<uint32_t>(doc_.byteAt(0x3C))
				| (static_cast<uint32_t>(doc_.byteAt(0x3D)) << 8)
				| (static_cast<uint32_t>(doc_.byteAt(0x3E)) << 16)
				| (static_cast<uint32_t>(doc_.byteAt(0x3F)) << 24);
			if (neo + 2 > doc_.size())
				return std::nullopt;
			bool ne = doc_.byteAt(neo) == 'N' && doc_.byteAt(neo + 1) == 'E';
			bool pe = doc_.byteAt(neo) == 'P' && doc_.byteAt(neo + 1) == 'E';
			if (ne || pe)
				return static_cast<size_t>(neo);
			return std::nullopt;
		};
		// OldHdr F11/F12: previous/next overlay MZ header at
		// paragraph alignment (16-byte steps from oldHdrOffset_).
		auto findMzNeighbor = [&](bool next)
			-> std::optional<size_t> {
			auto isMzAt = [&](size_t o) {
				return o + 1 < doc_.size() &&
					doc_.byteAt(o) == 'M' &&
					doc_.byteAt(o + 1) == 'Z';
			};
			if (next) {
				size_t o = oldHdrOffset_ + 16;
				if (o % 16)
					o += 16 - (o % 16);
				for (; o + 1 < doc_.size(); o += 16)
					if (isMzAt(o))
						return o;
			} else {
				if (oldHdrOffset_ == 0)
					return std::nullopt;
				size_t o = oldHdrOffset_ >= 16
					? oldHdrOffset_ - 16 : 0;
				for (;;) {
					if (isMzAt(o))
						return o;
					if (o == 0)
						break;
					o -= 16;
				}
			}
			return std::nullopt;
		};
		// FastKey type-ahead (ImportAll/Export lists):
		// printable chars jump to the next entry starting
		// with that letter; '*' repeats the last char.
		if (event.key == Key::Char && !event.ctrl && !event.alt &&
			(headerPage_ == 2 || headerPage_ == 3)) {
			std::vector<std::string> ens;
			if (headerPage_ == 2) {
				for (size_t idx : importOrder()) {
					const ImportInfo& imp =
						executable_.imports[idx];
					ens.push_back(importFilterDll_
						? imp.dll : imp.name);
				}
			} else {
				for (const ExportInfo& ex : visibleExports())
					ens.push_back(ex.name);
			}
			if (!ens.empty()) {
				char32_t c = event.ch;
				if (c >= U'A' && c <= U'Z')
					c = c - U'A' + U'a';
				if (c == U'*' && lastFastChar_ != 0) {
					c = lastFastChar_;
				} else {
					lastFastChar_ = c;
				}
				size_t nn = ens.size();
				for (size_t step = 1; step <= nn; ++step) {
					size_t idx =
						(sectionsDialogIndex_ + step) % nn;
					std::string nm = lowerAscii(ens[idx]);
					if (!nm.empty() &&
						static_cast<char32_t>(
							static_cast<unsigned char>(nm[0])) == c) {
						sectionsDialogIndex_ = idx;
						break;
					}
				}
			}
			return;
		}
		// Modified F-keys without a binding on this page are
		// silent no-ops (never fall through to the plain
		// action: Ctrl+F10 must not quit, Ctrl+F3 must not
		// enter header edit). Bound Alt combos (fields-page
		// Alt+F2 GoOvr / Alt+F6 String, Alt+F11 Reloc/Cfg) are
		// checked inside their cases below.
		if ((event.ctrl || event.alt || event.shift) &&
			event.key >= Key::F1 && event.key <= Key::F12) {
			bool boundAlt = event.alt && !event.ctrl &&
				!event.shift &&
				((event.key == Key::F2 && headerPage_ == 0) ||
					(event.key == Key::F6 && headerPage_ == 0) ||
					(event.key == Key::F11 &&
						executable_.format ==
							ExecutableFormat::Pecoff));
			if (!boundAlt)
				return;
		}
		switch (event.key) {
		case Key::Escape:
			// Sub-pages pop back to the fields page (Hiew's
			// nested panels); Esc on the fields page closes F8.
			if (headerPage_ != 0) {
				headerPage_ = 0;
				return;
			}
			closeDialog();
			return;
		case Key::Enter:
			if (headerPage_ == 10)
				return; // OldHdr page: no Enter action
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
			if (headerPage_ == 1 &&
				executable_.format == ExecutableFormat::Pecoff) {
				ensureSectionsRaw();
				if (!sectionsRaw_.empty())
					openEntryEditor(0, std::min(
						sectionsDialogIndex_,
						sectionsRaw_.size() - 1), false);
				return;
			}
			if (headerPage_ == 9) {
				openEntryEditor(1, sectionsDialogIndex_, false);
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
			if (headerPage_ == 9) {
				dirShowRva_ = !dirShowRva_;
				return;
			}
			if (headerPage_ == 10) {
				// Entry: DOS-header entry point (file offset).
				auto f16 = [&](size_t o) -> uint16_t {
					return doc_.size() > o + 1
						? static_cast<uint16_t>(doc_.byteAt(o) |
							(doc_.byteAt(o + 1) << 8)) : 0;
				};
				mzJump(static_cast<size_t>(f16(8)) * 16 +
					static_cast<size_t>(f16(22)) * 16 + f16(20));
				return;
			}
			if (headerPage_ == 1) {
				if (executable_.format ==
					ExecutableFormat::Pecoff) {
					sectionsShowOffset_ = false; // RVA mode
					displayVa_ = true;
				}
				return;
			}
			closeDialog();
			gotoEntryPoint();
			return;
		case Key::F2:
			if (headerPage_ == 10) {
				if (executable_.overlayOffset)
					mzJump(executable_.overlayOffset);
				else
					message_ = "No overlay";
				return;
			}
			if (isMz && headerPage_ == 0) {
				if (executable_.overlayOffset)
					mzJump(executable_.overlayOffset);
				else
					message_ = "No overlay";
				return;
			}
			if (event.alt && headerPage_ == 0 &&
				executable_.overlayOffset) {
				// GoOvr: jump to the PE overlay.
				closeDialog();
				pushHistory(cursor_);
				cursor_ = std::min(executable_.overlayOffset,
					doc_.size() - 1);
				topOffset_ = cursor_;
				colShift_ = 0;
				clearSelection();
				ensureVisible();
				return;
			}
			if (headerPage_ == 2) {
				return; // imports: F2 unused in Hiew
			}
			if (executable_.format == ExecutableFormat::Pecoff) {
				// F2 Flags inset (fields/sections pages).
				openDialog(Dialog::Flags);
				return;
			}
			if (headerPage_ == 1) {
				headerPage_ = 0;
				return;
			}
			openDialog(Dialog::WriteBlock,
				doc_.path().empty() ? std::string()
					: doc_.path() + ".blk");
			return;
		case Key::F4:
			if (isMz && headerPage_ == 0) {
				size_t paras = doc_.size() >= 10
					? (static_cast<size_t>(doc_.byteAt(8))
						| (static_cast<size_t>(doc_.byteAt(9)) << 8))
					: 0;
				mzJump(paras * 16);
				return;
			}
			if (headerPage_ == 2) {
				importSort_ = 1;
				importDialogIndex_ = 0;
				return;
			}
			if (headerPage_ == 10) {
				mzJump(0); // Image: top of the EXE image
				return;
			}
			if (headerPage_ == 1 &&
				executable_.format == ExecutableFormat::Pecoff) {
				// Add: insert a copy of the selected entry
				// after it and open the entry editor on it.
				ensureSectionsRaw();
				std::array<uint8_t, 40> copy{};
				if (!sectionsRaw_.empty())
					copy = sectionsRaw_[std::min(
						sectionsDialogIndex_,
						sectionsRaw_.size() - 1)];
				size_t at = sectionsRaw_.empty() ? 0
					: std::min(sectionsDialogIndex_ + 1,
						sectionsRaw_.size());
				sectionsRaw_.insert(sectionsRaw_.begin() +
					static_cast<long>(at), copy);
				sectionsDirty_ = true;
				sectionsDialogIndex_ = at;
				openEntryEditor(0, at, true);
				return;
			}
			if (headerPage_ == 0 &&
				executable_.format == ExecutableFormat::Elf) {
				headerPage_ = 11; // PrgTbl
				sectionsDialogIndex_ = 0;
				return;
			}
			break;
		case Key::F6:
			if (event.alt && headerPage_ == 0 &&
				executable_.format == ExecutableFormat::Pecoff) {
				headerPage_ = 7; // String: resource string table
				sectionsDialogIndex_ = 0;
				return;
			}
			if (executable_.format == ExecutableFormat::Nlm &&
				headerPage_ == 0) {
				// Exit: go to the NLM exit procedure.
				if (executable_.exitPoint &&
					executable_.exitPoint < doc_.size()) {
					closeDialog();
					pushHistory(cursor_);
					cursor_ = static_cast<size_t>(
						executable_.exitPoint);
					topOffset_ = cursor_;
					colShift_ = 0;
					clearSelection();
					ensureVisible();
				} else {
					message_ = "No exit point";
				}
				return;
			}
			if (isMz && headerPage_ == 0) {
				if (auto neo = mzNewExeOff())
					mzJump(*neo);
				else
					message_ = "No new executable header";
				return;
			}
			if (headerPage_ == 10) {
				if (auto neo = mzNewExeOff())
					mzJump(*neo);
				else
					message_ = "No new executable header";
				return;
			}
			if (headerPage_ == 0) {
				headerPage_ = 1;
				if (executable_.format ==
					ExecutableFormat::Elf)
					sectionsDialogIndex_ = 0;
			} else if (headerPage_ == 1 &&
				executable_.format == ExecutableFormat::Elf) {
				// GoLink: select the section this one's
				// sh_link points at.
				if (sectionsDialogIndex_ <
					executable_.elfSections.size()) {
					size_t link = executable_.elfSections[
						sectionsDialogIndex_].link;
					if (link < executable_.elfSections.size())
						sectionsDialogIndex_ = link;
				}
			} else if (headerPage_ == 1) {
				sectionsShowOffset_ = true; // Offset mode
				displayVa_ = false;
			} else
				message_ = "Import table";
			return;
		case Key::F7:
			if (headerPage_ == 2) {
				importDllsOnly_ = !importDllsOnly_;
				importDialogIndex_ = 0;
				return;
			}
			if (headerPage_ == 1) {
				if (executable_.format == ExecutableFormat::Elf) {
					// GoInfo: select the section this
					// one's sh_info points at, if any.
					if (sectionsDialogIndex_ <
						executable_.elfSections.size()) {
						size_t info = executable_.elfSections[
							sectionsDialogIndex_].info;
						if (info < executable_.elfSections.size())
							sectionsDialogIndex_ = info;
					}
					return;
				}
				// Clear: zero the selected section entry
				// (in memory until Update).
				if (executable_.format == ExecutableFormat::Pecoff) {
					ensureSectionsRaw();
					if (sectionsDialogIndex_ <
						sectionsRaw_.size()) {
						sectionsRaw_[sectionsDialogIndex_].fill(0);
						sectionsDirty_ = true;
					}
				} else {
					message_ = "Section editing is PE only";
				}
				return;
			}
			if (headerPage_ == 9) {
				// Dir Clear: zero the selected directory entry
				// in the document buffer (immediate, like Hiew).
				size_t idx = sectionsDialogIndex_;
				size_t off = executable_.dataDirOffset + idx * 8;
				if (idx < 16 && off + 8 <= doc_.size()) {
					doc_.replaceAt(off,
						std::vector<uint8_t>(8, 0));
					refreshExecutableMetadata();
				}
				return;
			}
			if (executable_.format == ExecutableFormat::Elf ||
				executable_.format == ExecutableFormat::Ne ||
				executable_.format == ExecutableFormat::LeLx ||
				executable_.format == ExecutableFormat::Nlm) {
				// Librar/ModRef/Import modules (page 5 list).
				headerPage_ = 5;
				sectionsDialogIndex_ = 0;
			} else {
				headerPage_ = 2;
				importDialogIndex_ = 0;
			}
			return;
		case Key::F8:
			if (headerPage_ == 10) {
				headerPage_ = 0; // NewHdr: back to PE fields
				return;
			}
			if (headerPage_ == 2) {
				importDelayOnly_ = !importDelayOnly_;
				importDialogIndex_ = 0;
				return;
			}
			if (headerPage_ == 1) {
				// Delete the selected section entry (in
				// memory until Update).
				if (executable_.format == ExecutableFormat::Pecoff) {
					ensureSectionsRaw();
					if (sectionsDialogIndex_ <
						sectionsRaw_.size()) {
						sectionsRaw_.erase(
							sectionsRaw_.begin() +
							static_cast<long>(
								sectionsDialogIndex_));
						sectionsDirty_ = true;
						if (!sectionsRaw_.empty() &&
							sectionsDialogIndex_ >=
								sectionsRaw_.size())
							sectionsDialogIndex_ =
								sectionsRaw_.size() - 1;
					}
				} else {
					headerPage_ = 0;
				}
				return;
			}
			if (executable_.format == ExecutableFormat::Elf) {
				headerPage_ = 3; // SymTbl
				sectionsDialogIndex_ = 0;
				return;
			}
			if (isMz && headerPage_ == 0) {
				if (auto neo = mzNewExeOff())
					mzJump(*neo);
				else
					message_ = "No new executable header";
				return;
			}
			if (executable_.format == ExecutableFormat::Ne ||
				executable_.format == ExecutableFormat::LeLx) {
				// OldHdr: back to the DOS stub header at 0.
				closeDialog();
				pushHistory(cursor_);
				cursor_ = 0;
				topOffset_ = 0;
				colShift_ = 0;
				clearSelection();
				ensureVisible();
				return;
			}
			if (headerPage_ == 0 &&
				executable_.format == ExecutableFormat::Pecoff) {
				headerPage_ = 10; // OldHdr: MZ header page
				oldHdrOffset_ = 0;
				sectionsDialogIndex_ = 0;
				return;
			}
			return; // no OldHdr page for this format: silent
				// no-op (blank/unbound bar key)
		case Key::F9:
			if (headerPage_ == 2) {
				importFilterDll_ = false; // FlName
				openDialog(Dialog::ImportFilter, importFilter_);
				return;
			}
			if (headerPage_ == 1) {
				// Update: write edited section headers back
				// after confirmation.
				if (executable_.format == ExecutableFormat::Pecoff &&
					sectionsDirty_)
					openDialog(Dialog::SaveConfirm);
				else
					message_ = executable_.format ==
						ExecutableFormat::Pecoff
						? "No section changes"
						: "Section editing is PE only";
				return;
			}
			if (executable_.format == ExecutableFormat::Pecoff) {
				headerPage_ = 3; // Export view
				sectionsDialogIndex_ = 0;
				return;
			}
			return; // no export directory: silent no-op
				// (F9 is a blank bar label here)
		case Key::F10:
			if (headerPage_ == 2) {
				importFilterDll_ = true; // FlDLL
				openDialog(Dialog::ImportFilter, importFilter_);
				return;
			}
			if (isMz && headerPage_ == 0) {
				mzJump(0); // GoHdr
				return;
			}
			if (headerPage_ == 10) {
				mzJump(0); // GoHdr
				return;
			}
			if (headerPage_ == 0 &&
				executable_.format == ExecutableFormat::Pecoff) {
				headerPage_ = 9; // Dir: data directories page
				sectionsDialogIndex_ = 0;
				return;
			}
			if (headerPage_ == 0)
				return; // fields page, other formats: F10
					// unbound (blank bar label; silent
					// no-op verified live on ELF)
			closeDialog();
			requestQuit();
			return;
		case Key::F11:
			if (event.alt &&
				executable_.format == ExecutableFormat::Pecoff) {
				headerPage_ = 8; // Reloc/Cfg page
				sectionsDialogIndex_ = 0;
				return;
			}
			if (headerPage_ == 2) {
				// Refer: search the selected import's IAT VA in code.
				const ImportInfo* imp = selectedImport();
				if (imp && imp->address) {
					uint64_t target = imp->address;
					closeDialog();
					findRefToVa(target, false);
				} else {
					message_ = "Import has no IAT address";
				}
				return;
			}
			if (headerPage_ == 10) {
				if (auto prev = findMzNeighbor(false))
					oldHdrOffset_ = *prev;
				else
					message_ = "No previous MZ header";
				return;
			}
			if (headerPage_ == 1) {
				// Up: page up in the section table.
				size_t n = executable_.format ==
						ExecutableFormat::Pecoff
					? peSectionEntries().size()
					: executable_.format ==
						ExecutableFormat::Elf
						? executable_.elfSections.size()
						: executable_.sections.size();
				size_t page = std::max<size_t>(
					1, static_cast<size_t>(visibleRows_));
				(void)n;
				sectionsDialogIndex_ = sectionsDialogIndex_ > page
					? sectionsDialogIndex_ - page : 0;
				return;
			}
			if (executable_.format == ExecutableFormat::Pecoff) {
				// Tls (verified vs hiew32): no callbacks
				// = silent no-op; exactly one jumps
				// straight to it in Code view; more
				// open the callbacks inset (page 4).
				if (executable_.tlsCallbacks.empty())
					return;
				if (executable_.tlsCallbacks.size() == 1) {
					auto off = addressToFileOffset(
						executable_,
						executable_.tlsCallbacks[0]);
					if (off && *off < doc_.size()) {
						closeDialog();
						pushHistory(cursor_);
						cursor_ = *off;
						topOffset_ = cursor_;
						colShift_ = 0;
						mode_ = Mode::Disasm;
						disasmStartOffset_ = cursor_;
						disasmCache_.clear();
						topInstr_ = 0;
						clearSelection();
						ensureVisible();
						message_ = "Jumped to " +
							hexOffset(cursor_);
					}
					return;
				}
				headerPage_ = 4; // Tls callbacks
				sectionsDialogIndex_ = 0;
				return;
			}
			if (isMz) {
				message_ = "No previous MZ header";
				return;
			}
			showMessage("HEM plugins are not supported yet");
			return;
		case Key::F12:
			if (headerPage_ == 2) {
				// RefAny: refer the first import matching the filter.
				std::string filter = lowerAscii(importFilter_);
				bool done = false;
				for (size_t idx : importOrder()) {
					const ImportInfo& imp = executable_.imports[idx];
					std::string hay = lowerAscii(
						importFilterDll_ ? imp.dll : imp.name);
					if (filter.empty()
						|| hay.find(filter) != std::string::npos) {
						if (imp.address) {
							uint64_t target = imp.address;
							closeDialog();
							done = findRefToVa(target, false);
						}
						break;
					}
				}
				if (!done && dialog_ == Dialog::Sections)
					message_ = "No matching import reference";
				return;
			}
			if (headerPage_ == 10) {
				if (auto next = findMzNeighbor(true))
					oldHdrOffset_ = *next;
				else
					message_ = "No next MZ header";
				return;
			}
			if (headerPage_ == 1) {
				// Down: page down in the section table.
				size_t n = executable_.format ==
						ExecutableFormat::Pecoff
					? peSectionEntries().size()
					: executable_.format ==
						ExecutableFormat::Elf
						? executable_.elfSections.size()
						: executable_.sections.size();
				size_t page = std::max<size_t>(
					1, static_cast<size_t>(visibleRows_));
				if (n)
					sectionsDialogIndex_ = std::min(
						sectionsDialogIndex_ + page, n - 1);
				return;
			}
			if (isMz)
				message_ = "No next MZ header";
			else if (executable_.format == ExecutableFormat::Pecoff) {
				headerPage_ = 6; // Resour
				sectionsDialogIndex_ = 0;
			}
			// no resource directory: silent no-op (F12 is a
			// blank bar label for non-PE formats)
			return;
		case Key::PageUp:
			if (headerPage_ == 2) {
				size_t n = importOrder().size();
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
				size_t n = importOrder().size();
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
				size_t n = importOrder().size();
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
				size_t n = importOrder().size();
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
				size_t n = importOrder().size();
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
	if (dialog_ == Dialog::Files) {
		// FastKey prefix resets on any non-Char/non-Tab key.
		if (event.key != Key::Char && event.key != Key::Tab)
			filesTypePrefix_.clear();
		// F9 Files dialog keys (Hiew bottom bar): F1 Help,
		// F2 Hidden, F3 byName, F4 byExt, F5 byTime, F6 Size,
		// F7 Unsort, F8 Revers, F9 FilHis, F10 Filter. Up/Down
		// wrap like the other list dialogs; Enter opens a file,
		// enters a directory, or follows ".." up.
		std::vector<FileEntry> list = fileList();
		size_t n = list.size();
		if (!filesHistoryMode_) {
			auto goDir = [&](const std::string& d) {
				loadFilesDir(d);
				filesIndex_ = 0;
			};
			// Ctrl+F1/F3/F5/F7 store path, Ctrl+F2/F4/F6/F8 retrieve.
			if (event.ctrl && (event.key == Key::F1 || event.key == Key::F3
				|| event.key == Key::F5 || event.key == Key::F7)) {
				int slot = event.key == Key::F1 ? 0 : event.key == Key::F3 ? 1
					: event.key == Key::F5 ? 2 : 3;
				storedDirs_[slot] = filesDir_;
				message_ = "Path stored: " + filesDir_;
				return;
			}
			if (event.ctrl && (event.key == Key::F2 || event.key == Key::F4
				|| event.key == Key::F6 || event.key == Key::F8)) {
				int slot = event.key == Key::F2 ? 0 : event.key == Key::F4 ? 1
					: event.key == Key::F6 ? 2 : 3;
				if (storedDirs_[slot].empty())
					message_ = "Path slot is empty";
				else
					goDir(storedDirs_[slot]);
				return;
			}
			if (event.ctrl && event.key == Key::F9) {
				filesKeepState_ = !filesKeepState_;
				message_ = filesKeepState_ ? "Keep state: on" : "Keep state: off";
				return;
			}
			if (event.ctrl && event.key == Key::F10) {
				const char* home = std::getenv("HOME");
				if (!home || !*home)
					home = std::getenv("USERPROFILE"); // Windows
				goDir(home && *home ? home : "/");
				return;
			}
			if (event.alt && (event.key == Key::F1 || event.key == Key::F2)) {
				goDir("/"); // Drive (Linux root)
				return;
			}
			if (event.alt && event.key == Key::F3) {
				openDialog(Dialog::DeviceInput, "/dev/");
				return;
			}
			if (event.alt && event.key == Key::F4) {
				goDir(filesDir_); // ReRead
				return;
			}
			if (event.ctrl && event.key == Key::PageUp) {
				fs::path cur = fs::path(filesDir_);
				fs::path parent = cur.parent_path();
				// At the root ("/" on POSIX, "C:\" on Windows, where
				// parent_path() is "C:" rather than empty) stay put.
				if (!parent.empty() && cur != cur.root_path())
					goDir(parent.string());
				return;
			}
		}
		// Capture the selected row so view changes (sort/hidden/
		// reverse) can restore the selection onto the same entry.
		std::string selName = n
			? list[std::min(filesIndex_, n - 1)].name : std::string();
		bool selUp = n && list[std::min(filesIndex_, n - 1)].isUp;
		switch (event.key) {
		case Key::Escape:
			if (filesHistoryMode_) {
				filesHistoryMode_ = false;
				filesIndex_ = 0;
				return;
			}
			closeDialog();
			return;
		case Key::Enter: {
			if (n == 0 || filesIndex_ >= n)
				return;
			const FileEntry& e = list[filesIndex_];
			if (filesHistoryMode_) {
				if (openOrSwitchToFile(e.name))
					message_ = "Opened " + e.name;
				else
					showMessage("Cannot open: " + e.name);
				return;
			}
			if (e.isUp) {
				fs::path cur = fs::path(filesDir_);
				fs::path parent = cur.parent_path();
				if (!parent.empty() && cur != cur.root_path())
					loadFilesDir(parent.string());
				return;
			}
			fs::path target = fs::path(filesDir_) / e.name;
			if (e.isDirectory) {
				loadFilesDir(target.string());
				return;
			}
			if (openOrSwitchToFile(target.string()))
				message_ = "Opened " + e.name;
			else
				showMessage("Cannot open: " + e.name);
			return;
		}
		case Key::Up:
			if (n)
				filesIndex_ = (filesIndex_ + n - 1) % n;
			return;
		case Key::Down:
			if (n)
				filesIndex_ = (filesIndex_ + 1) % n;
			return;
		case Key::PageUp: {
			size_t page = std::max<size_t>(1,
				static_cast<size_t>(visibleRows_));
			filesIndex_ = filesIndex_ > page ? filesIndex_ - page : 0;
			return;
		}
		case Key::PageDown: {
			size_t page = std::max<size_t>(1,
				static_cast<size_t>(visibleRows_));
			if (n)
				filesIndex_ = std::min(filesIndex_ + page, n - 1);
			return;
		}
		case Key::Home:
			filesIndex_ = 0;
			return;
		case Key::End:
			if (n)
				filesIndex_ = n - 1;
			return;
		case Key::F1:
			openDialog(Dialog::Help);
			return;
		case Key::F2:
			if (filesHistoryMode_) {
				filesFullPath_ = !filesFullPath_;
				return;
			}
			filesShowHidden_ = !filesShowHidden_;
			restoreFilesSelection(selName, selUp);
			return;
		case Key::F3:
		case Key::F4:
		case Key::F5:
		case Key::F6:
		case Key::F7:
			if (filesHistoryMode_ && event.key == Key::F5) {
				// FilHis marks: F5 toggle, Ctrl+F5 all, Alt+F5 none.
				if (event.ctrl) {
					markedHistory_ = fileHistory_;
				} else if (event.alt) {
					markedHistory_.clear();
				} else if (n) {
					std::string key =
						list[std::min(filesIndex_, n - 1)].name;
					auto mit = std::find(markedHistory_.begin(),
						markedHistory_.end(), key);
					if (mit != markedHistory_.end())
						markedHistory_.erase(mit);
					else
						markedHistory_.push_back(key);
				}
				return;
			}
			filesSort_ = event.key == Key::F3 ? 0
				: event.key == Key::F4 ? 1
				: event.key == Key::F5 ? 2
				: event.key == Key::F6 ? 3 : 4;
			restoreFilesSelection(selName, selUp);
			return;
		case Key::F8:
			if (filesHistoryMode_) {
				if (event.ctrl) {
					fileHistory_.clear();
					markedHistory_.clear();
					filesIndex_ = 0;
					return;
				}
				if (n) {
					std::string key =
						list[std::min(filesIndex_, n - 1)].name;
					fileHistory_.erase(std::remove(
						fileHistory_.begin(), fileHistory_.end(), key),
						fileHistory_.end());
					markedHistory_.erase(std::remove(
						markedHistory_.begin(),
						markedHistory_.end(), key),
						markedHistory_.end());
					if (key != currentBufferKey_) {
						buffers_.erase(key);
						bufferOrder_.erase(std::remove(
							bufferOrder_.begin(),
							bufferOrder_.end(), key),
							bufferOrder_.end());
					}
					size_t nn = fileList().size();
					if (nn)
						filesIndex_ = std::min(filesIndex_, nn - 1);
					else
						filesIndex_ = 0;
				}
				return;
			}
			filesReverse_ = !filesReverse_;
			restoreFilesSelection(selName, selUp);
			return;
		case Key::F9:
			filesHistoryMode_ = !filesHistoryMode_;
			filesIndex_ = 0;
			return;
		case Key::F10:
			openDialog(Dialog::FileFilter, filesFilter_);
			return;
		case Key::F11:
		case Key::F12:
			// Files bar F11/F12 are blank in hiew32:
			// silent no-ops (verified live).
			return;
		case Key::Insert:
			if (!filesHistoryMode_) {
				std::string initial = filesDir_;
				if (!initial.empty() && initial.back() != '/')
					initial += "/";
				initial += "newfile";
				openDialog(Dialog::NewFile, initial);
			}
			return;
		case Key::Delete: {
			if (!filesHistoryMode_ && n) {
				const FileEntry& e = list[std::min(filesIndex_, n - 1)];
				if (e.isDirectory || e.isUp) {
					message_ = "Cannot delete a directory";
				} else {
					std::error_code ec;
					fs::path target = fs::path(filesDir_) / e.name;
					if (fs::remove(target, ec)) {
						loadFilesDir(filesDir_);
						message_ = "Deleted " + e.name;
					} else {
						message_ = "Cannot delete " + e.name;
					}
				}
			}
			return;
		}
		case Key::Tab: {
			// FastKey Tab completion on the typed prefix:
			// a unique match selects it; multiple matches
			// narrow the filter to prefix*.
			if (filesTypePrefix_.empty())
				return;
			size_t matches = 0, found = 0;
			for (size_t i = 0; i < n; ++i) {
				if (lowerAscii(list[i].name).rfind(
						filesTypePrefix_, 0) == 0) {
					++matches;
					found = i;
				}
			}
			if (matches == 1)
				filesIndex_ = found;
			else if (matches > 1) {
				filesFilter_ = filesTypePrefix_ + "*";
				filesIndex_ = 0;
			}
			return;
		}
		case Key::Char: {
			if (event.ctrl && event.ch == U'\\' && !filesHistoryMode_) {
				loadFilesDir("/");
				filesIndex_ = 0;
				return;
			}
			// Type-ahead: jump to the next entry starting with
			// the typed character (wrapping, so repeats cycle).
			// '*' repeats the last quick-search character.
			if (event.ctrl || event.alt || n == 0)
				return;
			char32_t c = event.ch;
			if (c >= U'A' && c <= U'Z')
				c = c - U'A' + U'a';
			if (c == U'*' && lastFastChar_ != 0) {
				c = lastFastChar_;
			} else {
				lastFastChar_ = c;
				if (c >= 0x20 && c < 0x80)
					filesTypePrefix_ +=
						static_cast<char>(c);
			}
			for (size_t step = 1; step <= n; ++step) {
				size_t idx = (filesIndex_ + step) % n;
				std::string name = lowerAscii(list[idx].name);
				if (!name.empty() &&
					static_cast<char32_t>(
						static_cast<unsigned char>(name[0])) == c) {
					filesIndex_ = idx;
					break;
				}
			}
			return;
		}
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
	if (dialog_ == Dialog::Help) {
		size_t n = helpLines().size();
		size_t last = n ? n - 1 : 0;
		switch (event.key) {
		case Key::Escape:
		case Key::Enter:
			closeDialog();
			return;
		case Key::Up:
			helpIndex_ = helpIndex_ > 0 ? helpIndex_ - 1 : 0;
			return;
		case Key::Down:
			helpIndex_ = std::min(helpIndex_ + 1, last);
			return;
		case Key::PageUp:
			helpIndex_ = helpIndex_ > 20 ? helpIndex_ - 20 : 0;
			return;
		case Key::PageDown:
			helpIndex_ = std::min(helpIndex_ + 20, last);
			return;
		case Key::Home:
			helpIndex_ = 0;
			return;
		case Key::End:
			helpIndex_ = last;
			return;
		default:
			return;
		}
	}
	if (dialog_ == Dialog::Message || dialog_ == Dialog::Flags) {
		if (event.key == Key::Enter || event.key == Key::Escape ||
			event.key == Key::Char) {
			if (dialog_ == Dialog::Flags)
				// Flags is an inset over the F8 fields
				// panel: closing it returns there.
				openDialog(Dialog::Sections);
			else
				closeDialog();
		}
		return;
	}
	if (dialog_ == Dialog::Quit) {
		// "Save changes before quitting? (Y/N)": Y saves then quits,
		// N quits discarding unsaved changes, Esc/Enter cancel.
		if (event.key == Key::Char && (event.ch == U'y' || event.ch == U'Y')) {
			if (doc_.path().empty()) {
				quitAfterSave_ = true;
				openDialog(Dialog::SaveAs);
			} else if (doSave()) {
				quitRequested_ = true;
				closeDialog();
			} else {
				std::string err = message_;
				showMessage(err);
			}
		} else if (event.key == Key::Char
			&& (event.ch == U'n' || event.ch == U'N')) {
			quitRequested_ = true;
			closeDialog();
		} else if (event.key == Key::Escape || event.key == Key::Enter) {
			closeDialog();
		}
		return;
	}
	if (dialog_ == Dialog::Search || dialog_ == Dialog::Replace) {
		// Hiew search-dialog keys: F2 direction, F4 scope
		// (file/block), F6 UTF-16 even/odd offset, F7 assembler
		// search for an instruction mnemonic.
		switch (event.key) {
		case Key::F2:
			searchReverse_ = !searchReverse_;
			message_ = searchReverse_ ? "Search backwards"
				: "Search forwards";
			return;
		case Key::F4:
			searchBlockScope_ = !searchBlockScope_;
			message_ = searchBlockScope_ ? "Search in block"
				: "Search whole file";
			return;
		case Key::F6:
			searchParity_ = searchParity_ == -1 ? 0
				: searchParity_ == 0 ? 1 : -1;
			message_ = searchParity_ == 0 ? "UTF-16 even offset"
				: searchParity_ == 1 ? "UTF-16 odd offset"
				: "UTF-16 any offset";
			return;
		case Key::F5:
			if (lastFoundOffset_) {
				closeDialog();
				cursor_ = std::min(*lastFoundOffset_,
					doc_.empty() ? 0 : doc_.size() - 1);
				ensureVisible();
			}
			return;
		case Key::F7: {
			// Call the assembler: Enter there searches, Ctrl+Enter
			// assembles at the cursor.
			asmContext_ = 1;
			openDialog(Dialog::Assembler, dialogInput_);
			return;
		}
		case Key::Tab:
		case Key::Down:
			// Toggle ASCII/Hex field (and case in unicode
			// parity modes), per hiew.txt [FindEdit]. In the
			// Replace panel Tab/Down cycle the four fields.
			if (dialog_ == Dialog::Replace)
				cycleReplaceField(1);
			else
				toggleSearchField();
			return;
		case Key::Up:
			if (dialog_ == Dialog::Replace)
				cycleReplaceField(-1);
			else
				toggleSearchField();
			return;
		default:
			break;
		}
	}
	if (dialog_ == Dialog::OffsetsTable) {
		auto rows = offsetTableRows();
		size_t n = rows.size();
		switch (event.key) {
		case Key::Escape:
			closeDialog();
			return;
		case Key::Tab:
			offsetsWinSize_ = offsetsWinSize_ == 2 ? 4
				: offsetsWinSize_ == 4 ? 8 : 2;
			offsetsIndex_ = 0;
			return;
		case Key::Up:
			if (n)
				offsetsIndex_ = (offsetsIndex_ + n - 1) % n;
			return;
		case Key::Down:
			if (n)
				offsetsIndex_ = (offsetsIndex_ + 1) % n;
			return;
		case Key::Enter:
		case Key::Backspace: {
			if (n == 0)
				return;
			size_t target = rows[std::min(offsetsIndex_, n - 1)].second;
			bool reverse = event.key == Key::Enter && event.ctrl;
			closeDialog();
			pushHistory(cursor_);
			if (reverse) {
				if (mode_ == Mode::Hex)
					setMode(Mode::Disasm);
				else if (mode_ == Mode::Disasm)
					setMode(Mode::Hex);
			}
			cursor_ = std::min(target, doc_.empty() ? 0 : doc_.size() - 1);
			clearSelection();
			ensureVisible();
			message_ = "Offset " + hexOffset(cursor_);
			return;
		}
		default:
			return;
		}
	}
	if (dialog_ == Dialog::Names) {
		auto rows = namesRows();
		size_t n = rows.size();
		auto namesPath = [&]() {
			return doc_.path().empty() ? std::string("names.txt")
				: doc_.path() + ".names";
		};
		switch (event.key) {
		case Key::Escape:
			closeDialog();
			return;
		case Key::Enter: {
			if (n == 0)
				return;
			size_t target = rows[std::min(namesIndex_, n - 1)];
			closeDialog();
			pushHistory(cursor_);
			cursor_ = target;
			clearSelection();
			ensureVisible();
			message_ = "Name: " + nameAt(target);
			return;
		}
		case Key::Up:
			if (n)
				namesIndex_ = (namesIndex_ + n - 1) % n;
			return;
		case Key::Down:
			if (n)
				namesIndex_ = (namesIndex_ + 1) % n;
			return;
		case Key::PageUp: {
			size_t page = std::max<size_t>(1,
				static_cast<size_t>(visibleRows_));
			namesIndex_ = namesIndex_ > page ? namesIndex_ - page : 0;
			return;
		}
		case Key::PageDown: {
			size_t page = std::max<size_t>(1,
				static_cast<size_t>(visibleRows_));
			if (n)
				namesIndex_ = std::min(namesIndex_ + page, n - 1);
			return;
		}
		case Key::Home:
			namesIndex_ = 0;
			return;
		case Key::End:
			if (n)
				namesIndex_ = n - 1;
			return;
		case Key::F2:
			namesShowComments_ = !namesShowComments_;
			return;
		case Key::F3:
			namesSort_ = 0;
			namesIndex_ = 0;
			return;
		case Key::F4:
			namesSort_ = 1;
			namesIndex_ = 0;
			return;
		case Key::F5:
			namesSort_ = 2;
			namesIndex_ = 0;
			return;
		case Key::F6:
			namesShiftVa_ = !namesShiftVa_;
			return;
		case Key::F8:
			names_.clear();
			namesIndex_ = 0;
			message_ = "Names cleared";
			return;
		case Key::F9:
			openDialog(Dialog::NamesFilter, namesFilter_);
			return;
		case Key::F10:
			namesFileStore_ = false;
			openDialog(Dialog::NamesFile, namesPath());
			return;
		case Key::F12:
			// F12 Import (load), Shift+F12 Export (store).
			namesFileStore_ = event.shift;
			openDialog(Dialog::NamesFile, namesPath());
			return;
		case Key::F11:
			namesFileStore_ = true;
			openDialog(Dialog::NamesFile, namesPath());
			return;
		default:
			return;
		}
	}
	if (dialog_ == Dialog::Strings) {
		auto hits = visibleStrings();
		size_t n = hits.size();
		switch (event.key) {
		case Key::Escape:
			closeDialog();
			return;
		case Key::Enter: {
			if (n == 0)
				return;
			size_t target = hits[std::min(stringsIndex_, n - 1)].offset;
			closeDialog();
			if (mode_ == Mode::Disasm) {
				cursor_ = target;
				findDataRef(false); // refer, or stay on the string
			} else {
				pushHistory(cursor_);
				cursor_ = target;
				clearSelection();
				ensureVisible();
			}
			message_ = "String at " + hexOffset(target);
			return;
		}
		case Key::Up:
			if (n)
				stringsIndex_ = (stringsIndex_ + n - 1) % n;
			return;
		case Key::Down:
			if (n)
				stringsIndex_ = (stringsIndex_ + 1) % n;
			return;
		case Key::PageUp: {
			size_t page = std::max<size_t>(1,
				static_cast<size_t>(visibleRows_));
			stringsIndex_ = stringsIndex_ > page
				? stringsIndex_ - page : 0;
			return;
		}
		case Key::PageDown: {
			size_t page = std::max<size_t>(1,
				static_cast<size_t>(visibleRows_));
			if (n)
				stringsIndex_ = std::min(stringsIndex_ + page, n - 1);
			return;
		}
		case Key::Home:
			stringsIndex_ = 0;
			return;
		case Key::End:
			if (n)
				stringsIndex_ = n - 1;
			return;
		case Key::F2:
			stringsShowOffsets_ = !stringsShowOffsets_;
			return;
		case Key::F4:
			rescanStrings();
			stringsIndex_ = 0;
			return;
		case Key::F6:
			stringsType_ = (stringsType_ + 1) % 3;
			rescanStrings();
			stringsIndex_ = 0;
			return;
		case Key::F9:
			openDialog(Dialog::StringsFilter, stringsFilter_);
			return;
		case Key::F10:
			openDialog(Dialog::StringsStore, doc_.path().empty()
				? std::string("strings.txt")
				: doc_.path() + ".strings");
			return;
		case Key::Char:
			if (event.ch == U'+') {
				stringsMinLen_ = std::min<size_t>(stringsMinLen_ + 1, 64);
				rescanStrings();
				stringsIndex_ = 0;
			} else if (event.ch == U'-') {
				stringsMinLen_ = std::max<size_t>(stringsMinLen_ - 1, 2);
				rescanStrings();
				stringsIndex_ = 0;
			}
			return;
		default:
			return;
		}
	}
	if (dialog_ == Dialog::Assembler) {
		// Orig opens the assembler with the current text
		// selected: the first typed character replaces it.
		if (asmReplaceAll_ && event.key == Key::Char) {
			dialogInput_.clear();
			asmReplaceAll_ = false;
		} else if (asmReplaceAll_ &&
			event.key == Key::Backspace) {
			asmReplaceAll_ = false;
		}
		switch (event.key) {
		case Key::F2:
			// Code size toggle 16 -> 32 -> 64 -> 16.
			disasmMode_ = disasmMode_ == 16 ? 32
				: disasmMode_ == 32 ? 64 : 16;
			disasmCache_.clear();
			topInstr_ = 0;
			return;
		case Key::F4: {
			// Command select: cycle mnemonics sharing the typed prefix.
			static const char* kMnemonics[] = {
				"add", "and", "call", "cmp", "dec", "div", "idiv", "imul",
				"inc", "int3", "ja", "jae", "jb", "jbe", "je", "jg", "jge",
				"jl", "jle", "jmp", "jne", "jnl", "jno", "jnp", "jns",
				"jo", "jp", "js", "jz", "lea", "leave", "loop", "mov",
				"movsx", "movzx", "mul", "neg", "nop", "not", "or", "pop",
				"popf", "push", "pushf", "ret", "rol", "ror", "sal", "sar",
				"shl", "shr", "sub", "syscall", "test", "xor",
			};
			std::string cur = lowerAscii(dialogInput_);
			size_t sp = cur.find_first_of(" \t");
			std::string token = sp == std::string::npos ? cur
				: cur.substr(0, sp);
			std::vector<std::string> cands;
			for (const char* m : kMnemonics)
				if (std::string(m).rfind(token, 0) == 0)
					cands.push_back(m);
			if (!cands.empty()) {
				size_t idx = 0;
				for (size_t i = 0; i < cands.size(); ++i)
					if (cands[i] == token)
						idx = i + 1;
				std::string next = cands[idx % cands.size()];
				dialogInput_ = next
					+ (sp == std::string::npos ? std::string()
						: dialogInput_.substr(sp));
			}
			return;
		}
		case Key::Enter: {
			std::string input = dialogInput_;
			closeDialog();
			if (event.ctrl || asmContext_ == 0)
				assembleAtCursor(input);
			else
				runSearchAssembler(input);
			return;
		}
		default:
			break; // Char/Backspace/Escape fall through to generic input
		}
	}
	if (dialog_ == Dialog::CryptEdit && event.key == Key::Escape) {
		openDialog(Dialog::Crypt);
		return;
	}
	if (dialog_ == Dialog::Crypt) {
		size_t n = cryptProgram_.size();
		switch (event.key) {
		case Key::Escape:
			closeDialog();
			return;
		case Key::Enter:
			openDialog(Dialog::CryptEdit, n
				? cryptProgram_[std::min(cryptSelect_, n - 1)]
				: std::string());
			return;
		case Key::Insert: {
			size_t at = n ? std::min(cryptSelect_ + 1, n) : 0;
			cryptProgram_.insert(
				cryptProgram_.begin() + static_cast<long>(at),
				std::string());
			cryptSelect_ = at;
			openDialog(Dialog::CryptEdit, std::string());
			return;
		}
		case Key::Delete:
			if (n) {
				cryptProgram_.erase(cryptProgram_.begin()
					+ static_cast<long>(
						std::min(cryptSelect_, n - 1)));
				if (cryptSelect_ >= cryptProgram_.size()
					&& cryptSelect_ > 0)
					--cryptSelect_;
				if (cryptIp_ >= cryptProgram_.size() && cryptIp_ > 0)
					--cryptIp_;
			}
			return;
		case Key::Up:
			if (cryptSelect_ > 0)
				--cryptSelect_;
			return;
		case Key::Down:
			if (n && cryptSelect_ + 1 < n)
				++cryptSelect_;
			return;
		case Key::Home:
			cryptSelect_ = 0;
			return;
		case Key::End:
			if (n)
				cryptSelect_ = n - 1;
			return;
		case Key::Char:
			if (event.ch == U'+') {
				if (n && cryptIp_ + 1 < n)
					++cryptIp_;
				cryptSelect_ = cryptIp_;
			} else if (event.ch == U'-') {
				if (cryptIp_ > 0)
					--cryptIp_;
				cryptSelect_ = cryptIp_;
			}
			return;
		case Key::F2:
			cryptSize_ = cryptSize_ == 1 ? 2 : cryptSize_ == 2 ? 4
				: cryptSize_ == 4 ? 8 : 1;
			return;
		case Key::F3:
			cryptForward_ = !cryptForward_;
			return;
		case Key::F4:
			cryptProgram_.clear();
			std::memset(cryptRegs_, 0, sizeof(cryptRegs_));
			cryptSelect_ = 0;
			cryptIp_ = 0;
			return;
		case Key::F5:
			std::memset(cryptRegs_, 0, sizeof(cryptRegs_));
			message_ = "Crypt registers cleared";
			return;
		case Key::F6: {
			bool found = false;
			for (size_t step = 1; step <= n && !found; ++step) {
				size_t idx = (cryptSelect_ + step) % n;
				CryptCmd cmd;
				bool bad = !parseCryptCmd(cryptProgram_[idx], &cmd);
				if (!bad && cmd.mn == "loop") {
					uint64_t target = cmd.args.empty() ? 0
						: cmd.args[0].imm;
					bad = target < 1 || target > n;
				}
				if (bad) {
					cryptSelect_ = idx;
					message_ = "Error on line "
						+ std::to_string(idx + 1);
					found = true;
				}
			}
			if (!found)
				message_ = "No errors";
			return;
		}
		case Key::F7: {
			int bad = validateCryptProgram();
			if (bad >= 0) {
				cryptSelect_ = static_cast<size_t>(bad);
				message_ = "Crypt error on line "
					+ std::to_string(bad + 1);
				return;
			}
			closeDialog();
			applyCryptProgram();
			return;
		}
		case Key::F9:
			cryptFileStore_ = true;
			openDialog(Dialog::CryptFile, std::string("crypt.txt"));
			return;
		case Key::F10:
			cryptFileStore_ = false;
			openDialog(Dialog::CryptFile, std::string("crypt.txt"));
			return;
		case Key::F11:
			traceCryptLine();
			return;
		default:
			return;
		}
	}
	if (dialog_ == Dialog::MacroManager) {
		switch (event.key) {
		case Key::Escape:
			closeDialog();
			return;
		case Key::Enter: {
			int idx = static_cast<int>(macroIndex_);
			closeDialog();
			playMacro(idx);
			return;
		}
		case Key::Up:
			macroIndex_ = (macroIndex_ + 8) % 9;
			return;
		case Key::Down:
			macroIndex_ = (macroIndex_ + 1) % 9;
			return;
		case Key::Home:
			macroIndex_ = 0;
			return;
		case Key::End:
			macroIndex_ = 8;
			return;
		case Key::PageUp:
			macroIndex_ = macroIndex_ >= 9 - 1 ? macroIndex_ - 8 : 0;
			if (macroIndex_ > 8)
				macroIndex_ = 8;
			return;
		case Key::PageDown:
			macroIndex_ = std::min<size_t>(macroIndex_ + 8, 8);
			return;
		case Key::F1:
			if (event.alt) {
				macros_[macroIndex_].loop = !macros_[macroIndex_].loop;
			} else {
				openDialog(Dialog::Help);
			}
			return;
		case Key::F2:
			if (event.alt) {
				macros_[macroIndex_].failSr =
					!macros_[macroIndex_].failSr;
			} else {
				macros_[macroIndex_] = macros_[0];
			}
			return;
		case Key::F4:
			macroPromptKind_ = 1;
			openDialog(Dialog::MacroPrompt,
				std::to_string(macros_[macroIndex_].delayMs));
			return;
		case Key::F5:
			macroPromptKind_ = 0;
			openDialog(Dialog::MacroPrompt, macros_[macroIndex_].name);
			return;
		case Key::F8: {
			Macro fresh;
			fresh.name = "Macro" + std::to_string(macroIndex_);
			macros_[macroIndex_] = fresh;
			return;
		}
		case Key::F9:
			macroFileStore_ = true;
			macroFileIndex_ = static_cast<int>(macroIndex_);
			openDialog(Dialog::MacroFile,
				"macro" + std::to_string(macroIndex_) + ".txt");
			return;
		case Key::F10:
			macroFileStore_ = false;
			macroFileIndex_ = static_cast<int>(macroIndex_);
			openDialog(Dialog::MacroFile,
				"macro" + std::to_string(macroIndex_) + ".txt");
			return;
		case Key::F11:
			if (macroIndex_ > 0) {
				std::swap(macros_[macroIndex_], macros_[macroIndex_ - 1]);
				--macroIndex_;
			}
			return;
		case Key::F12:
			if (macroIndex_ + 1 < 9) {
				std::swap(macros_[macroIndex_], macros_[macroIndex_ + 1]);
				++macroIndex_;
			}
			return;
		default:
			return;
		}
	}
	if (dialog_ == Dialog::XlatChart) {
		// Hiew chart keys: arrows cycle fg/bg colours, PgUp/PgDn
		// switch the previewed table, Esc returns to the table list.
		switch (event.key) {
		case Key::Escape:
			openDialog(Dialog::Xlat);
			return;
		case Key::Up:
			xlatChartBg_ = (xlatChartBg_ + 1) % 16;
			return;
		case Key::Down:
			xlatChartBg_ = (xlatChartBg_ + 15) % 16;
			return;
		case Key::Right:
			xlatChartFg_ = (xlatChartFg_ + 1) % 16;
			return;
		case Key::Left:
			xlatChartFg_ = (xlatChartFg_ + 15) % 16;
			return;
		case Key::PageUp:
			xlatChartTable_ = (xlatChartTable_ + 3) % 4;
			return;
		case Key::PageDown:
			xlatChartTable_ = (xlatChartTable_ + 1) % 4;
			return;
		default:
			return;
		}
	}
	if (dialog_ == Dialog::Xlat) {
		switch (event.key) {
		case Key::Escape:
			closeDialog();
			return;
		case Key::Enter:
			xlatIndex_ = xlatDialogIndex_;
			closeDialog();
			message_ = std::string("Table: ") + kXlatNames[xlatIndex_];
			return;
		case Key::Up:
			xlatDialogIndex_ = (xlatDialogIndex_ + kXlatCount - 1)
				% kXlatCount;
			return;
		case Key::Down:
			xlatDialogIndex_ = (xlatDialogIndex_ + 1) % kXlatCount;
			return;
		case Key::Home:
			xlatDialogIndex_ = 0;
			return;
		case Key::End:
			xlatDialogIndex_ = kXlatCount - 1;
			return;
		case Key::F4:
			if (xlatDialogIndex_ >= 4 && xlatDialogIndex_ <= 5) {
				static const char* const kCpNames[] = {
					"None", "CP437", "Latin1", "CP1251" };
				xlatCustomCodepage_ =
					(xlatCustomCodepage_ + 1) % 4;
				message_ = std::string("Codepage: ") +
					kCpNames[xlatCustomCodepage_];
			}
			return;
		case Key::F6:
			xlatDialogIndex_ = xlatDialogIndex_ == 4 ? 5 : 4;
			return;
		case Key::F8:
			xlatDialogIndex_ = (xlatDialogIndex_ + 1) % kXlatCount;
			return;
		case Key::F9:
			if (xlatDialogIndex_ <= 3) {
				xlatChartTable_ = xlatDialogIndex_;
				openDialog(Dialog::XlatChart);
			} else {
				message_ = "Table chart is not for Unicode tables";
			}
			return;
		default:
			return;
		}
	}
	if (dialog_ == Dialog::Base) {
		auto entries = buildBaseEntries();
		size_t n = entries.size();
		auto appendCp = [&](char32_t cp) {
			if (cp < 0x80) {
				baseEditText_ += static_cast<char>(cp);
			} else if (cp < 0x800) {
				baseEditText_ += static_cast<char>(0xC0 | (cp >> 6));
				baseEditText_ += static_cast<char>(0x80 | (cp & 0x3F));
			} else if (cp < 0x10000) {
				baseEditText_ += static_cast<char>(0xE0 | (cp >> 12));
				baseEditText_ += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
				baseEditText_ += static_cast<char>(0x80 | (cp & 0x3F));
			} else {
				baseEditText_ += static_cast<char>(0xF0 | (cp >> 18));
				baseEditText_ += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
				baseEditText_ += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
				baseEditText_ += static_cast<char>(0x80 | (cp & 0x3F));
			}
		};
		if (event.ctrl && event.key == Key::F5) {
			// Ctrl+F5 in dialog ("This"): base from the
			// current offset, so the cursor displays 0.
			recordBase(-static_cast<int64_t>(cursor_));
			baseEditing_ = false;
			closeDialog();
			message_ = "New base " +
				formatBasedValue(baseOffset_, '+');
			return;
		}
		if (event.key == Key::F6) {
			// F6 in the Base dialog: restore VA display
			// (xiew extension; Hiew has no such key).
			baseOffset_ = 0;
			baseActive_ = false;
			baseEditing_ = false;
			closeDialog();
			message_ = "Base cleared (VA display)";
			return;
		}
		if (baseEditing_) {
			switch (event.key) {
			case Key::Escape:
				baseEditing_ = false;
				return;
			case Key::Enter: {
				int64_t v = 0;
				if (!parseSignedNumber(baseEditText_, v)) {
					showMessage("Invalid base: " +
						baseEditText_);
					return;
				}
				recordBase(v);
				baseEditing_ = false;
				closeDialog();
				message_ = "New base " +
					formatBasedValue(baseOffset_, '+');
				return;
			}
			case Key::Backspace:
				if (!baseEditText_.empty()) {
					size_t i = baseEditText_.size() - 1;
					while (i > 0 &&
						(static_cast<uint8_t>(
							baseEditText_[i]) & 0xC0) == 0x80)
						--i;
					baseEditText_.resize(i);
				}
				return;
			case Key::Char:
				if (event.ch >= 0x20 && event.ch != 0x7F)
					appendCp(event.ch);
				return;
			default:
				return;
			}
		}
		switch (event.key) {
		case Key::Escape:
			closeDialog();
			return;
		case Key::Enter: {
			if (n == 0)
				return;
			int64_t v = entries[std::min(
				static_cast<size_t>(std::max(baseIndex_, 0)),
				n - 1)];
			recordBase(v);
			closeDialog();
			message_ = "New base " +
				formatBasedValue(baseOffset_, '+');
			return;
		}
		case Key::Up:
			if (n)
				baseIndex_ = (baseIndex_ + static_cast<int>(n) - 1) %
					static_cast<int>(n);
			return;
		case Key::Down:
			if (n)
				baseIndex_ = (baseIndex_ + 1) % static_cast<int>(n);
			return;
		case Key::Home:
		case Key::PageUp:
			baseIndex_ = 0;
			return;
		case Key::End:
		case Key::PageDown:
			baseIndex_ = n ? static_cast<int>(n) - 1 : 0;
			return;
		case Key::Char:
			// Any character edits the current base.
			baseEditing_ = true;
			baseEditText_.clear();
			if (event.ch >= 0x20 && event.ch != 0x7F)
				appendCp(event.ch);
			return;
		default:
			return;
		}
	}
	if (dialog_ == Dialog::Info) {
		if (event.key == Key::Escape || event.key == Key::Enter)
			closeDialog();
		return;
	}
	if (dialog_ == Dialog::BlockColor) {
		switch (event.key) {
		case Key::Escape:
			closeDialog();
			return;
		case Key::Enter:
			closeDialog();
			applyBlockColor(blockColorDialogIndex_);
			return;
		case Key::Up:
			blockColorDialogIndex_ =
				(blockColorDialogIndex_ + 15) % 16;
			return;
		case Key::Down:
			blockColorDialogIndex_ = (blockColorDialogIndex_ + 1) % 16;
			return;
		case Key::Home:
			blockColorDialogIndex_ = 0;
			return;
		case Key::End:
			blockColorDialogIndex_ = 15;
			return;
		default:
			return;
		}
	}
	if (dialog_ == Dialog::Goto && event.key == Key::PageDown
		&& !gotoHistory_.empty()) {
		// PgDn in the goto dialog shows entry history (newest first,
		// cycling older entries on repeated presses).
		if (gotoHistoryIndex_ >= gotoHistory_.size())
			gotoHistoryIndex_ = gotoHistory_.size() - 1;
		else if (gotoHistoryIndex_ > 0)
			--gotoHistoryIndex_;
		else
			gotoHistoryIndex_ = gotoHistory_.size() - 1;
		dialogInput_ = gotoHistory_[gotoHistoryIndex_];
		promptCursor_ = dialogInput_.size();
		return;
	}

	// Clamp after wholesale input replacements (field toggles,
	// goto history): the prompt cursor follows at most the end.
	if (promptCursor_ > dialogInput_.size())
		promptCursor_ = dialogInput_.size();
	switch (event.key) {
	case Key::Escape:
		if (dialog_ == Dialog::SaveAs)
			quitAfterSave_ = false;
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
	case Key::Left:
		// StringEdit: move the prompt cursor one codepoint left.
		if (promptCursor_ > 0) {
			size_t i = promptCursor_ - 1;
			while (i > 0 &&
				(static_cast<uint8_t>(dialogInput_[i]) & 0xC0) == 0x80)
				--i;
			promptCursor_ = i;
		}
		return;
	case Key::Right:
		if (promptCursor_ < dialogInput_.size()) {
			size_t i = promptCursor_ + 1;
			while (i < dialogInput_.size() &&
				(static_cast<uint8_t>(dialogInput_[i]) & 0xC0) == 0x80)
				++i;
			promptCursor_ = i;
		}
		return;
	case Key::Home:
		promptCursor_ = 0;
		return;
	case Key::End:
		if (event.ctrl) {
			// StringEdit: Ctrl+End truncates at the cursor.
			dialogInput_.resize(promptCursor_);
		} else {
			promptCursor_ = dialogInput_.size();
		}
		return;
	case Key::Insert:
		// StringEdit: toggle insert/overstrike in the prompt.
		promptInsert_ = !promptInsert_;
		return;
	case Key::PageUp:
		// StringEdit: PgUp clears the prompt line.
		dialogInput_.clear();
		promptCursor_ = 0;
		asmReplaceAll_ = false;
		return;
	case Key::Backspace:
		if (asmReplaceAll_ && (dialog_ == Dialog::ValueEdit ||
			dialog_ == Dialog::Base)) {
			dialogInput_.clear();
			promptCursor_ = 0;
			asmReplaceAll_ = false;
			return;
		}
		if (promptCursor_ > 0) {
			// Erase the codepoint ending at the cursor.
			size_t i = promptCursor_ - 1;
			while (i > 0 &&
				(static_cast<uint8_t>(dialogInput_[i]) & 0xC0) == 0x80)
				--i;
			dialogInput_.erase(i, promptCursor_ - i);
			promptCursor_ = i;
		}
		return;
	case Key::Char: {
		uint32_t cp = static_cast<uint32_t>(event.ch);
		if (cp < 0x20 || cp == 0x7F)
			return;
		// ValueEdit opens with the current value selected:
		// the first typed character replaces it (like the
		// assembler prefill).
		if (asmReplaceAll_ && (dialog_ == Dialog::ValueEdit ||
			dialog_ == Dialog::Base)) {
			dialogInput_.clear();
			promptCursor_ = 0;
			asmReplaceAll_ = false;
		}
		// StringEdit: Alt+X truncates the line at the cursor.
		if (event.alt && (cp == U'x' || cp == U'X')) {
			dialogInput_.resize(promptCursor_);
			return;
		}
		// Search dialog Alt+?: insert the any-byte wildcard
		// "??" at the cursor (single '?' is a nibble wildcard).
		if (event.alt && cp == U'?' &&
			(dialog_ == Dialog::Search ||
				dialog_ == Dialog::Replace)) {
			dialogInput_.insert(promptCursor_, "??");
			promptCursor_ += 2;
			return;
		}
		// Hiew goto prompt silently filters its charset:
		// hex digits, h/t/o/i suffixes, x, '.', '+', '-'.
		if (dialog_ == Dialog::Goto && cp < 0x80) {
			char c = static_cast<char>(cp);
			bool ok = (c >= '0' && c <= '9')
				|| (c >= 'a' && c <= 'f')
				|| (c >= 'A' && c <= 'F')
				|| c == 'h' || c == 'H' || c == 't' || c == 'T'
				|| c == 'o' || c == 'O' || c == 'i' || c == 'I'
				|| c == 'x' || c == 'X' || c == '.' || c == '+'
				|| c == '-' || c == '$' || c == '*';
			if (!ok)
				return;
		}
		// Search dialog hex field: hex digits, space, '?'.
		if (dialog_ == Dialog::Search && searchHexFocus_
			&& cp < 0x80) {
			char c = static_cast<char>(cp);
			if (!std::isxdigit(static_cast<unsigned char>(c))
				&& c != ' ' && c != '?')
				return;
		}
		std::string enc;
		if (cp < 0x80) {
			enc += static_cast<char>(cp);
		} else if (cp < 0x800) {
			enc += static_cast<char>(0xC0 | (cp >> 6));
			enc += static_cast<char>(0x80 | (cp & 0x3F));
		} else if (cp < 0x10000) {
			enc += static_cast<char>(0xE0 | (cp >> 12));
			enc += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
			enc += static_cast<char>(0x80 | (cp & 0x3F));
		} else {
			enc += static_cast<char>(0xF0 | (cp >> 18));
			enc += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
			enc += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
			enc += static_cast<char>(0x80 | (cp & 0x3F));
		}
		if (promptInsert_ ||
			promptCursor_ >= dialogInput_.size()) {
			dialogInput_.insert(promptCursor_, enc);
			promptCursor_ += enc.size();
		} else {
			// Overstrike: replace the codepoint at the cursor.
			size_t end = promptCursor_ + 1;
			while (end < dialogInput_.size() &&
				(static_cast<uint8_t>(dialogInput_[end]) & 0xC0) == 0x80)
				++end;
			dialogInput_.replace(promptCursor_,
				end - promptCursor_, enc);
			promptCursor_ += enc.size();
		}
		return;
	}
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

} // namespace

void Editor::setRepeatTiming(uint64_t delayMs, uint64_t intervalMs) {
	repeatDelayMs_ = delayMs;
	repeatIntervalMs_ = intervalMs;
}

void Editor::keyReleased(const KeyEvent& event) {
	if (event.key == repeatKey_)
		repeatKey_ = Key::None;
}

bool Editor::tickRepeat(uint64_t nowMs) {
	if (repeatKey_ == Key::None || repeatCompositor_ ||
		repeatIntervalMs_ == 0)
		return false;
	if (repeatNextMs_ == UINT64_MAX) {
		// First tick after the press: start the delay clock here so
		// frontends without a press timestamp still get the delay.
		repeatStartMs_ = nowMs;
		repeatNextMs_ = nowMs + repeatDelayMs_;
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
		repeatNextMs_ += repeatIntervalMs_;
		fired = true;
		// A dialog opening mid-hold (e.g. F5 goto) ends the repeat;
		// list dialogs (Sections/ModeMenu/Files) keep repeating.
		if (dialog_ != before && dialog_ != Dialog::Sections &&
			dialog_ != Dialog::ModeMenu && dialog_ != Dialog::Files)
			repeatKey_ = Key::None;
	}
	return fired;
}

void Editor::handleKey(const KeyEvent& event) {
	// A user keypress interrupts timed macro playback (events
	// dispatched by tickMacros itself are exempt).
	if (!macroTicking_ && !macroQueue_.empty()) {
		macroQueue_.clear();
		macroArmed_ = false;
		playing_ = false;
		recording_ = macroWasRecording_;
		message_ = "Macro interrupted";
	}
	// Any action dismisses the previous transient status message
	// (the yellow bottom-line notification); the action itself may
	// set a new one below. Mouse entry points clear it likewise in
	// their setters (setCursorOffset/setCursorRow/scrollLines).
	message_.clear();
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
	// Macro recording toggle (Ctrl+.) precedes even dialog handling
	// so recording can be stopped from inside a dialog.
	if (event.ctrl && event.key == Key::Char && event.ch == U'.') {
		if (!playing_) {
			recording_ = !recording_;
			if (recording_) {
				macros_[0].events.clear();
				macros_[0].name = "Macro0";
				message_ = "Recording macro0";
			} else {
				message_ = "Macro recorded";
			}
		}
		return;
	}
	if (recording_ && !playing_ && !event.repeat) {
		KeyEvent rec = event;
		rec.repeat = false;
		macros_[0].events.push_back(rec);
		if (macros_[0].events.size() > 100000) {
			recording_ = false;
			message_ = "Macro recording stopped (limit)";
		}
	}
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

	if (event.ctrl && event.alt && event.key == Key::Char) {
		// Ctrl+Alt: Hiew file/system info screen.
		openDialog(Dialog::Info);
		return;
	}

	// Macro playback (Ctrl+0..8) and manager (Ctrl+-).
	if (event.ctrl && event.key == Key::Char
		&& event.ch >= U'0' && event.ch <= U'8') {
		if (!playing_)
			playMacro(static_cast<int>(event.ch - U'0'));
		return;
	}
	if (event.ctrl && event.key == Key::Char && event.ch == U'-') {
		macroIndex_ = 0;
		openDialog(Dialog::MacroManager);
		return;
	}

	// Hiew command keys. Read mode is the default; F3 enters edit mode,
	// F9 saves (and leaves edit mode), Esc discards an edit session.
	if (event.ctrl && event.key == Key::Enter) {
		repeatSearch();
		return;
	}
	if (event.alt && event.key == Key::Char && event.ch == U'=') {
		openDialog(Dialog::Calculator); // Alt+= calculator (stateful)
		return;
	}
	if (event.alt && event.key == Key::Char &&
		(event.ch == U'p' || event.ch == U'P')) {
		// Alt+P: text screenshot of the current screen to
		// the clipboard (Hiew saves it to file or clipboard).
		clipboardRequest_ = screenText();
		message_ = "Screen copied as text";
		return;
	}
	if (event.alt && event.key == Key::Char &&
		(event.ch == U'b' || event.ch == U'B')) {
		// Alt+B: toggle error beeps (message popups beep
		// via takeBeepRequest() while enabled).
		beepsEnabled_ = !beepsEnabled_;
		message_ = beepsEnabled_ ? "Beeps on" : "Beeps off";
		if (beepsEnabled_)
			beepRequest_ = true;
		return;
	}
	if (event.alt && event.key == Key::Char &&
		mode_ == Mode::Disasm) {
		// Code-view display toggles (hiew8.ini defaults:
		// SignDisplacement=On, SignImmediate=Off,
		// ShortImmed=On). D/I/T re-decode via the cache
		// clear; L only recolors in visibleLines().
		char32_t lc = event.ch;
		if (lc >= U'A' && lc <= U'Z')
			lc = lc - U'A' + U'a';
		if (lc == U'd') {
			signDisplacement_ = !signDisplacement_;
			disasmCache_.clear();
			message_ = signDisplacement_
				? "Sign displacement on" : "Sign displacement off";
			return;
		}
		if (lc == U'i') {
			signImmediate_ = !signImmediate_;
			disasmCache_.clear();
			message_ = signImmediate_
				? "Sign immediate on" : "Sign immediate off";
			return;
		}
		if (lc == U't') {
			shortImmed_ = !shortImmed_;
			disasmCache_.clear();
			message_ = shortImmed_
				? "Short immediate on" : "Short immediate off";
			return;
		}
		if (lc == U'l') {
			highlightCodePart_ = !highlightCodePart_;
			message_ = highlightCodePart_
				? "Code part highlight on"
				: "Code part highlight off";
			return;
		}
	}
	if (event.ctrl && event.key == Key::Backspace) {
		// Ctrl+BkSp: file history manager (Files dialog in FilHis mode).
		std::error_code ec;
		fs::path dir = doc_.path().empty()
			? fs::current_path(ec)
			: fs::absolute(fs::path(doc_.path()), ec).parent_path();
		loadFilesDir(dir.string());
		filesHistoryMode_ = true;
		filesFullPath_ = true;
		filesIndex_ = 0;
		openDialog(Dialog::Files);
		return;
	}
	if (editMode_) {
		if (bitsEdit_) {
			// BitsEdit keys: Left/Right move the bit cursor,
			// F2 Not (invert), F3 restore original bit,
			// Backspace restore original previous bit, F9 Update.
			auto restoreBit = [&](size_t pos) {
				size_t at = cursor_ + pos / 8;
				auto it = bitsOriginals_.find(at);
				if (it == bitsOriginals_.end() || at >= doc_.size())
					return;
				int bit = 7 - static_cast<int>(pos % 8);
				uint8_t orig = (it->second >> bit) & 1;
				uint8_t cur = doc_.byteAt(at);
				uint8_t val = orig ? static_cast<uint8_t>(cur | (1u << bit))
					: static_cast<uint8_t>(cur & ~(1u << bit));
				if (val != cur) {
					UndoEdit undo;
					undo.cursor = cursor_;
					undo.changes.push_back({ at, cur, val });
					recordUndo(std::move(undo));
					doc_.setByte(at, val);
					invalidateDisasmFrom(at);
				}
			};
			switch (event.key) {
			case Key::Left:
				if (bitsPos_ > 0)
					--bitsPos_;
				return;
			case Key::Right:
				if (bitsPos_ + 1 < static_cast<size_t>(bitsUnit_) * 8)
					++bitsPos_;
				return;
			case Key::Backspace:
				if (bitsPos_ > 0) {
					--bitsPos_;
					restoreBit(bitsPos_);
				}
				return;
			case Key::F2: {
				size_t at = cursor_ + bitsPos_ / 8;
				if (at < doc_.size()) {
					if (!bitsOriginals_.count(at))
						bitsOriginals_[at] = doc_.byteAt(at);
					int bit = 7 - static_cast<int>(bitsPos_ % 8);
					uint8_t before = doc_.byteAt(at);
					uint8_t after = static_cast<uint8_t>(
						before ^ (1u << bit));
					UndoEdit undo;
					undo.cursor = cursor_;
					undo.changes.push_back({ at, before, after });
					recordUndo(std::move(undo));
					doc_.setByte(at, after);
					invalidateDisasmFrom(at);
				}
				return;
			}
			case Key::F3:
				if (event.ctrl) {
					bitsEdit_ = false;
					openDialog(Dialog::Replace);
				} else {
					restoreBit(bitsPos_);
				}
				return;
			case Key::F9:
				bitsEdit_ = false;
				message_ = "Bit edit updated";
				return;
			default:
				break;
			}
		}
		// Hiew edit-mode F-bar differs completely from read mode:
		// 1Help 2Asm(code only) 3Undo 4Byte 5Word 6Dword 7Crypt
		// 8Xor 9Update 10Trunc. Modified variants dispatch only
		// to their own bound actions (see mainKeyBar edit bars);
		// unbound combos are silent no-ops — never fall through
		// to the plain action (Ctrl+F10 must not Trunc!).
		if ((event.ctrl && event.alt) || (event.ctrl && event.shift) ||
			(event.alt && event.shift))
			return;
		switch (event.key) {
		case Key::F2:
			if (event.alt) {
				// Alt+F2 (Code edit bar: NOPs).
				if (mode_ == Mode::Disasm)
					applyFill(std::string());
				return;
			}
			if (event.ctrl || event.shift)
				return;
			if (mode_ == Mode::Disasm) {
				asmContext_ = 0;
				openDialog(Dialog::Assembler, currentDisasmText());
				asmReplaceAll_ = true;
			}
			return;
		case Key::F3:
			if (event.alt) {
				// Alt+F3 Dword (verified live): edit the
				// dword under the cursor as a hex value.
				valueEditBytes_ = 4;
				openDialog(Dialog::ValueEdit,
					valueEditPrefill());
				asmReplaceAll_ = true;
			} else if (event.ctrl)
				openDialog(Dialog::Replace);
			else if (!event.shift)
				undoEdit();
			return;
		case Key::F4:
			if (event.alt) {
				// Alt+F4 Qword (hiew.txt [HexEdit]).
				valueEditBytes_ = 8;
				openDialog(Dialog::ValueEdit,
					valueEditPrefill());
				asmReplaceAll_ = true;
			} else if (!event.ctrl && !event.shift) {
				enterBitsEdit(1);
			}
			return;
		case Key::F5:
			if (!event.ctrl && !event.alt && !event.shift)
				enterBitsEdit(2);
			return;
		case Key::F6:
			// Alt+F6 is blank on the edit bars (Strings is a
			// read-mode action); plain F6 = BitsEdit dword.
			if (!event.ctrl && !event.alt && !event.shift)
				enterBitsEdit(4);
			return;
		case Key::F7:
			// Plain F7 = Crypt. Ctrl+F7 (CrySet) is not
			// implemented and must not fall through to Crypt.
			if (!event.ctrl && !event.alt && !event.shift)
				openDialog(Dialog::Crypt);
			return;
		case Key::F8:
			if (event.alt) { // Alt+F8 Table (view translation table)
				xlatDialogIndex_ = xlatIndex_;
				openDialog(Dialog::Xlat);
			} else if (!event.ctrl && !event.shift) {
				openDialog(Dialog::XorValue);
			}
			return;
		case Key::F9:
			if (!event.ctrl && !event.alt && !event.shift)
				exitEditMode(true);
			return;
		case Key::F10: {
			// Trunc: shorten the file at the cursor. Plain
			// F10 only — modified variants are unbound here.
			if (!event.ctrl && !event.alt && !event.shift &&
				!doc_.empty() && cursor_ < doc_.size()) {
				UndoEdit undo;
				undo.priorData = doc_.snapshot();
				undo.cursor = cursor_;
				recordUndo(std::move(undo));
				doc_.truncateTo(cursor_);
				clearBlockColors();
				refreshExecutableMetadata();
				clampCursor();
				ensureVisible();
				message_ = "Truncated at " + hexOffset(cursor_);
			}
			return;
		}
		case Key::F11:
			if (event.shift)
				shiftF11();
			else if (event.ctrl)
				cycleArgFile(-1);
			// Plain/Alt F11 are blank on the edit bar: silent.
			return;
		case Key::F12:
			if (event.ctrl) {
				cycleArgFile(1);
			} else if (event.shift) {
				nameEditLocal_ = false;
				openDialog(Dialog::NameEdit, nameAt(cursor_));
			} else if (!event.alt) {
				namesIndex_ = 0;
				openDialog(Dialog::Names);
			}
			return;
		default:
			break;
		}
	}
	switch (event.key) {
	case Key::F1:
		if (event.alt) {
			displayVa_ = !displayVa_;
			message_ = displayVa_ ? "Addressing: VA" : "Addressing: file offset";
		} else if (event.ctrl) {
			if (disasmArch_ == 1) {
				// ARM: Ctrl+F1 toggles A32 <-> Thumb.
				thumbMode_ = !thumbMode_;
			} else if (disasmArch_ == 0) {
				// Cycle opcode size 16 -> 32 -> 64 -> 16.
				disasmMode_ = disasmMode_ == 16 ? 32
					: disasmMode_ == 32 ? 64 : 16;
			}
			disasmCache_.clear();
			topInstr_ = 0;
			ensureVisible();
			message_ = std::string("Opcode size: ") + archName();
		} else if (event.shift) {
			// Shift+F1: toggle disassembler machine between x86
			// and ARM (Hiew's four top-bar modes are 16/32/64
			// within x86 plus a32; the x86 size is preserved
			// across the toggle). ARM64 is only auto-selected
			// for ARM64 executables and toggles back to x86.
			disasmArch_ = disasmArch_ == 0 ? 1 : 0;
			thumbMode_ = false;
			disasmCache_.clear();
			topInstr_ = 0;
			ensureVisible();
			message_ = std::string("Disassembler: ") + archName();
		} else {
			openDialog(Dialog::Help);
		}
		return;
	case Key::F2:
		if (event.ctrl) {
			openDialog(Dialog::ReadBlock);
		} else if (event.alt) {
			// Alt+F2: fill block; in code view without a block
			// it NOPs the current instruction.
			if (anchor_)
				openDialog(Dialog::FillBlock);
			else if (mode_ == Mode::Disasm)
				applyFill(std::string());
			else
				message_ = "Mark a block first (Alt+F2 fills it)";
		} else if (event.shift) {
			deleteBlock();
		} else if (mode_ == Mode::Text) {
			textWrap_ = !textWrap_;
			if (textWrap_) {
				topOffset_ = wrappedRowStart(cursor_);
			} else {
				topOffset_ = textLineStart(cursor_);
				colShift_ = 0;
			}
			ensureVisible();
			message_ = textWrap_ ? "Wrap on" : "Wrap off";
		} else if (anchor_) {
			// PutBlk without a marked block is a silent
			// no-op in hiew32.exe (verified live).
			openDialog(Dialog::WriteBlock,
				doc_.path().empty() ? std::string() : doc_.path() + ".blk");
		}
		return;
	case Key::F3:
		if (event.alt) {
			// Alt+F3 CryBlk (read mode, verified live):
			// execute the crypt program on the marked
			// block; no block = silent no-op. (The Crypt
			// editor itself is edit-mode F7.)
			if (anchor_)
				applyCryptProgram();
		} else if (event.shift) {
			openDialog(Dialog::InsertBytes);
		} else if (event.ctrl) {
			replaceFocus_ = 0;
			replaceSearchHex_ = false;
			replaceReplHex_ = false;
			openDialog(Dialog::Replace, replacePatternText_);
		} else {
			enterEditMode();
		}
		return;
	case Key::F4:
		if (event.shift && !event.ctrl && !event.alt) {
			printBlockHexdump(); // Shift+F4 PrtBlk
		} else if (event.alt || event.ctrl) {
			reloadCurrentFile(); // Alt+F4 ReLoad / Ctrl+F4 ReRead
		}
		// Plain F4: no-op in hiew32.exe 8.44 (verified live; the
		// DOS mode-select menu does not exist in the Windows
		// build — Enter cycles Hex/Code/Text). ModeMenu dialog
		// code remains for now but is no longer reachable here.
		return;
	case Key::F5:
		if (event.shift) {
			copyBlock();
		} else if (event.ctrl) {
			// Ctrl+F5 Base: list dialog of base values
			// (history + current; Enter selects, Ctrl+F5
			// inside sets base from the current offset).
			// Supersedes the old gotoOrigin shortcut; the
			// image-base jump remains via F8+F5 / .VA goto.
			baseEditing_ = false;
			baseIndex_ = static_cast<int>(
				buildBaseEntries().size()) - 1;
			openDialog(Dialog::Base);
		} else if (event.alt) {
			// Alt+F5 OrdLdr: ordinal-import naming from
			// hiew7.ord is not implemented yet.
			showMessage("OrdLdr: ordinal names are not available yet");
		} else if (!event.alt) {
			// Hiew's F8 then F5 idiom: in the headers dialog F5 jumps to
			// the entry point; here F5 is Goto. The headers dialog handles
			// its own F5 in handleDialogKey, so this stays Goto.
			gotoHistoryIndex_ = gotoHistory_.size();
			// Hiew's goto prompt starts empty (no prefill;
			// verified live in hiew32.exe).
			openDialog(Dialog::Goto);
		}
		return;
	case Key::F6:
		if (event.alt) {
			rescanStrings();
			stringsIndex_ = 0;
			openDialog(Dialog::Strings);
		} else if (event.shift) {
			moveBlock();
		} else if (mode_ == Mode::Text && event.ctrl) {
			// Ctrl+F6 in Text: tab expand on/off (hiew.txt).
			textTabExpand_ = !textTabExpand_;
			message_ = textTabExpand_ ? "Tab expand on"
				: "Tab expand off";
		} else if (mode_ == Mode::Text && !event.ctrl) {
			lineFeedMode_ = (lineFeedMode_ + 1) % 3;
			if (textWrap_)
				topOffset_ = wrappedRowStart(topOffset_);
			ensureVisible();
			message_ = std::string("Line feed: ")
				+ (lineFeedMode_ == 0 ? "LF"
					: lineFeedMode_ == 1 ? "CRLF" : "CR");
		} else if (mode_ == Mode::Disasm) {
			findCodeRef(event.ctrl);
		} else {
			findDataRef(event.ctrl);
		}
		return;
	case Key::F7:
		if (event.alt) {
			searchReverse_ = !searchReverse_;
			message_ = searchReverse_ ? "Search backwards"
				: "Search forwards";
		} else if (event.shift) {
			repeatSearch();
		} else if (event.ctrl) {
			// Ctrl+F7 Other: find next byte != byte at cursor
			// (edit-mode Ctrl+F7 CrySet stays in edit dispatch).
			findOtherByte();
		} else {
			// Hiew reopens the search panel with empty
			// fields (repeat search uses Shift+F7/Ctrl+Enter).
			searchHexFocus_ = false;
			openDialog(Dialog::Search);
		}
		return;
	case Key::F8:
		if (event.alt || (mode_ == Mode::Text && !event.ctrl
			&& !event.shift)) {
			xlatDialogIndex_ = xlatIndex_;
			openDialog(Dialog::Xlat);
		} else if (!event.ctrl && !event.shift) {
			if (executable_.valid())
				openHeaderDialog();
			else
				showMessage("Not an ELF or PE file");
		}
		return;
	case Key::F9:
		if (event.alt) {
			// Alt+F9 ScanStep (Code view): toggle search
			// stepping between instructions and bytes.
			if (mode_ == Mode::Disasm) {
				scanStepCommand_ = !scanStepCommand_;
				message_ = scanStepCommand_
					? "Scan step: command" : "Scan step: byte";
			} else {
				message_ = "ScanStep applies in Code view";
			}
		} else if (event.shift) {
			// Shift+F9 OffTbl: table of offsets under the cursor.
			offsetsWinSize_ = effectiveDisasmBits() == 64 ? 8
				: effectiveDisasmBits() == 32 ? 4 : 2;
			offsetsIndex_ = 0;
			openDialog(Dialog::OffsetsTable);
		} else {
			// Hiew Files dialog (read mode): starts in the
			// process working directory (verified live in
			// hiew32.exe), then remembers the last browsed
			// directory for the rest of the session.
			std::error_code ec;
			fs::path dir = filesDir_.empty()
				? fs::current_path(ec)
				: fs::path(filesDir_);
			filesHistoryMode_ = false;
			loadFilesDir(dir.string());
			openDialog(Dialog::Files);
		}
		return;
	case Key::F10:
		if (event.ctrl) {
			// Ctrl+F10 SavSta: save cursor/bookmarks/search
			// state to a file (reloaded later via /SAV=).
			std::string initial = doc_.path().empty()
				? std::string("xiew.sav") : doc_.path() + ".sav";
			openDialog(Dialog::SaveState, initial);
		} else if (event.shift) {
			followOffsetAtCursor(); // Shift+F10 GoCurs
		} else if (event.alt) {
			leaveCurrentBuffer(); // Alt+F10 Leave
		} else if (!event.ctrl) {
			if (!modified() && !doc_.path().empty()) {
				// F10 quits with saving timestamp
				// (Hiew): touch the file so its mtime
				// advances even when nothing was edited.
				// Esc quits without touching.
				std::error_code ec;
				fs::last_write_time(doc_.path(),
					fs::file_time_type::clock::now(), ec);
			}
			requestQuit();
		}
		return;
	case Key::F11:
		if (event.alt) {
			// Alt+F11 Naked: hide import/export/symbol
			// names in Code view (raw addresses instead).
			naked_ = !naked_;
			message_ = naked_ ? "Naked addresses on"
				: "Import names on";
		} else if (event.shift) {
			shiftF11();
		} else if (event.ctrl) {
			cycleArgFile(-1);
		} else {
			showMessage("HEM plugins are not supported yet");
		}
		return;
	case Key::F12:
		if (event.ctrl) {
			cycleArgFile(1);
		} else if (event.alt) {
			// Alt+F12 AddNam (local offset): name stored
			// section-locally (see localNames_).
			nameEditLocal_ = true;
			openDialog(Dialog::NameEdit, localNameAt(cursor_));
		} else if (event.shift) {
			nameEditLocal_ = false;
			openDialog(Dialog::NameEdit, nameAt(cursor_));
		} else {
			namesIndex_ = 0;
			openDialog(Dialog::Names);
		}
		return;
	case Key::Insert:
		insertMode_ = !insertMode_;
		message_ = insertMode_ ? "Insert mode" : "Overwrite mode";
		return;
	case Key::Escape:
		if (editMode_)
			exitEditMode(false);
		else
			requestQuit();
		return;
	case Key::Enter:
		// Hiew: Enter in read mode cycles Hex/Code/Text; in code
		// edit mode Enter calls the assembler.
		if (editMode_ && mode_ == Mode::Disasm) {
			asmContext_ = 0;
			openDialog(Dialog::Assembler, currentDisasmText());
			asmReplaceAll_ = true;
		} else if (!editMode_) {
			toggleMode();
		}
		return;
	default:
		break;
	}

	if (doc_.empty())
		return;

	// Screen-shift navigation (Hiew): Ctrl+PgDn/PgUp scrolls the
	// screen by one line; Ctrl+Right/Left shifts horizontally in
	// Hex/Text and grows/shrinks the opcode column in Code.
	if (event.ctrl && event.key == Key::PageDown) {
		scrollLines(1);
		return;
	}
	if (event.ctrl && event.key == Key::PageUp) {
		scrollLines(-1);
		return;
	}
	if (event.ctrl && (event.key == Key::Right || event.key == Key::Left)) {
		int dir = event.key == Key::Right ? 1 : -1;
		if (mode_ == Mode::Disasm) {
			opcodePad_ = std::max(0, std::min(40, opcodePad_ + dir));
			message_ = "Opcode show length +" + std::to_string(opcodePad_);
		} else if (mode_ == Mode::Text) {
			// Hiew Text Ctrl+Right/Left step (StepCtrlRight
			// in hiew8.ini, default 20) applies with or
			// without Wrap.
			moveBy(dir * 20, event);
		} else {
			size_t bpr = static_cast<size_t>(bytesPerRow_);
			long long ns = static_cast<long long>(colShift_) + dir * 4;
			ns = std::max(0LL, std::min(ns, static_cast<long long>(bpr) - 1));
			long long actual = ns - static_cast<long long>(colShift_);
			if (actual != 0) {
				colShift_ = static_cast<size_t>(ns);
				size_t rowStart = (cursor_ / bpr) * bpr;
				size_t rowEnd = std::min(rowStart + bpr, doc_.size()) - 1;
				long long nc = static_cast<long long>(cursor_) + actual;
				cursor_ = static_cast<size_t>(std::max(
					static_cast<long long>(rowStart),
					std::min(nc, static_cast<long long>(rowEnd))));
				ensureVisible();
			}
		}
		return;
	}

	if (event.ctrl && event.key == Key::Home) {
		if (!event.shift)
			clearSelectionUnlessBlock();
		else {
			if (!anchor_)
				anchor_ = cursor_;
			blockClosed_ = false;
		}
		if (mode_ == Mode::Disasm) {
			// Re-anchor decoding at the file start so offset 0 is
			// actually a decodable instruction boundary on screen.
			disasmStartOffset_ = 0;
			disasmCache_.clear();
			topInstr_ = 0;
		}
		cursor_ = 0;
		ensureVisible();
		return;
	}
	if (event.ctrl && event.key == Key::End) {
		if (!event.shift)
			clearSelectionUnlessBlock();
		else {
			if (!anchor_)
				anchor_ = cursor_;
			blockClosed_ = false;
		}
		if (mode_ == Mode::Disasm) {
			// Land on the last instruction start, not the final byte.
			ensureDisasmCount(SIZE_MAX);
			cursor_ = disasmCache_.empty() ? doc_.size() - 1
				: disasmCache_.back().offset;
		} else {
			cursor_ = doc_.size() - 1;
		}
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
			else {
				if (!anchor_)
					anchor_ = cursor_;
				blockClosed_ = false;
			}
			cursor_ = disasmCache_.empty() ? cursor_
				: disasmCache_[0].offset;
			ensureVisible();
			return;
		case Key::End:
			if (!event.shift)
				clearSelection();
			else {
				if (!anchor_)
					anchor_ = cursor_;
				blockClosed_ = false;
			}
			ensureDisasmCount(SIZE_MAX);
			if (!disasmCache_.empty())
				cursor_ = disasmCache_.back().offset;
			ensureVisible();
			return;
		case Key::Tab:
			break; // fall through: edit-mode Tab toggles hex/asm focus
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
		if (mode_ == Mode::Text) {
			moveTextRow(-1, event);
			return;
		}
		if (event.shift && !anchor_)
			anchor_ = cursor_;
		moveBy(-bpr, event);
		return;
	case Key::Down:
		if (mode_ == Mode::Text) {
			moveTextRow(1, event);
			return;
		}
		if (event.shift && !anchor_)
			anchor_ = cursor_;
		moveBy(bpr, event);
		return;
	case Key::PageUp:
		if (mode_ == Mode::Text) {
			moveTextRow(-std::max(1, visibleRows_), event);
			return;
		}
		if (event.shift && !anchor_)
			anchor_ = cursor_;
		moveBy(-bpr * std::max(1, visibleRows_), event);
		return;
	case Key::PageDown:
		if (mode_ == Mode::Text) {
			moveTextRow(std::max(1, visibleRows_), event);
			return;
		}
		if (event.shift && !anchor_)
			anchor_ = cursor_;
		moveBy(bpr * std::max(1, visibleRows_), event);
		return;
	case Key::Home:
		if (event.shift) {
			if (!anchor_)
				anchor_ = cursor_;
			blockClosed_ = false;
		}
		if (mode_ == Mode::Text)
			cursor_ = textRowStartFor(cursor_);
		else
			cursor_ = (cursor_ / static_cast<size_t>(bpr)) *
				static_cast<size_t>(bpr);
		if (!event.shift)
			clearSelectionUnlessBlock();
		ensureVisible();
		return;
	case Key::End: {
		if (event.shift) {
			if (!anchor_)
				anchor_ = cursor_;
			blockClosed_ = false;
		}
		if (mode_ == Mode::Text && textWrap_) {
			size_t ls = textLineStart(cursor_);
			size_t ce = textLineContentEnd(ls);
			size_t rs = wrappedRowStart(cursor_);
			cursor_ = ce > ls
				? std::min(rs + static_cast<size_t>(bpr) - 1, ce - 1)
				: rs;
		} else if (mode_ == Mode::Text) {
			// Non-wrap: End goes to the last content byte
			// of the line.
			size_t ls = textLineStart(cursor_);
			size_t ce = textLineContentEnd(ls);
			cursor_ = ce > ls ? ce - 1 : ls;
		} else {
			size_t rowStart = (cursor_ / static_cast<size_t>(bpr)) *
				static_cast<size_t>(bpr);
			cursor_ = std::min(rowStart + static_cast<size_t>(bpr) - 1,
				doc_.size() - 1);
		}
		if (!event.shift)
			clearSelectionUnlessBlock();
		ensureVisible();
		return;
	}
	case Key::Tab:
		// Hiew: Tab switches the edit focus (hex pane <-> ascii pane;
		// in code view between opcode hex and assembler text — the
		// assembler panel opens immediately, verified live). In
		// read mode Tab opens the next file from the buffer list.
		if (editMode_) {
			if (mode_ == Mode::Disasm && !asciiFocus_) {
				asciiFocus_ = true;
				asmContext_ = 0;
				openDialog(Dialog::Assembler, currentDisasmText());
				asmReplaceAll_ = true;
			} else {
				asciiFocus_ = !asciiFocus_;
			}
		} else if (bufferOrder_.size() > 1) {
			size_t idx = 0;
			for (size_t i = 0; i < bufferOrder_.size(); ++i)
				if (bufferOrder_[i] == currentBufferKey_)
					idx = i;
			std::string next =
				bufferOrder_[(idx + 1) % bufferOrder_.size()];
			if (switchToBuffer(next))
				message_ = "File: " + baseName(doc_.path());
		}
		return;
	case Key::Backspace:
		if (editMode_) {
			// In edit mode Backspace steps back one byte (and cancels
			// a half-typed hex pair), matching the old behaviour.
			if (mode_ != Mode::Text && !asciiFocus_) {
				if (!pendingHex_.empty()) {
					pendingHex_.pop_back();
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
		if (event.alt && !event.ctrl
			&& (event.ch == U'm' || event.ch == U'M')) {
			// Alt+M colour dialog; Shift+Alt+M random colour.
			if (!anchor_) {
				message_ = "Mark a block first";
				return;
			}
			if (event.shift) {
				int c = static_cast<int>(
					((cursor_ * 2654435761u) + 12345u) >> 28) & 15;
				applyBlockColor(c);
			} else {
				blockColorDialogIndex_ = 0;
				openDialog(Dialog::BlockColor);
			}
			return;
		}
		if (event.alt && !event.ctrl
			&& (event.ch == U'n' || event.ch == U'N')) {
			// Alt+N jump to next coloured block (Shift = previous).
			if (blockColors_.empty()) {
				message_ = "No coloured blocks";
				return;
			}
			std::vector<size_t> los;
			for (const BlockColor& b : blockColors_)
				los.push_back(b.lo);
			std::sort(los.begin(), los.end());
			size_t target = los[0];
			if (event.shift) {
				auto it = std::lower_bound(los.begin(), los.end(), cursor_);
				target = it == los.begin() ? los.back() : *(it - 1);
			} else {
				auto it = std::upper_bound(los.begin(), los.end(), cursor_);
				target = it == los.end() ? los[0] : *it;
			}
			pushHistory(cursor_);
			cursor_ = target;
			topOffset_ = cursor_;
			colShift_ = 0;
			clearSelection();
			ensureVisible();
			message_ = "Coloured block";
			return;
		}
		if (event.ch == U'*' && event.ctrl && !event.alt) {
			// Ctrl+*: mark the whole file as a closed block.
			if (!doc_.empty()) {
				anchor_ = 0;
				cursor_ = doc_.size() - 1;
				blockLo_ = 0;
				blockHi_ = cursor_;
				blockClosed_ = true;
				ensureVisible();
				message_ = "Block: whole file";
			}
			return;
		}
		if (event.ch == U'*' && event.alt && !event.ctrl) {
			// Alt+*: resize the block start to the cursor
			// (reopens a closed block as live from there).
			anchor_ = cursor_;
			blockClosed_ = false;
			message_ = "Block resized at " + hexOffset(cursor_);
			return;
		}
		if (event.ch == U'*' && !event.ctrl && !event.alt) {
			// Hiew block-mark cycle (verified vs hiew32):
			// '*' starts live marking at the cursor, moving
			// extends it; '*' again freezes the block (cursor
			// movement no longer changes it); '*' a third
			// time clears it. Shares anchor_ with
			// shift-selection, so a shift-started marking
			// closes the same way.
			if (!anchor_) {
				anchor_ = cursor_;
				blockClosed_ = false;
				message_ = "Block start at " + hexOffset(cursor_);
			} else if (!blockClosed_) {
				blockLo_ = std::min(*anchor_, cursor_);
				blockHi_ = std::max(*anchor_, cursor_);
				blockClosed_ = true;
				message_ = "Block marked";
			} else {
				clearSelection();
				message_ = "Block cleared";
			}
			return;
		}
		if (event.ch == U'/' && mode_ == Mode::Disasm &&
			!event.ctrl && !event.alt) {
			resyncDisasm();
			return;
		}
		if (event.ch == U'/' && mode_ == Mode::Hex &&
			!event.ctrl && !event.alt && !editMode_) {
			// Hiew 8.89: '/' in Hex mode jumps to the line
			// begin; pressing it again returns.
			toggleHexLineStart();
			return;
		}
		if (event.ch == U'[') {
			size_t lo = 0, hi = 0;
			if (selectionBounds(&lo, &hi)) {
				cursor_ = lo;
				ensureVisible();
				return;
			}
		}
		if (event.ch == U']') {
			size_t lo = 0, hi = 0;
			if (selectionBounds(&lo, &hi)) {
				cursor_ = hi;
				ensureVisible();
				return;
			}
		}
		if (event.ch == U'+' && !event.ctrl && !event.alt && !editMode_) {
			// Hiew: '+' saves to this view's bookmark stack (max 8).
			auto& bm = bookmarks();
			bm.push_back(cursor_);
			if (bm.size() > 8)
				bm.erase(bm.begin());
			bookmarkCurrent() = static_cast<int>(bm.size()) - 1;
			message_ = "Bookmark saved";
			return;
		}
		if (event.alt && event.ch == U'-') {
			// Alt+-: delete the current bookmark in this view.
			auto& bm = bookmarks();
			int& cur = bookmarkCurrent();
			if (!bm.empty()) {
				size_t idx = cur >= 0
					&& static_cast<size_t>(cur) < bm.size()
					? static_cast<size_t>(cur) : bm.size() - 1;
				bm.erase(bm.begin() + static_cast<long>(idx));
				cur = bm.empty() ? -1
					: static_cast<int>(std::min(idx, bm.size() - 1));
				message_ = "Bookmark deleted";
			}
			return;
		}
		if (event.ch == U'-' && !event.ctrl && !event.alt && !editMode_) {
			// Hiew: '-' restores the last bookmark state (the
			// "current" bookmark, marked by the diamond).
			auto& bm = bookmarks();
			if (!bm.empty()) {
				int& cur = bookmarkCurrent();
				if (cur < 0 || static_cast<size_t>(cur) >= bm.size())
					cur = static_cast<int>(bm.size()) - 1;
				cursor_ = std::min(bm[static_cast<size_t>(cur)],
					doc_.size() - 1);
				clearSelection();
				ensureVisible();
			}
			return;
		}
		if (event.alt && event.ch >= U'0' && event.ch <= U'8') {
			auto& bm = bookmarks();
			if (event.ch == U'0') {
				bm.clear();
				bookmarkCurrent() = -1;
				message_ = "Bookmarks cleared";
				return;
			}
			size_t idx = static_cast<size_t>(event.ch - U'1');
			if (idx < bm.size()) {
				bookmarkCurrent() = static_cast<int>(idx);
				cursor_ = std::min(bm[idx], doc_.size() - 1);
				clearSelection();
				ensureVisible();
			}
			return;
		}
		if (event.ch == U';' && !event.ctrl && !event.alt && !editMode_
			&& mode_ != Mode::Text) {
			// ';' comment for the current location (Hex/Code spec).
			openDialog(Dialog::CommentEdit, commentAt(cursor_));
			return;
		}
		if (mode_ == Mode::Disasm && !editMode_) {
			// Hiew code-view branch keys: 1-9/A-Z follow the branch
			// annotated on the visible page, 0 returns.
			if (event.ch == U'0') {
				if (!history_.empty()) {
					cursor_ = std::min(history_.back(),
						doc_.size() - 1);
					history_.pop_back();
					clearSelection();
					ensureVisible();
				}
				return;
			}
			if ((event.ch >= U'1' && event.ch <= U'9')
				|| (event.ch >= U'A' && event.ch <= U'Z')
				|| (event.ch >= U'a' && event.ch <= U'z')) {
				char32_t c = event.ch;
				if (c >= U'a' && c <= U'z')
					c = c - U'a' + U'A';
				for (const BranchMark& mark : visibleBranches()) {
					if (mark.key == static_cast<char>(c)) {
						pushHistory(cursor_);
						cursor_ = mark.target;
						clearSelection();
						ensureVisible();
						break;
					}
				}
				return;
			}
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
	if (editorModeReadOnly() || doc_.empty() || bitsEdit_)
		return;

	// Hex pane (Hex view, or Code view opcode hex when the assembler
	// pane is not focused): digits accumulate into one edit unit
	// (Byte/Word/Dword, edit-mode F4/F5/F6), stored left-to-right.
	if ((mode_ == Mode::Hex || mode_ == Mode::Disasm) && !asciiFocus_) {
		int digit = hexDigitValue(event.ch);
		if (digit < 0)
			return;
		static const char* kDigits = "0123456789ABCDEF";
		pendingHex_.push_back(kDigits[digit]);
		size_t unit = 1; // typing is byte-wise; F4/F5/F6 are bit-edit
		if (pendingHex_.size() < 2 * unit)
			return;
		std::string typed = pendingHex_;
		pendingHex_.clear();
		size_t start = cursor_;
		std::vector<uint8_t> bytes;
		for (size_t i = 0; i < unit; ++i) {
			int hi = hexDigitValue(static_cast<char32_t>(typed[2 * i]));
			int lo = hexDigitValue(static_cast<char32_t>(typed[2 * i + 1]));
			bytes.push_back(static_cast<uint8_t>((hi << 4) | lo));
		}
		if (insertMode_) {
			UndoEdit undo;
			undo.priorData = doc_.snapshot();
			undo.cursor = start;
			recordUndo(undo);
			doc_.insertBytesAt(start, bytes);
		} else {
			UndoEdit undo;
			undo.cursor = start;
			for (size_t i = 0; i < bytes.size(); ++i) {
				if (start + i >= doc_.size())
					break;
				uint8_t before = doc_.byteAt(start + i);
				if (before != bytes[i]) {
					undo.changes.push_back({ start + i, before, bytes[i] });
					doc_.setByte(start + i, bytes[i]);
				}
			}
			if (!undo.changes.empty())
				recordUndo(std::move(undo));
		}
		invalidateDisasmFrom(start);
		if (!doc_.empty())
			cursor_ = std::min(start + unit, doc_.size() - 1);
		ensureVisible();
		return;
	}

	if (event.ch < 0x20 || event.ch > 0x7e)
		return;
	// Assembler text pane in code view: typing opens the assembler line.
	if (mode_ == Mode::Disasm && asciiFocus_) {
		asmContext_ = 0;
		openDialog(Dialog::Assembler,
			std::string(1, static_cast<char>(event.ch)));
		return;
	}
	uint8_t value = static_cast<uint8_t>(event.ch);
	if (insertMode_) {
		UndoEdit undo;
		undo.priorData = doc_.snapshot();
		undo.cursor = cursor_;
		recordUndo(undo);
		doc_.insertBytesAt(cursor_, { value });
	} else {
		uint8_t before = doc_.byteAt(cursor_);
		if (before != value) {
			UndoEdit undo;
			undo.cursor = cursor_;
			undo.changes.push_back({ cursor_, before, value });
			recordUndo(std::move(undo));
			doc_.setByte(cursor_, value);
		}
	}
	pendingHex_.clear();
	invalidateDisasmFrom(cursor_);
	if (!doc_.empty())
		cursor_ = std::min(cursor_ + 1, doc_.size() - 1);
	ensureVisible();
}

void Editor::copySelection() {
	if (doc_.empty())
		return;
	size_t lo = cursor_;
	size_t hi = cursor_;
	selectionBounds(&lo, &hi); // no-op without a block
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
