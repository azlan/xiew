// Capstone decoding through a small dynamically loaded ABI subset.
// Capstone development headers are not required, and when the shared
// library is unavailable every byte decodes as a ".byte" fallback.

#include "xiew/disassembler.h"

#include <algorithm>
#include <cctype>
#include <optional>
#include <vector>
#include <cstdio>
#include <cstring>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <dlfcn.h>
#endif

namespace xiew {

struct Disassembler::Impl {
	int unused = 0;
};

namespace {

// Capstone 5 cs_insn layout (only the fields used here are named).
struct CsInsn {
	unsigned int id;
	uint64_t address;
	uint16_t size;
	uint8_t bytes[24];
	char mnemonic[32];
	char op_str[160];
	uint8_t detail;
};

constexpr int kArchARM = 0;
constexpr int kArchARM64 = 1;
constexpr int kArchX86 = 3;
constexpr int kMode16 = 1 << 1;
constexpr int kMode32 = 1 << 2;
constexpr int kMode64 = 1 << 3;
constexpr int kModeThumb = 1 << 4; // CS_MODE_THUMB; A32 mode is 0

using CsOpenFn = int (*)(int arch, int mode, void** handle);
using CsDisasmFn = size_t (*)(void* handle, const uint8_t* code,
	size_t codeSize, uint64_t address, size_t count, CsInsn** insn);
using CsCloseFn = int (*)(void** handle);
using CsFreeFn = void (*)(CsInsn* insn, size_t count);
using CsVersionFn = unsigned (*)(int* major, int* minor);

struct CapstoneApi {
	void* library = nullptr;
	CsOpenFn open = nullptr;
	CsDisasmFn disasm = nullptr;
	CsCloseFn close = nullptr;
	CsFreeFn freeInsn = nullptr;
	bool ok = false;

	mutable void* handles[3] = { nullptr, nullptr, nullptr }; // 16/32/64
	mutable void* armHandles[3] = { nullptr, nullptr, nullptr };
	// ARM (A32), Thumb, ARM64

	void* handleFor(int modeBits) const {
		int idx = modeBits == 16 ? 0 : modeBits == 32 ? 1 : 2;
		void** slot = &handles[idx];
		if (*slot)
			return *slot;
		void* handle = nullptr;
		int mode = modeBits == 16 ? kMode16
			: modeBits == 32 ? kMode32 : kMode64;
		if (open && open(kArchX86, mode, &handle) == 0)
			*slot = handle;
		// A failed open leaves the slot null and the caller falls back.
		return *slot;
	}

	void* handleForArch(DisasmArch arch, int modeBits, bool thumb) const {
		if (arch == DisasmArch::X86)
			return handleFor(modeBits);
		int idx = arch == DisasmArch::ARM64 ? 2 : (thumb ? 1 : 0);
		void** slot = &armHandles[idx];
		if (*slot)
			return *slot;
		void* handle = nullptr;
		// ARM64 mode 0 = little-endian; ARM mode 0 = A32.
		int csArch = arch == DisasmArch::ARM64 ? kArchARM64 : kArchARM;
		int mode = (arch == DisasmArch::ARM && thumb) ? kModeThumb : 0;
		if (open && open(csArch, mode, &handle) == 0)
			*slot = handle;
		return *slot;
	}
};

CapstoneApi loadCapstone() {
	CapstoneApi api;
#ifdef _WIN32
	const char* candidates[] = { "capstone.dll", "libcapstone.dll" };
	auto loadLib = [](const char* name) -> HMODULE {
		return LoadLibraryA(name);
	};
	// Return void* like dlsym: FARPROC is stdcall on 32-bit, which
	// would warn when cast to the Capstone (cdecl) function types.
	auto symOf = [](HMODULE lib, const char* name) -> void* {
		return reinterpret_cast<void*>(GetProcAddress(lib, name));
	};
	auto freeLib = [](HMODULE lib) { FreeLibrary(lib); };
#else
	const char* candidates[] = { "libcapstone.so.5", "libcapstone.so" };
	auto loadLib = [](const char* name) -> void* {
		return dlopen(name, RTLD_LAZY);
	};
	auto symOf = [](void* lib, const char* name) -> void* {
		return dlsym(lib, name);
	};
	auto freeLib = [](void* lib) { dlclose(lib); };
#endif
	for (const char* name : candidates) {
		auto library = loadLib(name);
		if (!library)
			continue;
		api.library = library;
		api.open = reinterpret_cast<CsOpenFn>(symOf(library, "cs_open"));
		api.disasm = reinterpret_cast<CsDisasmFn>(symOf(library, "cs_disasm"));
		api.close = reinterpret_cast<CsCloseFn>(symOf(library, "cs_close"));
		api.freeInsn = reinterpret_cast<CsFreeFn>(symOf(library, "cs_free"));
		api.ok = api.open && api.disasm && api.close && api.freeInsn;
		if (api.ok) {
			// The CsInsn layout above is Capstone 5's. A
			// Capstone 4/6 library dropped next to the exe
			// would mis-decode (or crash) instead of falling
			// back, so require the matching major version.
			auto version = reinterpret_cast<CsVersionFn>(
				symOf(library, "cs_version"));
			int major = 0, minor = 0;
			if (!version || version(&major, &minor) == 0 ||
				major != 5)
				api.ok = false;
		}
		if (api.ok)
			return api;
		freeLib(library);
		api = CapstoneApi();
	}
	return api;
}

const CapstoneApi& capstone() {
	static const CapstoneApi api = loadCapstone();
	return api;
}

Instruction byteFallback(uint8_t byte) {
	Instruction instruction;
	instruction.offset = 0;
	instruction.size = 1;
	instruction.mnemonic = ".byte";
	char buffer[8];
	std::snprintf(buffer, sizeof(buffer), "0x%02X",
		static_cast<unsigned int>(byte));
	instruction.operands = buffer;
	instruction.valid = false;
	return instruction;
}

bool isBranchMnemonic(const std::string& m) {
	return m == "call" || m == "jmp"
		|| (!m.empty() && m[0] == 'j')
		|| m.rfind("loop", 0) == 0;
}

// Reformat Capstone x86 operand text to Hiew's code-view style
// (all verified against hiew32.exe live): memory components each
// in brackets ("[eax][ecx]*4[010]"), a size letter ("d,[eax]")
// before a first-operand sized memory operand, numbers in bare
// uppercase hex where magnitudes <= 9 print minimal and larger
// values zero-pad to field-width+1 digits (byte fields -> 3,
// 32-bit fields -> 9), direct branch targets dotted VAs
// (".00000001`400A33F8" for 64-bit, ".0004000C5" otherwise), and
// RIP-relative brackets kept as "[rip+<hex>]" for the editor's
// name resolution (it substitutes the absolute target or a name).
// ARM operands keep Capstone text.

std::string trimSpaces(const std::string& s) {
	size_t b = s.find_first_not_of(" \t");
	if (b == std::string::npos)
		return std::string();
	size_t e = s.find_last_not_of(" \t");
	return s.substr(b, e - b + 1);
}

uint64_t parseHexValue(const std::string& digits) {
	uint64_t v = 0;
	for (char c : digits) {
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
	}
	return v;
}

std::string hexUpperValue(uint64_t v) {
	char buf[24];
	std::snprintf(buf, sizeof(buf), "%llX",
		static_cast<unsigned long long>(v));
	return buf;
}

std::string padHexValue(uint64_t v, size_t width) {
	std::string h = hexUpperValue(v);
	if (h.size() < width)
		return std::string(width - h.size(), '0') + h;
	return h;
}

// Hiew numeric padding: magnitudes <= 9 print as a single digit;
// larger values zero-pad to (field width + 1) digits. The field
// tier comes from Capstone's raw digit count: 1-2 digits mean a
// byte field (pad to 3), 3+ digits a 32-bit field (pad to 9).
std::string formatMagnitude(uint64_t v, size_t rawDigits,
	bool shortForm = true) {
	if (v <= 9 && shortForm)
		return hexUpperValue(v);
	return padHexValue(v, rawDigits >= 3 ? 9 : 3);
}

// Absolute VA the way Hiew prints branch targets: 64-bit values
// as hi`lo, everything else zero-padded to 9 digits.
std::string formatVaValue(uint64_t v) {
	if (v >= 0x100000000ull) {
		char buf[40];
		std::snprintf(buf, sizeof(buf), "%08llX`%08llX",
			static_cast<unsigned long long>(v >> 32),
			static_cast<unsigned long long>(v & 0xFFFFFFFFull));
		return buf;
	}
	return padHexValue(v, 9);
}

bool isHexNumberToken(const std::string& t, std::string* digits) {
	std::string d = t;
	bool prefixed = d.size() > 2 && d[0] == '0'
		&& (d[1] == 'x' || d[1] == 'X');
	if (prefixed)
		d = d.substr(2);
	// Capstone prints small hex letter values bare ("0xf");
	// unprefixed tokens must start with a digit to be numbers
	// (register names start with a letter).
	if (d.empty() || (!prefixed && !std::isdigit(
		static_cast<unsigned char>(d[0]))))
		return false;
	for (char c : d)
		if (!std::isxdigit(static_cast<unsigned char>(c)))
			return false;
	if (digits)
		*digits = d;
	return true;
}

// Format one "[...]" memory operand's inner text. RIP-relative
// forms stay in the internal "[rip+<hex>]" shape for the editor.
std::string formatBracketInner(const std::string& inner,
	int addrSize = 4, bool signDisplacement = true) {
	std::string t = trimSpaces(inner);
	if (t.compare(0, 3, "rip") == 0) {
		size_t i = 3;
		while (i < t.size() && (t[i] == ' ' || t[i] == '\t'))
			++i;
		if (i >= t.size())
			return "[rip]";
		if (t[i] == '+' || t[i] == '-') {
			char sign = t[i++];
			while (i < t.size() && (t[i] == ' ' || t[i] == '\t'))
				++i;
			if (i + 1 < t.size() && t[i] == '0'
				&& (t[i + 1] == 'x' || t[i + 1] == 'X'))
				i += 2;
			std::string digits;
			for (; i < t.size(); ++i) {
				if (!std::isxdigit(static_cast<unsigned char>(
					t[i])))
					break;
				digits += static_cast<char>(std::toupper(
					static_cast<unsigned char>(t[i])));
			}
			return std::string("[rip") + sign + digits + "]";
		}
	}
	// Split into signed terms at '+'/'-'.
	struct Term {
		char sign;
		std::string text;
	};
	std::vector<Term> terms;
	{
		char sign = '+';
		std::string cur;
		auto flush = [&]() {
			std::string tt = trimSpaces(cur);
			if (!tt.empty())
				terms.push_back({ sign, tt });
			cur.clear();
		};
		for (char c : t) {
			if (c == '+' || c == '-') {
				flush();
				sign = c;
			} else {
				cur += c;
			}
		}
		flush();
	}
	std::string out;
	for (const Term& term : terms) {
		size_t star = term.text.find('*');
		if (star != std::string::npos) {
			std::string reg = trimSpaces(
				term.text.substr(0, star));
			std::string scale = trimSpaces(
				term.text.substr(star + 1));
			out += "[" + reg + "]";
			if (scale != "1")
				out += "*" + scale;
			continue;
		}
		std::string digits;
		if (isHexNumberToken(term.text, &digits)) {
			uint64_t v = parseHexValue(digits);
			out += "[";
			if (term.sign == '-' && signDisplacement)
				out += "-";
			// 16-bit addressing displacements pad to
			// 5 digits ("[bx][01234]"); others by tier.
			if (addrSize == 2 && digits.size() >= 3 && v > 9)
				out += padHexValue(v, 5);
			else
				out += formatMagnitude(v, digits.size());
			out += "]";
		} else {
			out += "[" + term.text + "]";
		}
	}
	return out;
}

// Format an immediate from its raw encoding field (Hiew rule,
// verified live for imm8/16/32/64): the signed value prints
// negative only in [-9,-1]; otherwise the unsigned field value
// prints minimal (<=9) or zero-padded to field-width+1 digits
// (imm64 small values pad to 9; imm64 >= 2^32 prints hi`lo).
// Alt+I (signImmediate) prints every negative as -<magnitude>;
// Alt+T (shortImmed) off pads even small values to full width.
std::string formatImmValue(uint64_t raw, int fieldBytes,
	bool signImmediate = false, bool shortImmed = true) {
	if (fieldBytes <= 0)
		return hexUpperValue(raw);
	if (fieldBytes < 8)
		raw &= (1ull << (fieldBytes * 8)) - 1;
	int64_t sv;
	if (fieldBytes >= 8) {
		sv = static_cast<int64_t>(raw);
	} else if ((raw >> (fieldBytes * 8 - 1)) & 1ull) {
		sv = static_cast<int64_t>(raw) -
			static_cast<int64_t>(1ull << (fieldBytes * 8));
	} else {
		sv = static_cast<int64_t>(raw);
	}
	if (sv < 0) {
		uint64_t mag = static_cast<uint64_t>(-(sv + 1)) + 1;
		if (signImmediate)
			return "-" + hexUpperValue(mag);
		if (sv >= -9)
			return "-" + std::to_string(-sv);
	}
	if (fieldBytes == 8 && raw >= 0x100000000ull)
		return formatVaValue(raw);
	if (raw <= 9 && shortImmed)
		return hexUpperValue(raw);
	size_t width = fieldBytes == 8 ? 9
		: static_cast<size_t>(fieldBytes * 2 + 1);
	return padHexValue(raw, width);
}

// Format a non-memory operand (register/immediate): bare hex
// with Hiew's padding rule; a leading '-' before a 0x token is
// the value's sign (Capstone prints signed immediates that way).
// When immSize > 0 the caller also passes the encoding's raw
// immediate field, which replaces the last hex token's text.
std::string formatPlainOperand(const std::string& text,
	bool wordImm = false, uint64_t immRaw = 0, int immSize = 0,
	bool signImmediate = false, bool shortImmed = true) {
	std::string out;
	out.reserve(text.size() + 4);
	size_t immSpanStart = std::string::npos;
	size_t immSpanEnd = 0;
	for (size_t i = 0; i < text.size();) {
		char c = text[i];
		if (c == '0' && i + 1 < text.size()
			&& (text[i + 1] == 'x' || text[i + 1] == 'X')
			&& (i == 0 || text[i - 1] == ' '
				|| text[i - 1] == '-')) {
			size_t j = i + 2;
			while (j < text.size() && std::isxdigit(
				static_cast<unsigned char>(text[j])))
				++j;
			if (j > i + 2) {
				std::string digits = text.substr(i + 2,
					j - i - 2);
				uint64_t v = parseHexValue(digits);
				bool neg = i > 0 && text[i - 1] == '-'
					&& !out.empty() && out.back() == '-';
				size_t tokStart = out.size();
				if (neg) {
					tokStart = out.size() - 1;
					out.pop_back();
				}
				// Fallback signed conversion (used when
				// no encoding field is known): Hiew
				// prints -1..-9 only ("test cx,-1",
				// "mov eax,-1"); wider negatives print
				// as the unsigned field value.
				bool converted = false;
				if (!neg && wordImm
					&& digits.size() == 4
					&& ((signImmediate && v >= 0x8000ull)
						|| (!signImmediate
							&& v >= 0xFFF6ull && v <= 0xFFFFull))) {
					neg = true;
					v = 0x10000ull - v;
					converted = true;
				} else if (!neg && !wordImm
					&& digits.size() >= 7
					&& digits.size() <= 8
					&& ((signImmediate && v >= 0x80000000ull)
						|| (!signImmediate
							&& v >= 0xFFFFFFF6ull
							&& v <= 0xFFFFFFFFull))) {
					neg = true;
					v = 0x100000000ull - v;
					converted = true;
				} else if (!neg && digits.size() >= 13
					&& ((signImmediate
							&& v >= 0x8000000000000000ull)
						|| (!signImmediate
							&& v >= 0xFFFFFFFFFFFFFFF7ull))) {
					neg = true;
					v = ~v + 1;
					converted = true;
				}
				if (neg)
					out += "-";
				if (converted) {
					out += hexUpperValue(v);
				} else if (!neg && v >= 0x100000000ull) {
					out += formatVaValue(v);
				} else if (!neg && wordImm
					&& digits.size() >= 3) {
					out += (v <= 9 && shortImmed) ? hexUpperValue(v)
						: padHexValue(v, 5);
				} else {
					out += formatMagnitude(v,
						hexUpperValue(v).size(), shortImmed);
				}
				immSpanStart = tokStart;
				immSpanEnd = out.size();
				i = j;
				continue;
			}
		}
		// Bare numeric token (Capstone prints small immediates
		// without a 0x prefix, e.g. "mov eax, 5"): track it as
		// a candidate immediate span so the known-field
		// replacement below can still format it (Alt+T etc.).
		if (std::isdigit(static_cast<unsigned char>(c)) &&
			(i == 0 || text[i - 1] == ' ' || text[i - 1] == '\t' ||
				text[i - 1] == ',')) {
			size_t j = i;
			while (j < text.size() && std::isalnum(
				static_cast<unsigned char>(text[j])))
				++j;
			immSpanStart = out.size();
			out += text.substr(i, j - i);
			immSpanEnd = out.size();
			i = j;
			continue;
		}
		out += c;
		++i;
	}
	if (immSize > 0 && immSpanStart != std::string::npos)
		out.replace(immSpanStart, immSpanEnd - immSpanStart,
			formatImmValue(immRaw, immSize, signImmediate,
				shortImmed));
	return out;
}

std::string formatHiewOperands(DisasmArch arch,
	const std::string& mnemonic, const std::string& ops,
	uint64_t immRaw = 0, int immSize = 0, int addrSize = 4,
	bool signImmediate = false, bool signDisplacement = true,
	bool shortImmed = true) {
	if (arch != DisasmArch::X86 || ops.empty())
		return ops;
	// Split operands on top-level commas.
	std::vector<std::string> parts;
	{
		int depth = 0;
		std::string cur;
		for (char c : ops) {
			if (c == '[')
				++depth;
			else if (c == ']' && depth > 0)
				--depth;
			if (c == ',' && depth == 0) {
				parts.push_back(cur);
				cur.clear();
			} else {
				cur += c;
			}
		}
		parts.push_back(cur);
	}
	// A 16-bit register operand makes hex immediates word-sized
	// (signed print); Capstone's text alone cannot tell imm16
	// from imm32.
	bool wordCtx = false;
	{
		static const char* kWordRegs[] = {
			"ax", "cx", "dx", "bx", "sp", "bp", "si", "di",
			"r8w", "r9w", "r10w", "r11w", "r12w", "r13w",
			"r14w", "r15w",
		};
		for (const std::string& p : parts) {
			std::string t = trimSpaces(p);
			for (const char* r : kWordRegs)
				if (t == r)
					wordCtx = true;
			if (t.compare(0, 5, "word ") == 0)
				wordCtx = true;
		}
	}
	std::string out;
	bool first = true;
	size_t partIndex = 0;
	for (const std::string& part : parts) {
		std::string t = trimSpaces(part);
		// Leading size word ("dword ptr "..): dropped, but
		// remembered as b/w/d/q for a first memory operand.
		std::string sizeLetter;
		{
			size_t w = 0;
			while (w < t.size() && std::isalpha(
				static_cast<unsigned char>(t[w])))
				++w;
			std::string word = t.substr(0, w);
			char letter = '\0';
			if (word == "byte")
				letter = 'b';
			else if (word == "word")
				letter = 'w';
			else if (word == "dword")
				letter = 'd';
			else if (word == "qword")
				letter = 'q';
			else if (word == "tbyte" || word == "xword")
				letter = 't'; // Hiew: "t,[...]" for fld tbyte
			bool sized = word == "byte" || word == "word"
				|| word == "dword" || word == "qword"
				|| word == "tbyte" || word == "xword"
				|| word == "xmmword"
				|| word == "ymmword" || word == "zmmword";
			if (sized && w < t.size()
				&& (t[w] == ' ' || t[w] == '\t')) {
				std::string rest = trimSpaces(t.substr(w));
				if (rest.compare(0, 3, "ptr") == 0
					&& (rest.size() == 3
						|| rest[3] == ' '
						|| rest[3] == '\t'))
					rest = trimSpaces(rest.substr(3));
				sizeLetter = letter ? std::string(1, letter)
					: std::string();
				t = rest;
			}
		}
		// Segment override prefix ("fs:").
		std::string seg;
		if (t.size() > 2 && t[2] == ':' && std::isalpha(
			static_cast<unsigned char>(t[0]))
			&& std::isalpha(static_cast<unsigned char>(t[1]))) {
			seg = t.substr(0, 3);
			t = t.substr(3);
		}
		std::string operand;
		std::string digits;
		if (!t.empty() && t[0] == '[') {
			size_t e = t.find(']');
			if (e != std::string::npos) {
				operand = seg + formatBracketInner(
					t.substr(1, e - 1), addrSize,
					signDisplacement);
				// (Hiew shows no size letter on nop hints.)
				if (first && !sizeLetter.empty()
					&& mnemonic != "nop")
					operand = sizeLetter + "," + operand;
			} else {
				operand = seg + t;
			}
		} else if (first && mnemonic == "jmpf"
			&& isHexNumberToken(trimSpaces(t.substr(0,
				t.find(':'))), &digits)
			&& t.find(':') != std::string::npos
			&& isHexNumberToken(trimSpaces(
				t.substr(t.find(':') + 1)), nullptr)) {
			// Far absolute: "jmpf 00000:00000".
			size_t colon = t.find(':');
			uint64_t sv = parseHexValue(digits);
			std::string offDigits;
			isHexNumberToken(trimSpaces(t.substr(colon + 1)),
				&offDigits);
			uint64_t ov = parseHexValue(offDigits);
			char buf[48];
			std::snprintf(buf, sizeof(buf), "%05llX:%08llX",
				static_cast<unsigned long long>(sv),
				static_cast<unsigned long long>(ov));
			operand = buf;
		} else if (first && isBranchMnemonic(mnemonic)
			&& isHexNumberToken(t, &digits)) {
			// Direct branch target: dotted VA.
			operand = "." + formatVaValue(
				parseHexValue(digits));
		} else {
			// The encoding's immediate field (if known)
			// belongs to the last operand's last token.
			bool lastPart = partIndex + 1 == parts.size();
			operand = seg + formatPlainOperand(t, wordCtx,
				immRaw, lastPart ? immSize : 0,
				signImmediate, shortImmed);
		}
		if (!out.empty())
			out += ",";
		out += operand;
		first = false;
		++partIndex;
	}
	return out;
}

// x86 instruction-length decoder used only when Capstone
// rejects the bytes: Hiew still consumes the whole sequence
// (prefixes, opcode, ModRM/SIB/displacement/immediate) as one
// "#UD" row, so estimate that length here. Best-effort tables;
// exact for the common invalid forms (bad ModRM reg fields,
// UD opcodes, mode-invalid opcodes like 0x82 in 64-bit).
size_t x86InstructionLength(const uint8_t* code, size_t length,
	int modeBits) {
	if (!code || length == 0)
		return 0;
	bool mode64 = modeBits == 64;
	bool mode16 = modeBits == 16;
	bool op66 = false, addr67 = false, rexW = false;
	size_t i = 0;
	while (i < length) {
		uint8_t b = code[i];
		if (b == 0x66) {
			op66 = !op66;
			++i;
		} else if (b == 0x67) {
			addr67 = !addr67;
			++i;
		} else if (b == 0xF0 || b == 0xF2 || b == 0xF3
			|| b == 0x2E || b == 0x36 || b == 0x3E
			|| b == 0x26 || b == 0x64 || b == 0x65) {
			++i;
		} else {
			break;
		}
	}
	if (mode64 && i < length && code[i] >= 0x40 && code[i] <= 0x4F) {
		rexW = (code[i] & 8) != 0;
		++i;
	}
	int addrSize = addr67 ? (mode64 ? 4 : (mode16 ? 4 : 2))
		: (mode64 ? 8 : (mode16 ? 2 : 4));
	int opSize = op66 ? (mode16 ? 4 : 2) : (mode16 ? 2 : 4);
	auto clampLen = [&](size_t v) {
		return std::min(v, length);
	};
	// Consume a ModRM (+SIB/displacement) at *pos; returns the
	// new position and the ModRM reg field via *regOut.
	auto consumeModrm = [&](size_t pos, uint8_t* regOut) {
		if (pos >= length)
			return length;
		uint8_t m = code[pos++];
		if (regOut)
			*regOut = static_cast<uint8_t>((m >> 3) & 7);
		int mod = m >> 6;
		int rm = m & 7;
		if (addrSize == 2) {
			if (mod == 0 && rm == 6)
				pos += 2;
			else if (mod == 1)
				pos += 1;
			else if (mod == 2)
				pos += 2;
		} else if (mod != 3 && rm == 4) {
			if (pos >= length)
				return length;
			uint8_t sib = code[pos++];
			int base = sib & 7;
			if (mod == 0 && base == 5)
				pos += 4;
			else if (mod == 1)
				pos += 1;
			else if (mod == 2)
				pos += 4;
		} else if (mod == 0 && rm == 5) {
			pos += 4;
		} else if (mod == 1) {
			pos += 1;
		} else if (mod == 2) {
			pos += 4;
		}
		return clampLen(pos);
	};
	if (i >= length)
		return length;
	// VEX (C4/C5) and EVEX (62) prefix forms: prefix bytes,
	// one opcode byte, then a ModRM.
	if (code[i] == 0xC4 && (mode64
		|| (i + 1 < length && (code[i + 1] & 0xC0) == 0xC0))) {
		i = clampLen(i + 3);
		if (i >= length)
			return length;
		++i;
		return consumeModrm(i, nullptr);
	}
	if (code[i] == 0xC5 && (mode64
		|| (i + 1 < length && (code[i + 1] & 0xC0) == 0xC0))) {
		i = clampLen(i + 2);
		if (i >= length)
			return length;
		++i;
		return consumeModrm(i, nullptr);
	}
	if (code[i] == 0x62 && mode64) {
		i = clampLen(i + 4);
		if (i >= length)
			return length;
		++i;
		return consumeModrm(i, nullptr);
	}
	uint8_t op = code[i++];
	bool hasModrm = false;
	int imm = 0;
	// Immediate size for accumulator-style opcodes (x4/x5 in
	// the 00-3F rows) and similar no-ModRM forms.
	auto accImm = [&](uint8_t o) {
		return (o & 7) <= 5 && (o & 7) >= 4 && o < 0x40;
	};
	if (op == 0x0F) {
		if (i >= length)
			return length;
		uint8_t op2 = code[i++];
		if (op2 == 0x38) {
			if (i < length)
				++i;
			hasModrm = true;
		} else if (op2 == 0x3A) {
			if (i < length)
				++i;
			hasModrm = true;
			imm = 1;
		} else if (op2 >= 0x80 && op2 <= 0x8F) {
			imm = opSize; // jcc rel
		} else {
			bool noModrm = op2 == 0xFF || op2 == 0x0B
				|| op2 == 0x05 || op2 == 0x07
				|| op2 == 0x0E || op2 == 0xA2
				|| op2 == 0xAA
				|| (op2 >= 0x30 && op2 <= 0x37)
				|| (op2 >= 0xC8 && op2 <= 0xCF);
			hasModrm = !noModrm;
			if (op2 == 0x70 || op2 == 0x71 || op2 == 0x72
				|| op2 == 0x73 || op2 == 0xA4 || op2 == 0xAC
				|| op2 == 0xBA || op2 == 0xC2 || op2 == 0xC4
				|| op2 == 0xC6)
				imm = 1;
		}
	} else if (op < 0x40) {
		if ((op & 7) <= 3) {
			hasModrm = true;
		} else if (accImm(op)) {
			imm = opSize;
		}
	} else if (op >= 0x40 && op <= 0x5F) {
		// inc/dec (16/32-bit) and push/pop register.
	} else if (op >= 0x60 && op <= 0x6F) {
		if (op == 0x63 || op == 0x69 || op == 0x6B
			|| (op == 0x62 && !mode64)) {
			hasModrm = true;
			if (op == 0x69)
				imm = opSize;
			else if (op == 0x6B)
				imm = 1;
		} else if (op == 0x68) {
			imm = opSize;
		} else if (op == 0x6A) {
			imm = 1;
		}
	} else if (op >= 0x70 && op <= 0x7F) {
		imm = 1;
	} else if (op >= 0x80 && op <= 0x83) {
		hasModrm = true;
		imm = op == 0x81 ? opSize : 1;
	} else if (op >= 0x84 && op <= 0x8F) {
		hasModrm = true;
	} else if (op >= 0x90 && op <= 0x9F) {
		// xchg/nop/cbw/pushf etc: no ModRM, no immediate.
	} else if (op >= 0xA0 && op <= 0xA3) {
		imm = addrSize; // moffs
	} else if (op == 0xA8 || op == 0xA9) {
		imm = opSize;
	} else if (op >= 0xA4 && op <= 0xAF) {
		// string ops.
	} else if (op >= 0xB0 && op <= 0xB7) {
		imm = 1;
	} else if (op >= 0xB8 && op <= 0xBF) {
		imm = rexW ? 8 : opSize;
	} else if (op == 0xC0 || op == 0xC1) {
		hasModrm = true;
		imm = 1;
	} else if (op == 0xC2 || op == 0xCA) {
		imm = 2;
	} else if (op == 0xC4 || op == 0xC5 || op == 0xC6
		|| op == 0xC7) {
		hasModrm = true;
		if (op == 0xC6)
			imm = 1;
		else if (op == 0xC7)
			imm = opSize;
	} else if (op == 0xC8) {
		imm = 3;
	} else if (op == 0xCD || op == 0xD4 || op == 0xD5) {
		imm = 1;
	} else if (op >= 0xD0 && op <= 0xD3) {
		hasModrm = true;
	} else if (op >= 0xD8 && op <= 0xDF) {
		hasModrm = true; // x87
	} else if (op >= 0xE0 && op <= 0xE7) {
		imm = 1;
	} else if (op == 0xE8 || op == 0xE9) {
		imm = opSize;
	} else if (op == 0xEA) {
		imm = opSize + 2;
	} else if (op == 0xEB) {
		imm = 1;
	} else if (op == 0xF6 || op == 0xF7) {
		hasModrm = true; // imm added below when reg <= 1
	} else if (op == 0xFE || op == 0xFF) {
		hasModrm = true;
	}
	uint8_t reg = 0;
	if (hasModrm)
		i = consumeModrm(i, &reg);
	if ((op == 0xF6 && reg <= 1))
		imm = 1;
	else if (op == 0xF7 && reg <= 1)
		imm = opSize;
	i = clampLen(i + static_cast<size_t>(imm));
	return std::max<size_t>(i, 1);
}

// Encoding field locator: mirrors the length decoder's opcode
// tables but records the displacement and true immediate (not
// rel/moffs) field positions/sizes, used by the Hiew operand
// formatter (disp0 brackets, immediate padding) and by the
// editor's immediate string comments.
struct X86Fields {
	bool hasImm = false;
	size_t immOffset = 0;
	int immSize = 0;
	bool hasDisp = false;
	size_t dispOffset = 0;
	int dispSize = 0;
	uint64_t dispValue = 0;
	int addrSize = 4; // effective address size (2/4/8)
};

void parseX86Fields(const uint8_t* code, size_t length,
	int modeBits, X86Fields* f) {
	if (!code || !f || length == 0)
		return;
	bool mode64 = modeBits == 64;
	bool mode16 = modeBits == 16;
	bool op66 = false, addr67 = false, rexW = false;
	size_t i = 0;
	while (i < length) {
		uint8_t b = code[i];
		if (b == 0x66) {
			op66 = !op66;
			++i;
		} else if (b == 0x67) {
			addr67 = !addr67;
			++i;
		} else if (b == 0xF0 || b == 0xF2 || b == 0xF3
			|| b == 0x2E || b == 0x36 || b == 0x3E
			|| b == 0x26 || b == 0x64 || b == 0x65) {
			++i;
		} else {
			break;
		}
	}
	if (mode64 && i < length && code[i] >= 0x40 && code[i] <= 0x4F) {
		rexW = (code[i] & 8) != 0;
		++i;
	}
	int addrSize = addr67 ? (mode64 ? 4 : (mode16 ? 4 : 2))
		: (mode64 ? 8 : (mode16 ? 2 : 4));
	f->addrSize = addrSize;
	int opSize = op66 ? (mode16 ? 4 : 2) : (mode16 ? 2 : 4);
	auto clampLen = [&](size_t v) {
		return std::min(v, length);
	};
	auto recordDisp = [&](size_t off, int sz) {
		if (sz <= 0 || off + static_cast<size_t>(sz) > length)
			return;
		f->hasDisp = true;
		f->dispOffset = off;
		f->dispSize = sz;
		uint64_t v = 0;
		for (int k = sz - 1; k >= 0; --k)
			v = (v << 8) | code[off + static_cast<size_t>(k)];
		f->dispValue = v;
	};
	auto consumeModrm = [&](size_t pos, uint8_t* regOut) {
		if (pos >= length)
			return length;
		uint8_t m = code[pos++];
		if (regOut)
			*regOut = static_cast<uint8_t>((m >> 3) & 7);
		int mod = m >> 6;
		int rm = m & 7;
		if (addrSize == 2) {
			if (mod == 0 && rm == 6) {
				recordDisp(pos, 2);
				pos += 2;
			} else if (mod == 1) {
				recordDisp(pos, 1);
				pos += 1;
			} else if (mod == 2) {
				recordDisp(pos, 2);
				pos += 2;
			}
		} else if (mod != 3 && rm == 4) {
			if (pos >= length)
				return length;
			uint8_t sib = code[pos++];
			int base = sib & 7;
			if (mod == 0 && base == 5) {
				recordDisp(pos, 4);
				pos += 4;
			} else if (mod == 1) {
				recordDisp(pos, 1);
				pos += 1;
			} else if (mod == 2) {
				recordDisp(pos, 4);
				pos += 4;
			}
		} else if (mod == 0 && rm == 5) {
			recordDisp(pos, 4);
			pos += 4;
		} else if (mod == 1) {
			recordDisp(pos, 1);
			pos += 1;
		} else if (mod == 2) {
			recordDisp(pos, 4);
			pos += 4;
		}
		return clampLen(pos);
	};
	if (i >= length)
		return;
	// VEX/EVEX: record displacement only, no immediate field.
	if (code[i] == 0xC4 && (mode64
		|| (i + 1 < length && (code[i + 1] & 0xC0) == 0xC0))) {
		i = clampLen(i + 3);
		if (i >= length)
			return;
		++i;
		consumeModrm(i, nullptr);
		return;
	}
	if (code[i] == 0xC5 && (mode64
		|| (i + 1 < length && (code[i + 1] & 0xC0) == 0xC0))) {
		i = clampLen(i + 2);
		if (i >= length)
			return;
		++i;
		consumeModrm(i, nullptr);
		return;
	}
	if (code[i] == 0x62 && mode64) {
		i = clampLen(i + 4);
		if (i >= length)
			return;
		++i;
		consumeModrm(i, nullptr);
		return;
	}
	uint8_t op = code[i++];
	bool hasModrm = false;
	int immField = 0; // true immediate size (0 = none/rel/moffs)
	auto accImm = [&](uint8_t o) {
		return (o & 7) <= 5 && (o & 7) >= 4 && o < 0x40;
	};
	if (op == 0x0F) {
		if (i >= length)
			return;
		uint8_t op2 = code[i++];
		if (op2 == 0x38) {
			if (i < length)
				++i;
			hasModrm = true;
		} else if (op2 == 0x3A) {
			if (i < length)
				++i;
			hasModrm = true;
			immField = 1;
		} else if (op2 >= 0x80 && op2 <= 0x8F) {
			// jcc rel: not an immediate field.
		} else {
			bool noModrm = op2 == 0xFF || op2 == 0x0B
				|| op2 == 0x05 || op2 == 0x07
				|| op2 == 0x0E || op2 == 0xA2
				|| op2 == 0xAA
				|| (op2 >= 0x30 && op2 <= 0x37)
				|| (op2 >= 0xC8 && op2 <= 0xCF);
			hasModrm = !noModrm;
			if (op2 == 0x70 || op2 == 0x71 || op2 == 0x72
				|| op2 == 0x73 || op2 == 0xA4 || op2 == 0xAC
				|| op2 == 0xBA || op2 == 0xC2 || op2 == 0xC4
				|| op2 == 0xC6)
				immField = 1;
		}
	} else if (op < 0x40) {
		if ((op & 7) <= 3) {
			hasModrm = true;
		} else if (accImm(op)) {
			immField = opSize;
		}
	} else if (op >= 0x60 && op <= 0x6F) {
		if (op == 0x63 || op == 0x69 || op == 0x6B
			|| (op == 0x62 && !mode64)) {
			hasModrm = true;
			if (op == 0x69)
				immField = opSize;
			else if (op == 0x6B)
				immField = 1;
		} else if (op == 0x68) {
			immField = opSize;
		} else if (op == 0x6A) {
			immField = 1;
		}
	} else if (op >= 0x80 && op <= 0x83) {
		hasModrm = true;
		immField = op == 0x81 ? opSize : 1;
	} else if (op >= 0x84 && op <= 0x8F) {
		hasModrm = true;
	} else if ((op >= 0xA0 && op <= 0xA3)) {
		// moffs address: not an immediate field.
	} else if (op == 0xA8 || op == 0xA9) {
		immField = opSize;
	} else if (op >= 0xB0 && op <= 0xB7) {
		immField = 1;
	} else if (op >= 0xB8 && op <= 0xBF) {
		immField = rexW ? 8 : opSize;
	} else if (op == 0xC0 || op == 0xC1) {
		hasModrm = true;
		immField = 1;
	} else if (op == 0xC2 || op == 0xCA) {
		immField = 2;
	} else if (op == 0xC4 || op == 0xC5 || op == 0xC6
		|| op == 0xC7) {
		hasModrm = true;
		if (op == 0xC6)
			immField = 1;
		else if (op == 0xC7)
			immField = opSize;
	} else if (op == 0xCD || op == 0xD4 || op == 0xD5) {
		immField = 1;
	} else if (op >= 0xD0 && op <= 0xD3) {
		hasModrm = true;
	} else if (op >= 0xD8 && op <= 0xDF) {
		hasModrm = true;
	} else if (op >= 0xE4 && op <= 0xE7) {
		immField = 1;
	} else if (op == 0xF6 || op == 0xF7) {
		hasModrm = true; // field set below when reg <= 1
	} else if (op == 0xFE || op == 0xFF) {
		hasModrm = true;
	}
	uint8_t reg = 0;
	if (hasModrm)
		i = consumeModrm(i, &reg);
	if (op == 0xF6 && reg <= 1)
		immField = 1;
	else if (op == 0xF7 && reg <= 1)
		immField = opSize;
	if (immField > 0 && i + static_cast<size_t>(immField) <= length) {
		f->hasImm = true;
		f->immOffset = i;
		f->immSize = immField;
	}
}

} // namespace

Disassembler::~Disassembler() {
	delete impl_;
}

bool Disassembler::available() const {
	return capstone().ok;
}

Instruction Disassembler::decodeAt(const uint8_t* code, size_t length,
	uint64_t addr, bool addr64) const {
	return decodeAtMode(code, length, addr, addr64 ? 64 : 32);
}

Instruction Disassembler::decodeAtMode(const uint8_t* code, size_t length,
	uint64_t addr, int modeBits, bool signImmediate,
	bool signDisplacement, bool shortImmed) const {
	return decodeArch(code, length, addr, DisasmArch::X86, modeBits,
		false, signImmediate, signDisplacement, shortImmed);
}

Instruction Disassembler::decodeArch(const uint8_t* code, size_t length,
	uint64_t addr, DisasmArch arch, int modeBits, bool thumb,
	bool signImmediate, bool signDisplacement, bool shortImmed) const {
	if (!code || length == 0)
		return byteFallback(0);

	// Failure fallback: x86 advances one byte at a time, but ARM
	// instructions are fixed-width — consume a whole word (or a
	// Thumb halfword) as a "#UD" row so decoding stays aligned,
	// matching Hiew's ARM view. Also used when the loaded Capstone
	// build lacks this arch (e.g. an x86-only capstone.dll).
	auto fallback = [&]() -> Instruction {
		if (arch == DisasmArch::X86)
			return byteFallback(code[0]);
		Instruction ins;
		size_t width = (arch == DisasmArch::ARM && thumb) ? 2 : 4;
		ins.size = std::min(width, length);
		ins.mnemonic = "#UD";
		ins.valid = true;
		return ins;
	};

	const CapstoneApi& api = capstone();
	if (!api.ok)
		return fallback();

	void* handle = api.handleForArch(arch, modeBits, thumb);
	if (!handle)
		return fallback();

	CsInsn* insns = nullptr;
	size_t count = api.disasm(handle, code, length, addr, 1, &insns);
	if (count == 0 || !insns) {
		// Capstone rejects these bytes but Hiew still
		// consumes the whole sequence as one #UD row.
		if (arch == DisasmArch::X86) {
			Instruction ins;
			ins.size = x86InstructionLength(code, length,
				modeBits);
			if (ins.size == 0)
				ins.size = 1;
			ins.mnemonic = "#UD";
			ins.valid = true;
			return ins;
		}
		return fallback();
	}

	Instruction instruction;
	instruction.offset = 0;
	instruction.size = insns[0].size > 0 ? insns[0].size : 1;
	instruction.mnemonic = insns[0].mnemonic;
	if (arch == DisasmArch::X86
		&& (instruction.mnemonic == "ud0"
			|| instruction.mnemonic == "ud1"
			|| instruction.mnemonic == "ud2")) {
		// Hiew shows every UD opcode as a bare #UD row and
		// consumes prefixes+opcode only (no ModRM).
		size_t len = x86InstructionLength(code, length, modeBits);
		if (len > 0)
			instruction.size = len;
		instruction.mnemonic = "#UD";
		instruction.operands.clear();
		instruction.valid = true;
		api.freeInsn(insns, count);
		return instruction;
	}
	// Hiew mnemonic spellings (Capstone: jb/jae/sal/salc/ret/ljmp).
	if (arch == DisasmArch::X86) {
		if (instruction.mnemonic.rfind("bnd ", 0) == 0)
			instruction.mnemonic = instruction.mnemonic.substr(4);
		if (instruction.mnemonic == "jb")
			instruction.mnemonic = "jc";
		else if (instruction.mnemonic == "jae")
			instruction.mnemonic = "jnc";
		else if (instruction.mnemonic == "sal")
			instruction.mnemonic = "shl";
		else if (instruction.mnemonic == "salc")
			instruction.mnemonic = "setalc";
		else if (instruction.mnemonic == "ret")
			instruction.mnemonic = "retn";
		else if (instruction.mnemonic == "ljmp")
			instruction.mnemonic = "jmpf";
	}
	// Encoding fields (immediate + displacement) for Hiew's
	// immediate padding, disp0 brackets and ;'str' comments.
	X86Fields fields;
	uint64_t immRaw = 0;
	int immSize = 0;
	if (arch == DisasmArch::X86) {
		parseX86Fields(code, length, modeBits, &fields);
		if (fields.hasImm
			&& fields.immOffset + static_cast<size_t>(fields.immSize)
				<= instruction.size
			&& fields.immOffset + static_cast<size_t>(fields.immSize)
				<= length) {
			for (int k = fields.immSize - 1; k >= 0; --k)
				immRaw = (immRaw << 8) |
					code[fields.immOffset + static_cast<size_t>(k)];
			immSize = fields.immSize;
			instruction.immOffset = fields.immOffset;
			instruction.immSize = fields.immSize;
		}
	}
	// ARM/ARM64 direct branches: Hiew prints the target as a
	// bare VA ("b 0000000C"), not Capstone's "#0xc" (verified
	// live). Branch keys parse the same token either way.
	std::optional<std::string> armBranchOps;
	if (arch == DisasmArch::ARM || arch == DisasmArch::ARM64) {
		const std::string& m = instruction.mnemonic;
		bool isBr = m == "b" || m == "bl" || m.rfind("b.", 0) == 0
			|| m == "cbz" || m == "cbnz";
		std::string ops = insns[0].op_str;
		size_t p = ops.find_first_not_of(" \t");
		if (isBr && p != std::string::npos && ops[p] == '#') {
			size_t ds = p + 1;
			if (ops.compare(ds, 2, "0x") == 0 ||
				ops.compare(ds, 2, "0X") == 0)
				ds += 2;
			std::string digits;
			for (size_t k = ds; k < ops.size() && std::isxdigit(
				static_cast<unsigned char>(ops[k])); ++k)
				digits += ops[k];
			if (!digits.empty()) {
				uint64_t v = parseHexValue(digits);
				char vb[40];
				if (v >= 0x100000000ull)
					std::snprintf(vb, sizeof(vb),
						"%08llX`%08llX",
						static_cast<unsigned long long>(v >> 32),
						static_cast<unsigned long long>(v & 0xFFFFFFFFull));
				else
					std::snprintf(vb, sizeof(vb), "%08llX",
						static_cast<unsigned long long>(v));
				armBranchOps = vb;
			}
		}
	}
	instruction.operands = armBranchOps ? *armBranchOps
		: formatHiewOperands(arch,
			instruction.mnemonic, insns[0].op_str, immRaw, immSize,
			fields.addrSize, signImmediate, signDisplacement,
			shortImmed);
	// x87 arithmetic with a register operand: Hiew spells the
	// implicit destination explicitly ("fadd st(0),st(1)").
	if (arch == DisasmArch::X86 &&
		(instruction.mnemonic == "fadd" ||
		 instruction.mnemonic == "fmul" ||
		 instruction.mnemonic == "fcom" ||
		 instruction.mnemonic == "fcomp" ||
		 instruction.mnemonic == "fsub" ||
		 instruction.mnemonic == "fsubr" ||
		 instruction.mnemonic == "fdiv" ||
		 instruction.mnemonic == "fdivr")) {
		const std::string& o = instruction.operands;
		if (o.size() >= 5 && o.compare(0, 3, "st(") == 0 &&
			o.back() == ')' &&
			o.find(',') == std::string::npos)
			instruction.operands = "st(0)," + o;
	}
	if (arch == DisasmArch::X86 && fields.hasDisp
		&& fields.dispSize > 0 && fields.dispValue == 0
		&& fields.dispOffset + static_cast<size_t>(fields.dispSize)
			<= instruction.size
		&& instruction.operands.find("rip") == std::string::npos) {
		// Encoded zero displacement: Hiew shows a [0]
		// component ("nop [rax][rax][0]") that Capstone
		// omits. Skip when the bracket already ends in a
		// number (absolute [0]).
		std::string& ops2 = instruction.operands;
		size_t b = ops2.find('[');
		if (b != std::string::npos) {
			size_t e = b;
			size_t lastOpen = b;
			bool ok = true;
			while (e < ops2.size() && ops2[e] == '[') {
				size_t close = ops2.find(']', e);
				if (close == std::string::npos) {
					ok = false;
					break;
				}
				lastOpen = e;
				e = close + 1;
			}
			if (ok && e > b) {
				std::string last = ops2.substr(lastOpen + 1,
					e - lastOpen - 2);
				bool numeric = !last.empty();
				for (size_t k = 0; k < last.size(); ++k) {
					char ch = last[k];
					if (k == 0 && ch == '-')
						continue;
					if (!std::isxdigit(static_cast<unsigned char>(ch))) {
						numeric = false;
						break;
					}
				}
				if (!numeric)
					ops2.insert(e, "[0]");
			}
		}
	}
	instruction.valid = true;
	api.freeInsn(insns, count);
	return instruction;
}

} // namespace xiew
