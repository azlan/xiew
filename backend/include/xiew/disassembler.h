// Thin decoding facade over Capstone, loaded dynamically so the backend
// builds and runs even when Capstone headers are not installed. When the
// shared library cannot be loaded, decodeAt() falls back to one ".byte"
// pseudo-instruction per byte instead of failing.

#ifndef XIEW_DISASSEMBLER_H
#define XIEW_DISASSEMBLER_H

#include <cstddef>
#include <cstdint>
#include <string>

namespace xiew {

struct Instruction {
	size_t offset = 0; // byte offset in the document
	size_t size = 1; // instruction length in bytes (>= 1)
	std::string mnemonic; // e.g. "mov"
	std::string operands; // e.g. "rbp, rsp"
	bool valid = false; // false for the .byte fallback
	// Immediate field location (x86 only, 0 when none): offset
	// from the instruction start + field size in bytes. Used
	// for Hiew immediate formatting and ;'str' comments.
	size_t immOffset = 0;
	size_t immSize = 0;
};

// Target machine for decodeArch (Hiew's Shift+F1 machine toggle).
// Values intentionally match Editor's disasmArch_ encoding.
enum class DisasmArch {
	X86,
	ARM,
	ARM64
};

class Disassembler {
public:
	~Disassembler();
	Disassembler(const Disassembler&) = delete;
	Disassembler& operator=(const Disassembler&) = delete;
	Disassembler() = default;

	bool available() const;

	// Decodes a single instruction at code[0..length). addr64 selects
	// x86-64 (true) or 32-bit x86 (false).
	Instruction decodeAt(const uint8_t* code, size_t length, uint64_t addr,
		bool addr64) const;
	// Same, with an explicit opcode size: 16, 32 or 64 (Ctrl+F1).
	// Trailing display toggles forward to decodeArch (see below).
	Instruction decodeAtMode(const uint8_t* code, size_t length,
		uint64_t addr, int modeBits, bool signImmediate = false,
		bool signDisplacement = true, bool shortImmed = true) const;
	// Decode for an explicit machine (Shift+F1 toggles X86/ARM/ARM64).
	// modeBits is the x86 opcode size for DisasmArch::X86; thumb selects
	// Thumb (32-bit Thumb-2) instead of A32 for DisasmArch::ARM.
	// The three trailing x86 display toggles default to Hiew's
	// hiew8.ini settings (SignImmediate=Off, SignDisplacement=On,
	// ShortImmed=On) and are driven by Editor's Alt+I/Alt+D/Alt+T.
	Instruction decodeArch(const uint8_t* code, size_t length,
		uint64_t addr, DisasmArch arch, int modeBits, bool thumb,
		bool signImmediate = false, bool signDisplacement = true,
		bool shortImmed = true) const;

private:
	struct Impl;
	Impl* impl_ = nullptr;
};

} // namespace xiew

#endif // XIEW_DISASSEMBLER_H
