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
	Instruction decodeAtMode(const uint8_t* code, size_t length,
		uint64_t addr, int modeBits) const;

private:
	struct Impl;
	Impl* impl_ = nullptr;
};

} // namespace xiew

#endif // XIEW_DISASSEMBLER_H
