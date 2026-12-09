// Capstone decoding through a small dynamically loaded ABI subset.
// Capstone development headers are not required, and when the shared
// library is unavailable every byte decodes as a ".byte" fallback.

#include "xiew/disassembler.h"

#include <algorithm>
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
	uint64_t addr, int modeBits) const {
	return decodeArch(code, length, addr, DisasmArch::X86, modeBits, false);
}

Instruction Disassembler::decodeArch(const uint8_t* code, size_t length,
	uint64_t addr, DisasmArch arch, int modeBits, bool thumb) const {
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
	if (count == 0 || !insns)
		return fallback();

	Instruction instruction;
	instruction.offset = 0;
	instruction.size = insns[0].size > 0 ? insns[0].size : 1;
	instruction.mnemonic = insns[0].mnemonic;
	instruction.operands = insns[0].op_str;
	instruction.valid = true;
	api.freeInsn(insns, count);
	return instruction;
}

} // namespace xiew
