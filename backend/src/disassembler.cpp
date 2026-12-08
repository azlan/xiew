// Capstone decoding through a small dynamically loaded ABI subset.
// Capstone development headers are not required, and when the shared
// library is unavailable every byte decodes as a ".byte" fallback.

#include "xiew/disassembler.h"

#include <cstdio>
#include <cstring>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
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

constexpr int kArchX86 = 3;
constexpr int kMode16 = 1 << 1;
constexpr int kMode32 = 1 << 2;
constexpr int kMode64 = 1 << 3;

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
	if (!code || length == 0)
		return byteFallback(0);

	const CapstoneApi& api = capstone();
	if (!api.ok)
		return byteFallback(code[0]);

	void* handle = api.handleFor(modeBits);
	if (!handle)
		return byteFallback(code[0]);

	CsInsn* insns = nullptr;
	size_t count = api.disasm(handle, code, length, addr, 1, &insns);
	if (count == 0 || !insns)
		return byteFallback(code[0]);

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
