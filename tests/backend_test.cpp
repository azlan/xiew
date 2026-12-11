// Headless backend smoke test: exercises document load/edit/save, hex
// navigation, search, goto, disassembly, and selection without a display.
// Usage: xiew_backend_test <sample.bin>   (creates the sample if missing)

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "xiew/disassembler.h"
#include "xiew/document.h"
#include "xiew/editor.h"
#include "xiew/executable.h"

namespace {

int failures = 0;

void check(bool condition, const char* what) {
	if (!condition) {
		std::fprintf(stderr, "FAIL: %s\n", what);
		++failures;
	} else {
		std::printf("ok: %s\n", what);
	}
}

xiew::KeyEvent key(xiew::Key k) {
	xiew::KeyEvent event;
	event.key = k;
	return event;
}

xiew::KeyEvent ch(char32_t c) {
	xiew::KeyEvent event;
	event.key = xiew::Key::Char;
	event.ch = c;
	return event;
}

bool writeBytes(const std::string& path,
	const std::vector<uint8_t>& data) {
	FILE* f = std::fopen(path.c_str(), "wb");
	if (!f)
		return false;
	if (!data.empty())
		std::fwrite(data.data(), 1, data.size(), f);
	std::fclose(f);
	return true;
}

void put16(std::vector<uint8_t>& d, size_t off, uint16_t v) {
	d[off] = static_cast<uint8_t>(v);
	d[off + 1] = static_cast<uint8_t>(v >> 8);
}

void put32(std::vector<uint8_t>& d, size_t off, uint32_t v) {
	for (int i = 0; i < 4; ++i)
		d[off + static_cast<size_t>(i)] =
			static_cast<uint8_t>(v >> (8 * i));
}

void put64(std::vector<uint8_t>& d, size_t off, uint64_t v) {
	for (int i = 0; i < 8; ++i)
		d[off + static_cast<size_t>(i)] =
			static_cast<uint8_t>(v >> (8 * i));
}

void putText(std::vector<uint8_t>& d, size_t off, const char* text) {
	for (size_t i = 0; text[i]; ++i)
		d[off + i] = static_cast<uint8_t>(text[i]);
}

// Minimal ELF64 (ET_EXEC): PT_LOAD code segment, PT_DYNAMIC with one
// DT_NEEDED, and a section header table with .symtab/.strtab/.shstrtab.
// Layout: ELF header (64) + 2 phdrs (112) + code at 0x1000.
std::vector<uint8_t> makeElf64(const std::string& path) {
	std::vector<uint8_t> d(0x1020, 0);
	d[0] = 0x7f; d[1] = 'E'; d[2] = 'L'; d[3] = 'F';
	d[4] = 2; // 64-bit
	d[5] = 1; // little-endian
	d[6] = 1; // version
	put16(d, 16, 2); // ET_EXEC
	put16(d, 18, 62); // EM_X86_64
	put32(d, 20, 1); // EI_VERSION
	put64(d, 24, 0x401000); // entry
	put64(d, 32, 64); // e_phoff
	put64(d, 40, 0x300); // e_shoff
	put16(d, 52, 64); // e_ehsize
	put16(d, 54, 56); // e_phentsize
	put16(d, 56, 2); // e_phnum (LOAD + DYNAMIC)
	put16(d, 58, 64); // e_shentsize
	put16(d, 60, 4); // e_shnum
	put16(d, 62, 3); // e_shstrndx
	// Phdr 0: PT_LOAD, flags R+X, offset 0x1000, vaddr 0x401000, filesz 0x20
	size_t ph = 64;
	put32(d, ph, 1);
	put32(d, ph + 4, 5);
	put64(d, ph + 8, 0x1000);
	put64(d, ph + 16, 0x401000);
	put64(d, ph + 24, 0x401000);
	put64(d, ph + 32, 0x20);
	put64(d, ph + 40, 0x20);
	put64(d, ph + 48, 0x1000);
	// Phdr 1: PT_DYNAMIC at file 0x260
	size_t ph2 = 64 + 56;
	put32(d, ph2, 2);
	put32(d, ph2 + 4, 4);
	put64(d, ph2 + 8, 0x260);
	put64(d, ph2 + 16, 0x400260);
	put64(d, ph2 + 24, 0x400260);
	put64(d, ph2 + 32, 48);
	put64(d, ph2 + 40, 48);
	put64(d, ph2 + 48, 8);
	// Dynamic entries @0x260: NEEDED(0) STRTAB(0x401008) NULL
	put64(d, 0x260, 1);
	put64(d, 0x268, 0);
	put64(d, 0x270, 5);
	put64(d, 0x278, 0x401008);
	put64(d, 0x280, 0);
	put64(d, 0x288, 0);
	const uint8_t code[] = { 0x55, 0x48, 0x89, 0xE5, 0x5D, 0xC3 };
	for (size_t i = 0; i < sizeof(code); ++i)
		d[0x1000 + i] = code[i];
	putText(d, 0x1008, "libfoo.so");
	// Section headers @0x120: [0] null, [1] .symtab, [2] .strtab, [3] .shstrtab
	// .strtab @0x180: "\0funcA\0funcB\0" (funcA@1, funcB@7)
	putText(d, 0x181, "funcA");
	putText(d, 0x187, "funcB");
	// .symtab @0x190: null, funcA(0x401005,0x20), funcB(0x401000,0x10)
	put32(d, 0x190 + 24, 1);
	put64(d, 0x190 + 24 + 8, 0x401005);
	put64(d, 0x190 + 24 + 16, 0x20);
	put32(d, 0x190 + 48, 7);
	put64(d, 0x190 + 48 + 8, 0x401000);
	put64(d, 0x190 + 48 + 16, 0x10);
	// .shstrtab @0x1E0: "\0.symtab\0.strtab\0.shstrtab\0"
	putText(d, 0x1E1, ".symtab");
	putText(d, 0x1E9, ".strtab");
	putText(d, 0x1F1, ".shstrtab");
	auto shdr = [&](size_t idx, uint32_t nameOff, uint32_t type,
		uint64_t offset, uint64_t size, uint32_t link, uint64_t entsize) {
		size_t s = 0x300 + idx * 64;
		put32(d, s, nameOff);
		put32(d, s + 4, type);
		put64(d, s + 24, offset);
		put64(d, s + 32, size);
		put32(d, s + 40, link);
		put64(d, s + 56, entsize);
	};
	shdr(1, 1, 2, 0x190, 72, 2, 24); // .symtab -> link .strtab
	shdr(2, 9, 3, 0x180, 13, 0, 0); // .strtab
	shdr(3, 17, 3, 0x1E0, 27, 0, 0); // .shstrtab
	writeBytes(path, d);
	return d;
}

// Minimal PE32+ (x86-64). MZ @0, PE sig @0x80, optional header PE32+,
// one .text section (RVA 0x1000, raw @0x200, entry RVA 0x1000).
std::vector<uint8_t> makePe64(const std::string& path) {
	std::vector<uint8_t> d(0x440, 0);
	// Standard linker MZ stub bytes (4D 5A 90 00 ...), not zeros:
	// regression guard for real-world PE files like hexcalc.exe.
	d[0] = 'M'; d[1] = 'Z'; d[2] = 0x90; d[3] = 0x00;
	d[4] = 0x03; d[5] = 0x00; d[6] = 0x00; d[7] = 0x00;
	d[8] = 0x04; d[9] = 0x00; d[10] = 0x00; d[11] = 0x00;
	d[12] = 0xFF; d[13] = 0xFF; d[14] = 0x00; d[15] = 0x00;
	d[24] = 0x40;
	put32(d, 0x3c, 0x80);
	size_t pe = 0x80;
	d[pe] = 'P'; d[pe + 1] = 'E';
	size_t coff = pe + 4;
	put16(d, coff, 0x8664);
	put16(d, coff + 2, 1);
	put16(d, coff + 16, 240); // optional header size (PE32+)
	put16(d, coff + 18, 0x22); // EXECUTABLE | LARGE_ADDRESS_AWARE
	size_t opt = coff + 20;
	put16(d, opt, 0x20b); // PE32+
	put32(d, opt + 16, 0x1000); // AddressOfEntryPoint (RVA)
	put64(d, opt + 24, 0x140000000ULL); // ImageBase
	put32(d, opt + 32, 0x1000); // SectionAlignment
	put32(d, opt + 108, 16); // NumberOfRvaAndSizes (PE32+)
	put32(d, opt + 36, 0x200); // FileAlignment
	size_t sec = opt + 240;
	putText(d, sec, ".text");
	put32(d, sec + 8, 0x240); // VirtualSize (covers import blobs)
	put32(d, sec + 12, 0x1000); // VirtualAddress
	put32(d, sec + 16, 0x240); // SizeOfRawData (covers import blobs)
	put32(d, sec + 20, 0x200); // PointerToRawData
	put32(d, sec + 36, 0x60000020); // CODE | EXECUTE | READ
	const uint8_t code[] = { 0x55, 0x48, 0x89, 0xE5, 0x5D, 0xC3 };
	for (size_t i = 0; i < sizeof(code); ++i)
		d[0x200 + i] = code[i];
	// Reference targets for DatRef/Refer tests: a CALL rel32 to the
	// entry point at file 0x210 (VA 0x140001010, next insn 0x140001015,
	// rel32 = -21) and a qword holding the entry VA at file 0x215.
	d[0x210] = 0xE8;
	put32(d, 0x211, 0xFFFFFFEBu);
	put64(d, 0x215, 0x140001000ULL);
	// Import directory (RVA 0x1100 -> file 0x300): one descriptor for
	// KERNEL32.dll importing GetLastError (hint 648) + one by-ordinal.
	// Optional header data directory 1 at opt+112+8 (index 1).
	put32(d, opt + 120, 0x1100);
	put32(d, opt + 124, 40);
	size_t imp = 0x300;
	// Descriptor: OFT=0x1140 (ILT), Name=0x1180, FT=0x1160 (IAT)
	put32(d, imp + 0, 0x1140);
	put32(d, imp + 12, 0x1180);
	put32(d, imp + 16, 0x1160);
	// ILT at file 0x340 (RVA 0x1140): hint/name RVA, ordinal, null
	put64(d, 0x340, 0x1200);
	put64(d, 0x348, (1ULL << 63) | 42);
	put64(d, 0x350, 0);
	// IAT at file 0x360 (RVA 0x1160) mirrors ILT
	put64(d, 0x360, 0x1200);
	put64(d, 0x368, (1ULL << 63) | 42);
	put64(d, 0x370, 0);
	// Hint/name at file 0x200+0x200=0x400? RVA 0x1200 -> file 0x300+... .text
	// raw 0x200 maps RVA 0x1000, so RVA 0x1200 -> file 0x400. Extend.
	put16(d, 0x400, 648);
	putText(d, 0x402, "GetLastError");
	// DLL name at RVA 0x1180 -> file 0x380
	putText(d, 0x380, "KERNEL32.dll");
	// NOP-pad 0x21D..0x227 so linear decoding lands on the thunk below.
	for (size_t i = 0x21D; i <= 0x227; ++i)
		d[i] = 0x90;
	// CALL rel32 at 0x220 to the GetLastError IAT slot (VA 0x140001160):
	// insn VA 0x140001020, next 0x140001025, rel32 = 0x13B.
	d[0x220] = 0xE8;
	put32(d, 0x221, 0x13B);
	// Import thunk at 0x228: jmp [rip+0x132] -> IAT slot 0x140001160, and
	// a jmp rel32 at 0x230 to the thunk (Hiew shows the import name).
	d[0x228] = 0xFF;
	d[0x229] = 0x25;
	put32(d, 0x22A, 0x132);
	d[0x230] = 0xE9;
	put32(d, 0x231, 0xFFFFFFF3u); // -> 0x228 (rel32 -13 from next insn)
	d[0x235] = 0xB8; // mov eax, 42 (immediate-segment fixture)
	put32(d, 0x236, 42);
	for (size_t i = 0x240; i < 0x248; ++i)
		d[i] = 0x90; // NOP sled: packs into one disassembly row
	d[0x248] = 0xC3;
	// Export directory @0x3A0 (RVA 0x11A0): 2 functions (base ordinal 1),
	// 1 named ("MyExport" -> func 0), func 1 ordinal-only.
	put32(d, opt + 112, 0x11A0); // data directory 0 RVA
	put32(d, opt + 116, 40);
	put32(d, 0x3A0 + 12, 0x11D0); // Name -> "sample.dll" @0x3D0
	put32(d, 0x3A0 + 16, 1); // Base
	put32(d, 0x3A0 + 20, 2); // NumberOfFunctions
	put32(d, 0x3A0 + 24, 1); // NumberOfNames
	put32(d, 0x3A0 + 28, 0x11C8); // AddressOfFunctions @0x3C8
	put32(d, 0x3A0 + 32, 0x11E0); // AddressOfNames @0x3E0
	put32(d, 0x3A0 + 36, 0x11E8); // AddressOfNameOrdinals @0x3E8
	put32(d, 0x3C8, 0x1000);
	put32(d, 0x3CC, 0x1006);
	putText(d, 0x3D0, "sample.dll");
	put32(d, 0x3E0, 0x11F0); // names[0] -> "MyExport" @0x3F0
	put16(d, 0x3E8, 0); // ordinals[0] = func 0
	putText(d, 0x3F0, "MyExport");
	// TLS directory @0x3F8 (RVA 0x11F8), callbacks array @0x420 (RVA 0x1220)
	put32(d, opt + 184, 0x11F8); // data directory 9 RVA
	put32(d, opt + 188, 40);
	put64(d, 0x3F8 + 24, 0x140001220ULL); // AddressOfCallBacks
	put64(d, 0x420, 0x140001000ULL);
	put64(d, 0x428, 0x140001006ULL);
	put64(d, 0x430, 0);
	writeBytes(path, d);
	return d;
}

// Minimal PE32 (i386): MZ @0, PE sig @0x80, optional header PE32
// (224 bytes), one .text (RVA 0x1000, raw @0x200). Standard imports
// (GetLastError + ordinal 42) and a delay-load import whose
// descriptor stores VAs with grAttrs=0 (pre-VS6 form, pefile
// normalize_import_va case).
std::vector<uint8_t> makePe32(const std::string& path) {
	std::vector<uint8_t> d(0x600, 0);
	d[0] = 'M'; d[1] = 'Z'; d[2] = 0x90; d[3] = 0x00;
	put32(d, 0x3c, 0x80);
	size_t pe = 0x80;
	d[pe] = 'P'; d[pe + 1] = 'E';
	size_t coff = pe + 4;
	put16(d, coff, 0x014c); // I386
	put16(d, coff + 2, 1);
	put16(d, coff + 16, 224); // optional header size (PE32)
	put16(d, coff + 18, 0x102); // EXECUTABLE | 32BIT_MACHINE
	size_t opt = coff + 20;
	put16(d, opt, 0x10b); // PE32
	put32(d, opt + 16, 0x1000); // AddressOfEntryPoint
	put32(d, opt + 20, 0x1000); // BaseOfCode
	put32(d, opt + 24, 0x2000); // BaseOfData
	put32(d, opt + 28, 0x400000); // ImageBase
	put32(d, opt + 32, 0x1000); // SectionAlignment
	put32(d, opt + 36, 0x200); // FileAlignment
	put32(d, opt + 56, 0x2000); // SizeOfImage
	put32(d, opt + 92, 16); // NumberOfRvaAndSizes (PE32)
	put32(d, opt + 104, 0x1100); // dir 1 import RVA
	put32(d, opt + 108, 40);
	put32(d, opt + 96 + 13 * 8, 0x1080); // dir 13 delay RVA
	put32(d, opt + 96 + 13 * 8 + 4, 32);
	size_t sec = opt + 224;
	putText(d, sec, ".text");
	put32(d, sec + 8, 0x240);
	put32(d, sec + 12, 0x1000);
	put32(d, sec + 16, 0x240);
	put32(d, sec + 20, 0x200);
	put32(d, sec + 36, 0x60000020);
	const uint8_t code[] = { 0x55, 0x89, 0xE5, 0x5D, 0xC3 };
	for (size_t i = 0; i < sizeof(code); ++i)
		d[0x200 + i] = code[i];
	// Standard imports @0x300: OFT 0x1140, Name 0x1180, FT 0x1160.
	put32(d, 0x300, 0x1140);
	put32(d, 0x300 + 12, 0x1180);
	put32(d, 0x300 + 16, 0x1160);
	put32(d, 0x340, 0x1200); // ILT: hint/name
	put32(d, 0x344, 0x8000002Au); // ILT: ordinal 42
	put32(d, 0x348, 0);
	put32(d, 0x360, 0x1200); // IAT mirrors ILT
	put32(d, 0x364, 0x8000002Au);
	put32(d, 0x368, 0);
	put16(d, 0x400, 648);
	putText(d, 0x402, "GetLastError");
	putText(d, 0x380, "KERNEL32.dll");
	// Delay descriptor @0x280 (RVA 0x1080), VA-form fields.
	put32(d, 0x280, 0); // grAttrs
	put32(d, 0x284, 0x4010C0); // szName (VA)
	put32(d, 0x290, 0x4010B0); // pINT (VA) at +16
	put32(d, 0x28C, 0x4010A0); // pIAT (VA) at +12
	put32(d, 0x2B0, 0x10D0); // delay ILT: hint/name RVA
	put32(d, 0x2B4, 0);
	put32(d, 0x2A0, 0x10D0); // delay IAT
	put32(d, 0x2A4, 0);
	put16(d, 0x2D0, 7);
	putText(d, 0x2D2, "DelayFunc");
	putText(d, 0x2C0, "DELAY.dll");
	writeBytes(path, d);
	return d;
}

// Minimal NE executable: MZ stub, NE header @0x80 (64 bytes),
// two segments, resident module name, one module reference.
std::vector<uint8_t> makeNe(const std::string& path) {
	std::vector<uint8_t> d(0x400, 0);
	d[0] = 'M'; d[1] = 'Z'; d[2] = 0x90;
	put32(d, 0x3c, 0x80);
	size_t ne = 0x80;
	d[ne] = 'N'; d[ne + 1] = 'E';
	d[ne + 2] = 3; // linker major
	d[ne + 3] = 10; // linker minor
	put16(d, ne + 4, 0x90); // entry table off (rel)
	put16(d, ne + 6, 8); // entry table len
	put16(d, ne + 0xE, 2); // auto data segment
	put16(d, ne + 0x10, 0x100); // init heap
	put16(d, ne + 0x14, 0x10); // entry IP
	put16(d, ne + 0x16, 1); // entry CS
	put16(d, ne + 0x18, 0x200); // stack SP
	put16(d, ne + 0x1A, 2); // stack SS
	put16(d, ne + 0x1C, 2); // number of segments
	put16(d, ne + 0x1E, 1); // number of module references
	put16(d, ne + 0x22, 0x40); // segment table off (rel)
	put16(d, ne + 0x24, 0x50); // resource table off
	put16(d, ne + 0x26, 0x60); // resident names off
	put16(d, ne + 0x28, 0x70); // module reference off
	put16(d, ne + 0x2A, 0x80); // imported names off
	put16(d, ne + 0x32, 4); // alignment shift (16 bytes)
	put16(d, ne + 0x36, 2); // target OS = Windows
	// Segment table @0xC0: [sectorOff, len, flags, minAlloc]
	put16(d, 0xC0, 0x20); // seg1 file @0x200
	put16(d, 0xC2, 0x100);
	put16(d, 0xC4, 0x0003); // code + movable
	put16(d, 0xC6, 0x100);
	put16(d, 0xC8, 0x30); // seg2 file @0x300
	put16(d, 0xCA, 0x40);
	put16(d, 0xCC, 0x0000); // data
	put16(d, 0xCE, 0x40);
	// Resident names @0xE0: "TESTMOD" ordinal 1, terminator.
	d[0xE0] = 7;
	putText(d, 0xE1, "TESTMOD");
	put16(d, 0xE8, 1);
	// Module reference @0xF0 -> imported name @0x100 ("KERNEL").
	put16(d, 0xF0, 0x80);
	d[0x100] = 6;
	putText(d, 0x101, "KERNEL");
	d[0x210] = 0x55; d[0x211] = 0x8B; d[0x212] = 0xEC; d[0x213] = 0xC3;
	putText(d, 0x300, "DATA");
	writeBytes(path, d);
	return d;
}

// Minimal LX executable: MZ stub, LX header @0x80, two objects
// via the page table, resident module name, import modules.
std::vector<uint8_t> makeLx(const std::string& path) {
	std::vector<uint8_t> d(0x600, 0);
	d[0] = 'M'; d[1] = 'Z'; d[2] = 0x90;
	put32(d, 0x3c, 0x80);
	size_t lx = 0x80;
	d[lx] = 'L'; d[lx + 1] = 'X';
	put32(d, lx + 8, 2); // CPU type (u16 at +8, OS type u16 at +0xA)
	put16(d, lx + 0xA, 1); // OS type = OS/2
	put32(d, lx + 0xC, 0x100); // module version
	put32(d, lx + 0x14, 2); // number of pages
	put32(d, lx + 0x18, 1); // EIP object
	put32(d, lx + 0x1C, 0x10); // EIP
	put32(d, lx + 0x20, 2); // ESP object
	put32(d, lx + 0x24, 0x100); // ESP
	put32(d, lx + 0x28, 0x1000); // page size
	put32(d, lx + 0x2C, 0); // page offset shift
	put32(d, lx + 0x40, 0xB0); // object table off (rel)
	put32(d, lx + 0x44, 2); // object count
	put32(d, lx + 0x48, 0xE0); // page table off (rel)
	put32(d, lx + 0x58, 0x100); // resident names off (rel)
	put32(d, lx + 0x70, 0x120); // import module table off (rel)
	put32(d, lx + 0x74, 2); // import module count
	put32(d, lx + 0x80, 0x200); // data pages offset (absolute)
	put32(d, lx + 0x84, 2); // preload pages
	// Object table @0x130 (24-byte entries).
	put32(d, 0x130, 0x1000); // obj1 virtual size
	put32(d, 0x138, 5); // flags R|X
	put32(d, 0x13C, 0); // page index
	put32(d, 0x140, 1); // page count
	put32(d, 0x148, 0x100); // obj2 virtual size
	put32(d, 0x150, 3); // flags R|W
	put32(d, 0x154, 1); // page index
	put32(d, 0x158, 1); // page count
	// Page table @0x160: [offset, size, flags]
	put32(d, 0x160, 0);
	put16(d, 0x164, 0x40);
	put32(d, 0x168, 0x40);
	put16(d, 0x16C, 0x20);
	// Resident name @0x180: "LXMOD" ordinal 0.
	d[0x180] = 5;
	putText(d, 0x181, "LXMOD");
	// Import modules @0x1A0: "DOSCALLS", "OS2BASE".
	d[0x1A0] = 8;
	putText(d, 0x1A1, "DOSCALLS");
	d[0x1A9] = 7;
	putText(d, 0x1AA, "OS2BASE");
	d[0x210] = 0x55; d[0x211] = 0xC3; // entry (obj1 page0 + EIP 0x10)
	putText(d, 0x240, "DATA");
	writeBytes(path, d);
	return d;
}

// Minimal NLM: banner signature, i386 fixed header (130 bytes),
// variable-header description, code/data images, one dependency.
std::vector<uint8_t> makeNlm(const std::string& path) {
	std::vector<uint8_t> d(0x200, 0);
	putText(d, 0, "NetWare Loadable Module");
	d[23] = 0x1A;
	put32(d, 24, 4); // header version
	d[28] = 7; // module name length
	putText(d, 29, "TESTNLM");
	put32(d, 42, 0x100); // code image offset
	put32(d, 46, 0x40); // code image size
	put32(d, 50, 0x140); // data image offset
	put32(d, 54, 0x10); // data image size
	put32(d, 62, 0x150); // custom data offset
	put32(d, 66, 4); // custom data size
	put32(d, 70, 0x160); // module dependency offset
	put32(d, 74, 1); // number of dependencies
	put32(d, 94, 0x170); // publics offset
	put32(d, 98, 1); // number of publics
	put32(d, 110, 0x10); // code start offset (entry)
	put32(d, 114, 0x20); // exit procedure offset
	// Variable header: description length + text @130.
	d[130] = 8;
	putText(d, 131, "Test NLM");
	d[0x110] = 0x55; d[0x111] = 0xC3; // entry code
	d[0x120] = 0xC3; // exit procedure
	putText(d, 0x140, "DATA");
	putText(d, 0x150, "CUST");
	d[0x160] = 4;
	putText(d, 0x161, "CLIB");
	d[0x170] = 4;
	putText(d, 0x171, "Func");
	writeBytes(path, d);
	return d;
}

// Minimal DOS MZ executable: 32-byte header (2 paras), code at 32,
// one 512-byte page image with an overlay at offset 64.
std::vector<uint8_t> makeMz(const std::string& path) {
	std::vector<uint8_t> d(0x80, 0);
	d[0] = 'M';
	d[1] = 'Z';
	put16(d, 2, 64); // bytes in last page
	put16(d, 4, 1); // pages
	put16(d, 8, 2); // header paragraphs (32 bytes)
	put16(d, 10, 0x10);
	put16(d, 12, 0xFFFF);
	put16(d, 14, 0x0200);
	put16(d, 16, 0x0400);
	put16(d, 18, 0x1234);
	put16(d, 20, 0); // IP
	put16(d, 22, 0); // CS -> entry at file offset 32
	put16(d, 24, 0x1C);
	const uint8_t code[] = { 0x55, 0x48, 0x89, 0xE5, 0x5D, 0xC3 };
	for (size_t i = 0; i < sizeof(code); ++i)
		d[32 + i] = code[i];
	putText(d, 64, "OVERLAY!");
	writeBytes(path, d);
	return d;
}

// Minimal Mach-O 64: __TEXT segment (whole file) + LC_MAIN entry at 0x60.
std::vector<uint8_t> makeMachO64(const std::string& path) {
	std::vector<uint8_t> d(0x200, 0);
	put32(d, 0, 0xFEEDFACF);
	put32(d, 4, 0x01000007); // CPU_TYPE_X86_64
	put32(d, 8, 3);
	put32(d, 12, 2); // MH_EXECUTE
	put32(d, 16, 2); // ncmds
	put32(d, 20, 72 + 24);
	size_t seg = 32;
	put32(d, seg, 0x19); // LC_SEGMENT_64
	put32(d, seg + 4, 72);
	putText(d, seg + 8, "__TEXT");
	put64(d, seg + 24, 0x100000000ULL);
	put64(d, seg + 32, 0x1000);
	put64(d, seg + 40, 0);
	put64(d, seg + 48, 0x200);
	put32(d, seg + 56, 7);
	put32(d, seg + 60, 5); // initprot R+X
	size_t main = seg + 72;
	put32(d, main, 0x80000028); // LC_MAIN
	put32(d, main + 4, 24);
	put64(d, main + 8, 0x60); // entryoff
	const uint8_t code[] = { 0x55, 0x48, 0x89, 0xE5, 0x5D, 0xC3 };
	for (size_t i = 0; i < sizeof(code); ++i)
		d[0x60 + i] = code[i];
	writeBytes(path, d);
	return d;
}

} // namespace

int main(int argc, char** argv) {
	const std::string samplePath =
		argc > 1 ? argv[1] : "xiew_backend_test_sample.bin";

	// Create a deterministic sample: "Hello, xiew!" + bytes 0x00..0x1F.
	{
		std::vector<unsigned char> data;
		const char* text = "Hello, xiew!";
		for (const char* p = text; *p; ++p)
			data.push_back(static_cast<unsigned char>(*p));
		for (int i = 0; i < 32; ++i)
			data.push_back(static_cast<unsigned char>(i));
		// A tiny x86-64 snippet: 55 48 89 e5 5d c3  (push rbp; mov rbp,rsp; pop rbp; ret)
		const unsigned char code[] = { 0x55, 0x48, 0x89, 0xE5, 0x5D, 0xC3 };
		data.insert(data.end(), code, code + sizeof(code));
		FILE* f = std::fopen(samplePath.c_str(), "wb");
		if (!f) {
			std::fprintf(stderr, "cannot create sample file\n");
			return 1;
		}
		std::fwrite(data.data(), 1, data.size(), f);
		std::fclose(f);
	}

	// Document::load: chunked/reserve path on a patterned file
	// larger than the 64K append buffer, plus failure semantics
	// (document left unchanged on error).
	{
		std::string loadPath = samplePath + ".load.bin";
		std::vector<uint8_t> pattern(1024 * 1024 + 123);
		for (size_t i = 0; i < pattern.size(); ++i)
			pattern[i] = static_cast<uint8_t>((i * 31 + 7) & 0xFF);
		check(writeBytes(loadPath, pattern), "write load-test file");
		xiew::Document doc;
		check(doc.load(loadPath), "Document::load patterned file");
		check(doc.size() == pattern.size() &&
			doc.byteAt(0) == pattern[0] &&
			doc.byteAt(700000) == pattern[700000] &&
			doc.byteAt(pattern.size() - 1) == pattern.back() &&
			!doc.modified(), "Document::load content and size");
		check(!doc.load(loadPath + ".missing"), "Document::load missing fails");
		check(doc.size() == pattern.size() &&
			doc.byteAt(700000) == pattern[700000],
			"failed load leaves document unchanged");
		std::string emptyPath = samplePath + ".empty.bin";
		check(writeBytes(emptyPath, {}), "write empty load-test file");
		check(doc.load(emptyPath) && doc.size() == 0,
			"Document::load empty file");
	}

	xiew::Editor editor;
	editor.setViewport(16, 24);
	check(editor.openFile(samplePath), "openFile");
	check(editor.size() == 50, "sample size is 50 bytes");
	check(editor.byteAt(0) == 'H', "first byte is 'H'");
	check(editor.cursorOffset() == 0, "cursor starts at 0");
	check(editor.mode() == xiew::Mode::Hex, "starts in hex mode");
	check(!editor.visibleLines().empty(), "visible lines produced");

	// Right arrow moves one byte.
	editor.handleKey(key(xiew::Key::Right));
	check(editor.cursorOffset() == 1, "Right moves to offset 1");

	// Down moves one row (16 bytes).
	editor.handleKey(key(xiew::Key::Down));
	check(editor.cursorOffset() == 17, "Down moves by bytes-per-row");

	// Home goes to the start of the row.
	editor.handleKey(key(xiew::Key::Home));
	check(editor.cursorOffset() == 16, "Home goes to row start");

	// Ctrl+Home / Ctrl+End.
	{
		xiew::KeyEvent e = key(xiew::Key::Home);
		e.ctrl = true;
		editor.handleKey(e);
		check(editor.cursorOffset() == 0, "Ctrl+Home jumps to start");
		xiew::KeyEvent e2 = key(xiew::Key::End);
		e2.ctrl = true;
		editor.handleKey(e2);
		check(editor.cursorOffset() == 49, "Ctrl+End jumps to last byte");
	}

	// Hiew: read mode edits nothing; F3 enters edit mode.
	editor.handleKey(key(xiew::Key::Home));
	editor.setCursorOffset(0);
	editor.handleKey(ch(U'4'));
	editor.handleKey(ch(U'1'));
	check(editor.byteAt(0) == 'H', "read mode does not edit");
	editor.handleKey(key(xiew::Key::F3));
	check(editor.editMode(), "F3 enters edit mode");
	editor.handleKey(ch(U'4'));
	editor.handleKey(ch(U'1')); // 0x41 == 'A'
	check(editor.byteAt(0) == 0x41, "hex digits edit byte to 0x41");
	check(editor.cursorOffset() == 1, "cursor advances after hex edit");
	check(editor.modified(), "document marked modified after edit");
	// Esc in edit mode discards back to the F3 snapshot.
	editor.handleKey(key(xiew::Key::Escape));
	check(!editor.editMode(), "Esc leaves edit mode");
	check(editor.byteAt(0) == 'H', "Esc discards edit session");
	// Re-apply the edit inside edit mode so later checks see it.
	editor.handleKey(key(xiew::Key::F3));
	editor.setCursorOffset(0);
	editor.handleKey(ch(U'4'));
	editor.handleKey(ch(U'1'));
	// Edit-mode F3 is Undo (Hiew edit bar), not a mode toggle.
	editor.handleKey(key(xiew::Key::F3));
	check(editor.byteAt(0) == 'H' && editor.cursorOffset() == 0,
		"edit-mode F3 undoes the last edit");
	editor.handleKey(ch(U'4'));
	editor.handleKey(ch(U'1'));
	// Edit-mode F9 is Update (save + leave edit mode); only then is
	// F7 Search again (in edit mode F7 is Crypt in Hiew).
	editor.handleKey(key(xiew::Key::F9));
	check(!editor.editMode() && !editor.modified(), "edit-mode F9 updates");
	{
		// Modified F-keys in edit mode must not fall through to
		// the plain actions (review M1).
		editor.handleKey(key(xiew::Key::F3));
		size_t szNow = editor.size();
		xiew::KeyEvent cf10 = key(xiew::Key::F10);
		cf10.ctrl = true;
		editor.handleKey(cf10);
		check(editor.editMode() && editor.size() == szNow,
			"edit Ctrl+F10 does not Trunc");
		xiew::KeyEvent cf9 = key(xiew::Key::F9);
		cf9.ctrl = true;
		editor.handleKey(cf9);
		check(editor.editMode(), "edit Ctrl+F9 does not Update-exit");
		xiew::KeyEvent af9 = key(xiew::Key::F9);
		af9.alt = true;
		editor.handleKey(af9);
		check(editor.editMode(), "edit Alt+F9 does not Update-exit");
		xiew::KeyEvent cf7 = key(xiew::Key::F7);
		cf7.ctrl = true;
		editor.handleKey(cf7);
		check(editor.dialog() == xiew::Dialog::None,
			"edit Ctrl+F7 does not open Crypt");
		editor.handleKey(key(xiew::Key::Escape)); // discard, leave edit
	}

	// Search for "xiew" (78 69 65 77) via F7 dialog: Tab switches
	// to the Hex field (ASCII field searches literal text).
	editor.handleKey(key(xiew::Key::F7));
	check(editor.dialog() == xiew::Dialog::Search, "F7 opens search dialog");
	editor.handleKey(key(xiew::Key::Tab));
	for (char c : std::string("78 69 65 77"))
		editor.handleKey(ch(static_cast<char32_t>(c)));
	editor.handleKey(key(xiew::Key::Enter));
	// Text in the sample: "Hello, xiew!" -> "xiew" starts at offset 7.
	check(editor.cursorOffset() == 7, "search finds 'xiew' at offset 7");

	// Goto via F5 (Hiew). Relative '+t' decimal is also exercised on PE.
	editor.handleKey(key(xiew::Key::F5));
	for (int i = 0; i < 8; ++i)
		editor.handleKey(key(xiew::Key::Backspace));
	for (char c : std::string("2C"))
		editor.handleKey(ch(static_cast<char32_t>(c)));
	editor.handleKey(key(xiew::Key::Enter));
	check(editor.cursorOffset() == 44, "goto 0x2C lands at offset 44");

	// Enter cycles Hex -> Disasm -> Text -> Hex (Hiew read mode).
	editor.handleKey(key(xiew::Key::Enter));
	check(editor.mode() == xiew::Mode::Disasm, "Enter to disasm mode");
	auto disasmLines = editor.visibleLines();
	check(!disasmLines.empty(), "disasm lines produced");
	editor.handleKey(key(xiew::Key::Enter));
	check(editor.mode() == xiew::Mode::Text, "Enter to text mode");
	{
		auto textLines = editor.visibleLines();
		check(!textLines.empty() && !textLines[0].text.empty() &&
			textLines[0].disasm.empty(),
			"text mode rows carry text, not disasm");
	}
	editor.handleKey(key(xiew::Key::Enter));
	check(editor.mode() == xiew::Mode::Hex, "Enter back to hex mode");

	// Held-key repeat: press Down once, then tick past the delay.
	{
		editor.setCursorOffset(0);
		editor.handleKey(key(xiew::Key::Down));
		check(editor.cursorOffset() == 16, "Down press moves one row");
		editor.tickRepeat(1000); // arm clock
		check(editor.cursorOffset() == 16, "no repeat before delay");
		editor.tickRepeat(1399);
		check(editor.cursorOffset() == 16, "still within delay");
		editor.tickRepeat(1400);
		check(editor.cursorOffset() == 32, "repeat fires after delay");
		editor.tickRepeat(1455);
		check(editor.cursorOffset() == 48, "repeat continues at interval");
		xiew::KeyEvent rel = key(xiew::Key::Down);
		rel.pressed = false;
		editor.keyReleased(rel);
		editor.tickRepeat(2000);
		check(editor.cursorOffset() == 48, "release stops repeat");
	}

	// Compositor-configured repeat timing (e.g. KDE Plasma keyboard
	// settings 300 ms delay / 40 repeats/s -> 300 ms / 25 ms), and
	// rate 0 disabling repeat entirely.
	{
		editor.setRepeatTiming(300, 25);
		check(editor.repeatDelayMs() == 300 &&
			editor.repeatIntervalMs() == 25,
			"repeat timing configurable");
		editor.setCursorOffset(0);
		editor.handleKey(key(xiew::Key::Down));
		editor.tickRepeat(1000); // arm clock
		editor.tickRepeat(1299);
		check(editor.cursorOffset() == 16,
			"custom delay: no repeat at 299ms");
		editor.tickRepeat(1300);
		check(editor.cursorOffset() == 32,
			"custom delay: repeat fires at 300ms");
		editor.tickRepeat(1325);
		check(editor.cursorOffset() == 48,
			"custom interval: next repeat 25ms later");
		xiew::KeyEvent rel = key(xiew::Key::Down);
		rel.pressed = false;
		editor.keyReleased(rel);
		editor.setRepeatTiming(300, 0); // rate 0: repeat disabled
		editor.setCursorOffset(0);
		editor.handleKey(key(xiew::Key::Down));
		editor.tickRepeat(1000);
		editor.tickRepeat(100000);
		check(editor.cursorOffset() == 16,
			"rate 0 disables repeat");
		editor.keyReleased(rel);
		editor.setRepeatTiming(400, 55); // restore defaults
	}

	// Selection + copy.
	editor.setCursorOffset(0);
	{
		xiew::KeyEvent e = key(xiew::Key::Right);
		e.shift = true;
		editor.handleKey(e);
		editor.handleKey(e);
		check(editor.isSelected(0) && editor.isSelected(2),
			"shift selection covers bytes");
		xiew::KeyEvent c = ch(U'c');
		c.ctrl = true;
		editor.handleKey(c);
		auto clip = editor.takeClipboardRequest();
		check(clip.has_value() && clip->size() == 8,
			"Ctrl+C copies 3 bytes as hex");
	}

	// Mouse-drag selection anchor: press point stays anchored while
	// the cursor extends (frontends move the cursor, which clears
	// the selection, then re-apply the anchor on each motion event).
	{
		editor.setCursorOffset(16); // drag press
		editor.setCursorOffset(20); // drag motion (clears selection)
		editor.setSelectionAnchor(16);
		check(editor.isSelected(16) && editor.isSelected(18) &&
			editor.isSelected(20) && !editor.isSelected(15) &&
			!editor.isSelected(21),
			"drag selection anchor covers range");
		editor.setCursorOffset(10); // drag backwards past the anchor
		editor.setSelectionAnchor(16);
		check(editor.isSelected(10) && editor.isSelected(16) &&
			!editor.isSelected(17),
			"drag selection works in reverse");
		editor.setCursorOffset(0); // clears the selection again
		check(!editor.isSelected(10), "click clears drag selection");
	}

	// Transient status message ("Section .data" style line) is
	// dismissed by the next action, keyboard or mouse alike.
	{
		xiew::KeyEvent af1 = key(xiew::Key::F1);
		af1.alt = true; // Alt+F1: "Addressing: file offset"
		editor.handleKey(af1);
		check(!editor.message().empty(),
			"action sets status message");
		editor.setCursorOffset(0); // mouse click path
		check(editor.message().empty(),
			"mouse click clears status message");
		editor.handleKey(af1); // "Addressing: VA"
		editor.scrollLines(1); // mouse wheel path
		check(editor.message().empty(),
			"mouse wheel clears status message");
		editor.handleKey(key(xiew::Key::Right));
		editor.handleKey(af1);
		editor.handleKey(key(xiew::Key::Right)); // keyboard path
		check(editor.message().empty(),
			"key press clears status message");
		editor.handleKey(key(xiew::Key::Enter)); // -> Code view
		editor.handleKey(af1);
		editor.setCursorRow(0); // mouse click in code view
		check(editor.message().empty(),
			"code mouse click clears status message");
		editor.handleKey(key(xiew::Key::Enter)); // -> Text
		editor.handleKey(key(xiew::Key::Enter)); // -> Hex
	}

	// Hiew default-view keys.
	{
		auto bar = editor.mainKeyBar();
		check(bar.size() == 12 && bar[1].label == "PutBlk" &&
			bar[3].label == "Mode" && bar[7].label == "Header",
			"main key bar labels");
		// '*' block survives plain arrow navigation.
		editor.setCursorOffset(2);
		editor.handleKey(ch(U'*'));
		check(editor.blockActive(), "'*' starts block");
		editor.handleKey(key(xiew::Key::Right));
		editor.handleKey(key(xiew::Key::Right));
		check(editor.isSelected(2) && editor.isSelected(4),
			"block survives arrow moves");
		// Second '*': freezes the block (Hiew cycle). Cursor
		// movement afterwards must not extend or shrink it.
		editor.handleKey(ch(U'*'));
		check(editor.isSelected(2) && editor.isSelected(4),
			"second '*' closes (freezes) block");
		editor.handleKey(key(xiew::Key::Right));
		editor.handleKey(key(xiew::Key::Right)); // cursor now 6
		check(editor.isSelected(2) && editor.isSelected(4) &&
			!editor.isSelected(5) && !editor.isSelected(6),
			"closed block stays frozen while cursor moves");
		// Third '*': clears the closed block (Hiew cycle).
		editor.handleKey(ch(U'*'));
		check(!editor.blockActive() && !editor.isSelected(2),
			"third '*' clears closed block");
		// Marking started with Shift+Right freezes on '*' too,
		// and a later Shift+Right reopens it live.
		editor.setCursorOffset(2);
		{
			xiew::KeyEvent sr = key(xiew::Key::Right);
			sr.shift = true;
			editor.handleKey(sr);
			editor.handleKey(sr); // cursor 4, block 2..4
		}
		check(editor.isSelected(2) && editor.isSelected(4),
			"shift+arrow starts marking");
		editor.handleKey(ch(U'*')); // freeze at 4
		editor.handleKey(key(xiew::Key::Right)); // cursor 5
		check(editor.isSelected(4) && !editor.isSelected(5),
			"shift-started block freezes on '*'");
		{
			xiew::KeyEvent sr = key(xiew::Key::Right);
			sr.shift = true;
			editor.handleKey(sr); // cursor 6, live again 2..6
		}
		check(editor.isSelected(5) && editor.isSelected(6),
			"shift+arrow reopens frozen block");
		// Restore a live 2..4 block for the F2 PutBlk flow below.
		editor.setCursorOffset(2);
		editor.handleKey(ch(U'*'));
		editor.handleKey(key(xiew::Key::Right));
		editor.handleKey(key(xiew::Key::Right));
		// F2 writes the block.
		editor.handleKey(key(xiew::Key::F2));
		check(editor.dialog() == xiew::Dialog::WriteBlock,
			"F2 opens WriteBlock");
		for (int i = 0; i < 256; ++i)
			editor.handleKey(key(xiew::Key::Backspace));
		for (char c : std::string(samplePath + ".blk"))
			editor.handleKey(ch(static_cast<char32_t>(c)));
		editor.handleKey(key(xiew::Key::Enter));
		check(editor.dialog() == xiew::Dialog::None,
			"F2 writes block and closes");
		// Plain F4 is a no-op (hiew32.exe 8.44 has no mode menu;
		// Enter cycles the views).
		editor.handleKey(key(xiew::Key::F4));
		check(editor.dialog() == xiew::Dialog::None,
			"F4 plain is a no-op");
		editor.handleKey(key(xiew::Key::Enter));
		check(editor.mode() == xiew::Mode::Disasm,
			"Enter selects Code view");
		editor.handleKey(key(xiew::Key::Enter));
		editor.handleKey(key(xiew::Key::Enter));
		check(editor.mode() == xiew::Mode::Hex, "back to Hex view");
		// F10 in read mode quits; F9 in read mode opens Files.
		editor.handleKey(key(xiew::Key::F10));
		check(editor.quitRequested() || editor.dialog() ==
			xiew::Dialog::Quit, "F10 read mode quits");
		editor.handleKey(key(xiew::Key::Escape));
	}

	// Save and reload (Hiew F9 in edit mode = save + exit).
	editor.handleKey(key(xiew::Key::F3));
	editor.handleKey(key(xiew::Key::F9));
	check(editor.dialog() == xiew::Dialog::None, "F9 shows no dialog");
	check(!editor.modified(), "F9 saves (modified cleared)");
	{
		xiew::Editor reopened;
		check(reopened.openFile(samplePath), "reopen saved file");
		check(reopened.byteAt(0) == 0x41, "edited byte persisted to disk");
	}

	// Title/statuslines are non-empty.
	check(!editor.titleText().empty(), "title text present");
	check(!editor.statusLine().empty(), "status line present");
	check(!editor.hasExecutable(), "raw sample is not an executable");

	// --- ELF64 -------------------------------------------------------
	{
		const std::string elfPath = samplePath + ".elf";
		std::vector<uint8_t> elfBytes = makeElf64(elfPath);
		xiew::ExecutableInfo info = xiew::parseExecutable(elfBytes);
		check(info.valid(), "ELF recognized");
		check(info.format == xiew::ExecutableFormat::Elf, "ELF format");
		check(info.is64Bit && info.arch == xiew::Arch::X86_64,
			"ELF64 x86-64");
		check(info.entryPoint == 0x401000, "ELF entry point");
		check(!info.sections.empty() && info.sections[0].executable,
			"ELF executable segment");
		auto va = xiew::fileOffsetToAddress(info, 0x1000);
		check(va && *va == 0x401000, "ELF offset->VA");
		auto off = xiew::addressToFileOffset(info, 0x401000);
		check(off && *off == 0x1000, "ELF VA->offset");
		check(info.elfSections.size() == 4 &&
			info.elfSections[0].type == 0 &&
			info.elfSections[1].name == ".symtab" &&
			info.elfSections[1].type == 2 &&
			info.elfSections[1].link == 2 &&
			info.elfSections[1].offset == 0x190,
			"ELF raw section headers parsed");
		check(info.elfPrograms.size() == 2 &&
			info.elfPrograms[0].type == 1 &&
			info.elfPrograms[0].flags == 5 &&
			info.elfPrograms[0].vaddr == 0x401000 &&
			info.elfPrograms[1].type == 2,
			"ELF raw program headers parsed");
		check(!info.headerLeft.empty() &&
			info.headerLeft[0].label == "File class" &&
			info.headerRight.empty(),
			"ELF fields are single-column");

		xiew::Editor elf;
		elf.setViewport(16, 24);
		check(elf.openFile(elfPath), "open ELF");
		check(elf.hasExecutable(), "editor parses ELF");
		check(elf.disasm64(), "ELF selects x86-64 disasm");
		// Code view anchors at the viewport top (Hiew); an explicit
		// gotoEntryPoint() pre-anchors at the entry point instead.
		elf.handleKey(key(xiew::Key::Enter));
		check(elf.mode() == xiew::Mode::Disasm, "ELF disasm mode");
		auto lines = elf.visibleLines();
		check(!lines.empty() && lines[0].offset == 0,
			"ELF disasm starts at viewport top");
		elf.handleKey(key(xiew::Key::Enter)); // Text
		elf.handleKey(key(xiew::Key::Enter)); // Hex
		check(elf.gotoEntryPoint(), "gotoEntryPoint on ELF");
		check(elf.cursorOffset() == 0x1000, "entry file offset");
		// F8+F5 re-anchors disassembly at the entry point.
		elf.handleKey(key(xiew::Key::F8));
		check(elf.dialog() == xiew::Dialog::Sections,
			"F8 opens headers/sections dialog");
		check(elf.dialogText().find("File class") != std::string::npos &&
			elf.dialogText().find("00000000`00401000") !=
				std::string::npos,
			"ELF fields page single-column hi`lo");
		elf.handleKey(key(xiew::Key::F4)); // PrgTbl
		check(elf.headerPage() == 11 &&
			elf.dialogText().find("LOAD") != std::string::npos &&
			elf.dialogText().find("PhysAddr") != std::string::npos,
			"ELF PrgTbl page");
		elf.handleKey(key(xiew::Key::F6)); // SecTbl
		check(elf.headerPage() == 1 &&
			elf.dialogText().find(".symtab") != std::string::npos &&
			elf.dialogText().find("SYM") != std::string::npos &&
			elf.dialogText().find("Offset out") != std::string::npos,
			"ELF SecTbl page");
		elf.handleKey(key(xiew::Key::Escape)); // back to fields
		elf.handleKey(key(xiew::Key::F5));
		check(elf.cursorOffset() == 0x1000, "F8+F5 jumps to ELF entry");
		elf.handleKey(key(xiew::Key::Enter));
		lines = elf.visibleLines();
		check(!lines.empty() && lines[0].offset == 0x1000 &&
			lines[0].isEntryPoint, "ELF disasm re-anchors at entry");
		check(lines[0].address == 0x401000, "ELF disasm shows VA");
	}

	// --- PE32+ -------------------------------------------------------
	{
		const std::string pePath = samplePath + ".exe";
		std::vector<uint8_t> peBytes = makePe64(pePath);
		xiew::ExecutableInfo info = xiew::parseExecutable(peBytes);
		check(info.valid(), "PE recognized");
		check(info.format == xiew::ExecutableFormat::Pecoff, "PE format");
		check(info.is64Bit && info.arch == xiew::Arch::X86_64,
			"PE32+ x86-64");
		check(info.imageBase == 0x140000000ULL, "PE image base");
		check(info.entryPoint == 0x140001000ULL, "PE entry VA");
		check(info.sections.size() == 1 &&
			info.sections[0].name == ".text" &&
			info.sections[0].executable, "PE .text section");
		auto va = xiew::fileOffsetToAddress(info, 0x200);
		check(va && *va == 0x140001000ULL, "PE offset->VA");
		auto off = xiew::addressToFileOffset(info, 0x140001000ULL);
		check(off && *off == 0x200, "PE VA->offset");
		check(!info.headerLeft.empty() && !info.headerRight.empty(),
			"PE header fields captured");
		check(info.headerLeft[0].label == "Count of sections" &&
			info.headerLeft[0].value == "1",
			"PE count of sections field");
		bool hasEntry = false;
		for (auto& f : info.headerLeft)
			if (f.label == "Entry point" && f.value == "00001000")
				hasEntry = true;
		check(hasEntry, "PE entry point field");

		xiew::Editor pe;
		pe.setViewport(16, 24);
		check(pe.openFile(pePath), "open PE");
		check(pe.hasExecutable(), "editor parses PE");
		// Code view anchors at the viewport top (Hiew).
		pe.handleKey(key(xiew::Key::Enter));
		auto lines = pe.visibleLines();
		check(!lines.empty() && lines[0].offset == 0,
			"PE disasm starts at viewport top");
		pe.handleKey(key(xiew::Key::Enter)); // Text
		pe.handleKey(key(xiew::Key::Enter)); // Hex
		pe.setViewport(20, 24); // 0x200 % 20 != 0: alignment is observable
		check(pe.gotoEntryPoint(), "gotoEntryPoint on PE");
		check(pe.cursorOffset() == 0x200, "PE entry file offset");
		check(!pe.visibleLines().empty() &&
			pe.visibleLines()[0].offset == 0x200,
			"entry jump lands aligned in Hex view");
		// F8+F5 re-anchors at the entry point with VA + section.
		pe.handleKey(key(xiew::Key::F8));
		pe.handleKey(key(xiew::Key::F5));
		check(pe.cursorOffset() == 0x200, "F8+F5 jumps to PE entry");
		pe.handleKey(key(xiew::Key::Enter)); // Hex -> Disasm
		lines = pe.visibleLines();
		check(!lines.empty() && lines[0].offset == 0x200 &&
			lines[0].isEntryPoint, "PE disasm re-anchors at entry");
		check(lines[0].address == 0x140001000ULL,
			"PE disasm shows VA");
		check(lines[0].sectionName == ".text",
			"PE disasm knows section");
		check(!lines[0].opcodes.empty() &&
			lines[0].opcodes.size() == 2 * lines[0].length,
			"PE disasm rows carry continuous opcode hex");
		{
			bool sawRetCaret = false;
			for (const auto& l : lines) {
				if (l.offset == 0x205 && l.mnemonic == "retn" &&
					l.comment.rfind(" -^-^", 0) == 0)
					sawRetCaret = true;
			}
			check(sawRetCaret,
				"ret row gets caret separator comment");
		}
		// Up at the anchor (entry) re-anchors at the section start
		// and steps to an earlier instruction (Hiew behaviour).
		{
			size_t before = pe.cursorOffset();
			pe.handleKey(key(xiew::Key::PageUp));
			check(pe.cursorOffset() < before,
				"Up/PgUp at anchor moves above entry");
		}
		pe.handleKey(key(xiew::Key::Enter)); // Text
		pe.handleKey(key(xiew::Key::Enter)); // Hex
		// F5 with a VA jumps by address, not by offset.
		pe.handleKey(key(xiew::Key::F5));
		for (int i = 0; i < 16; ++i)
			pe.handleKey(key(xiew::Key::Backspace));
		for (char c : std::string("140001000"))
			pe.handleKey(ch(static_cast<char32_t>(c)));
		pe.handleKey(key(xiew::Key::Enter));
		check(pe.cursorOffset() == 0x200, "F5 VA goto on PE");
		// F8 header dialog + F-key bar (Hiew-style).
		pe.handleKey(key(xiew::Key::F8));
		check(pe.dialog() == xiew::Dialog::Sections,
			"F8 opens header dialog");
		check(pe.dialogText().find("Entry point") != std::string::npos,
			"header dialog shows entry point");
		auto bar = pe.dialogKeyBar();
		check(bar.size() == 12 && bar[4].label == "Entry" &&
			bar[4].active, "F-key bar has active Entry");
		check(bar[0].label == "Help" && bar[9].label == "Dir",
			"F-key bar Help/Dir labels");
		pe.handleKey(key(xiew::Key::F5)); // F8 -> F5 idiom: entry point
		check(pe.dialog() == xiew::Dialog::None, "F5 closes header");
		check(pe.cursorOffset() == 0x200, "F8+F5 jumps to PE entry");
		pe.handleKey(key(xiew::Key::F8));
		pe.handleKey(key(xiew::Key::F10)); // Dir page from header dialog
		check(pe.dialog() == xiew::Dialog::Sections &&
			pe.dialogText().find("Bound Import") != std::string::npos,
			"F10 opens Dir page");
		pe.handleKey(key(xiew::Key::Escape)); // pop back to fields
		check(pe.dialog() == xiew::Dialog::Sections &&
			pe.dialogText().find("Entry point") != std::string::npos,
			"Esc pops Dir to fields");
		pe.handleKey(key(xiew::Key::Escape)); // close header dialog
		// F6 inside F8: section/object table page (Hiew).
		pe.handleKey(key(xiew::Key::F8));
		check(pe.dialog() == xiew::Dialog::Sections && !pe.inSectionTable(),
			"F8 opens on header fields page");
		pe.handleKey(key(xiew::Key::F6));
		check(pe.inSectionTable(), "F6 opens section table");
		check(pe.dialogText().find(".text") != std::string::npos,
			"section table lists .text");
		auto tableBar = pe.dialogKeyBar();
		check(tableBar.size() == 12 && tableBar[3].label == "Add" &&
			tableBar[5].label == "Offset" && tableBar[8].label == "Update",
			"section table key bar");
		pe.setViewport(20, 24);
		pe.handleKey(key(xiew::Key::Enter)); // jump to selected section
		check(pe.dialog() == xiew::Dialog::None &&
			pe.cursorOffset() == 0x200,
			"Enter in section table jumps to section");
		check(!pe.visibleLines().empty() &&
			pe.visibleLines()[0].offset == 0x200,
			"section jump lands aligned (section start at top-left)");
		// F8 extras: Flags inset, Dir page, section editing,
		// entry editor, OldHdr (live-verified against hiew32.exe).
		pe.handleKey(key(xiew::Key::F8)); // fields
		check(pe.dialogText().find("AMD64") != std::string::npos,
			"fields show machine name");
		pe.handleKey(key(xiew::Key::F2)); // Flags inset
		check(pe.dialog() == xiew::Dialog::Flags &&
			pe.dialogText().find("=Characteristics")
				!= std::string::npos,
			"F2 opens Flags inset");
		pe.handleKey(key(xiew::Key::Escape)); // back to fields
		check(pe.dialog() == xiew::Dialog::Sections &&
			pe.dialogText().find("Entry point") != std::string::npos,
			"Flags Esc returns to fields");
		pe.handleKey(key(xiew::Key::F10)); // Dir page
		check(pe.dialogText().find("Bound Import")
				!= std::string::npos,
			"F10 opens Dir page");
		{
			std::string dirRva = pe.dialogText();
			pe.handleKey(key(xiew::Key::F5)); // Offset display
			check(pe.dialogText() != dirRva,
				"Dir F5 toggles RVA/Offset");
			pe.handleKey(key(xiew::Key::F5)); // back to RVA
		}
		pe.handleKey(key(xiew::Key::Down)); // -> Import row
		pe.handleKey(key(xiew::Key::F7)); // Clear directory entry
		{
			std::string dirText = pe.dialogText();
			size_t at = dirText.find("Import");
			check(at != std::string::npos &&
				dirText.find("00000000 00000000", at) != std::string::npos,
				"Dir F7 clears entry");
		}
		pe.handleKey(key(xiew::Key::Escape)); // pop to fields
		pe.handleKey(key(xiew::Key::F6)); // sections page
		pe.handleKey(key(xiew::Key::F7)); // Clear first section
		check(pe.dialogText().find(".text") == std::string::npos,
			"section Clear zeroes entry");
		pe.handleKey(key(xiew::Key::F9)); // Update -> confirm
		check(pe.dialog() == xiew::Dialog::SaveConfirm,
			"section Update asks to save");
		pe.handleKey(ch(U'n')); // discard (keep the section)
		check(pe.dialog() == xiew::Dialog::Sections &&
			pe.dialogText().find(".text") != std::string::npos,
			"SaveConfirm N discards edits");
		{
			// Modified F-keys on F8 pages must not fall
			// through to the plain actions (review M1).
			xiew::KeyEvent cf3 = key(xiew::Key::F3);
			cf3.ctrl = true;
			pe.handleKey(cf3);
			check(pe.dialog() == xiew::Dialog::Sections &&
				!pe.editMode(),
				"F8 Ctrl+F3 does not edit headers");
			xiew::KeyEvent cf10 = key(xiew::Key::F10);
			cf10.ctrl = true;
			pe.handleKey(cf10);
			check(pe.dialog() == xiew::Dialog::Sections &&
				!pe.quitRequested(),
				"F8 Ctrl+F10 does not quit");
			xiew::KeyEvent cf5 = key(xiew::Key::F5);
			cf5.ctrl = true;
			pe.handleKey(cf5);
			check(pe.dialog() == xiew::Dialog::Sections,
				"F8 Ctrl+F5 does not jump to entry");
		}
		// Entry editor: edit Virtual size of the first section.
		pe.handleKey(key(xiew::Key::F3)); // entry editor
		check(pe.dialog() == xiew::Dialog::HeaderEntryEdit,
			"section F3 opens entry editor");
		pe.handleKey(key(xiew::Key::Down)); // -> Virtual size field
		for (char c : std::string("1234"))
			pe.handleKey(ch(static_cast<char32_t>(c)));
		pe.handleKey(key(xiew::Key::Enter)); // commit + close
		check(pe.dialog() == xiew::Dialog::Sections &&
			pe.dialogText().find("00001234") != std::string::npos,
			"entry editor commits Virtual size");
		pe.handleKey(key(xiew::Key::F9)); // Update writes it back
		pe.handleKey(ch(U'y'));
		check(pe.dialog() == xiew::Dialog::Sections && pe.inSectionTable() &&
			pe.dialogText().find("00001234") != std::string::npos,
			"section Update writes edited entry");
		pe.handleKey(key(xiew::Key::Escape)); // pop to fields
		// OldHdr: MZ header page for a PE file.
		pe.handleKey(key(xiew::Key::F8));
		check(pe.dialogText().find("MZ header at") != std::string::npos &&
			pe.dialogText().find("Signature") != std::string::npos,
			"F8 on fields opens OldHdr MZ page");
		{
			uint32_t paras = static_cast<uint32_t>(pe.byteAt(8)) |
				(static_cast<uint32_t>(pe.byteAt(9)) << 8);
			uint32_t ip = static_cast<uint32_t>(pe.byteAt(20)) |
				(static_cast<uint32_t>(pe.byteAt(21)) << 8);
			uint32_t cs = static_cast<uint32_t>(pe.byteAt(22)) |
				(static_cast<uint32_t>(pe.byteAt(23)) << 8);
			size_t entryPt = static_cast<size_t>(paras) * 16 +
				static_cast<size_t>(cs) * 16 + ip;
			pe.handleKey(key(xiew::Key::F5)); // Entry jump
			check(pe.dialog() == xiew::Dialog::None &&
				pe.cursorOffset() == entryPt,
				"OldHdr F5 jumps to DOS entry point");
		}
		// F8 -> F7 import table page.
		check(info.imports.size() == 2 &&
			info.imports[0].name == "GetLastError" &&
			info.imports[0].dll == "KERNEL32.dll" &&
			info.imports[0].ordinal == 648 &&
			!info.imports[0].byOrdinal &&
			info.imports[1].byOrdinal && info.imports[1].ordinal == 42,
			"PE imports parsed");
		pe.handleKey(key(xiew::Key::F8));
		pe.handleKey(key(xiew::Key::F7));
		check(pe.inImportTable(), "F8+F7 opens import table");
		check(pe.dialogText().find("GetLastError") != std::string::npos,
			"import table lists GetLastError");
		{
			auto ibar = pe.dialogKeyBar();
			check(ibar.size() == 12 && ibar[2].label == "byOrd" &&
				ibar[6].label == "DLLs" &&
				ibar[9].label == "FtDll",
				"import key bar labels");
		}
		pe.handleKey(key(xiew::Key::Down));
		check(pe.selectedImport() && pe.selectedImport()->byOrdinal,
			"Down selects by-ordinal import");
		pe.handleKey(key(xiew::Key::F7)); // DLLs only
		check(pe.importDllsOnly() &&
			pe.dialogText().find("KERNEL32.dll") != std::string::npos,
			"DLLs toggle lists dll");
		pe.handleKey(key(xiew::Key::F7));
		// Enter jumps to the real import table (ILT) entry, aligned,
		// not to the hint/name string it points to (0x402 in fixture).
		pe.handleKey(key(xiew::Key::Enter));
		check(pe.dialog() == xiew::Dialog::None &&
			pe.cursorOffset() == 0x340 &&
			!pe.visibleLines().empty() &&
			pe.visibleLines()[0].offset == 0x340,
			"import Enter jumps to the ILT entry, aligned");
		pe.handleKey(key(xiew::Key::F8));
		pe.handleKey(key(xiew::Key::F7));
		pe.handleKey(key(xiew::Key::Down)); // by-ordinal import
		pe.handleKey(key(xiew::Key::Enter));
		check(pe.cursorOffset() == 0x348,
			"import Enter jumps to the ordinal ILT entry");
		pe.handleKey(key(xiew::Key::F8));
		pe.handleKey(key(xiew::Key::Escape));

		// --- pefile-derived hardening variants (synthetic) -----
		{
			// NumberOfRvaAndSizes lies low (1) but
			// SizeOfOptionalHeader (240) holds 16 entries:
			// pefile trusts the header size (delta rule).
			std::vector<uint8_t> v = peBytes;
			put32(v, 0x98 + 108, 1);
			xiew::ExecutableInfo vi = xiew::parseExecutable(v);
			check(vi.imports.size() == 2,
				"PE dir count corrected from SizeOfOptionalHeader");
		}
		{
			// Import directory resident in the headers
			// (RVA == file offset, inside no section):
			// pefile get_data header fallback.
			std::vector<uint8_t> v = peBytes;
			for (size_t i = 0; i < 20; ++i)
				v[0x1C8 + i] = v[0x300 + i];
			put32(v, 0x98 + 120, 0x1C8); // dir 1 RVA
			xiew::ExecutableInfo vi = xiew::parseExecutable(v);
			check(vi.imports.size() == 2 &&
				vi.imports[0].name == "GetLastError",
				"PE header-resident import directory parsed");
		}
		{
			// Unaligned PointerToRawData rounds down to the
			// 0x200 sector when SectionAlignment >= 0x1000.
			std::vector<uint8_t> v = peBytes;
			put32(v, 0x188 + 20, 0x201);
			xiew::ExecutableInfo vi = xiew::parseExecutable(v);
			auto o = xiew::addressToFileOffset(vi, 0x140001000ULL);
			check(vi.sections.size() == 1 &&
				vi.sections[0].fileOffset == 0x200 &&
				o && *o == 0x200,
				"PE raw pointer sector-adjusted");
		}
		{
			// Overlapping sections: the first section's mapped
			// span is cut where the next section starts.
			std::vector<uint8_t> v = peBytes;
			put16(v, 0x84 + 2, 2); // NumberOfSections
			put32(v, 0x98 + 32, 0x200); // SectionAlignment 0x200
			size_t s2 = 0x188 + 40;
			putText(v, s2, ".data");
			put32(v, s2 + 8, 0x40);
			put32(v, s2 + 12, 0x1200);
			put32(v, s2 + 16, 0x40);
			put32(v, s2 + 20, 0x300);
			put32(v, s2 + 36, 0x40000040);
			xiew::ExecutableInfo vi = xiew::parseExecutable(v);
			const xiew::SectionInfo* at =
				vi.sectionForAddress(0x140001220ULL);
			auto o = xiew::addressToFileOffset(vi, 0x140001020ULL);
			check(vi.sections.size() == 2 && at &&
				at->name == ".data" && o && *o == 0x220,
				"PE section span cut at next section VA");
		}
		{
			// Delay-load imports use the delay descriptor
			// layout (name +4, pIAT +12, pINT +16), not the
			// standard import layout.
			std::vector<uint8_t> v = peBytes;
			put32(v, 0x98 + 112 + 13 * 8, 0x1080);
			put32(v, 0x98 + 112 + 13 * 8 + 4, 32);
			put32(v, 0x280, 1); // grAttrs
			put32(v, 0x284, 0x10C0); // szName
			put32(v, 0x28C, 0x10A0); // pIAT
			put32(v, 0x290, 0x10B0); // pINT
			put32(v, 0x2B0, 0x10D0);
			put32(v, 0x2B4, 0);
			put32(v, 0x2A0, 0x10D0);
			put32(v, 0x2A4, 0);
			put16(v, 0x2D0, 7);
			putText(v, 0x2D2, "DelayFunc");
			putText(v, 0x2C0, "DELAY.dll");
			xiew::ExecutableInfo vi = xiew::parseExecutable(v);
			bool saw = false;
			int dc = 0;
			for (auto& im : vi.imports) {
				if (!im.delay)
					continue;
				++dc;
				if (im.name == "DelayFunc" &&
					im.dll == "DELAY.dll")
					saw = true;
			}
			check(saw && dc == 1,
				"PE delay-load import parsed (delay layout)");
		}
		{
			// Export forwarder: function RVA inside the export
			// directory range points at a string.
			std::vector<uint8_t> v = peBytes;
			v.resize(0x480, 0);
			put32(v, 0x188 + 8, 0x280); // grow .text mapping
			put32(v, 0x188 + 16, 0x280);
			put32(v, 0x98 + 116, 0xB0); // export dir size
			put32(v, 0x3CC, 0x1244); // funcs[1] -> forwarder str
			putText(v, 0x444, "OTHER.Func");
			xiew::ExecutableInfo vi = xiew::parseExecutable(v);
			bool saw = false;
			for (auto& ex : vi.exports) {
				if (ex.ordinal == 2 &&
					ex.forwarder == "OTHER.Func")
					saw = true;
			}
			check(saw, "PE export forwarder detected");
		}
		{
			// COFF string-table section name ("/4" -> ".text").
			std::vector<uint8_t> v = peBytes;
			v[0x188] = '/';
			v[0x188 + 1] = '4';
			v[0x188 + 2] = 0; // NUL-terminate the 2-char name
			put32(v, 0x84 + 8, 0x1E0); // PointerToSymbolTable
			put32(v, 0x84 + 12, 0); // NumberOfSymbols
			put32(v, 0x1E0, 10); // string table size
			putText(v, 0x1E4, ".text");
			xiew::ExecutableInfo vi = xiew::parseExecutable(v);
			check(vi.sections.size() == 1 &&
				vi.sections[0].name == ".text",
				"PE COFF string-table section name resolved");
		}
		{
			// Rich header: XOR-encoded DanS..Rich block.
			std::vector<uint8_t> v = peBytes;
			const uint32_t rkey = 0xAABBCCDDu;
			put32(v, 0x50, 0x536E6144u ^ rkey);
			put32(v, 0x54, rkey);
			put32(v, 0x58, rkey);
			put32(v, 0x5C, rkey);
			put32(v, 0x60, 0x1234u ^ rkey);
			put32(v, 0x64, 7u ^ rkey);
			put32(v, 0x68, 0x5678u ^ rkey);
			put32(v, 0x6C, 9u ^ rkey);
			put32(v, 0x70, 0x68636952u);
			put32(v, 0x74, rkey);
			xiew::ExecutableInfo vi = xiew::parseExecutable(v);
			check(vi.richChecksum == rkey &&
				vi.richValues.size() == 2 &&
				vi.richValues[0].first == 0x1234 &&
				vi.richValues[0].second == 7 &&
				vi.richValues[1].first == 0x5678 &&
				vi.richValues[1].second == 9,
				"PE Rich header decoded");
		}
		{
			// Overlay past the last section/directory extent;
			// a truncated section suppresses it (pefile rule).
			std::vector<uint8_t> v = peBytes;
			v.resize(0x600, 0);
			putText(v, 0x500, "OVERLAY!");
			xiew::ExecutableInfo vi = xiew::parseExecutable(v);
			check(vi.overlayOffset == 0x440,
				"PE overlay detected past sections");
			std::vector<uint8_t> w = v;
			put32(w, 0x188 + 16, 0x1000); // SizeOfRawData past EOF
			xiew::ExecutableInfo wi = xiew::parseExecutable(w);
			check(wi.overlayOffset == 0,
				"PE truncated section suppresses overlay");
		}
		{
			// CodeView debug entry (RSDS) -> PDB path.
			std::vector<uint8_t> v = peBytes;
			v.resize(0x500, 0);
			put32(v, 0x188 + 8, 0x300); // grow .text mapping
			put32(v, 0x188 + 16, 0x300);
			put32(v, 0x98 + 112 + 6 * 8, 0x1050); // dir 6 RVA
			put32(v, 0x98 + 112 + 6 * 8 + 4, 28);
			put32(v, 0x250 + 12, 2); // Type = CodeView
			put32(v, 0x250 + 16, 44); // SizeOfData (24 hdr + 20 path)
			put32(v, 0x250 + 20, 0x1250); // AddressOfRawData
			put32(v, 0x250 + 24, 0x450); // PointerToRawData
			putText(v, 0x450, "RSDS");
			put32(v, 0x450 + 20, 1); // Age
			const char* pdb = "C:\\build\\sample.pdb";
			putText(v, 0x450 + 24, pdb);
			xiew::ExecutableInfo vi = xiew::parseExecutable(v);
			check(vi.pdbPath == pdb,
				"PE CodeView PDB path extracted");
		}
		{
			// Resource tree in grown section space (file
			// 0x440+, RVA 0x1240+): root(STRING, MANIFEST) ->
			// name -> lang -> data. RT_STRING block decodes
			// to "Hello" (id 0) and "Bye" (id 1).
			std::vector<uint8_t> v = peBytes;
			v.resize(0x500, 0);
			put32(v, 0x188 + 8, 0x300); // grow .text mapping
			put32(v, 0x188 + 16, 0x300);
			put32(v, 0x98 + 112 + 2 * 8, 0x1240); // dir 2 RVA
			put32(v, 0x98 + 112 + 2 * 8 + 4, 0xC0); // dir 2 size
			auto resHdr = [&](size_t off, uint16_t nId) {
				put16(v, off + 14, nId);
			};
			auto resEnt = [&](size_t off, uint32_t name,
				uint32_t data) {
				put32(v, off, name);
				put32(v, off + 4, data);
			};
			resHdr(0x440, 2);
			resEnt(0x450, 6, 0x80000020u); // STRING -> dir @0x460
			resEnt(0x458, 24, 0x80000038u); // MANIFEST -> dir @0x478
			resHdr(0x460, 1);
			resEnt(0x470, 1, 0x80000050u); // block 1 -> lang @0x490
			resHdr(0x478, 1);
			resEnt(0x488, 0, 0x80000078u); // id 0 -> lang @0x4B8
			resHdr(0x490, 1);
			resEnt(0x4A0, 0x409, 0x68); // lang 1033 -> data entry
			resHdr(0x4B8, 1);
			resEnt(0x4C8, 0x409, 0x90);
			put32(v, 0x4A8, 0x12E0); // string data RVA @0x4E0
			put32(v, 0x4AC, 20); // size
			put32(v, 0x4D0, 0x12F4); // manifest data RVA @0x4F4
			put32(v, 0x4D4, 6);
			put16(v, 0x4E0, 5);
			const char* hello = "Hello";
			for (size_t i = 0; hello[i]; ++i)
				put16(v, 0x4E2 + i * 2,
					static_cast<uint16_t>(hello[i]));
			put16(v, 0x4EC, 3);
			const char* bye = "Bye";
			for (size_t i = 0; bye[i]; ++i)
				put16(v, 0x4EE + i * 2,
					static_cast<uint16_t>(bye[i]));
			putText(v, 0x4F4, "<xml/>");
			xiew::ExecutableInfo vi = xiew::parseExecutable(v);
			bool sawString = false, sawManifest = false;
			for (auto& r : vi.resources) {
				if (r.typeId == 6 && r.id == 1 && !r.nameIsString &&
					r.lang == 9 && r.sublang == 1 &&
					r.size == 20 && r.hasFileOffset &&
					r.fileOffset == 0x4E0)
					sawString = true;
				if (r.typeId == 24 && r.id == 0 && r.lang == 9 &&
					r.size == 6 && r.hasFileOffset &&
					r.fileOffset == 0x4F4)
					sawManifest = true;
			}
			check(vi.resources.size() == 2 && sawString &&
				sawManifest, "PE resources parsed (tree leaves)");
			check(vi.resourceStrings.size() == 2 &&
				vi.resourceStrings[0].id == 0 &&
				vi.resourceStrings[0].text == "Hello" &&
				vi.resourceStrings[1].id == 1 &&
				vi.resourceStrings[1].text == "Bye",
				"PE RT_STRING strings decoded");
			// Editor: F8 -> F12 resources, Tab VA toggle,
			// Enter jump, Alt+F6 strings page, F9 Store.
			const std::string resPath = samplePath + ".res.exe";
			check(writeBytes(resPath, v), "write PE with resources");
			xiew::Editor re;
			re.setViewport(16, 24);
			check(re.openFile(resPath), "open PE with resources");
			re.handleKey(key(xiew::Key::F8));
			re.handleKey(key(xiew::Key::F12));
			check(re.inResourceTable() && re.headerPage() == 6 &&
				re.dialogText().find("String") != std::string::npos &&
				re.dialogText().find("Manifest") != std::string::npos &&
				re.dialogText().find("Size|") != std::string::npos &&
				re.dialogKeyBar()[1].label == "byType" &&
				re.dialogKeyBar()[8].label == "Store",
				"F8 F12 opens resource list");
			re.handleKey(key(xiew::Key::Tab));
			check(re.resourceShowOffset() == false &&
				re.dialogText().find("String") != std::string::npos,
				"resources Tab toggles offset/VA state");
			re.handleKey(key(xiew::Key::Enter));
			check(re.cursorOffset() == 0x4E0,
				"resource Enter jumps to data");
			re.handleKey(key(xiew::Key::F8));
			{
				auto altF6 = key(xiew::Key::F6);
				altF6.alt = true;
				re.handleKey(altF6);
			}
			check(re.headerPage() == 7 &&
				re.dialogText().find("Hello") != std::string::npos &&
				re.dialogText().find("Bye") != std::string::npos,
				"F8 Alt+F6 opens resource strings");
			re.handleKey(key(xiew::Key::Enter));
			check(re.cursorOffset() == 0x4E0,
				"resource string Enter jumps to block");
			re.handleKey(key(xiew::Key::F8));
			re.handleKey(key(xiew::Key::F12));
			re.handleKey(key(xiew::Key::F9)); // Store prompt
			for (int i = 0; i < 32; ++i)
				re.handleKey(key(xiew::Key::Backspace));
			const std::string storedPath = samplePath + ".stored";
			for (char c : storedPath)
				re.handleKey(ch(static_cast<char32_t>(c)));
			re.handleKey(key(xiew::Key::Enter));
			check(re.headerPage() == 6,
				"resource Store returns to resource list");
			FILE* sf = std::fopen(storedPath.c_str(), "rb");
			bool storeOk = false;
			if (sf) {
				uint8_t buf[20];
				size_t got = std::fread(buf, 1, sizeof(buf), sf);
				std::fclose(sf);
				storeOk = got == sizeof(buf) && buf[0] == 5 &&
					buf[1] == 0 && buf[2] == 'H' && buf[3] == 0;
			}
			check(storeOk, "resource Store writes block bytes");
			// Self-referencing directory must terminate.
			std::vector<uint8_t> cyc = v;
			put32(cyc, 0x450 + 4, 0x80000000u); // STRING -> root
			xiew::ExecutableInfo ci = xiew::parseExecutable(cyc);
			check(ci.resources.size() == 1 &&
				ci.resources[0].typeId == 24,
				"PE resource cycle terminates");
		}
	}

	// --- PE32 (i386) ---------------------------------------------
	{
		const std::string pe32Path = samplePath + ".pe32.exe";
		std::vector<uint8_t> pe32Bytes = makePe32(pe32Path);
		xiew::ExecutableInfo info32 = xiew::parseExecutable(pe32Bytes);
		check(info32.valid() && !info32.is64Bit &&
			info32.arch == xiew::Arch::X86 &&
			info32.imageBase == 0x400000 &&
			info32.entryPoint == 0x401000,
			"PE32 recognized with 32-bit base/entry");
		bool sawStd = false, sawOrd = false, sawDelay = false;
		int dc = 0;
		for (auto& im : info32.imports) {
			if (im.delay) {
				++dc;
				if (im.name == "DelayFunc" &&
					im.dll == "DELAY.dll")
					sawDelay = true;
			} else if (im.byOrdinal) {
				if (im.ordinal == 42)
					sawOrd = true;
			} else if (im.name == "GetLastError" &&
				im.dll == "KERNEL32.dll" &&
				im.ordinal == 648) {
				sawStd = true;
			}
		}
		check(sawStd, "PE32 named import parsed");
		check(sawOrd, "PE32 by-ordinal import parsed");
		check(sawDelay && dc == 1,
			"PE32 delay import parsed (VA-form descriptor normalized)");
	}

	// --- PE mutation sweep (deterministic hostile inputs) -------
	{
		std::vector<uint8_t> pe64 = makePe64(samplePath + ".exe");
		std::vector<uint8_t> pe32 = makePe32(samplePath + ".pe32.exe");
		{
			// Zero import + delay-import directory RVAs
			// (PE32: dir1 @0x100, dir13 @0x160): offset 0
			// is the DOS header and must not be scanned
			// as import descriptors (review M5).
			std::vector<uint8_t> noimp = pe32;
			put32(noimp, 0x100, 0);
			put32(noimp, 0x160, 0);
			auto ninfo = xiew::parseExecutable(noimp);
			check(ninfo.valid() && ninfo.imports.empty(),
				"PE with zero import dirs has no imports");
		}
		uint64_t rng = 0x9E3779B97F4A7C15ULL;
		auto rnd = [&]() {
			rng ^= rng << 13;
			rng ^= rng >> 7;
			rng ^= rng << 17;
			return rng;
		};
		// Every truncation prefix of both fixtures.
		for (size_t len = 0; len <= pe64.size(); len += 13) {
			std::vector<uint8_t> v(pe64.begin(), pe64.begin() + len);
			(void)xiew::parseExecutable(v);
		}
		for (size_t len = 0; len <= pe32.size(); len += 13) {
			std::vector<uint8_t> v(pe32.begin(), pe32.begin() + len);
			(void)xiew::parseExecutable(v);
		}
		bool ok = true;
		for (int iter = 0; iter < 4000 && ok; ++iter) {
			std::vector<uint8_t> v = (iter % 2) ? pe32 : pe64;
			int flips = 1 + static_cast<int>(rnd() % 8);
			for (int f = 0; f < flips; ++f)
				v[rnd() % v.size()] =
					static_cast<uint8_t>(rnd());
			if (iter % 7 == 0)
				v.resize(rnd() % (v.size() + 1));
			xiew::ExecutableInfo info = xiew::parseExecutable(v);
			if (info.imports.size() > 100000 ||
				info.exports.size() > 200000 ||
				info.sections.size() > 0x800)
				ok = false;
			(void)info.sectionForAddress(
				0x140000000ULL + (rnd() % 0x4000));
			(void)xiew::addressToFileOffset(info,
				0x400000ULL + (rnd() % 0x4000));
			if (!v.empty())
				(void)xiew::fileOffsetToAddress(info,
					rnd() % (v.size() + 1));
		}
		check(ok, "PE mutation sweep survives hostile/truncated inputs");
	}

	// --- NE executable ---------------------------------------------
	{
		const std::string nePath = samplePath + ".ne.exe";
		std::vector<uint8_t> neBytes = makeNe(nePath);
		xiew::ExecutableInfo ni = xiew::parseExecutable(neBytes);
		check(ni.format == xiew::ExecutableFormat::Ne &&
			ni.sections.size() == 2 &&
			ni.sections[0].name == "SEG1" &&
			ni.sections[0].executable &&
			ni.sections[0].fileOffset == 0x200 &&
			ni.sections[1].name == "SEG2" &&
			!ni.sections[1].executable &&
			ni.entryPoint == 0x210,
			"NE segments and entry parsed");
		check(ni.neededLibs.size() == 1 &&
			ni.neededLibs[0].first == "KERNEL" &&
			ni.neededLibs[0].second == 0x100,
			"NE module reference parsed");
		bool sawModName = false, sawSegTbl = false;
		for (auto& f : ni.headerRight)
			if (f.label == "Module name" && f.value == "TESTMOD")
				sawModName = true;
		for (auto& t : ni.headerTables)
			if (t.fkey == 2 && t.label == "SegTbl" &&
				t.fileOffset == 0xC0)
				sawSegTbl = true;
		check(sawModName && sawSegTbl, "NE module name + SegTbl ref");
		xiew::Editor ne;
		ne.setViewport(16, 24);
		check(ne.openFile(nePath), "open NE file");
		ne.handleKey(key(xiew::Key::F8));
		check(ne.dialog() == xiew::Dialog::Sections &&
			ne.dialogText().find("CS:IP") != std::string::npos,
			"F8 shows NE header fields");
		ne.handleKey(key(xiew::Key::F6)); // SegTbl page
		check(ne.headerPage() == 1 &&
			ne.dialogText().find("SEG1") != std::string::npos,
			"NE F6 segment table");
		ne.handleKey(key(xiew::Key::Enter));
		check(ne.cursorOffset() == 0x200, "NE segment Enter jumps");
		ne.handleKey(key(xiew::Key::F8));
		ne.handleKey(key(xiew::Key::F7)); // ModRef -> page 5
		check(ne.headerPage() == 5 &&
			ne.dialogText().find("KERNEL") != std::string::npos,
			"NE F7 module references");
		ne.handleKey(key(xiew::Key::F8)); // back to fields
		{
			auto cf2 = key(xiew::Key::F2);
			cf2.ctrl = true;
			ne.handleKey(cf2); // Ctrl+F2 SegTbl offset
			check(ne.cursorOffset() == 0xC0 &&
				ne.dialog() == xiew::Dialog::None,
				"NE Ctrl+F2 jumps to segment table");
		}
	}

	// --- LX executable ---------------------------------------------
	{
		const std::string lxPath = samplePath + ".lx.exe";
		std::vector<uint8_t> lxBytes = makeLx(lxPath);
		xiew::ExecutableInfo li = xiew::parseExecutable(lxBytes);
		check(li.format == xiew::ExecutableFormat::LeLx &&
			li.sections.size() == 2 &&
			li.sections[0].name == "OBJ1" &&
			li.sections[0].executable &&
			li.sections[0].fileOffset == 0x200 &&
			li.sections[0].fileSize == 0x40 &&
			li.sections[1].name == "OBJ2" &&
			li.sections[1].fileOffset == 0x240 &&
			li.entryPoint == 0x210,
			"LX objects and entry parsed");
		check(li.neededLibs.size() == 2 &&
			li.neededLibs[0].first == "DOSCALLS" &&
			li.neededLibs[1].first == "OS2BASE",
			"LX import modules parsed");
		xiew::Editor lx;
		lx.setViewport(16, 24);
		check(lx.openFile(lxPath), "open LX file");
		lx.handleKey(key(xiew::Key::F8));
		check(lx.dialogText().find("LXMOD") != std::string::npos,
			"F8 shows LX module name");
		lx.handleKey(key(xiew::Key::F6));
		check(lx.headerPage() == 1 &&
			lx.dialogText().find("OBJ1") != std::string::npos,
			"LX F6 object table");
		lx.handleKey(key(xiew::Key::Enter));
		check(lx.cursorOffset() == 0x200, "LX object Enter jumps");
		lx.handleKey(key(xiew::Key::F8));
		lx.handleKey(key(xiew::Key::F7));
		check(lx.headerPage() == 5 &&
			lx.dialogText().find("DOSCALLS") != std::string::npos,
			"LX F7 import modules");
		lx.handleKey(key(xiew::Key::F8));
		{
			auto cf1 = key(xiew::Key::F1);
			cf1.ctrl = true;
			lx.handleKey(cf1); // Ctrl+F1 ObjTbl offset
			check(lx.cursorOffset() == 0x130,
				"LX Ctrl+F1 jumps to object table");
		}
	}

	// --- NLM module --------------------------------------------------
	{
		const std::string nlmPath = samplePath + ".nlm";
		std::vector<uint8_t> nlmBytes = makeNlm(nlmPath);
		xiew::ExecutableInfo ni = xiew::parseExecutable(nlmBytes);
		check(ni.format == xiew::ExecutableFormat::Nlm &&
			ni.sections.size() == 2 &&
			ni.sections[0].name == "CODE" &&
			ni.sections[0].executable &&
			ni.sections[1].name == "DATA" &&
			ni.sections[1].writable &&
			ni.entryPoint == 0x110 && ni.exitPoint == 0x120,
			"NLM sections/entry/exit parsed");
		check(ni.neededLibs.size() == 1 &&
			ni.neededLibs[0].first == "CLIB",
			"NLM autoload dependency parsed");
		xiew::Editor nl;
		nl.setViewport(16, 24);
		check(nl.openFile(nlmPath), "open NLM file");
		nl.handleKey(key(xiew::Key::F8));
		check(nl.dialogText().find("TESTNLM") != std::string::npos &&
			nl.dialogText().find("Test NLM") != std::string::npos,
			"F8 shows NLM header fields");
		nl.handleKey(key(xiew::Key::F6)); // Exit
		check(nl.cursorOffset() == 0x120 &&
			nl.dialog() == xiew::Dialog::None,
			"NLM F6 jumps to exit procedure");
		nl.handleKey(key(xiew::Key::F5)); // entry via gotoEntryPoint? (F5 = Goto dialog)
		nl.handleKey(key(xiew::Key::Escape));
		nl.handleKey(key(xiew::Key::F8));
		nl.handleKey(key(xiew::Key::F7)); // Librar -> page 5
		check(nl.headerPage() == 5 &&
			nl.dialogText().find("CLIB") != std::string::npos,
			"NLM F7 autoload libraries");
		nl.handleKey(key(xiew::Key::F8)); // back to fields
		{
			auto cf9 = key(xiew::Key::F9);
			cf9.ctrl = true;
			nl.handleKey(cf9); // Ctrl+F9 Code offset
			check(nl.cursorOffset() == 0x100,
				"NLM Ctrl+F9 jumps to code image");
		}
	}

	// --- Exact Hiew F-key bars and modified variants -----------------
	{
		xiew::Editor bars;
		bars.setViewport(16, 24);
		check(bars.openFile(samplePath), "open file for bars");
		auto bar = bars.mainKeyBar(); // Hex read (user screenshot)
		check(bar.size() == 12 && bar[1].label == "PutBlk" &&
			bar[5].label == "DatRef" && bar[8].label == "Files" &&
			bar[9].label == "Quit" && bar[10].label == "Hem" &&
			bar[11].label == "Names", "Hex read bar matches Hiew");
		bars.handleKey(key(xiew::Key::Enter)); // -> Code read
		check(bars.mainKeyBar()[5].label == "Refer",
			"Code read bar F6 is Refer");
		// Modifier bars (Hiew swaps labels while Alt/Ctrl/Shift held).
		{
			auto alt = bars.mainKeyBar(xiew::Editor::BarModifier::Alt);
			check(alt[0].label == "Global" &&
				alt[2].label.empty() && alt[4].label == "OrdLdr" &&
				alt[7].label == "Table" && alt[8].label == "1byte" &&
				alt[10].label == "Naked",
				"Code Alt bar matches Hiew");
			auto ctrl = bars.mainKeyBar(xiew::Editor::BarModifier::Ctrl);
			check(ctrl[0].label == "OpSize" &&
				ctrl[5].label == "NextRf" && ctrl[7].label.empty() &&
				ctrl[11].label == "NxtFil",
				"Code Ctrl bar matches Hiew");
			auto shift = bars.mainKeyBar(
				xiew::Editor::BarModifier::Shift);
			check(shift[0].label == "DisAsm" &&
				shift[8].label == "OffTbl" &&
				shift[10].label.empty() &&
				shift[11].label == "AddNam",
				"Code Shift bar matches Hiew");
		}
		bars.handleKey(key(xiew::Key::Enter)); // -> Text read
		check(bars.mainKeyBar(xiew::Editor::BarModifier::Ctrl)[5].label
				== "Tab",
			"Text Ctrl bar F6 is Tab");
		check(bars.mainKeyBar(xiew::Editor::BarModifier::Alt)[2].label
				== "CryBlk",
			"Text Alt bar uses Hex set");
		bars.handleKey(key(xiew::Key::Enter)); // -> Hex read
		check(bars.mainKeyBar(xiew::Editor::BarModifier::Shift)
				[10].label == "Jump",
			"Hex Shift bar F11 is Jump");
		bars.handleKey(key(xiew::Key::Enter)); // -> Code read
		bars.handleKey(key(xiew::Key::F3)); // edit mode
		{
			auto alt = bars.mainKeyBar(xiew::Editor::BarModifier::Alt);
			check(alt[1].label == "NOPs" && alt[7].label == "Table",
				"CodeEdit Alt bar");
			auto ctrl = bars.mainKeyBar(
				xiew::Editor::BarModifier::Ctrl);
			check(ctrl[6].label == "CrySet", "CodeEdit Ctrl bar");
		}
		bars.handleKey(key(xiew::Key::Escape)); // leave edit mode
		// Ctrl+F1 cycles opcode size 64 -> 16 -> 32 -> 64.
		xiew::KeyEvent cf1 = key(xiew::Key::F1);
		cf1.ctrl = true;
		bars.handleKey(cf1);
		check(bars.disasmMode() == 16, "Ctrl+F1 cycles to 16-bit");
		bars.handleKey(cf1);
		check(bars.disasmMode() == 32, "Ctrl+F1 cycles to 32-bit");
		bars.handleKey(cf1);
		check(bars.disasmMode() == 64, "Ctrl+F1 cycles to 64-bit");
		// Shift+F1 cycles the disassembler machine x86 -> ARM ->
		// ARM64 -> x86 (Hiew's DisAsm toggle); Ctrl+F1 in ARM mode
		// toggles Thumb. Raw ARM/Thumb byte sequences decode with
		// Capstone when the library is present (fallback .byte
		// rows still carry instruction sizes).
		{
			writeBytes(samplePath + ".arm",
				{ 0x01, 0x00, 0xA0, 0xE1, // mov r0, r1
				  0x01, 0x00, 0x80, 0xE2, // add r0, r0, #1
				  0xFF, 0xFF, 0xFF, 0xEA, // b bx lr (offset 12)
				  0x1E, 0xFF, 0x2F, 0xE1 }); // bx lr
			xiew::Editor arm;
			arm.setViewport(16, 24);
			check(arm.openFile(samplePath + ".arm"), "open ARM raw");
			arm.handleKey(key(xiew::Key::Enter)); // -> Code
			xiew::KeyEvent sf1 = key(xiew::Key::F1);
			sf1.shift = true;
			arm.handleKey(sf1); // -> ARM
			check(arm.disasmArch() == 1 &&
				std::string(arm.archName()) == "ARM",
				"Shift+F1 selects ARM");
			auto alines = arm.visibleLines();
			check(alines.size() > 2 && alines[0].mnemonic == "mov" &&
				alines[0].operands == "r0, r1" &&
				alines[0].length == 4 &&
				alines[1].mnemonic == "add",
				"ARM decode of mov/add");
			check(alines.size() > 2 && alines[2].branchKey == '1',
				"ARM branch key annotated");
			arm.handleKey(ch(U'1'));
			check(arm.cursorOffset() == 12, "ARM branch key follows b");
			// Invalid A32 word stays a full-width #UD row (no
			// 1-byte fallback desync), as in Hiew's ARM view.
			{
				xiew::Disassembler dis;
				const uint8_t bad[] = { 0xFF, 0xFF, 0x00, 0x00,
					0x01, 0x00, 0xA0, 0xE1 };
				auto badIns = dis.decodeArch(bad, sizeof(bad), 0xC,
					xiew::DisasmArch::ARM, 32, false);
				check(badIns.mnemonic == "#UD" &&
					badIns.size == 4,
					"ARM invalid word is 4-byte #UD");
			}
			// x86 Hiew operand formatting + #UD lengths
			// (verified against hiew32.exe live).
			{
				xiew::Disassembler dis;
				if (dis.available()) {
				auto dec32 = [&](std::initializer_list<uint8_t> b) {
					return dis.decodeArch(b.begin(),
						b.size(), 0, xiew::DisasmArch::X86,
						32, false);
				};
				auto badFF = dec32({ 0xFF, 0xFF, 0x90 });
				check(badFF.mnemonic == "#UD" &&
					badFF.size == 2,
					"x86 FF FF is 2-byte #UD");
				auto bad0F = dec32({ 0x0F, 0xFF, 0x90 });
				check(bad0F.mnemonic == "#UD" &&
					bad0F.size == 2,
					"x86 0F FF is 2-byte #UD");
				auto sib = dec32({ 0x8B, 0x04, 0x08 });
				check(sib.operands == "eax,[eax][ecx]",
					"SIB renders [base][index]");
				auto sibDisp = dec32({ 0x8B, 0x84, 0x08,
					0x00, 0x10, 0x00, 0x00 });
				check(sibDisp.operands ==
					"eax,[eax][ecx][000001000]",
					"SIB+disp32 brackets");
				auto imm8 = dec32({ 0x83, 0xC0, 0x10 });
				check(imm8.operands == "eax,010",
					"imm8 pads to 3 digits");
				auto pushMem = dec32({ 0xFF, 0x30 });
				check(pushMem.operands == "d,[eax]",
					"first mem operand size letter");
				auto salc = dec32({ 0xD6 });
				check(salc.mnemonic == "setalc",
					"D6 is setalc");
				// Immediate field formatting (verified
				// vs hiew32: only [-9,-1] prints negative;
				// padding follows the encoding field size).
				auto im16a = dec32({ 0x66, 0xB8, 0x34, 0x12 });
				check(im16a.operands == "ax,01234" &&
					im16a.immSize == 2,
					"imm16 pads to 5");
				auto im16b = dec32({ 0x66, 0xB8, 0xF0, 0xFF });
				check(im16b.operands == "ax,0FFF0",
					"imm16 -16 prints unsigned");
				auto im16c = dec32({ 0x66, 0xB8, 0x00, 0x80 });
				check(im16c.operands == "ax,08000",
					"imm16 0x8000 prints unsigned");
				auto im32a = dec32({ 0xB8, 0xF0, 0xFF, 0xFF, 0xFF });
				check(im32a.operands == "eax,0FFFFFFF0" &&
					im32a.immSize == 4,
					"imm32 -16 prints unsigned");
				auto im32b = dec32({ 0xB8, 0xFF, 0xFF, 0xFF, 0xFF });
				check(im32b.operands == "eax,-1",
					"imm32 -1 prints negative");
				auto im8a = dec32({ 0x83, 0xC0, 0xF4 });
				check(im8a.operands == "eax,0F4",
					"imm8 sign-extended -12 prints unsigned byte");
				auto im8b = dec32({ 0xB0, 0xF8 });
				check(im8b.operands == "al,-8",
					"imm8 -8 prints negative");
				auto nop0 = dec32({ 0x66, 0x0F, 0x1F, 0x84, 0x00,
					0x00, 0x00, 0x00, 0x00 });
				check(nop0.operands == "[rax][rax][0]" ||
					nop0.operands == "[eax][eax][0]",
					"encoded disp0 shows [0] bracket");
				auto disp16 = dis.decodeArch(
					std::vector<uint8_t>{ 0x8B, 0x87, 0x34, 0x12 }.data(),
					4, 0, xiew::DisasmArch::X86, 16, false);
				check(disp16.operands == "ax,[bx][01234]",
					"16-bit disp16 pads to 5 digits");
				auto im64a = dis.decodeArch(
					std::vector<uint8_t>{ 0x48, 0xB8, 0x34, 0x12,
						0, 0, 0, 0, 0, 0 }.data(), 10, 0,
					xiew::DisasmArch::X86, 64, false);
				check(im64a.operands == "rax,000001234",
					"imm64 small pads to 9");
				}
			}
			arm.handleKey(sf1); // ARM -> x86 (toggle, size kept)
			check(arm.disasmArch() == 0 &&
				std::string(arm.archName()) == "x86-64",
				"Shift+F1 toggles back to x86");
			// Thumb via Ctrl+F1 in ARM mode.
			writeBytes(samplePath + ".thumb",
				{ 0x01, 0x20, 0x01, 0x30, 0x70, 0x47 });
			check(arm.openFile(samplePath + ".thumb"),
				"open Thumb raw");
			// openFile keeps the current (Code) mode.
			arm.handleKey(sf1); // x86 -> ARM
			xiew::KeyEvent cf1t = key(xiew::Key::F1);
			cf1t.ctrl = true;
			arm.handleKey(cf1t); // A32 -> Thumb
			check(arm.thumbMode() &&
				std::string(arm.archName()) == "ARM-Thumb",
				"Ctrl+F1 toggles Thumb");
			auto tlines = arm.visibleLines();
			check(!tlines.empty() && tlines[0].mnemonic == "movs" &&
				tlines[0].length == 2,
				"Thumb decode of movs");
		}
		// Top bar: Hex shows just the format ("PE+ .VA"); Code
		// prefixes the disasm arch token ("a64 PE+ …"), tracking
		// Ctrl+F1 (x86 size) and Shift+F1 (machine). Verified
		// against hiew32.exe live.
		{
			xiew::Editor pe2;
			pe2.setViewport(16, 24);
			check(pe2.openFile(samplePath + ".exe"),
				"open PE for top bar mode");
			check(pe2.topBarRight().rfind("PE+ ", 0) == 0,
				"Hex top bar shows PE+");
			pe2.handleKey(key(xiew::Key::Enter)); // Code view
			check(pe2.topBarRight().rfind("a64 PE+ ", 0) == 0,
				"top bar shows a64 PE+");
			xiew::KeyEvent cf1b = key(xiew::Key::F1);
			cf1b.ctrl = true;
			pe2.handleKey(cf1b);
			check(pe2.topBarRight().rfind("a16 PE+ ", 0) == 0,
				"Ctrl+F1 top bar shows a16 PE+");
			pe2.handleKey(cf1b);
			check(pe2.topBarRight().rfind("a32 PE+ ", 0) == 0,
				"Ctrl+F1 top bar shows a32 PE+");
			xiew::KeyEvent sf1b = key(xiew::Key::F1);
			sf1b.shift = true;
			pe2.handleKey(sf1b);
			check(pe2.topBarRight().rfind("a32 PE+ ", 0) == 0,
				"Shift+F1 top bar shows a32 PE+");
			pe2.handleKey(sf1b);
			check(pe2.topBarRight().rfind("a32 PE+ ", 0) == 0,
				"Shift+F1 toggles back to a32 PE+");
		}
		// Alt+F1 toggles VA / file-offset display.
		xiew::KeyEvent af1 = key(xiew::Key::F1);
		af1.alt = true;
		bars.handleKey(af1);
		check(!bars.displayVa(), "Alt+F1 switches to file offset");
		bars.handleKey(af1);
		check(bars.displayVa(), "Alt+F1 switches back to VA");
		// Edit-mode bar (Hex): Undo/Byte/Word/Dword/Crypt/Xor/Update/Trunc.
		bars.handleKey(key(xiew::Key::Enter)); // Text
		bars.handleKey(key(xiew::Key::Enter)); // Hex
		bars.handleKey(key(xiew::Key::F3));
		bar = bars.mainKeyBar();
		check(bar[2].label == "Undo" && bar[3].label == "Byte" &&
			bar[4].label == "Word" && bar[5].label == "Dword" &&
			bar[6].label == "Crypt" && bar[7].label == "Xor" &&
			bar[8].label == "Update" && bar[9].label == "Trunc",
			"Hex edit bar matches Hiew");
		bars.handleKey(key(xiew::Key::Escape));
	}

	// Search variants: Shift+F7 / Ctrl+Enter repeat, Alt+F7 and the
	// search-dialog F2/F4/F6 toggles, F7 assembler search.
	{
		xiew::Editor s;
		s.setViewport(16, 24);
		check(s.openFile(samplePath), "open file for search variants");
		auto typeIntoDialog = [&](xiew::Editor& ed, const std::string& text) {
			for (int i = 0; i < 32; ++i)
				ed.handleKey(key(xiew::Key::Backspace));
			for (char c : text)
				ed.handleKey(ch(static_cast<char32_t>(c)));
		};
		s.handleKey(key(xiew::Key::F7));
		s.handleKey(key(xiew::Key::Tab)); // Hex field
		typeIntoDialog(s, "78 69 65 77");
		s.handleKey(key(xiew::Key::Enter));
		check(s.cursorOffset() == 7, "forward search finds xiew");
		s.setCursorOffset(0);
		xiew::KeyEvent sf7 = key(xiew::Key::F7);
		sf7.shift = true;
		s.handleKey(sf7);
		check(s.cursorOffset() == 7, "Shift+F7 repeats search");
		xiew::KeyEvent af7 = key(xiew::Key::F7);
		af7.alt = true;
		s.handleKey(af7);
		check(s.searchReverse(), "Alt+F7 toggles direction backwards");
		s.setCursorOffset(49);
		xiew::KeyEvent ce = key(xiew::Key::Enter);
		ce.ctrl = true;
		s.handleKey(ce);
		check(s.cursorOffset() == 7, "reverse repeat finds xiew");
		s.handleKey(af7); // forward again
		// Block scope: "Aello" at 0 is outside a block starting at 7
		// (the sample's first byte was saved as 'A' by the main flow).
		s.setCursorOffset(7);
		s.handleKey(ch(U'*'));
		for (int i = 0; i < 13; ++i) // arrows preserve the '*' block
			s.handleKey(key(xiew::Key::Right));
		check(s.cursorOffset() == 20 && s.blockActive(),
			"block marked for scoped search");
		s.handleKey(key(xiew::Key::F7));
		s.handleKey(key(xiew::Key::Tab)); // Hex field
		typeIntoDialog(s, "41 65 6C 6C 6F");
		s.handleKey(key(xiew::Key::F4)); // scope: block
		check(s.searchBlockScope(), "search dialog F4 sets block scope");
		s.handleKey(key(xiew::Key::Enter));
		// "Aello" is outside the block: Hiew shows the red
		// "Target not found" popup and leaves the cursor at EOF.
		check(s.dialog() == xiew::Dialog::Message &&
			s.cursorOffset() == 49,
			"block-scoped search misses outside block");
		s.handleKey(key(xiew::Key::Escape)); // dismiss popup
		s.handleKey(key(xiew::Key::F7));
		s.handleKey(key(xiew::Key::Tab)); // Hex field
		typeIntoDialog(s, "41 65 6C 6C 6F");
		s.handleKey(key(xiew::Key::F4)); // scope: whole file
		s.handleKey(key(xiew::Key::Enter));
		check(s.cursorOffset() == 0, "whole-file search finds Aello");
		// Parity: "xiew" at odd offset 7.
		s.setCursorOffset(0);
		s.handleKey(key(xiew::Key::F7));
		s.handleKey(key(xiew::Key::Tab)); // Hex field
		typeIntoDialog(s, "78 69 65 77");
		s.handleKey(key(xiew::Key::F6)); // even
		s.handleKey(key(xiew::Key::F6)); // odd
		check(s.searchParity() == 1, "search dialog F6 cycles parity");
		s.handleKey(key(xiew::Key::Enter));
		check(s.cursorOffset() == 7, "odd-parity search finds xiew");
		s.handleKey(key(xiew::Key::F7));
		s.handleKey(key(xiew::Key::Tab)); // Hex field
		typeIntoDialog(s, "78 69 65 77");
		s.handleKey(key(xiew::Key::F6)); // any
		s.handleKey(key(xiew::Key::F6)); // even
		s.setCursorOffset(0);
		s.handleKey(key(xiew::Key::Enter));
		check(s.dialog() == xiew::Dialog::Message &&
			s.cursorOffset() == 49,
			"even-parity search misses xiew");
		s.handleKey(key(xiew::Key::Escape)); // dismiss popup
		s.handleKey(key(xiew::Key::F7));
		s.handleKey(key(xiew::Key::F6)); // odd
		s.handleKey(key(xiew::Key::F6)); // any
		s.handleKey(key(xiew::Key::Escape));
		// Assembler search (dialog F7) for the sample's push rbp.
		xiew::Disassembler probe;
		if (probe.available()) {
			s.setCursorOffset(0);
			s.handleKey(key(xiew::Key::F7));
			typeIntoDialog(s, "push rbp");
			s.handleKey(key(xiew::Key::F7)); // calls the assembler
			check(s.dialog() == xiew::Dialog::Assembler,
				"search F7 opens the assembler dialog");
			s.handleKey(key(xiew::Key::Enter)); // search context: search
			check(s.dialog() == xiew::Dialog::None &&
				s.mode() == xiew::Mode::Disasm &&
				s.cursorOffset() == 44,
				"assembler search finds push rbp");
		}
	}

	// Goto number syntax (Hiew): suffixes, 0x, leading-zero octal,
	// relative decimal, and PgDn entry history.
	{
		xiew::Editor g;
		g.setViewport(16, 24);
		check(g.openFile(samplePath), "open file for goto syntax");
		auto gotoText = [&](const std::string& text) {
			g.handleKey(key(xiew::Key::F5));
			for (int i = 0; i < 16; ++i)
				g.handleKey(key(xiew::Key::Backspace));
			for (char c : text)
				g.handleKey(ch(static_cast<char32_t>(c)));
			g.handleKey(key(xiew::Key::Enter));
		};
		gotoText("1010i");
		check(g.cursorOffset() == 10, "goto binary suffix");
		gotoText("17o");
		check(g.cursorOffset() == 15, "goto octal suffix");
		gotoText("0x10");
		check(g.cursorOffset() == 16, "goto 0x prefix");
		gotoText("+5t");
		check(g.cursorOffset() == 21, "goto relative decimal");
		gotoText("010");
		check(g.cursorOffset() == 8, "goto leading-zero octal");
		g.handleKey(key(xiew::Key::F5));
		g.handleKey(key(xiew::Key::PageDown));
		check(g.dialogInput() == "010", "goto PgDn shows entry history");
		g.handleKey(key(xiew::Key::Escape));
	}

	// Per-view bookmarks: + saves, - restores current, Alt+1..8 jump,
	// Alt+0 clears, Alt+- deletes current.
	{
		xiew::Editor b;
		b.setViewport(16, 24);
		check(b.openFile(samplePath), "open file for bookmarks");
		b.setCursorOffset(10);
		b.handleKey(ch(U'+'));
		b.setCursorOffset(20);
		b.handleKey(ch(U'+'));
		b.setCursorOffset(0);
		b.handleKey(ch(U'-'));
		check(b.cursorOffset() == 20, "'-' restores last bookmark");
		xiew::KeyEvent alt1 = ch(U'1');
		alt1.alt = true;
		b.handleKey(alt1);
		check(b.cursorOffset() == 10, "Alt+1 restores first bookmark");
		xiew::KeyEvent alt0 = ch(U'0');
		alt0.alt = true;
		b.handleKey(alt0);
		b.setCursorOffset(3);
		b.handleKey(ch(U'-'));
		check(b.cursorOffset() == 3, "Alt+0 clears bookmarks");
		b.setCursorOffset(12);
		b.handleKey(ch(U'+'));
		b.setCursorOffset(0);
		xiew::KeyEvent altMinus = ch(U'-');
		altMinus.alt = true;
		b.handleKey(altMinus);
		b.handleKey(ch(U'-'));
		check(b.cursorOffset() == 0, "Alt+- deletes current bookmark");
		// Stacks are per-view: a Hex bookmark is invisible in Code.
		b.setCursorOffset(30);
		b.handleKey(ch(U'+'));
		b.handleKey(key(xiew::Key::Enter)); // -> Code
		b.setCursorOffset(5);
		b.handleKey(ch(U'-'));
		check(b.cursorOffset() == 5, "Code example has its own stack");
		b.handleKey(key(xiew::Key::Enter)); // -> Text
		b.handleKey(key(xiew::Key::Enter)); // -> Hex
		b.setCursorOffset(0);
		b.handleKey(ch(U'-'));
		check(b.cursorOffset() == 30, "Hex bookmark stack survives views");
	}

	// BitsEdit (edit F4/F5/F6), Xor, Trunc, and their undos.
	{
		xiew::Editor e;
		e.setViewport(16, 24);
		check(e.openFile(samplePath), "open file for edit keys");
		e.handleKey(key(xiew::Key::F3));
		e.handleKey(key(xiew::Key::F4)); // bit-edit Byte
		check(e.bitsEdit() && e.bitsUnit() == 1, "edit F4 enters BitsEdit");
		// Byte 0 is 0x41 (0100 0001); bit pos1 is bit6 (value 1).
		e.handleKey(key(xiew::Key::Right));
		e.handleKey(key(xiew::Key::F2)); // Not: invert bit6
		check(e.byteAt(0) == 0x01, "BitsEdit F2 inverts the bit");
		e.handleKey(key(xiew::Key::F3)); // restore original bit
		check(e.byteAt(0) == 0x41, "BitsEdit F3 restores original bit");
		e.handleKey(key(xiew::Key::Right));
		e.handleKey(key(xiew::Key::Right)); // pos3 = bit4 (0)
		e.handleKey(key(xiew::Key::F2));
		check(e.byteAt(0) == 0x51, "BitsEdit F2 inverts bit4");
		e.handleKey(key(xiew::Key::F9)); // Update: leave bits mode
		check(!e.bitsEdit() && e.editMode(), "BitsEdit F9 returns to edit");
		e.handleKey(key(xiew::Key::Escape)); // discard session
		check(e.byteAt(0) == 0x41 && !e.editMode(),
			"Esc discards bit edits with the session");
		e.handleKey(key(xiew::Key::F3));
		e.handleKey(key(xiew::Key::F5)); // bit-edit Word
		check(e.bitsEdit() && e.bitsUnit() == 2, "edit F5 enters Word bits");
		e.handleKey(key(xiew::Key::Escape)); // discard (also exits bits)
		e.handleKey(key(xiew::Key::F3));
		e.setCursorOffset(0);
		e.handleKey(key(xiew::Key::F8)); // Xor dialog
		check(e.dialog() == xiew::Dialog::XorValue, "edit F8 opens Xor");
		e.handleKey(ch(U'F'));
		e.handleKey(ch(U'F'));
		e.handleKey(key(xiew::Key::Enter));
		check(e.byteAt(0) == static_cast<uint8_t>(0x41 ^ 0xFF),
			"Xor applies the pattern");
		e.handleKey(key(xiew::Key::F3));
		check(e.byteAt(0) == 0x41, "Undo restores Xor");
		e.setCursorOffset(10);
		e.handleKey(key(xiew::Key::F10)); // Trunc at cursor
		check(e.size() == 10, "edit F10 truncates at cursor");
		e.handleKey(key(xiew::Key::F3)); // Undo trunc
		check(e.size() == 50, "Undo restores truncated size");
		e.handleKey(key(xiew::Key::Escape)); // discard session
		check(e.size() == 50 && e.byteAt(0) == 0x41,
			"Esc discards trunc session cleanly");
	}

	// DatRef (Hex F6), Refer (Code F6, Ctrl+F6 next), Shift+F9
	// follow-offset, and Alt+F2 NOP on the synthetic PE.
	{
		std::vector<uint8_t> peBytes2 = makePe64(samplePath + ".exe");
		(void)peBytes2;
		xiew::Editor refs;
		refs.setViewport(16, 24);
		check(refs.openFile(samplePath + ".exe"), "open PE for refs");
		check(refs.gotoEntryPoint() && refs.cursorOffset() == 0x200,
			"refs start at entry");
		refs.handleKey(key(xiew::Key::F6)); // DatRef in Hex
		check(refs.cursorOffset() == 0x215,
			"Hex F6 DatRef finds the entry VA as data");
		xiew::KeyEvent sf10 = key(xiew::Key::F10);
		sf10.shift = true;
		refs.handleKey(sf10); // Shift+F10 GoCurs: follow VA under cursor
		check(refs.cursorOffset() == 0x200,
			"Shift+F10 follows the offset under the cursor");
		refs.handleKey(key(xiew::Key::Enter)); // -> Code
		refs.gotoEntryPoint();
		refs.handleKey(key(xiew::Key::F6)); // Refer in Code
		check(refs.cursorOffset() == 0x210 &&
			refs.mode() == xiew::Mode::Disasm,
			"Code F6 Refer finds the CALL to entry");
		xiew::KeyEvent cf6 = key(xiew::Key::F6);
		cf6.ctrl = true;
		refs.handleKey(cf6);
		check(refs.cursorOffset() == 0x210, "Ctrl+F6 wraps to the caller");
		xiew::KeyEvent af2 = key(xiew::Key::F2);
		af2.alt = true;
		refs.handleKey(af2); // NOP the CALL (no block marked)
		check(refs.byteAt(0x210) == 0x90 && refs.byteAt(0x214) == 0x90,
			"Alt+F2 NOPs the current instruction");
	}

	// --- Navigation: branch keys, OffsetsTable/GoCurs, buffers,
	// percent goto, screen shifts -------------------------------
	{
		makePe64(samplePath + ".exe");
		xiew::Editor nav;
		nav.setViewport(16, 24);
		check(nav.openFile(samplePath + ".exe"), "open PE for navigation");
		check(nav.gotoEntryPoint(), "nav goto entry");
		nav.handleKey(key(xiew::Key::Enter)); // -> Code
		auto lines = nav.visibleLines();
		bool sawBranch = false;
		bool sawDest = false, sawNoDest = false;
		for (const auto& l : lines) {
			if (l.offset == 0x210)
				sawBranch = l.branchKey == '1' && l.branchUp
					&& l.destKey == 0;
			if (l.offset == 0x200)
				sawDest = l.destKey == '1';
			if (l.offset == 0x201)
				sawNoDest = l.destKey == 0;
		}
		check(sawBranch, "Code view annotates branch key 1 (up)");
		check(sawDest, "destination instruction shows the incoming key");
		(void)sawNoDest;
		nav.setCursorOffset(0x210); // stand on the CALL itself
		nav.handleKey(ch(U'1'));
		check(nav.cursorOffset() == 0x200, "branch key 1 jumps to entry");
		nav.handleKey(ch(U'0'));
		check(nav.cursorOffset() == 0x210, "branch key 0 returns");
		// Branch to a target *before* the decode anchor: resync ('/')
		// re-anchors decoding at the call (0x210), so the entry
		// target (0x200) lies above the anchor. Following the branch
		// must re-anchor and show the target page, not leave the
		// view on the old page with an invisible cursor.
		nav.handleKey(ch(U'/'));
		lines = nav.visibleLines();
		check(!lines.empty() && lines[0].offset == 0x210,
			"resync anchors decoding at the call");
		nav.handleKey(ch(U'1'));
		check(nav.cursorOffset() == 0x200,
			"branch to before-anchor target jumps");
		lines = nav.visibleLines();
		check(!lines.empty() && lines[0].offset == 0x200,
			"page follows branch to before-anchor target");
		nav.handleKey(ch(U'0'));
		check(nav.cursorOffset() == 0x210,
			"branch key 0 returns from before-anchor jump");
		// Import name resolution: direct CALL to the IAT slot, the
		// indirect thunk jmp [rip+..], and a jmp to that thunk all
		// display the import name instead of raw addresses. Resync
		// decoding at 0x220 so the fixture's call/thunk are aligned.
		nav.setCursorOffset(0x220);
		nav.handleKey(ch(U'/'));
		lines = nav.visibleLines();
		bool sawDirect = false, sawIndirect = false, sawThunk = false;
		bool sawPacked = false;
		for (const auto& l : lines) {
			if (l.offset == 0x220)
				sawDirect = l.disasm.find("GetLastError")
					!= std::string::npos;
			if (l.offset == 0x228)
				sawIndirect = l.disasm.find("GetLastError")
						!= std::string::npos
					&& l.disasm.find('[') == std::string::npos;
			for (const auto& seg : l.segments) {
				if (l.offset == 0x220 && seg.kind == 3
					&& seg.text == "GetLastError")
					sawDirect = true;
			}
			if (l.offset == 0x225)
				sawPacked = l.length == 3 && l.mnemonic == "nop";
			if (l.offset == 0x230)
				sawThunk = l.disasm.find("GetLastError")
					!= std::string::npos
					&& l.disasm.find("0x1400") == std::string::npos;
		}
		bool sawDest2 = false, sawSrcNoDest = false;
		for (const auto& l : lines) {
			if (l.offset == 0x228)
				sawDest2 = l.destKey == '2';
			if (l.offset == 0x230)
				sawSrcNoDest = l.destKey == 0 && l.branchKey == '2';
		}
		check(sawDirect, "direct CALL to IAT shows the import name");
		check(sawDest2 && sawSrcNoDest,
			"left number marks the destination, not the source");
		check(sawIndirect, "jmp [rip+..] through IAT shows the bare name");
		check(sawThunk, "jmp to import thunk resolves to the import name");
		nav.setCursorOffset(0x235);
		nav.handleKey(ch(U'/'));
		lines = nav.visibleLines();
		bool sawImm = false;
		for (const auto& l : lines)
			for (const auto& seg : l.segments)
				if (l.offset == 0x235 && seg.kind == 1
					&& seg.text.find("2A") != std::string::npos)
					sawImm = true;
		check(sawImm, "numeric operand is an immediate segment");
		// Packed NOPs: the 3-NOP gap above is one row, and a resync
		// at the sled shows all 8 NOPs as a single packed instruction.
		nav.setCursorOffset(0x240);
		nav.handleKey(ch(U'/'));
		lines = nav.visibleLines();
		bool sawSled = !lines.empty() && lines[0].offset == 0x240
			&& lines[0].length == 8 && lines[0].mnemonic == "nop";
		check(sawPacked && sawSled, "consecutive NOPs pack into one row");
		xiew::KeyEvent cRight = key(xiew::Key::Right);
		cRight.ctrl = true;
		nav.handleKey(cRight);
		check(nav.disasmOpcodePad() == 1, "Ctrl+Right grows opcode column");
		xiew::KeyEvent cLeft = key(xiew::Key::Left);
		cLeft.ctrl = true;
		nav.handleKey(cLeft);
		check(nav.disasmOpcodePad() == 0, "Ctrl+Left shrinks opcode column");
		// Back to Hex for the offsets table at the data ref (0x215).
		nav.handleKey(key(xiew::Key::Enter)); // Text
		nav.handleKey(key(xiew::Key::Enter)); // Hex
		nav.setCursorOffset(0x215);
		xiew::KeyEvent sf9 = key(xiew::Key::F9);
		sf9.shift = true;
		nav.handleKey(sf9);
		check(nav.dialog() == xiew::Dialog::OffsetsTable &&
			nav.dialogText().find("VA") != std::string::npos,
			"Shift+F9 opens offsets table with the VA row");
		nav.handleKey(key(xiew::Key::Tab)); // 8 -> 2 bytes
		check(nav.dialogText().find("(2 bytes)") != std::string::npos,
			"Offsets table Tab cycles the value size");
		nav.handleKey(key(xiew::Key::Escape));
		nav.handleKey(sf9);
		nav.handleKey(key(xiew::Key::Enter));
		check(nav.dialog() == xiew::Dialog::None &&
			nav.cursorOffset() == 0x200,
			"Offsets table Enter goes to the VA target");
		nav.setCursorOffset(0x215);
		nav.handleKey(sf9);
		nav.handleKey(key(xiew::Key::Backspace));
		check(nav.dialog() == xiew::Dialog::None &&
			nav.cursorOffset() == 0x200,
			"Offsets table Backspace goes to selected offset");
		xiew::KeyEvent sf10 = key(xiew::Key::F10);
		sf10.shift = true;
		nav.setCursorOffset(0x215);
		nav.handleKey(sf10);
		check(nav.cursorOffset() == 0x200,
			"Shift+F10 follows the offset under the cursor");
	}

	{
		makeElf64(samplePath + ".elf");
		xiew::Editor buf;
		buf.setViewport(16, 24);
		check(buf.openFile(samplePath), "open first buffer file");
		buf.setCursorOffset(10);
		check(buf.openFile(samplePath + ".elf"), "open second buffer");
		check(buf.bufferCount() == 2, "two buffers registered");
		buf.setCursorOffset(0x100);
		buf.handleKey(key(xiew::Key::Tab)); // next buffer -> sample
		check(buf.size() == 50 && buf.cursorOffset() == 10,
			"Tab cycles back with cursor restored");
		buf.handleKey(key(xiew::Key::Tab)); // -> ELF again
		check(buf.cursorOffset() == 0x100, "Tab cycles forward");
		xiew::KeyEvent af10 = key(xiew::Key::F10);
		af10.alt = true;
		buf.handleKey(af10); // Leave ELF buffer
		check(buf.bufferCount() == 1 && buf.size() == 50,
			"Alt+F10 leaves the current buffer");
		xiew::KeyEvent cbk = key(xiew::Key::Backspace);
		cbk.ctrl = true;
		buf.handleKey(cbk);
		check(buf.dialog() == xiew::Dialog::Files && buf.filesHistoryMode(),
			"Ctrl+BkSp opens the file history manager");
		buf.handleKey(key(xiew::Key::Escape));
		check(buf.dialog() == xiew::Dialog::Files && !buf.filesHistoryMode(),
			"Esc leaves history mode first");
		buf.handleKey(key(xiew::Key::Escape));
		check(buf.dialog() == xiew::Dialog::None, "Esc closes history");
		// Percent goto + screen shifts on the raw sample.
		buf.gotoPercent(0.0);
		check(buf.cursorOffset() == 0, "percent goto 0");
		buf.gotoPercent(1.0);
		check(buf.cursorOffset() == 49, "percent goto 100");
		buf.setCursorOffset(0);
		xiew::KeyEvent cPgDn = key(xiew::Key::PageDown);
		cPgDn.ctrl = true;
		buf.handleKey(cPgDn);
		check(!buf.visibleLines().empty() &&
			buf.visibleLines()[0].offset == 16,
			"Ctrl+PgDn shifts screen down one line");
		xiew::KeyEvent cPgUp = key(xiew::Key::PageUp);
		cPgUp.ctrl = true;
		buf.handleKey(cPgUp);
		check(!buf.visibleLines().empty() &&
			buf.visibleLines()[0].offset == 0,
			"Ctrl+PgUp shifts screen up one line");
		buf.setCursorOffset(0);
		xiew::KeyEvent cRight = key(xiew::Key::Right);
		cRight.ctrl = true;
		buf.handleKey(cRight);
		check(!buf.visibleLines().empty() &&
			buf.visibleLines()[0].offset == 4 &&
			buf.cursorOffset() == 4,
			"Ctrl+Right shifts Hex screen right");
		xiew::KeyEvent cLeft = key(xiew::Key::Left);
		cLeft.ctrl = true;
		buf.handleKey(cLeft);
		check(!buf.visibleLines().empty() &&
			buf.visibleLines()[0].offset == 0 &&
			buf.cursorOffset() == 0,
			"Ctrl+Left shifts Hex screen back");
		// Search-dialog F5 GoLast.
		buf.setCursorOffset(0);
		buf.handleKey(key(xiew::Key::F7));
		buf.handleKey(key(xiew::Key::Tab)); // Hex field
		for (char c : std::string("78 69 65 77"))
			buf.handleKey(ch(static_cast<char32_t>(c)));
		buf.handleKey(key(xiew::Key::Enter));
		buf.setCursorOffset(30);
		buf.handleKey(key(xiew::Key::F7));
		buf.handleKey(key(xiew::Key::F5));
		check(buf.dialog() == xiew::Dialog::None &&
			buf.cursorOffset() == 7, "search dialog F5 goes to last found");
	}

	// Ctrl+Home / Ctrl+End jump to file start/end in every view,
	// including Code view anchored at the entry point.
	{
		makePe64(samplePath + ".exe");
		xiew::Editor nav2;
		nav2.setViewport(16, 24);
		check(nav2.openFile(samplePath + ".exe"), "open PE for Ctrl+Home/End");
		check(nav2.gotoEntryPoint(), "anchor at entry for Ctrl+Home test");
		nav2.handleKey(key(xiew::Key::Enter)); // -> Code at entry anchor
		xiew::KeyEvent cHome = key(xiew::Key::Home);
		cHome.ctrl = true;
		nav2.handleKey(cHome);
		auto clines = nav2.visibleLines();
		check(nav2.cursorOffset() == 0 && !clines.empty() &&
			clines[0].offset == 0,
			"Ctrl+Home in Code view goes to file start");
		xiew::KeyEvent cEnd = key(xiew::Key::End);
		cEnd.ctrl = true;
		nav2.handleKey(cEnd);
		clines = nav2.visibleLines();
		bool endVisible = false;
		for (const auto& l : clines)
			if (l.offset == nav2.cursorOffset())
				endVisible = true;
		check(nav2.cursorOffset() > 0x200 && endVisible,
			"Ctrl+End in Code view lands on the last instruction");
		nav2.handleKey(key(xiew::Key::Enter)); // -> Text
		nav2.handleKey(cHome);
		check(nav2.cursorOffset() == 0, "Ctrl+Home in Text view");
		nav2.handleKey(cEnd);
		check(nav2.cursorOffset() == nav2.size() - 1,
			"Ctrl+End in Text view");
		nav2.handleKey(key(xiew::Key::Enter)); // -> Hex
		nav2.handleKey(cHome);
		check(nav2.cursorOffset() == 0, "Ctrl+Home in Hex view");
		nav2.handleKey(cEnd);
		check(nav2.cursorOffset() == nav2.size() - 1,
			"Ctrl+End in Hex view");
	}

	// Calculator (Alt+=): bases, @code reads, packed strings, errors.
	{
		xiew::Editor c;
		c.setViewport(16, 24);
		check(c.openFile(samplePath), "open file for calculator");
		c.setCursorOffset(44); // 55 48 89 E5 ...
		auto calcExpr = [&](const std::string& expr) {
			c.handleKey(key(xiew::Key::Escape)); // close any dialog
			xiew::KeyEvent eq = ch(U'=');
			eq.alt = true;
			c.handleKey(eq);
			for (char ch2 : expr)
				c.handleKey(ch(static_cast<char32_t>(ch2)));
			c.handleKey(key(xiew::Key::Enter));
		};
		calcExpr("@D+1");
		check(c.dialog() == xiew::Dialog::Calculator &&
			c.calcValue() == 0xE5894856ULL, "calculator @D reads DWORD");
		calcExpr("10t+0x10");
		check(c.calcValue() == 26, "calculator decimal suffix + 0x hex");
		calcExpr("\"A\"+1");
		check(c.calcValue() == 0x42, "calculator packed string");
		calcExpr("1<<4|2");
		check(c.calcValue() == 18, "calculator shift/or precedence");
		calcExpr("1/0");
		check(c.dialog() == xiew::Dialog::Message && c.calcValue() == 18,
			"calculator division by zero keeps value");
		c.handleKey(key(xiew::Key::Escape));
		c.handleKey(key(xiew::Key::Escape));
	}

	// Search wildcards (? * {..} hex-nibble ?) and Ctrl+F3 replace.
	{
		xiew::Editor w;
		w.setViewport(16, 24);
		check(w.openFile(samplePath), "open file for wildcards");
		auto searchText = [&](const std::string& text) {
			w.handleKey(key(xiew::Key::F7));
			for (int i = 0; i < 32; ++i)
				w.handleKey(key(xiew::Key::Backspace));
			for (char ch2 : text)
				w.handleKey(ch(static_cast<char32_t>(ch2)));
			w.handleKey(key(xiew::Key::Enter));
		};
		w.setCursorOffset(0);
		searchText("x?ew");
		check(w.cursorOffset() == 7, "text '?' wildcard search");
		w.setCursorOffset(0);
		searchText("x{ie}ew");
		check(w.cursorOffset() == 7, "text {..} class wildcard search");
		w.setCursorOffset(0);
		w.handleKey(key(xiew::Key::F7));
		w.handleKey(key(xiew::Key::Tab)); // Hex field
		for (char ch2 : std::string("78 69 6? 77"))
			w.handleKey(ch(static_cast<char32_t>(ch2)));
		w.handleKey(key(xiew::Key::Enter));
		check(w.cursorOffset() == 7, "hex nibble wildcard search");
		// Replace xiew -> XIEX (one occurrence).
		xiew::KeyEvent cf3 = key(xiew::Key::F3);
		cf3.ctrl = true;
		w.handleKey(cf3);
		check(w.dialog() == xiew::Dialog::Replace, "Ctrl+F3 opens Replace");
		for (char ch2 : std::string("xiew"))
			w.handleKey(ch(static_cast<char32_t>(ch2)));
		w.handleKey(key(xiew::Key::Tab)); // search Hex field
		w.handleKey(key(xiew::Key::Tab)); // replacement ASCII field
		for (char ch2 : std::string("XIEX"))
			w.handleKey(ch(static_cast<char32_t>(ch2)));
		w.handleKey(key(xiew::Key::Enter));
		check(w.dialog() == xiew::Dialog::Replace &&
			w.byteAt(7) == 'X' && w.byteAt(10) == 'X',
			"Replace rewrites the match");
		w.handleKey(key(xiew::Key::Escape)); // close panel
	}

	// Ctrl+F11/F12 command-line file cycling.
	{
		makeElf64(samplePath + ".elf");
		makePe64(samplePath + ".exe");
		xiew::Editor a;
		a.setViewport(16, 24);
		a.setArgFiles({ samplePath, samplePath + ".elf",
			samplePath + ".exe" });
		check(a.openFile(samplePath), "open first argv file");
		xiew::KeyEvent cf12 = key(xiew::Key::F12);
		cf12.ctrl = true;
		a.handleKey(cf12);
		check(a.size() == 0x1020, "Ctrl+F12 next argv file (ELF)");
		a.handleKey(cf12);
		check(a.size() == 0x440, "Ctrl+F12 again (PE)");
		xiew::KeyEvent cf11 = key(xiew::Key::F11);
		cf11.ctrl = true;
		a.handleKey(cf11);
		check(a.size() == 0x1020, "Ctrl+F11 previous argv file");
	}

	// Names/comments: ';' comment, Shift+F12 name, F12 window,
	// text sidecar store + autoload on open.
	{
		namespace fs = std::filesystem;
		const std::string sidecar = samplePath + ".names";
		std::error_code ec;
		fs::remove(sidecar, ec);
		xiew::Editor n;
		n.setViewport(16, 24);
		check(n.openFile(samplePath), "open file for names");
		n.setCursorOffset(7);
		n.handleKey(ch(U';'));
		check(n.dialog() == xiew::Dialog::CommentEdit,
			"';' opens the comment editor");
		for (char c2 : std::string("the string"))
			n.handleKey(ch(static_cast<char32_t>(c2)));
		n.handleKey(key(xiew::Key::Enter));
		check(n.commentAt(7) == "the string", "comment saved at offset");
		xiew::KeyEvent sf12 = key(xiew::Key::F12);
		sf12.shift = true;
		n.handleKey(sf12);
		check(n.dialog() == xiew::Dialog::NameEdit,
			"Shift+F12 opens the name editor");
		for (char c2 : std::string("str_xiew"))
			n.handleKey(ch(static_cast<char32_t>(c2)));
		n.handleKey(key(xiew::Key::Enter));
		check(n.nameAt(7) == "str_xiew", "name saved at offset");
		n.setCursorOffset(0);
		n.handleKey(key(xiew::Key::F12));
		check(n.dialog() == xiew::Dialog::Names &&
			n.dialogText().find("str_xiew") != std::string::npos,
			"F12 Names window lists the name");
		n.handleKey(key(xiew::Key::Enter));
		check(n.cursorOffset() == 7, "Names Enter jumps to the name");
		n.handleKey(key(xiew::Key::F12));
		n.handleKey(key(xiew::Key::F11)); // Store
		n.handleKey(key(xiew::Key::Enter)); // default sidecar path
		check(fs::exists(sidecar, ec), "names sidecar stored");
		xiew::Editor n2;
		check(n2.openFile(samplePath), "reopen file for names autoload");
		check(n2.nameAt(7) == "str_xiew" &&
			n2.commentAt(7) == "the string",
			"names sidecar autoloaded on open");
		n2.handleKey(key(xiew::Key::F12));
		n2.handleKey(key(xiew::Key::F8)); // Clear
		check(n2.namesCount() == 0, "Names F8 clears all");
		fs::remove(sidecar, ec);
	}

	// Strings dialog (Alt+F6): ASCII hits, Enter go, type cycling.
	{
		xiew::Editor st;
		st.setViewport(16, 24);
		check(st.openFile(samplePath), "open file for strings");
		xiew::KeyEvent af6 = key(xiew::Key::F6);
		af6.alt = true;
		st.handleKey(af6);
		check(st.dialog() == xiew::Dialog::Strings &&
			st.dialogText().find("xiew") != std::string::npos,
			"Alt+F6 lists ASCII strings");
		st.handleKey(key(xiew::Key::Enter));
		check(st.cursorOffset() == 0, "Strings Enter goes to the string");
		st.handleKey(af6);
		st.handleKey(key(xiew::Key::F6)); // ASCII -> Unicode even
		check(st.dialogText().find("(no strings)") != std::string::npos,
			"Strings F6 cycles to Unicode type");
		st.handleKey(key(xiew::Key::Escape));
	}

	// PE exports & TLS views, import filters, delay toggle, Refer.
	{
		std::vector<uint8_t> bytes = makePe64(samplePath + ".exe");
		xiew::ExecutableInfo info = xiew::parseExecutable(bytes);
		check(info.exports.size() == 2 &&
			info.exports[0].name == "MyExport" &&
			info.exports[0].ordinal == 1 &&
			info.exports[0].fileOffset == 0x200 &&
			info.exports[1].name.empty() &&
			info.exports[1].ordinal == 2,
			"PE exports parsed (named + ordinal-only)");
		check(info.tlsCallbacks.size() == 2 &&
			info.tlsCallbacks[0] == 0x140001000ULL &&
			info.tlsCallbacks[1] == 0x140001006ULL,
			"PE TLS callbacks parsed");
		check(!info.loadConfig.present && info.relocations.empty(),
			"PE without dirs 5/10 has no reloc/loadcfg");
		// Relocations (dir 5) + load config (dir 10) on a
		// mutated copy (base fixture geometry stays pinned by
		// the overlay test): grow .text to file 0x600.
		{
			std::vector<uint8_t> v = bytes;
			v.resize(0x600, 0);
			put32(v, 0x188 + 8, 0x400); // .text VirtualSize
			put32(v, 0x188 + 16, 0x400); // SizeOfRawData
			// Load config @file 0x500 (RVA 0x1300), size 0x98.
			put32(v, 0x98 + 112 + 10 * 8, 0x1300);
			put32(v, 0x98 + 112 + 10 * 8 + 4, 0x98);
			put64(v, 0x500 + 0x58, 0x140002000ULL);
			put64(v, 0x500 + 0x60, 0x140002100ULL);
			put64(v, 0x500 + 0x68, 17);
			put64(v, 0x500 + 0x70, 0x140002200ULL);
			put64(v, 0x500 + 0x78, 0x140002300ULL);
			put64(v, 0x500 + 0x80, 0x140002400ULL);
			put64(v, 0x500 + 0x88, 42);
			put32(v, 0x500 + 0x90, 0x00000105u);
			// Relocations @file 0x440 (RVA 0x1240), 24 bytes:
			// block1: DIR64@0x215, ABSOLUTE pad, HIGHLOW@0x10
			put32(v, 0x98 + 112 + 5 * 8, 0x1240);
			put32(v, 0x98 + 112 + 5 * 8 + 4, 24);
			put32(v, 0x440, 0x1000);
			put32(v, 0x444, 14);
			put16(v, 0x448, static_cast<uint16_t>((10 << 12) | 0x215));
			put16(v, 0x44A, 0);
			put16(v, 0x44C, static_cast<uint16_t>((3 << 12) | 0x10));
			// block2: DIR64@0x300
			put32(v, 0x44E, 0x1000);
			put32(v, 0x452, 10);
			put16(v, 0x456, static_cast<uint16_t>((10 << 12) | 0x300));
			xiew::ExecutableInfo vi = xiew::parseExecutable(v);
			check(vi.loadConfig.present &&
				vi.loadConfig.securityCookie == 0x140002000ULL &&
				vi.loadConfig.seHandlerTable == 0x140002100ULL &&
				vi.loadConfig.seHandlerCount == 17 &&
				vi.loadConfig.guardCFCheckFunctionPointer ==
					0x140002200ULL &&
				vi.loadConfig.guardCFDispatchFunctionPointer ==
					0x140002300ULL &&
				vi.loadConfig.guardCFFunctionTable == 0x140002400ULL &&
				vi.loadConfig.guardCFFunctionCount == 42 &&
				vi.loadConfig.guardFlags == 0x105,
				"PE32+ load config parsed");
			check(vi.relocations.size() == 3 &&
				vi.relocations[0].type == 10 &&
				vi.relocations[0].address == 0x140001215ULL &&
				vi.relocations[0].hasFileOffset &&
				vi.relocations[0].fileOffset == 0x415 &&
				vi.relocations[1].type == 3 &&
				vi.relocations[1].fileOffset == 0x210 &&
				vi.relocations[2].type == 10 &&
				vi.relocations[2].address == 0x140001300ULL &&
				vi.relocations[2].fileOffset == 0x500,
				"PE relocations parsed (ABSOLUTE skipped)");
			// PE32 load-config field offsets differ.
			std::vector<uint8_t> v32 = makePe32(samplePath + ".exe");
			v32.resize(0x600, 0);
			put32(v32, 0x178 + 8, 0x400);
			put32(v32, 0x178 + 16, 0x400);
			put32(v32, 0x98 + 96 + 10 * 8, 0x1300);
			put32(v32, 0x98 + 96 + 10 * 8 + 4, 0x60);
			put32(v32, 0x500 + 0x3C, 0x402000u);
			put32(v32, 0x500 + 0x44, 9);
			put32(v32, 0x500 + 0x58, 0xB0u);
			xiew::ExecutableInfo v32i = xiew::parseExecutable(v32);
			check(v32i.loadConfig.present &&
				v32i.loadConfig.securityCookie == 0x402000ULL &&
				v32i.loadConfig.seHandlerCount == 9 &&
				v32i.loadConfig.guardFlags == 0xB0,
				"PE32 load config parsed");
			// Editor: Alt+F11 in F8 opens the reloc page;
			// Enter jumps to the relocation target offset.
			check(writeBytes(samplePath + ".exe", v),
				"write PE with reloc/loadcfg");
			xiew::Editor rc;
			rc.setViewport(16, 24);
			check(rc.openFile(samplePath + ".exe"),
				"open PE for reloc page");
			rc.handleKey(key(xiew::Key::F8));
			xiew::KeyEvent af11 = key(xiew::Key::F11);
			af11.alt = true;
			rc.handleKey(af11);
			check(rc.headerPage() == 8 &&
				rc.dialogText().find("SecurityCookie") !=
					std::string::npos &&
				rc.dialogText().find("DIR64") !=
					std::string::npos,
				"F8 Alt+F11 opens reloc/loadcfg page");
			rc.handleKey(key(xiew::Key::Down));
			rc.handleKey(key(xiew::Key::Down));
			rc.handleKey(key(xiew::Key::Enter));
			check(rc.dialog() == xiew::Dialog::None &&
				rc.cursorOffset() == 0x500,
				"reloc Enter jumps to target offset");
			// Fixup highlighting: the HIGHLOW relocation at
			// file offset 0x210 gets ColorFixup (index 1) in
			// Code view lines covering it.
			rc.handleKey(key(xiew::Key::Enter)); // -> Code view
			rc.setCursorOffset(0x200);
			bool fixupColored = false;
			for (const auto& line : rc.visibleLines()) {
				if (line.offset <= 0x210 &&
					0x210 < line.offset + line.length) {
					size_t at = 0x210 - static_cast<size_t>(line.offset);
					if (at < line.colors.size() &&
						line.colors[at] == 1)
						fixupColored = true;
				}
			}
			check(fixupColored,
				"fixup bytes highlighted in Code view");
		}

		xiew::Editor pe;
		pe.setViewport(16, 24);
		check(pe.openFile(samplePath + ".exe"), "open PE for exports");
		pe.handleKey(key(xiew::Key::F8));
		pe.handleKey(key(xiew::Key::F9)); // Export view
		check(pe.dialog() == xiew::Dialog::Sections &&
			pe.headerPage() == 3 &&
			pe.dialogText().find("MyExport") != std::string::npos,
			"F8 F9 opens the export view");
		pe.handleKey(key(xiew::Key::Enter));
		check(pe.dialog() == xiew::Dialog::None &&
			pe.cursorOffset() == 0x200, "Export Enter jumps to function");
		pe.handleKey(key(xiew::Key::F8));
		pe.handleKey(key(xiew::Key::F11)); // Tls callbacks inset
		check(pe.headerPage() == 4 &&
			pe.dialogText().find("Tls callbacks") != std::string::npos &&
			pe.dialogText().find("0000000140001000") != std::string::npos &&
			pe.dialogText().find("0000000140001006") != std::string::npos &&
			pe.dialogKeyBar()[0].label.empty(),
			"F8 F11 opens the TLS callbacks inset");
		pe.handleKey(key(xiew::Key::Down));
		pe.handleKey(key(xiew::Key::Enter));
		check(pe.dialog() == xiew::Dialog::None &&
			pe.mode() == xiew::Mode::Disasm &&
			pe.cursorOffset() == 0x206,
			"TLS Enter jumps to callback in Code view");
		pe.handleKey(key(xiew::Key::F8));
		pe.handleKey(key(xiew::Key::Escape));

		// Import name filter + delay toggle + Refer to the IAT call.
		pe.handleKey(key(xiew::Key::F8));
		pe.handleKey(key(xiew::Key::F7)); // Import page
		pe.handleKey(key(xiew::Key::F9)); // FlName
		check(pe.dialog() == xiew::Dialog::ImportFilter,
			"Import F9 opens the name filter");
		for (char c2 : std::string("GetLast"))
			pe.handleKey(ch(static_cast<char32_t>(c2)));
		pe.handleKey(key(xiew::Key::Enter));
		check(pe.dialog() == xiew::Dialog::Sections &&
			pe.dialogText().find("GetLastError") != std::string::npos,
			"import name filter keeps matching imports");
		pe.handleKey(key(xiew::Key::F8)); // Delay only: none in fixture
		check(pe.dialogText().find("No imports") != std::string::npos,
			"import F8 delay toggle filters the list");
		pe.handleKey(key(xiew::Key::F8)); // delay off
		pe.handleKey(key(xiew::Key::F10)); // FlDLL: clear then retype
		for (int i = 0; i < 16; ++i)
			pe.handleKey(key(xiew::Key::Backspace));
		pe.handleKey(key(xiew::Key::Enter));
		check(pe.dialogText().find("GetLastError") != std::string::npos,
			"import DLL filter cleared");
		pe.handleKey(key(xiew::Key::F11)); // Refer (IAT VA)
		check(pe.dialog() == xiew::Dialog::None &&
			pe.cursorOffset() == 0x220,
			"import Refer jumps to the CALL of the IAT slot");
	}

	// ELF symbol table + needed libraries views.
	{
		std::vector<uint8_t> bytes = makeElf64(samplePath + ".elf");
		xiew::ExecutableInfo info = xiew::parseExecutable(bytes);
		check(info.symbols.size() == 2 &&
			info.symbols[0].name == "funcA" &&
			info.symbols[0].address == 0x401005 &&
			info.symbols[1].name == "funcB",
			"ELF symbols parsed");
		check(info.neededLibs.size() == 1 &&
			info.neededLibs[0].first == "libfoo.so" &&
			info.neededLibs[0].second == 0x1008,
			"ELF DT_NEEDED parsed");

		xiew::Editor elf;
		elf.setViewport(16, 24);
		check(elf.openFile(samplePath + ".elf"), "open ELF for symbols");
		elf.handleKey(key(xiew::Key::F8));
		elf.handleKey(key(xiew::Key::F8)); // SymTbl view
		check(elf.headerPage() == 3 &&
			elf.dialogText().find("funcA") != std::string::npos,
			"F8 F8 opens the ELF symbol table");
		elf.handleKey(key(xiew::Key::Enter));
		check(elf.cursorOffset() == 0x1005,
			"symbol Enter jumps to its VA offset");
		elf.handleKey(key(xiew::Key::F8));
		elf.handleKey(key(xiew::Key::F7)); // Librar view
		check(elf.headerPage() == 5 &&
			elf.dialogText().find("libfoo.so") != std::string::npos,
			"F8 F7 opens the needed-libraries view");
		elf.handleKey(key(xiew::Key::Enter));
		check(elf.cursorOffset() == 0x1008,
			"needed-lib Enter jumps to its string");
	}

	// Assembler (CodeEdit Enter, subset encoder).
	{
		xiew::Editor asmEd;
		asmEd.setViewport(16, 24);
		check(asmEd.openFile(samplePath), "open file for assembler");
		asmEd.handleKey(key(xiew::Key::Enter)); // -> Code
		asmEd.setCursorOffset(44);
		asmEd.handleKey(key(xiew::Key::F3)); // edit mode in Code view
		check(asmEd.editMode(), "F3 enters edit mode in Code view");
		auto asmType = [&](const std::string& text) {
			asmEd.handleKey(key(xiew::Key::Enter)); // open assembler
			for (int i = 0; i < 40; ++i)
				asmEd.handleKey(key(xiew::Key::Backspace));
			for (char c2 : text)
				asmEd.handleKey(ch(static_cast<char32_t>(c2)));
			asmEd.handleKey(key(xiew::Key::Enter));
		};
		asmEd.handleKey(key(xiew::Key::Enter)); // call assembler
		check(asmEd.dialog() == xiew::Dialog::Assembler,
			"CodeEdit Enter opens the assembler");
		asmEd.handleKey(key(xiew::Key::Escape));
		asmType("nop");
		check(asmEd.dialog() == xiew::Dialog::None &&
			asmEd.byteAt(44) == 0x90, "assembler nop");
		asmType("mov eax, 0x2A");
		check(asmEd.byteAt(44) == 0xC7 && asmEd.byteAt(45) == 0xC0 &&
			asmEd.byteAt(46) == 0x2A, "assembler mov eax, imm32");
		asmType("add rsp, 0x28");
		check(asmEd.byteAt(44) == 0x48 && asmEd.byteAt(45) == 0x83 &&
			asmEd.byteAt(46) == 0xC4 && asmEd.byteAt(47) == 0x28,
			"assembler add rsp, imm8 (REX.W + 83)");
		asmType("jmp $+5");
		check(asmEd.byteAt(44) == 0xE9 && asmEd.byteAt(45) == 0x00,
			"assembler jmp $+5 rel32 zero");
		asmType("mov eax,");
		check(asmEd.dialog() == xiew::Dialog::Message,
			"assembler error shows a message");
		asmEd.handleKey(key(xiew::Key::Escape));
		asmEd.handleKey(key(xiew::Key::Escape)); // discard edit session
		// 32-bit opcode size: no REX prefix on mov.
		xiew::KeyEvent cf1 = key(xiew::Key::F1);
		cf1.ctrl = true;
		asmEd.handleKey(cf1); // 64 -> 16
		asmEd.handleKey(cf1); // 16 -> 32
		check(asmEd.disasmMode() == 32, "Ctrl+F1 to 32-bit for assembler");
		asmEd.setCursorOffset(44);
		asmEd.handleKey(key(xiew::Key::F3)); // edit
		asmType("push rbp");
		check(asmEd.byteAt(44) == 0x55, "assembler push rbp in 32-bit");
		asmEd.handleKey(key(xiew::Key::Escape));
	}

	// Crypt (Alt+F3): sequential-fill program over a marked block,
	// size/direction keys, store/load, clear.
	{
		namespace fs = std::filesystem;
		std::error_code ec;
		fs::remove("crypt.txt", ec);
		xiew::Editor cy;
		cy.setViewport(16, 24);
		check(cy.openFile(samplePath), "open file for crypt");
		cy.setCursorOffset(0);
		cy.handleKey(ch(U'*'));
		for (int i = 0; i < 3; ++i)
			cy.handleKey(key(xiew::Key::Right));
		xiew::KeyEvent af3 = key(xiew::Key::F3);
		af3.alt = true;
		cy.handleKey(af3);
		// Read-mode Alt+F3 is CryBlk: with an empty program
		// it applies nothing and opens no editor (verified
		// live vs hiew32). The editor opens via edit-mode F7.
		check(cy.dialog() == xiew::Dialog::None,
			"Alt+F3 CryBlk in read mode opens no editor");
		cy.handleKey(key(xiew::Key::F3)); // enter edit mode
		cy.handleKey(key(xiew::Key::F7)); // Crypt editor
		check(cy.dialog() == xiew::Dialog::Crypt,
			"edit-mode F7 opens Crypt");
		cy.handleKey(key(xiew::Key::Enter)); // edit first line
		for (char c2 : std::string("mov al, cl"))
			cy.handleKey(ch(static_cast<char32_t>(c2)));
		cy.handleKey(key(xiew::Key::Enter));
		check(cy.dialog() == xiew::Dialog::Crypt,
			"Crypt line edit returns to the program");
		cy.handleKey(key(xiew::Key::Insert)); // new line + edit
		for (char c2 : std::string("add cl, 1"))
			cy.handleKey(ch(static_cast<char32_t>(c2)));
		cy.handleKey(key(xiew::Key::Enter));
		cy.handleKey(key(xiew::Key::F9)); // Store
		cy.handleKey(key(xiew::Key::Enter)); // default crypt.txt
		check(cy.dialog() == xiew::Dialog::Crypt &&
			fs::exists("crypt.txt", ec), "Crypt F9 stores the program");
		cy.handleKey(key(xiew::Key::F4)); // Clear
		check(cy.dialogText().find("mov al, cl") == std::string::npos &&
			cy.dialogText().find("[ Byte/Forward ]") != std::string::npos &&
			cy.dialogText().find("rax=00000000`00000000") != std::string::npos,
			"Crypt F4 clears the program");
		{
			// Real Hiew .cry files carry a [HiewCrypt x.yz]
			// header, ';' comments and blank lines: all are
			// skipped on load.
			const std::string hiewCry =
				"[HiewCrypt 6.70]\n; a comment\n"
				"mov al, cl\n\nadd cl, 1\n";
			writeBytes("crypt.txt", std::vector<uint8_t>(
				hiewCry.begin(), hiewCry.end()));
		}
		cy.handleKey(key(xiew::Key::F10)); // Load
		cy.handleKey(key(xiew::Key::Enter));
		check(cy.dialogText().find("mov al, cl") != std::string::npos,
			"Crypt F10 loads the program");
		check(cy.dialogText().find("HiewCrypt") == std::string::npos &&
			cy.dialogText().find("a comment") == std::string::npos,
			"Hiew .cry header/comments skipped on load");
		cy.handleKey(key(xiew::Key::F2)); // Size -> Word
		check(cy.dialogText().find("Word") != std::string::npos,
			"Crypt F2 cycles the unit size");
		cy.handleKey(key(xiew::Key::F2));
		cy.handleKey(key(xiew::Key::F2));
		cy.handleKey(key(xiew::Key::F2)); // back to Byte
		cy.handleKey(key(xiew::Key::F7)); // Exit/apply
		check(cy.dialog() == xiew::Dialog::None &&
			cy.byteAt(0) == 0 && cy.byteAt(1) == 1 &&
			cy.byteAt(2) == 2 && cy.byteAt(3) == 3,
			"Crypt fills the block 00 01 02 03");
		fs::remove("crypt.txt", ec);
	}

	// Alt+F3 Dword edit (edit mode): prompt prefilled with the
	// dword under the cursor (big-endian hex); typing replaces
	// it and Enter writes the little-endian value + advances.
	{
		xiew::Editor ve;
		ve.setViewport(16, 24);
		check(ve.openFile(samplePath), "open file for dword edit");
		ve.setCursorOffset(0);
		ve.handleKey(key(xiew::Key::F3)); // edit mode
		xiew::KeyEvent af3 = key(xiew::Key::F3);
		af3.alt = true;
		ve.handleKey(af3);
		check(ve.dialog() == xiew::Dialog::ValueEdit,
			"Alt+F3 opens the Dword editor");
		uint32_t expect = static_cast<uint32_t>(ve.byteAt(0)) |
			(static_cast<uint32_t>(ve.byteAt(1)) << 8) |
			(static_cast<uint32_t>(ve.byteAt(2)) << 16) |
			(static_cast<uint32_t>(ve.byteAt(3)) << 24);
		char expBuf[16];
		std::snprintf(expBuf, sizeof(expBuf), "%08X", expect);
		check(ve.dialogInput() == expBuf,
			"Dword prompt prefilled with current value");
		ve.handleKey(ch(U'F'));
		ve.handleKey(ch(U'F'));
		ve.handleKey(key(xiew::Key::Enter));
		check(ve.dialog() == xiew::Dialog::None &&
			ve.byteAt(0) == 0xFF && ve.byteAt(1) == 0 &&
			ve.byteAt(2) == 0 && ve.byteAt(3) == 0 &&
			ve.cursorOffset() == 4,
			"Dword edit writes value and advances");
		ve.handleKey(key(xiew::Key::F3)); // Undo (review M3)
		check(ve.byteAt(0) == static_cast<uint8_t>(expect & 0xFF) &&
			ve.byteAt(1) == static_cast<uint8_t>((expect >> 8) & 0xFF) &&
			ve.cursorOffset() == 0,
			"Dword edit is undoable");
		ve.handleKey(key(xiew::Key::Escape)); // discard session
	}

	// Save-As via Quit-Y on an unnamed document (review M7):
	// inserts bytes, quits with Y, names the file in the
	// SaveAs prompt, and the file lands on disk.
	{
		xiew::Editor sa;
		sa.setViewport(16, 24);
		xiew::KeyEvent sf3 = key(xiew::Key::F3);
		sf3.shift = true; // Shift+F3 insert zero bytes
		sa.handleKey(sf3);
		sa.handleKey(ch(U'3'));
		sa.handleKey(key(xiew::Key::Enter));
		check(sa.size() == 3, "unnamed doc inserted 3 bytes");
		sa.handleKey(key(xiew::Key::Escape)); // modified -> Quit dialog
		check(sa.dialog() == xiew::Dialog::Quit,
			"unnamed modified doc asks on quit");
		sa.handleKey(ch(U'y')); // no path -> SaveAs prompt
		check(sa.dialog() == xiew::Dialog::SaveAs,
			"Quit Y on unnamed doc opens SaveAs");
		std::string target = samplePath + ".savedas";
		for (char c : target)
			sa.handleKey(ch(static_cast<char32_t>(c)));
		sa.handleKey(key(xiew::Key::Enter));
		check(sa.quitRequested() &&
			std::filesystem::exists(target) &&
			std::filesystem::file_size(target) == 3,
			"SaveAs writes the unnamed document and quits");
		std::error_code ec;
		std::filesystem::remove(target, ec);
	}

	// Keyboard macros: record to Macro0, play with Ctrl+0, FailSr
	// abort, manager rename/store/load.
	{
		namespace fs = std::filesystem;
		std::error_code ec;
		fs::remove("macro0.txt", ec);
		xiew::Editor m;
		m.setViewport(16, 24);
		check(m.openFile(samplePath), "open file for macros");
		auto ctrlDot = [&]() {
			xiew::KeyEvent e = ch(U'.');
			e.ctrl = true;
			m.handleKey(e);
		};
		ctrlDot(); // start recording Macro0
		m.handleKey(key(xiew::Key::Right));
		m.handleKey(key(xiew::Key::Right));
		ctrlDot(); // stop
		m.setCursorOffset(0);
		xiew::KeyEvent c0 = ch(U'0');
		c0.ctrl = true;
		m.handleKey(c0);
		// Macro0's default delay is 400 ms (verified live),
		// so playback is timed: pump the tick queue.
		m.tickMacros(0);
		m.tickMacros(400);
		check(m.cursorOffset() == 2, "Ctrl+0 plays Macro0");
		// Timed playback: set delay=100 via the manager, play,
		// and drive tickMacros manually.
		{
			xiew::KeyEvent cMinusD = ch(U'-');
			cMinusD.ctrl = true;
			m.handleKey(cMinusD); // manager
			m.handleKey(key(xiew::Key::F4)); // Delay prompt
			for (int i = 0; i < 4; ++i)
				m.handleKey(key(xiew::Key::Backspace));
			for (char c2 : std::string("100"))
				m.handleKey(ch(static_cast<char32_t>(c2)));
			m.handleKey(key(xiew::Key::Enter));
			m.handleKey(key(xiew::Key::Escape)); // close manager
			m.setCursorOffset(0);
			m.handleKey(c0); // queues timed playback
			check(m.cursorOffset() == 0,
				"timed macro does not run synchronously");
			m.tickMacros(1000); // arm + first event due
			check(m.cursorOffset() == 1,
				"timed macro first event at t0");
			m.tickMacros(1050); // second due at 1100: not yet
			check(m.cursorOffset() == 1,
				"timed macro waits out the delay");
			m.tickMacros(1100);
			check(m.cursorOffset() == 2,
				"timed macro second event after delay");
			// User key interrupts a pending timed playback.
			m.setCursorOffset(0);
			m.handleKey(c0);
			m.tickMacros(2000); // first event -> 1
			m.handleKey(key(xiew::Key::Right)); // user key aborts
			m.tickMacros(2200);
			check(m.cursorOffset() == 2,
				"user key interrupts timed macro");
			// Reset delay to 0 for the synchronous tests below.
			m.handleKey(cMinusD);
			m.handleKey(key(xiew::Key::F4));
			for (int i = 0; i < 4; ++i)
				m.handleKey(key(xiew::Key::Backspace));
			m.handleKey(ch(U'0'));
			m.handleKey(key(xiew::Key::Enter));
			m.handleKey(key(xiew::Key::Escape));
		}
		// Record a failing search into Macro0. FailSr is on
		// by default for Macro0 (verified live: LS ".S").
		ctrlDot();
		m.handleKey(key(xiew::Key::F7));
		for (char c2 : std::string("zzzz"))
			m.handleKey(ch(static_cast<char32_t>(c2)));
		m.handleKey(key(xiew::Key::Enter));
		m.handleKey(key(xiew::Key::Escape)); // dismiss not-found popup
		ctrlDot();
		xiew::KeyEvent cMinus = ch(U'-');
		cMinus.ctrl = true;
		m.handleKey(cMinus);
		check(m.dialog() == xiew::Dialog::MacroManager,
			"Ctrl+- opens the macro manager");
		m.handleKey(key(xiew::Key::Escape));
		m.setCursorOffset(0);
		m.handleKey(c0);
		check(m.message().find("search failed") != std::string::npos,
			"FailSr aborts playback on a failed search");
		// Rename + store + unload + load round-trip.
		m.handleKey(cMinus);
		m.handleKey(key(xiew::Key::F5)); // Rename
		for (char c2 : std::string("mysearch"))
			m.handleKey(ch(static_cast<char32_t>(c2)));
		m.handleKey(key(xiew::Key::Enter));
		check(m.dialogText().find("mysearch") != std::string::npos,
			"macro rename shows in the manager");
		m.handleKey(key(xiew::Key::F9)); // Store
		m.handleKey(key(xiew::Key::Enter)); // macro0.txt
		check(fs::exists("macro0.txt", ec), "macro stored to file");
		m.handleKey(key(xiew::Key::F8)); // Unload Macro0
		m.handleKey(key(xiew::Key::F10)); // Load
		m.handleKey(key(xiew::Key::Enter));
		m.handleKey(key(xiew::Key::Escape));
		m.setCursorOffset(0);
		m.handleKey(c0);
		check(m.message().find("search failed") != std::string::npos,
			"loaded macro plays (and FailSr still aborts)");
		fs::remove("macro0.txt", ec);
	}

	// Quit dialog: Y saves+quits, N quits discarding, Esc cancels.
	// (hiew32-verified: Esc-discarding an edit session restores
	// the unmodified flag — FWO -> FRO — so Esc then quits with
	// no prompt; the dialog needs a genuine modification, here
	// a read-mode block delete.)
	{
		namespace fs = std::filesystem;
		const std::string quitPath = samplePath + ".quit";
		std::error_code ec;
		writeBytes(quitPath, { 'A', 'B', 'C' });
		auto editByte0 = [&](xiew::Editor& q, const char* hex) {
			q.handleKey(key(xiew::Key::F3));
			q.setCursorOffset(0);
			for (const char* p = hex; *p; ++p)
				q.handleKey(ch(static_cast<char32_t>(*p)));
			q.handleKey(key(xiew::Key::Escape)); // discard session
		};
		auto deleteHeadBlock = [&](xiew::Editor& q, size_t endOff) {
			q.setCursorOffset(0);
			q.handleKey(ch(U'*'));
			for (size_t i = 0; i < endOff; ++i)
				q.handleKey(key(xiew::Key::Right));
			if (endOff)
				q.handleKey(ch(U'*'));
			xiew::KeyEvent sf2 = key(xiew::Key::F2);
			sf2.shift = true; // Shift+F2 delete block
			q.handleKey(sf2);
		};
		xiew::Editor q;
		q.setViewport(16, 24);
		check(q.openFile(quitPath), "open file for quit dialog");
		editByte0(q, "5A"); // discard restores bytes + unmodified
		check(q.byteAt(0) == 'A', "discard restores original byte");
		q.handleKey(key(xiew::Key::Escape)); // read mode: quit directly
		check(q.quitRequested() && q.dialog() == xiew::Dialog::None,
			"discard returns to unmodified (no quit prompt)");
		// N: genuine modification, quit discarding.
		xiew::Editor q2;
		q2.setViewport(16, 24);
		check(q2.openFile(quitPath), "reopen for quit-discard");
		deleteHeadBlock(q2, 1); // "ABC" -> "C" in memory only
		q2.handleKey(key(xiew::Key::Escape));
		check(q2.dialog() == xiew::Dialog::Quit,
			"modified quit asks before exiting");
		q2.handleKey(ch(U'n'));
		check(q2.quitRequested(), "Quit dialog N quits discarding");
		{
			xiew::Editor back;
			check(back.openFile(quitPath) && back.byteAt(0) == 'A' &&
				back.size() == 3,
				"N leaves the file unchanged on disk");
		}
		// Y: save then quit.
		xiew::Editor q3;
		q3.setViewport(16, 24);
		check(q3.openFile(quitPath), "reopen for quit-save");
		deleteHeadBlock(q3, 1);
		q3.handleKey(key(xiew::Key::Escape));
		check(q3.dialog() == xiew::Dialog::Quit, "quit dialog again");
		q3.handleKey(ch(U'y'));
		check(q3.quitRequested(), "Quit dialog Y quits after saving");
		{
			xiew::Editor back;
			check(back.openFile(quitPath) && back.byteAt(0) == 'C' &&
				back.size() == 1,
				"Y persists the current buffer to disk");
		}
		// Esc cancels the quit entirely.
		xiew::Editor q4;
		q4.setViewport(16, 24);
		check(q4.openFile(quitPath), "reopen for quit-cancel");
		deleteHeadBlock(q4, 0); // delete the only byte
		q4.handleKey(key(xiew::Key::Escape));
		check(q4.dialog() == xiew::Dialog::Quit, "quit dialog third time");
		q4.handleKey(key(xiew::Key::Escape));
		check(q4.dialog() == xiew::Dialog::None && !q4.quitRequested(),
			"Quit dialog Esc cancels");
		fs::remove(quitPath, ec);
	}

	// Text wrap + line-feed modes and Xlat tables.
	{
		xiew::Editor t;
		t.setViewport(8, 24);
		check(t.openFile(samplePath), "open file for text wrap");
		t.handleKey(key(xiew::Key::Enter)); // Code
		t.handleKey(key(xiew::Key::Enter)); // Text
		// Wrap=Auto: this sample is mostly binary bytes, so
		// Wrap starts on; make sure it is on either way.
		if (!t.textWrap())
			t.handleKey(key(xiew::Key::F2)); // Wrap on
		check(t.textWrap(), "Text F2 enables wrap");
		auto wlines = t.visibleLines();
		check(!wlines.empty() && wlines[0].text.find("Aello") != std::string::npos,
			"wrap first row shows the line start");
		t.setCursorOffset(20);
		t.handleKey(key(xiew::Key::Home));
		check(t.cursorOffset() == 16, "wrap Home goes to wrapped row start");
		t.handleKey(key(xiew::Key::End));
		check(t.cursorOffset() == 21, "wrap End goes to content end");
		t.handleKey(key(xiew::Key::F6)); // LnFeed -> CRLF
		check(t.textLineFeedMode() == 1, "Text F6 cycles line-feed mode");
		t.handleKey(key(xiew::Key::F6)); // -> CR
		t.handleKey(key(xiew::Key::F6)); // -> LF
		t.handleKey(key(xiew::Key::F2)); // Wrap off
		check(!t.textWrap(), "Text F2 unwraps");
		// Xlat: Alt+F8 select CP437; byte 0x82 renders as é (UTF-8).
		xiew::KeyEvent af8 = key(xiew::Key::F8);
		af8.alt = true;
		t.handleKey(af8);
		check(t.dialog() == xiew::Dialog::Xlat, "Alt+F8 opens Xlat dialog");
		t.handleKey(key(xiew::Key::Down)); // CP437
		t.handleKey(key(xiew::Key::Enter));
		check(t.xlatIndex() == 1, "Xlat CP437 selected");
		check(t.xlatGlyph(0x82) == std::string("\xC3\xA9"),
			"CP437 glyph for 0x82 is é");
		// Text view renders CP437 glyphs for bytes >= 0x80.
		writeBytes(samplePath + ".xlat", { 0x41, 0x82, 0x81, 0x0A });
		check(t.openFile(samplePath + ".xlat"), "open xlat probe file");
		auto xlines = t.visibleLines();
		bool sawGlyph = false;
		for (const auto& l : xlines)
			if (l.text.find("\xC3\xA9") != std::string::npos
				&& l.text.find("\xC3\xBC") != std::string::npos)
				sawGlyph = true;
		check(sawGlyph, "Text view renders CP437 glyphs");
		// Search text converts through the active table (CP437):
		// typing é (U+00E9) finds byte 0x82 at offset 1.
		t.setCursorOffset(0);
		t.handleKey(key(xiew::Key::F7));
		t.handleKey(ch(U'\u00E9'));
		t.handleKey(key(xiew::Key::Enter));
		check(t.cursorOffset() == 1,
			"F7 text search converts via CP437");
		// Xlat chart (F9): preview grid, colour cycling, table switch.
		{
			xiew::KeyEvent af8b = key(xiew::Key::F8);
			af8b.alt = true;
			t.handleKey(af8b); // Xlat dialog, CP437 selected
			t.handleKey(key(xiew::Key::F9));
			check(t.dialog() == xiew::Dialog::XlatChart &&
				t.xlatChartTable() == 1 &&
				t.dialogText().find("Table: CP437") != std::string::npos &&
				t.dialogText().find("80:") != std::string::npos &&
				t.dialogText().find("\xC3\xA9") != std::string::npos,
				"Xlat chart shows CP437 grid");
			t.handleKey(key(xiew::Key::Right)); // fg White->Black
			t.handleKey(key(xiew::Key::Up)); // bg Blue->Green
			check(t.dialogText().find("fg: Black") != std::string::npos &&
				t.dialogText().find("bg: Green") != std::string::npos,
				"Xlat chart arrows cycle colours");
			t.handleKey(key(xiew::Key::PageDown)); // -> Latin1
			bool latin = t.xlatChartTable() == 2 &&
				t.dialogText().find("Table: Latin1") != std::string::npos;
			t.handleKey(key(xiew::Key::PageUp)); // back to CP437
			check(latin && t.xlatChartTable() == 1,
				"Xlat chart PgUp/PgDn switch tables");
			t.handleKey(key(xiew::Key::Escape));
			check(t.dialog() == xiew::Dialog::Xlat,
				"Xlat chart Esc returns to table list");
			// Custom codepage (F4, Unicode only): remap U+008E
			// through CP437 (byte 0x8E -> Ä) in Unicode text.
			t.handleKey(key(xiew::Key::Down));
			t.handleKey(key(xiew::Key::Down));
			t.handleKey(key(xiew::Key::Down)); // Unicode Even
			t.handleKey(key(xiew::Key::F4));
			bool cpSet = t.xlatCustomCodepage() == 1;
			t.handleKey(key(xiew::Key::Enter));
			check(cpSet && t.xlatIndex() == 4,
				"Xlat F4 sets custom codepage (CP437)");
			writeBytes(samplePath + ".xlat2",
				{ 0x8E, 0x00, 0x41, 0x00, 0x0A });
			check(t.openFile(samplePath + ".xlat2"),
				"open unicode probe file");
			bool sawAe = false;
			for (const auto& l : t.visibleLines())
				if (l.text.find("\xC3\x84") != std::string::npos)
					sawAe = true;
			check(sawAe,
				"Unicode text remaps via custom codepage");
			// F4 on a non-Unicode table is a no-op.
			xiew::KeyEvent af8c = key(xiew::Key::F8);
			af8c.alt = true;
			t.handleKey(af8c);
			t.handleKey(key(xiew::Key::Home));
			t.handleKey(key(xiew::Key::F4));
			check(t.xlatCustomCodepage() == 1,
				"Xlat F4 ignored for non-Unicode tables");
			t.handleKey(key(xiew::Key::Escape));
		}
	}

	// Ctrl+F5 Base (input/change base offset).
	{
		xiew::Editor og;
		og.setViewport(16, 24);
		check(og.openFile(samplePath + ".exe"), "open PE for Base");
		og.setCursorOffset(0x300);
		xiew::KeyEvent cf5 = key(xiew::Key::F5);
		cf5.ctrl = true;
		og.handleKey(cf5);
		check(og.dialog() == xiew::Dialog::Base,
			"Ctrl+F5 opens Base dialog");
		og.handleKey(cf5); // inside: base makes current display 0
		check(og.dialog() == xiew::Dialog::None &&
			og.baseOffset() == -0x300,
			"Ctrl+F5 in Base sets base to -current offset");
		og.setCursorOffset(0x200);
		{
			auto lines = og.visibleLines();
			check(!lines.empty() &&
				lines[0].displayOffset ==
					static_cast<int64_t>(lines[0].offset) - 0x300,
				"gutter display offset includes base");
		}
		og.handleKey(cf5); // reopen Base dialog
		for (char c2 : std::string("1000"))
			og.handleKey(ch(static_cast<char32_t>(c2)));
		og.handleKey(key(xiew::Key::Enter));
		check(og.baseOffset() == 0x1000,
			"Base dialog Enter sets typed base");
		// SavSta persists the base too.
		{
			namespace fs = std::filesystem;
			std::error_code ec;
			std::string sav = samplePath + ".exe.sav";
			fs::remove(sav, ec);
			og.handleKey(cf5); // reopen (prefill 1000)
			og.handleKey(key(xiew::Key::Escape));
			xiew::KeyEvent cf10 = key(xiew::Key::F10);
			cf10.ctrl = true;
			og.handleKey(cf10); // SavSta prompt
			og.handleKey(key(xiew::Key::Enter)); // default name
			xiew::Editor ld2;
			ld2.setViewport(16, 24);
			ld2.applyCommandLine(
				{ "/SAV=" + sav, samplePath + ".exe" });
			check(ld2.openFile(samplePath + ".exe") &&
				ld2.baseOffset() == 0x1000,
				"/SAV= restores base offset");
			fs::remove(sav, ec);
		}
		// Goto *XX: cursor stays, base makes it display XX.
		og.setCursorOffset(0x200);
		og.handleKey(key(xiew::Key::F5));
		for (char c2 : std::string("*50"))
			og.handleKey(ch(static_cast<char32_t>(c2)));
		og.handleKey(key(xiew::Key::Enter));
		check(og.baseOffset() == 0x50 - 0x200 &&
			og.cursorOffset() == 0x200,
			"Goto *XX sets base so cursor displays XX");
		// List selection: Home -> first history entry, Enter applies.
		og.handleKey(cf5);
		og.handleKey(key(xiew::Key::Home));
		og.handleKey(key(xiew::Key::Enter));
		check(og.baseOffset() == -0x300,
			"Base list Home+Enter selects first history base");
		// This at raw offset 0: value stays 0 but based
		// display mode engages (gutter switches from VA to
		// based file offsets), matching hiew32.
		og.setCursorOffset(0);
		og.handleKey(cf5);
		og.handleKey(cf5);
		check(og.baseOffset() == 0 && og.baseActive(),
			"This at offset 0 activates base mode with value 0");
		{
			auto lines = og.visibleLines();
			check(!lines.empty() &&
				lines[0].displayAddress == lines[0].offset,
				"based gutter at zero base shows file offsets");
		}
		// F6 in the Base dialog: restore VA display (xiew
		// extension; Hiew has no such key).
		og.handleKey(cf5); // reopen Base dialog
		og.handleKey(key(xiew::Key::F6));
		check(og.dialog() == xiew::Dialog::None &&
			og.baseOffset() == 0 && !og.baseActive(),
			"Base dialog F6 restores VA display");
		{
			auto lines = og.visibleLines();
			check(!lines.empty() &&
				lines[0].displayAddress != lines[0].offset,
				"gutter back to VA display after F6");
		}
	}

	// Command-line /o switches + edit-mode F12 Names window.
	{
		xiew::Editor sw;
		sw.setViewport(16, 24);
		sw.applyCommandLine({ "/oc=oep", samplePath + ".exe",
			"/opt/data.bin" });
		check(sw.argFiles().size() == 2 &&
			sw.argFiles()[0] == samplePath + ".exe" &&
			sw.argFiles()[1] == "/opt/data.bin",
			"applyCommandLine filters switches, keeps paths");
		check(!sw.versionRequested(),
			"no versionRequested without -v/--version");
		sw.applyCommandLine({ "-v" });
		check(sw.versionRequested() && sw.argFiles().empty(),
			"-v sets versionRequested, not a file");
		sw.applyCommandLine({ "--version", samplePath });
		check(sw.versionRequested() &&
			sw.argFiles().size() == 1 &&
			sw.argFiles()[0] == samplePath,
			"--version sets flag, keeps files");
		sw.applyCommandLine({ samplePath });
		check(!sw.versionRequested(),
			"versionRequested resets on reparse");
		check(sw.openFile(samplePath + ".exe"),
			"open PE via /oc=oep");
		check(sw.mode() == xiew::Mode::Disasm &&
			sw.cursorOffset() == 0x200,
			"/oc=oep opens code view at entry point");
		sw.handleKey(key(xiew::Key::F3)); // edit mode
		sw.handleKey(key(xiew::Key::F12));
		check(sw.dialog() == xiew::Dialog::Names,
			"edit-mode F12 opens Names window");
		sw.handleKey(key(xiew::Key::Escape));
	}

	// Shift+F11 hex width + '/' line begin, Ctrl+F10 SavSta
	// + /SAV= restore, Alt+P screen text, Shift+F4 hexdump.
	{
		namespace fs = std::filesystem;
		const std::string savPath = samplePath + ".sav";
		std::error_code ec;
		fs::remove(savPath, ec);
		xiew::Editor hf;
		hf.setViewport(16, 24);
		check(hf.openFile(samplePath),
			"open file for Shift+F11/state tests");
		check(!hf.hexFixedWidth(),
			"hex width adaptive by default");
		xiew::KeyEvent sf11 = key(xiew::Key::F11);
		sf11.shift = true;
		hf.handleKey(sf11);
		check(hf.hexFixedWidth(),
			"Shift+F11 fixes hex width 16 (Hex)");
		hf.handleKey(sf11);
		check(!hf.hexFixedWidth(),
			"Shift+F11 back to adaptive width");
		hf.setCursorOffset(5);
		hf.handleKey(ch(U'/'));
		check(hf.cursorOffset() == 0,
			"'/' in Hex goes to line begin");
		hf.handleKey(ch(U'/'));
		check(hf.cursorOffset() == 5,
			"'/' in Hex returns to old cursor");
		xiew::KeyEvent altP = ch(U'p');
		altP.alt = true;
		hf.handleKey(altP);
		auto screenClip = hf.takeClipboardRequest();
		check(screenClip &&
			screenClip->find("00000000:") != std::string::npos,
			"Alt+P copies screen text to clipboard");
		hf.setCursorOffset(0);
		hf.handleKey(ch(U'*'));
		for (int i = 0; i < 20; ++i)
			hf.handleKey(key(xiew::Key::Right));
		xiew::KeyEvent sf4 = key(xiew::Key::F4);
		sf4.shift = true;
		hf.handleKey(sf4);
		auto dumpClip = hf.takeClipboardRequest();
		check(dumpClip &&
			dumpClip->find("00000000:") != std::string::npos &&
			dumpClip->find("00000010:") != std::string::npos,
			"Shift+F4 copies marked block as hexdump");
		hf.setCursorOffset(7);
		hf.handleKey(ch(U'+')); // bookmark at 7 (Hex view)
		hf.handleKey(key(xiew::Key::Enter)); // Hex -> Disasm
		hf.handleKey(key(xiew::Key::Enter)); // Disasm -> Text
		xiew::KeyEvent cf10 = key(xiew::Key::F10);
		cf10.ctrl = true;
		hf.handleKey(cf10);
		check(hf.dialog() == xiew::Dialog::SaveState,
			"Ctrl+F10 opens SaveState dialog");
		hf.handleKey(key(xiew::Key::Enter)); // default <file>.sav
		check(fs::exists(savPath, ec),
			"Ctrl+F10 saved state file");
		xiew::Editor ld;
		ld.setViewport(16, 24);
		ld.applyCommandLine({ "/SAV=" + savPath, samplePath });
		check(ld.openFile(samplePath), "open file with /SAV= state");
		check(ld.mode() == xiew::Mode::Text &&
			ld.cursorOffset() == 7,
			"/SAV= restores mode and cursor");
		ld.handleKey(key(xiew::Key::Enter)); // Text -> Hex
		ld.setCursorOffset(0);
		ld.handleKey(ch(U'-'));
		check(ld.cursorOffset() == 7, "/SAV= restores bookmarks");
		fs::remove(savPath, ec);
	}

	// $ in Goto (calculator result), Alt+B beeps, Ctrl+Alt Info.
	{
		xiew::Editor gv;
		gv.setViewport(16, 24);
		check(gv.openFile(samplePath), "open file for $ goto/beeps/info");
		xiew::KeyEvent eq = ch(U'=');
		eq.alt = true;
		gv.handleKey(eq); // Alt+= calculator
		gv.handleKey(ch(U'1'));
		gv.handleKey(ch(U'0')); // hex 0x10
		gv.handleKey(key(xiew::Key::Enter));
		check(gv.calcValue() == 0x10, "calculator set 0x10 for $ goto");
		gv.handleKey(key(xiew::Key::Escape)); // close calculator
		gv.handleKey(key(xiew::Key::F5));
		gv.handleKey(ch(U'$'));
		gv.handleKey(key(xiew::Key::Enter));
		check(gv.cursorOffset() == 0x10,
			"$ in Goto jumps to calculator result");
		gv.handleKey(key(xiew::Key::F5));
		gv.handleKey(ch(U'+'));
		gv.handleKey(ch(U'$'));
		gv.handleKey(key(xiew::Key::Enter));
		check(gv.cursorOffset() == 0x20,
			"+$ in Goto jumps relative by calculator result");
		xiew::KeyEvent altB = ch(U'b');
		altB.alt = true;
		gv.handleKey(altB);
		check(!gv.beepsEnabled() && !gv.takeBeepRequest(),
			"Alt+B disables beeps");
		gv.handleKey(altB);
		check(gv.beepsEnabled() && gv.takeBeepRequest(),
			"Alt+B enables beeps with confirmation beep");
		xiew::KeyEvent ctrlAlt = ch(U'i');
		ctrlAlt.ctrl = true;
		ctrlAlt.alt = true;
		gv.handleKey(ctrlAlt);
		check(gv.dialog() == xiew::Dialog::Info,
			"Ctrl+Alt opens Info dialog");
		check(gv.dialogText().find(
			std::string("xiew ") + xiew::kVersion) != std::string::npos,
			"Info shows xiew version");
		gv.handleKey(key(xiew::Key::Escape));
		check(gv.dialog() == xiew::Dialog::None,
			"Esc closes Info dialog");
	}

	// Ctrl+F7 FindOtherByte, Alt+F9 ScanStep, Alt+F11 Naked,
	// Alt+D/I/T/L Code display toggles.
	{
		xiew::Editor ov;
		ov.setViewport(16, 24);
		check(ov.openFile(samplePath), "open file for Other/toggles");
		uint8_t first = ov.byteAt(0);
		size_t expectOther = ov.size();
		for (size_t i = 1; i < ov.size(); ++i)
			if (ov.byteAt(i) != first) { expectOther = i; break; }
		xiew::KeyEvent cf7 = key(xiew::Key::F7);
		cf7.ctrl = true;
		ov.handleKey(cf7);
		check(ov.cursorOffset() == expectOther,
			"Ctrl+F7 finds next different byte");
		ov.handleKey(key(xiew::Key::Enter)); // -> Code view
		check(ov.mode() == xiew::Mode::Disasm, "Code view for toggles");
		check(ov.scanStepCommand(), "ScanStep defaults to command");
		xiew::KeyEvent af9 = key(xiew::Key::F9);
		af9.alt = true;
		ov.handleKey(af9);
		check(!ov.scanStepCommand(), "Alt+F9 switches to byte step");
		ov.handleKey(af9);
		check(ov.scanStepCommand(), "Alt+F9 switches back to command");
		xiew::KeyEvent af11 = key(xiew::Key::F11);
		af11.alt = true;
		ov.handleKey(af11);
		check(ov.naked(), "Alt+F11 naked on");
		ov.handleKey(af11);
		check(!ov.naked(), "Alt+F11 naked off");
		auto altChar = [&](char32_t c) {
			xiew::KeyEvent e = ch(c);
			e.alt = true;
			ov.handleKey(e);
		};
		check(ov.signDisplacement() && ov.shortImmed() &&
			!ov.signImmediate() && !ov.highlightCodePart(),
			"Alt+D/I/T/L defaults match hiew8.ini");
		altChar(U'd');
		check(!ov.signDisplacement(), "Alt+D toggles sign displacement");
		altChar(U'i');
		check(ov.signImmediate(), "Alt+I toggles sign immediate");
		altChar(U't');
		check(!ov.shortImmed(), "Alt+T toggles short immediate");
		altChar(U'l');
		check(ov.highlightCodePart(), "Alt+L toggles code highlight");
		altChar(U'd'); altChar(U'i'); altChar(U't'); altChar(U'l');
		// Formatter-level effects (Capstone-backed decode).
		xiew::Disassembler dis;
		const uint8_t movImm[] = { 0xB8, 0xF0, 0xFF, 0xFF, 0xFF };
		auto immOff = dis.decodeArch(movImm, sizeof(movImm), 0x400000,
			xiew::DisasmArch::X86, 64, false, false, true, true);
		auto immOn = dis.decodeArch(movImm, sizeof(movImm), 0x400000,
			xiew::DisasmArch::X86, 64, false, true, true, true);
		check(immOff.operands.find("0FFFFFFF0") != std::string::npos,
			"signImmediate off prints unsigned imm32");
		check(immOn.operands.find("-10") != std::string::npos,
			"signImmediate on prints -10 imm32");
		const uint8_t movSmall[] = { 0xB8, 0x05, 0x00, 0x00, 0x00 };
		auto smallOn = dis.decodeArch(movSmall, sizeof(movSmall),
			0x400000, xiew::DisasmArch::X86, 64, false,
			false, true, true);
		auto smallOff = dis.decodeArch(movSmall, sizeof(movSmall),
			0x400000, xiew::DisasmArch::X86, 64, false,
			false, true, false);
		check(smallOn.operands.find(",5") != std::string::npos &&
			smallOn.operands.find("000000005") == std::string::npos,
			"shortImmed on prints minimal imm");
		check(smallOff.operands.find("000000005") != std::string::npos,
			"shortImmed off pads imm to full width");
		const uint8_t movDisp[] = { 0x48, 0x8B, 0x45, 0xF0 };
		auto dispOn = dis.decodeArch(movDisp, sizeof(movDisp), 0x400000,
			xiew::DisasmArch::X86, 64, false, false, true, true);
		auto dispOff = dis.decodeArch(movDisp, sizeof(movDisp), 0x400000,
			xiew::DisasmArch::X86, 64, false, false, false, true);
		check(dispOn.operands.find("[-010]") != std::string::npos,
			"signDisplacement on prints [-010]");
		check(dispOff.operands.find("[010]") != std::string::npos &&
			dispOff.operands.find("[-") == std::string::npos,
			"signDisplacement off drops disp sign");
		// Alt+L colors the cursor's instruction run.
		xiew::Editor hl;
		hl.setViewport(16, 24);
		check(hl.openFile(samplePath + ".exe"), "open PE for Alt+L");
		hl.gotoEntryPoint();
		hl.handleKey(key(xiew::Key::Enter)); // may already be Code
		if (hl.mode() == xiew::Mode::Hex)
			hl.handleKey(key(xiew::Key::Enter));
		check(hl.mode() == xiew::Mode::Disasm, "PE in Code view");
		xiew::KeyEvent altL = ch(U'l');
		altL.alt = true;
		hl.handleKey(altL);
		bool anyHighlight = false;
		for (const auto& line : hl.visibleLines())
			for (int c : line.colors)
				if (c == 13)
					anyHighlight = true;
		check(anyHighlight, "Alt+L highlights cursor code run");
	}

	// Prompt PgUp clears the line (StringEdit); shiftScreen
	// (Ctrl+drag backend): Hex shifts cursor with the column
	// shift inside its row.
	{
		xiew::Editor pg;
		pg.setViewport(16, 24);
		check(pg.openFile(samplePath),
			"open file for prompt PgUp/shiftScreen");
		pg.handleKey(key(xiew::Key::F5));
		pg.handleKey(ch(U'1'));
		pg.handleKey(ch(U'0'));
		pg.handleKey(key(xiew::Key::PageUp));
		pg.handleKey(ch(U'5'));
		pg.handleKey(key(xiew::Key::Enter));
		check(pg.cursorOffset() == 5,
			"prompt PgUp clears input before Goto");
		pg.setCursorOffset(4);
		pg.shiftScreen(4);
		check(pg.cursorOffset() == 8,
			"shiftScreen(+4) moves Hex cursor with shift");
		pg.shiftScreen(-20);
		check(pg.cursorOffset() == 4,
			"shiftScreen clamps shift at 0, cursor follows");
	}

	// Command-line /o action forms, /s, /INI=, unknown /o.
	{
		xiew::Editor cl;
		cl.setViewport(16, 24);
		cl.applyCommandLine({ "/oc=END", samplePath });
		check(cl.openFile(samplePath) &&
			cl.cursorOffset() == cl.size() - 1,
			"/oc=END opens at end of file");
		cl.applyCommandLine({ "/oh=5", samplePath });
		check(cl.openFile(samplePath) && cl.cursorOffset() == 5,
			"/oh=5 opens at offset 5");
		cl.applyCommandLine({ "/s", "/INI=foo.ini", "/ox",
			samplePath });
		check(cl.argFiles().size() == 1 &&
			cl.argFiles()[0] == samplePath,
			"/s, /INI= and unknown /o are not file arguments");
		// /s: Files filter also matches subdirectory files.
		namespace fs = std::filesystem;
		std::error_code ec;
		fs::path savedCwd = fs::current_path(ec);
		fs::path root = fs::path(samplePath).parent_path();
		if (root.empty())
			root = ".";
		fs::path dir = root / "xiew_subdir_test";
		fs::remove_all(dir, ec);
		fs::create_directories(dir / "sub", ec);
		writeBytes((dir / "matchme.txt").string(), { 'a' });
		writeBytes((dir / "sub" / "nested.txt").string(), { 'b' });
		xiew::Editor sd;
		sd.setViewport(16, 24);
		sd.applyCommandLine({ "/s", (dir / "matchme.txt").string() });
		check(sd.openFile((dir / "matchme.txt").string()),
			"open file for /s subdir search");
		fs::current_path(dir, ec);
		sd.handleKey(key(xiew::Key::F9));
		sd.handleKey(key(xiew::Key::F10)); // Filter prompt
		for (char c2 : std::string("*.txt"))
			sd.handleKey(ch(static_cast<char32_t>(c2)));
		sd.handleKey(key(xiew::Key::Enter));
		bool sawNested = false;
		for (const auto& e : sd.fileList())
			if (e.name.find("nested") != std::string::npos)
				sawNested = true;
		check(sawNested, "/s filter finds subdirectory files");
		fs::current_path(savedCwd, ec);
		fs::remove_all(dir, ec);
	}

	// OldHdr F11/F12 Prev/Next MZ headers (paragraph aligned).
	{
		namespace fs = std::filesystem;
		std::error_code ec;
		std::string exePath = samplePath + ".exe";
		std::vector<uint8_t> bytes;
		{
			FILE* f = std::fopen(exePath.c_str(), "rb");
			check(f != nullptr, "read PE for MZ Prev/Next");
			if (f) {
				std::fseek(f, 0, SEEK_END);
				long sz = std::ftell(f);
				std::fseek(f, 0, SEEK_SET);
				bytes.resize(static_cast<size_t>(sz));
				size_t got = sz > 0 ? std::fread(
					bytes.data(), 1, bytes.size(), f) : 0;
				(void)got;
				std::fclose(f);
			}
		}
		if (bytes.size() < 0x402)
			bytes.resize(0x402, 0);
		bytes[0x400] = 'M';
		bytes[0x401] = 'Z';
		check(writeBytes(exePath, bytes), "plant overlay MZ header");
		xiew::Editor oh;
		oh.setViewport(16, 24);
		check(oh.openFile(exePath), "open PE for OldHdr Prev/Next");
		oh.handleKey(key(xiew::Key::F8)); // fields page
		oh.handleKey(key(xiew::Key::F8)); // -> OldHdr page 10
		check(oh.dialogText().find("MZ header at 00000000") !=
			std::string::npos, "OldHdr starts at offset 0");
		oh.handleKey(key(xiew::Key::F12)); // Next
		check(oh.dialogText().find("MZ header at 00000400") !=
			std::string::npos, "OldHdr F12 goes to next MZ header");
		oh.handleKey(key(xiew::Key::F11)); // Prev
		check(oh.dialogText().find("MZ header at 00000000") !=
			std::string::npos, "OldHdr F11 goes to previous MZ header");
		oh.handleKey(key(xiew::Key::Escape));
		oh.handleKey(key(xiew::Key::Escape));
	}

	// Alt+F12 local (section-relative) name vs Shift+F12 global.
	{
		xiew::Editor ln;
		ln.setViewport(16, 24);
		check(ln.openFile(samplePath + ".exe"),
			"open PE for local names");
		ln.setCursorOffset(0x200); // .text start in PE fixture
		xiew::KeyEvent af12 = key(xiew::Key::F12);
		af12.alt = true;
		ln.handleKey(af12);
		check(ln.dialog() == xiew::Dialog::NameEdit,
			"Alt+F12 opens NameEdit (local)");
		for (char c2 : std::string("localfunc"))
			ln.handleKey(ch(static_cast<char32_t>(c2)));
		ln.handleKey(key(xiew::Key::Enter));
		check(ln.nameAt(0x200) == "localfunc",
			"Alt+F12 stores section-local name");
		xiew::KeyEvent sf12 = key(xiew::Key::F12);
		sf12.shift = true;
		ln.handleKey(sf12);
		for (int i = 0; i < 16; ++i)
			ln.handleKey(key(xiew::Key::Backspace));
		for (char c2 : std::string("globalfunc"))
			ln.handleKey(ch(static_cast<char32_t>(c2)));
		ln.handleKey(key(xiew::Key::Enter));
		check(ln.nameAt(0x200) == "globalfunc",
			"Shift+F12 global name wins over local");
	}

	// Esc quits without touching mtime; F10 touches it.
	{
		namespace fs = std::filesystem;
		std::error_code ec;
		auto past = fs::file_time_type::clock::now() -
			std::chrono::hours(48);
		fs::last_write_time(samplePath, past, ec);
		auto storedPast = fs::last_write_time(samplePath, ec);
		xiew::Editor tq;
		tq.setViewport(16, 24);
		check(tq.openFile(samplePath), "open file for touch test");
		tq.handleKey(key(xiew::Key::Escape));
		check(tq.quitRequested() &&
			fs::last_write_time(samplePath, ec) == storedPast,
			"Esc quits without saving timestamp");
		fs::last_write_time(samplePath, past, ec);
		storedPast = fs::last_write_time(samplePath, ec);
		xiew::Editor tq2;
		tq2.setViewport(16, 24);
		check(tq2.openFile(samplePath), "reopen for F10 touch");
		tq2.handleKey(key(xiew::Key::F10));
		check(tq2.quitRequested() &&
			fs::last_write_time(samplePath, ec) > past,
			"F10 quits with saving timestamp (touch)");
		fs::last_write_time(samplePath,
			fs::file_time_type::clock::now(), ec);
	}

	// Prompt cursor editing, Alt+? wildcard, FastKey, Sta___.
	{
		xiew::Editor pf;
		pf.setViewport(16, 24);
		check(pf.openFile(samplePath + ".exe"),
			"open PE for prompt cursor tests");
		pf.handleKey(key(xiew::Key::F5)); // Goto prompt
		pf.handleKey(ch(U'1'));
		pf.handleKey(ch(U'0'));
		check(pf.dialogInput() == "10" && pf.promptCursor() == 2,
			"prompt typing appends, cursor at end");
		pf.handleKey(key(xiew::Key::Left));
		pf.handleKey(ch(U'5'));
		check(pf.dialogInput() == "150" && pf.promptCursor() == 2,
			"prompt insert at cursor");
		pf.handleKey(key(xiew::Key::Insert)); // overstrike
		check(!pf.promptInsert(), "prompt Insert toggles overstrike");
		pf.handleKey(ch(U'9'));
		check(pf.dialogInput() == "159" && pf.promptCursor() == 3,
			"prompt overstrike replaces char at cursor");
		pf.handleKey(key(xiew::Key::Insert)); // back to insert
		pf.handleKey(key(xiew::Key::Home));
		xiew::KeyEvent altX = ch(U'x');
		altX.alt = true;
		pf.handleKey(altX);
		check(pf.dialogInput().empty(),
			"Alt+X truncates prompt at cursor");
		pf.pasteIntoPrompt("a\r\nb\tc");
		check(pf.dialogInput() == "a b c" && pf.promptCursor() == 5,
			"pasteIntoPrompt inserts sanitized text at cursor");
		pf.handleKey(key(xiew::Key::Escape));
		// Alt+? inserts the any-byte wildcard in Search.
		pf.setCursorOffset(5);
		pf.handleKey(key(xiew::Key::F7));
		xiew::KeyEvent altQ = ch(U'?');
		altQ.alt = true;
		pf.handleKey(altQ);
		check(pf.dialogInput() == "??",
			"Alt+? inserts any-byte wildcard ??");
		pf.handleKey(key(xiew::Key::Enter));
		check(pf.cursorOffset() == 6,
			"search ?? matches any byte at cursor+1");
		// FastKey + keep-state in a controlled directory.
		namespace fs = std::filesystem;
		std::error_code ec;
		fs::path savedCwd = fs::current_path(ec);
		fs::path root = fs::path(samplePath).parent_path();
		if (root.empty())
			root = ".";
		fs::path dir = root / "xiew_fastkey_test";
		fs::remove_all(dir, ec);
		fs::create_directories(dir, ec);
		writeBytes((dir / "f1.bin").string(),
			std::vector<uint8_t>(100, 'A'));
		writeBytes((dir / "f2.bin").string(),
			std::vector<uint8_t>(20, 'B'));
		writeBytes((dir / "f3.bin").string(),
			std::vector<uint8_t>(20, 'C'));
		xiew::Editor fk;
		fk.setViewport(16, 24);
		check(fk.openFile((dir / "f1.bin").string()),
			"open f1 for FastKey");
		fs::current_path(dir, ec);
		fk.setCursorOffset(7);
		fk.handleKey(key(xiew::Key::F9)); // Files dialog (cwd)
		xiew::KeyEvent cf9 = key(xiew::Key::F9);
		cf9.ctrl = true;
		fk.handleKey(cf9); // Sta___ on
		fk.handleKey(key(xiew::Key::Down));
		fk.handleKey(key(xiew::Key::Down)); // -> f2.bin
		fk.handleKey(key(xiew::Key::Enter));
		check(fk.cursorOffset() == 7,
			"keep-state on: new file inherits cursor");
		// Tab completion on typed prefix "f2" selects f2.bin.
		fk.handleKey(key(xiew::Key::F9));
		fk.handleKey(ch(U'f'));
		fk.handleKey(ch(U'2'));
		fk.handleKey(key(xiew::Key::Tab));
		{
			auto lst = fk.fileList();
			size_t si = fk.filesSelectedIndex();
			check(si < lst.size() &&
				lst[si].name.find("f2") != std::string::npos,
				"FastKey Tab completes typed prefix");
		}
		// '*' repeats the last quick-search char ('2' typed
		// last -> no match far away; type 'f' then '*').
		fk.handleKey(ch(U'f')); // jump to next f-file after f2
		fk.handleKey(ch(U'*')); // repeat 'f' -> wraps to f1
		{
			auto lst = fk.fileList();
			size_t si = fk.filesSelectedIndex();
			check(si < lst.size() &&
				lst[si].name.find("f1") != std::string::npos,
				"FastKey * repeats last search char");
		}
		fk.handleKey(key(xiew::Key::Escape));
		fs::current_path(savedCwd, ec);
		fs::remove_all(dir, ec);
	}

	// Paged large-file mode (>16MiB sparse fixture).
	{
		namespace fs = std::filesystem;
		std::error_code ec;
		std::string bigPath = samplePath + ".big";
		fs::remove(bigPath, ec);
		{
			std::ofstream out(bigPath,
				std::ios::binary | std::ios::trunc);
			out.seekp(20 * 1024 * 1024 - 4);
			out.write("END!", 4);
			out.seekp(5 * 1024 * 1024);
			out.write("HELLO", 5);
		}
		xiew::Document doc;
		check(doc.load(bigPath) && doc.isPaged() &&
			doc.size() == 20 * 1024 * 1024,
			"large file loads in paged mode");
		check(doc.byteAt(5 * 1024 * 1024) == 'H' &&
			doc.byteAt(20 * 1024 * 1024 - 1) == '!',
			"paged byteAt reads sparse ends");
		uint8_t rbuf[5] = {};
		check(doc.readRange(5 * 1024 * 1024, rbuf, 5) == 5 &&
			std::memcmp(rbuf, "HELLO", 5) == 0,
			"paged readRange");
		auto snap = doc.snapshot();
		doc.setByte(5 * 1024 * 1024, 'X');
		check(doc.byteAt(5 * 1024 * 1024) == 'X' &&
			doc.restoreSnapshot(snap) &&
			doc.byteAt(5 * 1024 * 1024) == 'H',
			"paged snapshot/restore around setByte");
		check(!doc.modified(),
			"restoreSnapshot restores the modified flag");
		doc.insertBytesAt(10, std::vector<uint8_t>{ 'Z', 'Z' });
		check(doc.size() == 20 * 1024 * 1024 + 2 &&
			doc.byteAt(10) == 'Z' && doc.byteAt(12) == 0,
			"paged insertBytesAt");
		doc.eraseRange(10, 2);
		check(doc.size() == 20 * 1024 * 1024,
			"paged eraseRange restores size");
		doc.setByte(20 * 1024 * 1024 - 1, '?');
		check(doc.save() && !doc.modified(), "paged save");
		xiew::Document doc2;
		check(doc2.load(bigPath) &&
			doc2.byteAt(20 * 1024 * 1024 - 1) == '?' &&
			doc2.byteAt(5 * 1024 * 1024) == 'H',
			"paged save round-trip reload");
		// Regression (review C1): structural edit + same-file
		// save must remap file pieces; a copy (cache cleared,
		// stream reopened) must still read the right bytes,
		// and a second save must not corrupt the file.
		doc2.insertBytesAt(0, std::vector<uint8_t>{ 'Z', 'Z' });
		check(doc2.save(), "paged insert-at-0 save");
		{
			xiew::Document doc3 = doc2; // copy: cache cleared
			check(doc3.byteAt(0) == 'Z' &&
				doc3.byteAt(2) == 0 &&
				doc3.byteAt(5 * 1024 * 1024 + 2) == 'H' &&
				doc3.byteAt(20 * 1024 * 1024 + 1) == '?',
				"paged pieces remapped after same-file save (C1)");
			check(doc3.save(), "paged second save after copy");
			xiew::Document doc4;
			check(doc4.load(bigPath) &&
				doc4.byteAt(2) == 0 &&
				doc4.byteAt(5 * 1024 * 1024 + 2) == 'H' &&
				doc4.byteAt(20 * 1024 * 1024 + 1) == '?',
				"paged file intact after second save (C1)");
		}
		xiew::Editor pe2;
		pe2.setViewport(16, 24);
		check(pe2.openFile(bigPath), "open paged file in editor");
		pe2.handleKey(key(xiew::Key::F7));
		for (char c2 : std::string("HELLO"))
			pe2.handleKey(ch(static_cast<char32_t>(c2)));
		pe2.handleKey(key(xiew::Key::Enter));
		check(pe2.cursorOffset() == 5 * 1024 * 1024 + 2,
			"search finds pattern in paged file");
		fs::remove(bigPath, ec);
	}

	// Block colours: Alt+M dialog, Shift+Alt+M random, Alt+N jump,
	// .cmarkers persistence, cleared by a resizing block op.
	{
		namespace fs = std::filesystem;
		const std::string sidecar = samplePath + ".cmarkers";
		std::error_code ec;
		fs::remove(sidecar, ec);
		xiew::Editor bc;
		bc.setViewport(16, 24);
		check(bc.openFile(samplePath), "open file for block colors");
		bc.setCursorOffset(0);
		bc.handleKey(ch(U'*'));
		for (int i = 0; i < 3; ++i)
			bc.handleKey(key(xiew::Key::Right));
		xiew::KeyEvent altM = ch(U'm');
		altM.alt = true;
		bc.handleKey(altM);
		check(bc.dialog() == xiew::Dialog::BlockColor,
			"Alt+M opens the colour dialog");
		bc.handleKey(key(xiew::Key::Down));
		bc.handleKey(key(xiew::Key::Down)); // Green (2)
		bc.handleKey(key(xiew::Key::Enter));
		check(bc.dialog() == xiew::Dialog::None && bc.blockColorAt(1) == 2,
			"Alt+M assigns the chosen colour");
		check(fs::exists(sidecar, ec), "cmarkers sidecar stored");
		{
			FILE* cf = std::fopen(sidecar.c_str(), "rb");
			char hdr[16] = {};
			bool hdrOk = cf &&
				std::fread(hdr, 1, 16, cf) == 16 &&
				std::string(hdr, 12) == "HiewCMarkers" &&
				static_cast<uint8_t>(hdr[14]) == 8;
			if (cf)
				std::fclose(cf);
			check(hdrOk, "cmarkers written in Hiew binary format");
		}
		bc.setCursorOffset(10);
		xiew::KeyEvent altN = ch(U'n');
		altN.alt = true;
		bc.handleKey(altN);
		check(bc.cursorOffset() == 0, "Alt+N jumps to the coloured block");
		bc.setCursorOffset(5);
		bc.handleKey(ch(U'*'));
		for (int i = 0; i < 3; ++i)
			bc.handleKey(key(xiew::Key::Right));
		xiew::KeyEvent shiftAltM = ch(U'M');
		shiftAltM.alt = true;
		shiftAltM.shift = true;
		bc.handleKey(shiftAltM);
		check(bc.blockColorAt(6) >= 0, "Shift+Alt+M assigns a random colour");
		xiew::KeyEvent sf2 = key(xiew::Key::F2);
		sf2.shift = true;
		bc.handleKey(sf2); // delete block (resizing op clears colours)
		check(bc.blockColorAt(1) == -1, "resizing op clears block colours");
		{
			// A real Hiew binary .cmarkers (header + one
			// 12-byte record: offset 0, color 5, length 4)
			// loads on open.
			std::vector<uint8_t> bin(16 + 12, 0);
			const char* magic = "HiewCMarkers";
			for (int i = 0; i < 12; ++i)
				bin[i] = static_cast<uint8_t>(magic[i]);
			bin[14] = 8;
			bin[15] = 0x32;
			bin[16 + 8] = 5; // color
			bin[16 + 9] = 4; // length (u24le)
			check(writeBytes(sidecar, bin),
				"write Hiew binary cmarkers fixture");
			xiew::Editor bc2;
			bc2.setViewport(16, 24);
			check(bc2.openFile(samplePath) &&
				bc2.blockColorAt(2) == 5,
				"Hiew binary cmarkers loaded on open");
		}
		fs::remove(sidecar, ec);
	}

	// MZ + Mach-O headers.
	{
		std::vector<uint8_t> mzBytes = makeMz(samplePath + ".mz");
		xiew::ExecutableInfo mzInfo = xiew::parseExecutable(mzBytes);
		check(mzInfo.format == xiew::ExecutableFormat::Mz &&
			mzInfo.entryPoint == 32 && mzInfo.overlayOffset == 64,
			"MZ header parsed (entry + overlay)");
		xiew::Editor mz;
		mz.setViewport(16, 24);
		check(mz.openFile(samplePath + ".mz"), "open MZ for header");
		mz.handleKey(key(xiew::Key::F8));
		check(mz.dialog() == xiew::Dialog::Sections &&
			mz.dialogText().find("Bytes in last page")
				!= std::string::npos,
			"MZ F8 shows the DOS header fields");
		mz.handleKey(key(xiew::Key::F5)); // Entry
		check(mz.dialog() == xiew::Dialog::None && mz.cursorOffset() == 32,
			"MZ F8 F5 jumps to the entry point");
		mz.handleKey(key(xiew::Key::F8));
		mz.handleKey(key(xiew::Key::F2)); // GoOvr
		check(mz.cursorOffset() == 64, "MZ F2 jumps to the overlay");

		std::vector<uint8_t> moBytes = makeMachO64(samplePath + ".macho");
		xiew::ExecutableInfo moInfo = xiew::parseExecutable(moBytes);
		check(moInfo.format == xiew::ExecutableFormat::MachO &&
			moInfo.entryPoint == 0x100000060ULL &&
			moInfo.sections.size() == 1 &&
			moInfo.sections[0].name == "__TEXT" &&
			moInfo.sections[0].executable,
			"Mach-O parsed (__TEXT + LC_MAIN entry)");
		xiew::Editor mo;
		mo.setViewport(16, 24);
		check(mo.openFile(samplePath + ".macho"), "open Mach-O");
		check(mo.gotoEntryPoint() && mo.cursorOffset() == 0x60,
			"Mach-O gotoEntryPoint lands on LC_MAIN offset");
	}

	// FileList extras: stored paths, root/home/parent, Insert-new,
	// Delete, Alt+F3 device prompt, Alt+F4 reread.
	{
		namespace fs = std::filesystem;
		const std::string dirPath = samplePath + "_files2";
		std::error_code ec;
		fs::remove_all(dirPath, ec);
		fs::create_directories(dirPath, ec);
		writeBytes(dirPath + "/b.txt", { 'B', 'B' });
		xiew::Editor fl;
		fl.setViewport(16, 24);
		check(fl.openFile(dirPath + "/b.txt"), "open file for list extras");
		// Files starts in the working directory (Hiew): run
		// from the test dir so the listing is the test dir.
		fs::path savedCwd = fs::current_path(ec);
		fs::current_path(dirPath, ec);
		fl.handleKey(key(xiew::Key::F9));
		check(fl.dialog() == xiew::Dialog::Files, "Files opens for extras");
		xiew::KeyEvent cf1 = key(xiew::Key::F1);
		cf1.ctrl = true;
		fl.handleKey(cf1); // store path slot 1
		fl.handleKey(key(xiew::Key::Home)); // select ".."
		fl.handleKey(key(xiew::Key::Enter)); // -> parent (build/)
		check(fl.filesDirectory().find("_files2") == std::string::npos,
			"Files .. goes to parent");
		xiew::KeyEvent cf2 = key(xiew::Key::F2);
		cf2.ctrl = true;
		fl.handleKey(cf2); // retrieve slot 1
		check(fl.filesDirectory().find("_files2") != std::string::npos,
			"Ctrl+F2 retrieves the stored path");
		xiew::KeyEvent cBs = ch(U'\\');
		cBs.ctrl = true;
		fl.handleKey(cBs);
		// "/" on POSIX, the current drive's root ("C:\") on Windows.
		std::string rootDir =
			fs::absolute(fs::path("/"), ec).lexically_normal().string();
		check(fl.filesDirectory() == rootDir, "Ctrl+\\ goes to root");
		xiew::KeyEvent cPgUp = key(xiew::Key::PageUp);
		cPgUp.ctrl = true;
		fl.handleKey(cPgUp);
		check(fl.filesDirectory() == rootDir, "Ctrl+PgUp at root stays");
		const char* homeEnv = std::getenv("HOME");
		if (homeEnv && *homeEnv) {
			xiew::KeyEvent cf10 = key(xiew::Key::F10);
			cf10.ctrl = true;
			fl.handleKey(cf10);
			check(fl.filesDirectory() == homeEnv, "Ctrl+F10 goes home");
		}
		// Back in the doc directory for Insert/Delete.
		fl.handleKey(key(xiew::Key::Escape));
		fl.handleKey(key(xiew::Key::F9));
		fl.handleKey(key(xiew::Key::Insert));
		check(fl.dialog() == xiew::Dialog::NewFile,
			"Files Insert opens the new-file prompt");
		for (int i = 0; i < 128; ++i)
			fl.handleKey(key(xiew::Key::Backspace));
		std::string createdPath =
			(savedCwd / dirPath / "created.txt")
				.lexically_normal().string();
		for (char c2 : createdPath)
			fl.handleKey(ch(static_cast<char32_t>(c2)));
		fl.handleKey(key(xiew::Key::Enter));
		check(fl.dialog() == xiew::Dialog::None &&
			fs::exists(createdPath, ec),
			"Insert creates and opens the new file");
		fl.handleKey(key(xiew::Key::F9));
		fl.handleKey(cf2); // stored path -> back to the test dir
		fl.handleKey(ch(U'c')); // type-ahead cycles b.txt -> created.txt area
		fl.handleKey(ch(U'c'));
		fl.handleKey(key(xiew::Key::Delete));
		check(!fs::exists(createdPath, ec) &&
			fl.dialog() == xiew::Dialog::Files,
			"Files Delete removes the file and rescans");
		fl.handleKey(key(xiew::Key::Escape));
		fs::current_path(savedCwd, ec);
		fs::remove_all(dirPath, ec);
	}

	// --- F9 Files dialog (Hiew-style explorer) -----------------------

	{
		namespace fs = std::filesystem;
		const std::string dirPath = samplePath + "_files";
		std::error_code ec;
		fs::remove_all(dirPath, ec);
		fs::create_directories(dirPath + "/sub", ec);
		check(!ec, "Files test dir created");
		writeBytes(dirPath + "/b.txt", { 'B', 'B' });
		writeBytes(dirPath + "/a.ex", { 'A', 'A', 'A', 'A', 'A' });
		writeBytes(dirPath + "/c.txt", { 'C' });
		writeBytes(dirPath + "/.hidden", { 'H' });
		writeBytes(dirPath + "/sub/inner.bin", { 'I', 'I', 'I' });

		xiew::Editor files;
		files.setViewport(16, 24);
		check(files.openFile(dirPath + "/b.txt"), "open file for Files");
		// Hiew's Files dialog starts in the working directory,
		// so run it from the test dir for determinism.
		fs::path savedCwd = fs::current_path(ec);
		fs::current_path(dirPath, ec);
		files.handleKey(key(xiew::Key::F9));
		check(files.dialog() == xiew::Dialog::Files,
			"F9 opens Files dialog");
		check(files.filesDirectory().find("_files") != std::string::npos,
			"Files lists the current file's directory");
		auto list = files.fileList();
		// "..", "sub" (dirs first), then by name with dotfiles
		// shown by default: .hidden, a.ex, b.txt, c.txt.
		check(list.size() == 6, "Files lists hidden by default");
		check(!list.empty() && list[0].isUp, "Files pins .. first");
		check(list.size() > 1 && list[1].isDirectory &&
			list[1].name == "sub", "Files lists dirs before files");
		check(files.filesSelectedIndex() == 0,
			"Files starts on ..");
		// Down to the bottom wraps to "..", Up wraps back.
		files.handleKey(key(xiew::Key::Down));
		check(files.filesSelectedIndex() == 1, "Files Down moves");
		for (int i = 0; i < 4; ++i)
			files.handleKey(key(xiew::Key::Down));
		check(files.filesSelectedIndex() == 5, "Files Down to last");
		files.handleKey(key(xiew::Key::Down));
		check(files.filesSelectedIndex() == 0, "Files Down wraps");
		files.handleKey(key(xiew::Key::Up));
		check(files.filesSelectedIndex() == 5, "Files Up wraps");
		// F2 Hidden toggles dotfiles and keeps the selection.
		files.handleKey(key(xiew::Key::F2));
		check(files.fileList().size() == 5, "Files F2 hides hidden");
		check(files.fileList()[files.filesSelectedIndex()].name == "c.txt",
			"Files view change preserves selection");
		files.handleKey(key(xiew::Key::F2));
		check(files.fileList().size() == 6, "Files F2 shows hidden again");
		// F6 by size (5,2,1), then F8 reverse flips the grouped list.
		files.handleKey(key(xiew::Key::F6));
		list = files.fileList();
		check(list.size() > 2 && list[2].name == "a.ex" &&
			list[2].size == 5, "Files F6 sorts by size");
		files.handleKey(key(xiew::Key::F8));
		list = files.fileList();
		check(list.size() > 1 && list[1].name == "c.txt",
			"Files F8 reverses order");
		files.handleKey(key(xiew::Key::F8)); // restore
		// F10 filter mask "*.txt": dirs and ".." stay, a.ex drops.
		files.handleKey(key(xiew::Key::F10));
		check(files.dialog() == xiew::Dialog::FileFilter,
			"Files F10 opens filter prompt");
		for (char c : std::string("*.txt"))
			files.handleKey(ch(static_cast<char32_t>(c)));
		files.handleKey(key(xiew::Key::Enter));
		check(files.dialog() == xiew::Dialog::Files &&
			files.fileList().size() == 4, "Files filter applies");
		files.handleKey(key(xiew::Key::F10));
		for (int i = 0; i < 8; ++i)
			files.handleKey(key(xiew::Key::Backspace));
		files.handleKey(key(xiew::Key::Enter));
		check(files.fileList().size() == 6, "Files filter clears");
		// Enter a subdirectory, then ".." back out.
		files.handleKey(key(xiew::Key::Home));
		files.handleKey(key(xiew::Key::Down)); // -> sub
		files.handleKey(key(xiew::Key::Enter));
		check(fs::path(files.filesDirectory()).filename() == "sub" &&
			files.fileList().size() == 2,
			"Files Enter enters subdirectory");
		files.handleKey(key(xiew::Key::Home)); // -> ..
		files.handleKey(key(xiew::Key::Enter));
		check(fs::path(files.filesDirectory()).filename() != "sub",
			"Files .. goes to parent");
		// Type-ahead to a.ex, Enter opens it.
		files.handleKey(ch(U'a'));
		list = files.fileList();
		check(list[files.filesSelectedIndex()].name == "a.ex",
			"Files type-ahead jumps");
		files.handleKey(key(xiew::Key::Enter));
		check(files.dialog() == xiew::Dialog::None &&
			files.size() == 5, "Files Enter opens file");
		// F9 inside Files: file history (newest first), Esc exits it.
		files.handleKey(key(xiew::Key::F9));
		files.handleKey(key(xiew::Key::F9));
		check(files.filesHistoryMode() &&
			!files.fileList().empty() &&
			files.fileList()[0].name.find("a.ex") != std::string::npos,
			"Files FilHis lists recent files");
		files.handleKey(key(xiew::Key::Escape));
		check(files.dialog() == xiew::Dialog::Files &&
			!files.filesHistoryMode(), "Files Esc leaves history");
		files.handleKey(key(xiew::Key::Escape));
		check(files.dialog() == xiew::Dialog::None, "Files Esc closes");
		fs::current_path(savedCwd, ec);
		fs::remove_all(dirPath, ec);
	}

	if (failures) {
		std::fprintf(stderr, "%d check(s) failed\n", failures);
		return 1;
	}
	std::printf("all backend checks passed\n");
	return 0;
}
