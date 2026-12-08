// ELF and PE/COFF parsing. See executable.h for the design notes: every
// read is bounds-checked, every field is assembled from individual bytes
// so endianness and alignment of the host never matter.

#include "xiew/executable.h"

#include <algorithm>
#include <cstdio>
#include <functional>
#include <map>

namespace xiew {

namespace {

// --- endian-aware readers (return 0 when out of range) -------------------

uint16_t read16(const std::vector<uint8_t>& d, size_t off, bool little) {
	if (off + 2 > d.size())
		return 0;
	if (little)
		return static_cast<uint16_t>(d[off] |
			(static_cast<uint16_t>(d[off + 1]) << 8));
	return static_cast<uint16_t>((static_cast<uint16_t>(d[off]) << 8) |
		d[off + 1]);
}

uint32_t read32(const std::vector<uint8_t>& d, size_t off, bool little) {
	if (off + 4 > d.size())
		return 0;
	uint32_t v = 0;
	if (little) {
		for (int i = 3; i >= 0; --i)
			v = (v << 8) | d[off + static_cast<size_t>(i)];
	} else {
		for (int i = 0; i < 4; ++i)
			v = (v << 8) | d[off + static_cast<size_t>(i)];
	}
	return v;
}

uint64_t read64(const std::vector<uint8_t>& d, size_t off, bool little) {
	if (off + 8 > d.size())
		return 0;
	uint64_t v = 0;
	if (little) {
		for (int i = 7; i >= 0; --i)
			v = (v << 8) | d[off + static_cast<size_t>(i)];
	} else {
		for (int i = 0; i < 8; ++i)
			v = (v << 8) | d[off + static_cast<size_t>(i)];
	}
	return v;
}

bool rangeOk(const std::vector<uint8_t>& d, size_t off, size_t len) {
	return off <= d.size() && len <= d.size() - off;
}

std::string hexU(uint64_t value, int width) {
	char buf[32];
	std::snprintf(buf, sizeof(buf), "%0*llX", width,
		static_cast<unsigned long long>(value));
	return buf;
}

std::string subsystemName(uint16_t subsystem) {
	switch (subsystem) {
	case 1: return "Native";
	case 2: return "GUI";
	case 3: return "Console";
	case 5: return "OS/2 CUI";
	case 7: return "POSIX CUI";
	case 9: return "Windows CE GUI";
	case 10: return "EFI application";
	case 11: return "EFI boot service";
	case 12: return "EFI runtime";
	case 13: return "EFI ROM";
	case 14: return "Xbox";
	case 16: return "Windows boot application";
	default: {
		char buf[24];
		std::snprintf(buf, sizeof(buf), "%u", subsystem);
		return buf;
	}
	}
}

std::string fixedString(const std::vector<uint8_t>& d, size_t off,
	size_t maxLen) {
	std::string out;
	for (size_t i = 0; i < maxLen && off + i < d.size(); ++i) {
		uint8_t c = d[off + i];
		if (c == 0)
			break;
		out.push_back(c >= 0x20 && c < 0x7f
			? static_cast<char>(c) : '?');
	}
	return out;
}

// --- ELF -----------------------------------------------------------------

bool nameOffValid(size_t strSize, uint32_t nameOff) {
	return nameOff < strSize;
}

ExecutableInfo parseElf(const std::vector<uint8_t>& d) {
	ExecutableInfo info;
	info.format = ExecutableFormat::Elf;
	// e_ident: 0x7f 'E' 'L' 'F'
	bool is64 = d[4] == 2;
	bool little = d[5] != 2; // 1 = LE, 2 = BE
	info.is64Bit = is64;
	info.isLittleEndian = little;

	size_t ehSize = is64 ? 64 : 52;
	if (!rangeOk(d, 0, ehSize))
		return info; // header truncated: keep format, no details

	uint16_t type = read16(d, 16, little);
	uint16_t machine = read16(d, 18, little);
	info.isDynamic = type == 3; // ET_DYN
	info.isSharedObject = info.isDynamic;

	switch (machine) {
	case 3: info.arch = Arch::X86; break; // EM_386
	case 62: info.arch = Arch::X86_64; break; // EM_X86_64
	case 40: info.arch = Arch::ARM; break; // EM_ARM
	case 183: info.arch = Arch::ARM64; break; // EM_AARCH64
	default: info.arch = Arch::Unknown; break;
	}

	uint64_t entry = 0;
	size_t phoff = 0, shoff = 0;
	uint16_t phentsize = 0, phnum = 0, shentsize = 0, shnum = 0;

	if (is64) {
		entry = read64(d, 24, little);
		phoff = static_cast<size_t>(read64(d, 32, little));
		shoff = static_cast<size_t>(read64(d, 40, little));
		phentsize = read16(d, 54, little);
		phnum = read16(d, 56, little);
		shentsize = read16(d, 58, little);
		shnum = read16(d, 60, little);
	} else {
		entry = read32(d, 24, little);
		phoff = read32(d, 28, little);
		shoff = read32(d, 32, little);
		phentsize = read16(d, 42, little);
		phnum = read16(d, 44, little);
		shentsize = read16(d, 46, little);
		shnum = read16(d, 48, little);
	}
	info.entryPoint = entry;
	info.headerOffset = 0;
	{
		uint16_t version = read32(d, 20, little);
		auto add = [](std::vector<HeaderField>& cols,
			const char* label, const std::string& value) {
			cols.push_back({ label, value });
		};
		std::vector<HeaderField>& L = info.headerLeft;
		std::vector<HeaderField>& R = info.headerRight;
		add(L, "Type", type == 2 ? "EXEC" : type == 3 ? "DYN"
			: type == 1 ? "REL" : "NONE");
		add(R, "Machine",
			machine == 62 ? "X86-64" : machine == 3 ? "386"
			: hexU(machine, 4));
		add(L, "Version", hexU(version, 8));
		add(R, "Entry point", hexU(entry, is64 ? 16 : 8));
		add(L, "Program hdr off", hexU(phoff, is64 ? 16 : 8));
		add(R, "Section hdr off", hexU(shoff, is64 ? 16 : 8));
		add(L, "Flags", hexU(is64 ? read32(d, 48, little)
			: read32(d, 36, little), 8));
		add(R, "Header size", hexU(is64 ? read16(d, 52, little)
			: read16(d, 40, little), 4));
		add(L, "Phdr size/count",
			hexU(phentsize, 4) + "/" + hexU(phnum, 4));
		add(R, "Shdr size/count",
			hexU(shentsize, 4) + "/" + hexU(shnum, 4));
		add(L, "Endianness", little ? "Little" : "Big");
		add(R, "Class", is64 ? "ELF64" : "ELF32");
	}

	// ET_NONE=0, ET_REL=1, ET_EXEC=2, ET_DYN=3 (PIE / shared object).
	const char* typeName = type == 0 ? "relocatable"
		: type == 1 ? "relocatable object"
		: type == 2 ? "executable"
		: type == 3 ? "shared object / PIE"
		: "executable";

	info.description = std::string("ELF") +
		(is64 ? "64" : "32") + " " + typeName;

	// Preferred base: the lowest PT_LOAD virtual address with a nonzero
	// file offset base (PIEs start at 0). For ET_EXEC this is where the
	// headers map; using it avoids treating offset 0 as VA 0.
	if (phoff && phnum && phentsize) {
		uint64_t minAddr = UINT64_MAX;
		for (uint32_t i = 0; i < phnum; ++i) {
			size_t off = phoff + static_cast<size_t>(i) * phentsize;
			if (!rangeOk(d, off, phentsize))
				break;
			uint32_t pType = read32(d, off, little);
			if (pType != 1) // PT_LOAD
				continue;
			uint64_t vaddr = is64 ? read64(d, off + 16, little)
				: read32(d, off + 12, little);
			if (vaddr < minAddr)
				minAddr = vaddr;
		}
		if (minAddr != UINT64_MAX)
			info.imageBase = minAddr;
	}

	// Sections from the section header table; fall back to PT_LOAD
	// segments when there is no section table (stripped binaries).
	bool haveSections = false;
	if (shoff && shnum && shentsize) {
		// First pass: locate the shstrtab section to resolve names.
		size_t strOff = 0, strSize = 0;
		if (is64) {
			// e_shstrndx at 62; read section 0's sh_offset/sh_size.
			uint16_t shstrndx = read16(d, 62, little);
			if (shstrndx > 0 && shstrndx < shnum) {
				size_t s = shoff + static_cast<size_t>(shstrndx) *
					shentsize;
				if (rangeOk(d, s, shentsize)) {
					strOff = static_cast<size_t>(read64(d, s + 24, little));
					strSize = static_cast<size_t>(read64(d, s + 32, little));
				}
			}
		} else {
			uint16_t shstrndx = read16(d, 50, little);
			if (shstrndx > 0 && shstrndx < shnum) {
				size_t s = shoff + static_cast<size_t>(shstrndx) *
					shentsize;
				if (rangeOk(d, s, shentsize)) {
					strOff = read32(d, s + 16, little);
					strSize = read32(d, s + 20, little);
				}
			}
		}

		struct SymTabDesc {
			size_t off = 0, size = 0, entsize = 0;
			uint32_t link = 0;
		};
		std::vector<SymTabDesc> symtabs;
		for (uint32_t i = 0; i < shnum; ++i) {
			size_t off = shoff + static_cast<size_t>(i) * shentsize;
			if (!rangeOk(d, off, shentsize))
				break;
			uint32_t shName = read32(d, off, little);
			uint32_t shType = is64 ? read32(d, off + 4, little)
				: read32(d, off + 4, little);
			if (shType == 2 || shType == 11) { // SYMTAB / DYNSYM
				SymTabDesc sd;
				sd.off = static_cast<size_t>(is64 ? read64(d, off + 24, little)
					: read32(d, off + 16, little));
				sd.size = static_cast<size_t>(is64 ? read64(d, off + 32, little)
					: read32(d, off + 20, little));
				sd.link = is64 ? read32(d, off + 40, little)
					: read32(d, off + 24, little);
				sd.entsize = is64 ? static_cast<size_t>(read64(d, off + 56, little))
					: read32(d, off + 36, little);
				symtabs.push_back(sd);
			}
			SectionInfo sec;
			if (is64) {
				sec.virtualAddress = read64(d, off + 16, little);
				sec.fileOffset = static_cast<size_t>(read64(d, off + 24, little));
				sec.fileSize = static_cast<size_t>(read64(d, off + 32, little));
				sec.virtualSize = read64(d, off + 32, little);
				uint64_t flags = read64(d, off + 8, little);
				sec.writable = (flags & 0x1) != 0;
				sec.executable = (flags & 0x4) != 0;
				sec.readable = (flags & 0x2) != 0;
			} else {
				sec.virtualAddress = read32(d, off + 12, little);
				sec.fileOffset = read32(d, off + 16, little);
				sec.fileSize = read32(d, off + 20, little);
				sec.virtualSize = read32(d, off + 20, little);
				uint32_t flags = read32(d, off + 8, little);
				sec.writable = (flags & 0x1) != 0;
				sec.executable = (flags & 0x4) != 0;
				sec.readable = (flags & 0x2) != 0;
			}
			// Skip the NULL section and header-only sections (section
			// headers / symbol tables carry no file-backed VA mapping).
			// SHT_NOBITS == 8 reserves memory but stores no bytes.
			if (shType == 0 || shType == 2 || shType == 3 || shType == 4 ||
				shType == 6 || shType == 7 || shType == 8 ||
				shType == 11)
				continue;
			if (i == 0 && sec.fileSize == 0 && sec.virtualAddress == 0)
				continue;
			if (strOff && strSize && nameOffValid(strSize, shName)) {
				sec.name = fixedString(d, strOff + shName,
					strSize - shName);
			}
			if (sec.name.empty()) {
				char buf[24];
				std::snprintf(buf, sizeof(buf), "sec%u",
					static_cast<unsigned>(i));
				sec.name = buf;
			}
			if (sec.fileSize == 0 && sec.virtualSize == 0)
				continue;
			if (sec.fileOffset >= d.size() && sec.fileSize > 0)
				continue;
			info.sections.push_back(sec);
			haveSections = true;
		}
		// Symbols from SYMTAB/DYNSYM sections (linked string table).
		for (const SymTabDesc& sd : symtabs) {
			size_t ent = sd.entsize ? sd.entsize : (is64 ? 24 : 16);
			size_t linked = shoff + static_cast<size_t>(sd.link) * shentsize;
			if (!rangeOk(d, linked, shentsize))
				continue;
			size_t strOff = static_cast<size_t>(is64
				? read64(d, linked + 24, little)
				: read32(d, linked + 16, little));
			size_t strSize = static_cast<size_t>(is64
				? read64(d, linked + 32, little)
				: read32(d, linked + 20, little));
			size_t count = ent ? sd.size / ent : 0;
			if (count > 1000000)
				count = 1000000;
			for (size_t i = 0; i < count; ++i) {
				size_t eoff = sd.off + i * ent;
				if (!rangeOk(d, eoff, is64 ? 24 : 16))
					break;
				uint32_t nameIdx = read32(d, eoff, little);
				if (nameIdx == 0 || nameIdx >= strSize)
					continue;
				std::string name = fixedString(d, strOff + nameIdx,
					strSize - nameIdx);
				if (name.empty())
					continue;
				SymbolInfo sym;
				sym.name = name;
				sym.address = is64 ? read64(d, eoff + 8, little)
					: read32(d, eoff + 4, little);
				sym.size = is64 ? read64(d, eoff + 16, little)
					: read32(d, eoff + 8, little);
				info.symbols.push_back(std::move(sym));
			}
		}
	}

	if (!haveSections && phoff && phnum && phentsize) {
		for (uint32_t i = 0; i < phnum; ++i) {
			size_t off = phoff + static_cast<size_t>(i) * phentsize;
			if (!rangeOk(d, off, phentsize))
				break;
			uint32_t pType = read32(d, off, little);
			if (pType != 1)
				continue;
			SectionInfo sec;
			char buf[24];
			std::snprintf(buf, sizeof(buf), "LOAD%u",
				static_cast<unsigned>(i));
			sec.name = buf;
			if (is64) {
				sec.fileOffset = static_cast<size_t>(read64(d, off + 8, little));
				sec.virtualAddress = read64(d, off + 16, little);
				sec.fileSize = static_cast<size_t>(read64(d, off + 32, little));
				sec.virtualSize = read64(d, off + 40, little);
				uint32_t flags = read32(d, off + 4, little);
				sec.readable = (flags & 0x4) != 0;
				sec.writable = (flags & 0x2) != 0;
				sec.executable = (flags & 0x1) != 0;
			} else {
				sec.fileOffset = read32(d, off + 4, little);
				sec.virtualAddress = read32(d, off + 8, little);
				sec.fileSize = read32(d, off + 16, little);
				sec.virtualSize = read32(d, off + 20, little);
				uint32_t flags = read32(d, off + 24, little);
				sec.readable = (flags & 0x4) != 0;
				sec.writable = (flags & 0x2) != 0;
				sec.executable = (flags & 0x1) != 0;
			}
			info.sections.push_back(sec);
		}
	}

	// DT_NEEDED libraries from PT_DYNAMIC (F8 -> F7 Librar view).
	if (phoff && phnum && phentsize) {
		for (uint32_t i = 0; i < phnum; ++i) {
			size_t off = phoff + static_cast<size_t>(i) * phentsize;
			if (!rangeOk(d, off, phentsize))
				break;
			if (read32(d, off, little) != 2) // PT_DYNAMIC
				continue;
			size_t dynOff = static_cast<size_t>(is64
				? read64(d, off + 8, little)
				: read32(d, off + 4, little));
			size_t dynSize = static_cast<size_t>(is64
				? read64(d, off + 32, little)
				: read32(d, off + 16, little));
			size_t ent = is64 ? 16 : 8;
			uint64_t strTabVa = 0;
			std::vector<uint64_t> needed;
			for (size_t e = dynOff; e + ent <= dynOff + dynSize
				&& rangeOk(d, e, ent); e += ent) {
				int64_t tag = is64
					? static_cast<int64_t>(read64(d, e, little))
					: static_cast<int32_t>(read32(d, e, little));
				uint64_t val = is64 ? read64(d, e + 8, little)
					: read32(d, e + 4, little);
				if (tag == 0)
					break;
				if (tag == 5)
					strTabVa = val;
				else if (tag == 1)
					needed.push_back(val);
			}
			if (!strTabVa)
				continue;
			auto strOff = addressToFileOffset(info, strTabVa);
			if (!strOff)
				continue;
			for (uint64_t nameOff : needed) {
				size_t at = *strOff + static_cast<size_t>(nameOff);
				if (at >= d.size())
					continue;
				std::string name = fixedString(d, at, d.size() - at);
				if (!name.empty())
					info.neededLibs.push_back({ name, at });
			}
		}
	}

	return info;
}

// --- DOS MZ --------------------------------------------------------------

ExecutableInfo parseMz(const std::vector<uint8_t>& d) {
	ExecutableInfo info;
	info.format = ExecutableFormat::Mz;
	info.isLittleEndian = true;
	if (!rangeOk(d, 0, 28))
		return info;
	auto u16 = [&](size_t off) { return read16(d, off, true); };
	uint16_t bytesLastPage = u16(2);
	uint16_t pages = u16(4);
	uint16_t relocCount = u16(6);
	uint16_t headerParas = u16(8);
	uint16_t minAlloc = u16(10);
	uint16_t maxAlloc = u16(12);
	uint16_t ss = u16(14);
	uint16_t sp = u16(16);
	uint16_t checksum = u16(18);
	uint16_t ip = u16(20);
	uint16_t cs = u16(22);
	uint16_t relocOff = u16(24);
	uint16_t overlayNum = u16(26);
	size_t headerBytes = static_cast<size_t>(headerParas) * 16;
	size_t entryOff = headerBytes + static_cast<size_t>(cs) * 16 + ip;
	info.entryPoint = entryOff < d.size() ? entryOff : 0;
	info.description = "MZ executable";
	auto add = [](std::vector<HeaderField>& cols, const char* label,
		const std::string& value) {
		cols.push_back({ label, value });
	};
	add(info.headerLeft, "Bytes in last page", hexU(bytesLastPage, 4));
	add(info.headerRight, "Pages", hexU(pages, 4));
	add(info.headerLeft, "Relocations", hexU(relocCount, 4));
	add(info.headerRight, "Header size", hexU(headerParas, 4));
	add(info.headerLeft, "Min alloc", hexU(minAlloc, 4));
	add(info.headerRight, "Max alloc", hexU(maxAlloc, 4));
	add(info.headerLeft, "SS", hexU(ss, 4));
	add(info.headerRight, "SP", hexU(sp, 4));
	add(info.headerLeft, "Checksum", hexU(checksum, 4));
	add(info.headerRight, "IP", hexU(ip, 4));
	add(info.headerLeft, "CS", hexU(cs, 4));
	add(info.headerRight, "Reloc table off", hexU(relocOff, 4));
	add(info.headerLeft, "Overlay number", hexU(overlayNum, 4));
	add(info.headerRight, "Header bytes", hexU(headerBytes, 8));
	SectionInfo sec;
	sec.name = "IMAGE";
	sec.virtualAddress = 0;
	sec.virtualSize = d.size();
	sec.fileOffset = 0;
	sec.fileSize = d.size();
	sec.readable = true;
	info.sections.push_back(sec);
	if (pages) {
		size_t total = bytesLastPage
			? (static_cast<size_t>(pages) - 1) * 512 + bytesLastPage
			: static_cast<size_t>(pages) * 512;
		if (total > 0 && total < d.size()) {
			info.overlayOffset = total;
			info.description += " (overlay)";
		}
	}
	return info;
}

// --- Mach-O --------------------------------------------------------------

ExecutableInfo parseMachO(const std::vector<uint8_t>& d) {
	ExecutableInfo info;
	info.format = ExecutableFormat::MachO;
	// Fat binaries: record the arch count and stop (single-arch only).
	if (d.size() >= 8 && d[0] == 0xCA && d[1] == 0xFE) {
		info.description = "Mach-O fat binary";
		info.headerLeft.push_back(
			{ "Architectures", std::to_string(read32(d, 4, false)) });
		return info;
	}
	bool be = d[0] == 0xFE && d[1] == 0xED;
	bool little = !be;
	bool is64 = d[3] == 0xCF || d[0] == 0xCF; // BE64 / LE64 magic
	info.is64Bit = is64;
	info.isLittleEndian = little;
	size_t headerSize = is64 ? 32 : 28;
	if (!rangeOk(d, 0, headerSize)) {
		info.description = "Mach-O executable";
		return info;
	}
	uint32_t cpuType = read32(d, 4, little);
	uint32_t cpuSub = read32(d, 8, little);
	uint32_t fileType = read32(d, 12, little);
	uint32_t ncmds = read32(d, 16, little);
	uint32_t sizeofcmds = read32(d, 20, little);
	uint32_t flags = read32(d, 24, little);
	info.arch = cpuType == 7 ? Arch::X86
		: cpuType == 0x01000007 ? Arch::X86_64
		: cpuType == 12 ? Arch::ARM
		: cpuType == 0x0100000C ? Arch::ARM64
		: Arch::Unknown;
	info.description = is64 ? "Mach-O 64 executable" : "Mach-O 32 executable";
	auto add = [](std::vector<HeaderField>& cols, const char* label,
		const std::string& value) {
		cols.push_back({ label, value });
	};
	add(info.headerLeft, "CPU type", hexU(cpuType, 8));
	add(info.headerRight, "Subtype", hexU(cpuSub, 8));
	add(info.headerLeft, "File type", hexU(fileType, 4));
	add(info.headerRight, "Load commands", hexU(ncmds, 4));
	add(info.headerLeft, "Commands size", hexU(sizeofcmds, 8));
	add(info.headerRight, "Flags", hexU(flags, 8));
	uint64_t entryFileOff = 0;
	size_t off = headerSize;
	size_t cmdEnd = std::min(d.size(), headerSize + sizeofcmds);
	for (uint32_t i = 0; i < ncmds && off + 8 <= cmdEnd; ++i) {
		uint32_t cmd = read32(d, off, little);
		uint32_t cmdsize = read32(d, off + 4, little);
		if (cmdsize < 8)
			break;
		if (is64 && cmd == 0x19 && rangeOk(d, off, 72)) { // LC_SEGMENT_64
			SectionInfo sec;
			sec.name = fixedString(d, off + 8, 16);
			if (sec.name.empty())
				sec.name = "SEG";
			sec.virtualAddress = read64(d, off + 24, little);
			sec.virtualSize = read64(d, off + 32, little);
			sec.fileOffset = static_cast<size_t>(read64(d, off + 40, little));
			uint64_t filesz = read64(d, off + 48, little);
			uint32_t initprot = read32(d, off + 60, little);
			sec.writable = (initprot & 0x2) != 0;
			sec.executable = (initprot & 0x4) != 0;
			sec.readable = (initprot & 0x1) != 0;
			if (sec.fileOffset < d.size())
				sec.fileSize = static_cast<size_t>(std::min<uint64_t>(
					filesz, d.size() - sec.fileOffset));
			if (sec.fileSize > 0 || sec.virtualSize > 0)
				info.sections.push_back(sec);
		} else if (!is64 && cmd == 0x1 && rangeOk(d, off, 56)) { // LC_SEGMENT
			SectionInfo sec;
			sec.name = fixedString(d, off + 8, 16);
			if (sec.name.empty())
				sec.name = "SEG";
			sec.virtualAddress = read32(d, off + 24, little);
			sec.virtualSize = read32(d, off + 28, little);
			sec.fileOffset = read32(d, off + 32, little);
			uint32_t filesz = read32(d, off + 36, little);
			uint32_t initprot = read32(d, off + 44, little);
			sec.writable = (initprot & 0x2) != 0;
			sec.executable = (initprot & 0x4) != 0;
			sec.readable = (initprot & 0x1) != 0;
			if (sec.fileOffset < d.size())
				sec.fileSize = std::min<size_t>(filesz,
					d.size() - sec.fileOffset);
			if (sec.fileSize > 0 || sec.virtualSize > 0)
				info.sections.push_back(sec);
		} else if (cmd == 0x80000028 && rangeOk(d, off, 24)) { // LC_MAIN
			entryFileOff = read64(d, off + 8, little);
		}
		off += cmdsize;
	}
	if (entryFileOff) {
		uint64_t va = entryFileOff;
		for (const SectionInfo& sec : info.sections) {
			if (entryFileOff >= sec.fileOffset
				&& entryFileOff < sec.fileOffset + sec.fileSize) {
				va = sec.virtualAddress + (entryFileOff - sec.fileOffset);
				break;
			}
		}
		info.entryPoint = va;
	}
	return info;
}

// --- PE/COFF -------------------------------------------------------------

ExecutableInfo parsePe(const std::vector<uint8_t>& d, size_t coffOff) {
	ExecutableInfo info;
	info.format = ExecutableFormat::Pecoff;
	// COFF header at coffOff: Machine(2) NumSec(2) TimeDate(4) SymTab(4)
	// NumSym(4) OptHdrSize(2) Characteristics(2)
	if (!rangeOk(d, coffOff, 20))
		return info;
	info.headerOffset = coffOff;
	uint16_t machine = read16(d, coffOff, true);
	uint32_t timeDate = read32(d, coffOff + 4, true);
	uint32_t symTab = read32(d, coffOff + 8, true);
	uint32_t numSym = read32(d, coffOff + 12, true);
	uint16_t numSections = read16(d, coffOff + 2, true);
	uint16_t optSize = read16(d, coffOff + 16, true);
	uint16_t characteristics = read16(d, coffOff + 18, true);

	switch (machine) {
	case 0x014c: info.arch = Arch::X86; break; // I386
	case 0x8664: info.arch = Arch::X86_64; break; // AMD64
	case 0x01c0: info.arch = Arch::ARM; break; // ARM
	case 0x01c4: info.arch = Arch::ARM; break; // ARMNT (Thumb-2)
	case 0xaa64: info.arch = Arch::ARM64; break; // ARM64
	default: info.arch = Arch::Unknown; break;
	}
	info.isDynamic = (characteristics & 0x2000) != 0; // IMAGE_FILE_DLL
	info.isSharedObject = info.isDynamic;

	size_t optOff = coffOff + 20;
	// pefile parity: a truncated optional header is zero-padded
	// rather than rejected — fields past the available bytes
	// (or past SizeOfOptionalHeader) read as zero.
	size_t optAvail = (optSize >= 2 && optOff < d.size())
		? std::min<size_t>(optSize, d.size() - optOff) : 0;
	bool hasOptional = optAvail >= 2;
	auto o16 = [&](size_t rel) -> uint16_t {
		return rel + 2 <= optAvail ? read16(d, optOff + rel, true) : 0;
	};
	auto o32 = [&](size_t rel) -> uint32_t {
		return rel + 4 <= optAvail ? read32(d, optOff + rel, true) : 0;
	};
	auto o64 = [&](size_t rel) -> uint64_t {
		return rel + 8 <= optAvail ? read64(d, optOff + rel, true) : 0;
	};
	// Alignment/image-size values hoisted for the section pass.
	uint32_t sectAlignAll = 0, fileAlignAll = 0, sizeImageAll = 0;
	std::vector<uint32_t> dirSizes(16, 0);
	if (!hasOptional) {
		info.description = "COFF object";
		info.entryPoint = 0;
		info.headerLeft = {
			{ "Machine", machine == 0x8664 ? "AMD64"
				: machine == 0xaa64 ? "ARM64"
				: machine == 0x014c ? "I386"
				: (machine == 0x01c0 || machine == 0x01c4) ? "ARM"
				: hexU(machine, 4) },
			{ "Count of sections", std::to_string(numSections) },
			{ "Symbol table", hexU(symTab, 8) + "[" + hexU(numSym, 8) + "]" },
			{ "Size of optional header", hexU(optSize, 4) },
			{ "Characteristics", hexU(characteristics, 4) },
		};
		info.headerRight = {
			{ "Time/Date stamp", hexU(timeDate, 8) },
		};
	} else {
		uint16_t magic = o16(0);
		bool plus = magic == 0x20b;
		info.is64Bit = plus;
		uint32_t entryRva = o32(16);
		uint32_t baseCode = o32(20);
		uint64_t imageBase = 0;
		uint32_t sectAlign = 0, fileAlign = 0;
		uint16_t osMaj = 0, osMin = 0, imgMaj = 0, imgMin = 0;
		uint16_t subMaj = 0, subMin = 0;
		uint32_t win32Ver = 0, sizeImage = 0, sizeHeaders = 0, checksum = 0;
		uint16_t subsystem = 0, dllChars = 0;
		uint64_t stackReserve = 0, stackCommit = 0, heapReserve = 0, heapCommit = 0;
		uint32_t numRva = 0;
		uint32_t sizeCode = 0, sizeInit = 0, sizeUninit = 0, baseData = 0;
		if (plus) {
			imageBase = o64(24);
			sectAlign = o32(32);
			fileAlign = o32(36);
			osMaj = o16(40);
			osMin = o16(42);
			imgMaj = o16(44);
			imgMin = o16(46);
			subMaj = o16(48);
			subMin = o16(50);
			win32Ver = o32(52);
			sizeImage = o32(56);
			sizeHeaders = o32(60);
			checksum = o32(64);
			subsystem = o16(68);
			dllChars = o16(70);
			stackReserve = o64(72);
			stackCommit = o64(80);
			heapReserve = o64(88);
			heapCommit = o64(96);
			numRva = o32(108);
			sizeCode = o32(4);
			sizeInit = o32(8);
			sizeUninit = o32(12);
		} else {
			imageBase = o32(28);
			sectAlign = o32(32);
			fileAlign = o32(36);
			osMaj = o16(40);
			osMin = o16(42);
			imgMaj = o16(44);
			imgMin = o16(46);
			subMaj = o16(48);
			subMin = o16(50);
			win32Ver = o32(52);
			sizeImage = o32(56);
			sizeHeaders = o32(60);
			checksum = o32(64);
			subsystem = o16(68);
			dllChars = o16(70);
			stackReserve = o32(72);
			stackCommit = o32(76);
			heapReserve = o32(80);
			heapCommit = o32(84);
			numRva = o32(92);
			sizeCode = o32(4);
			sizeInit = o32(8);
			sizeUninit = o32(12);
			baseData = o32(24);
		}
		info.imageBase = imageBase;
		info.entryPoint = entryRva ? entryRva + imageBase : 0;
		sectAlignAll = sectAlign;
		fileAlignAll = fileAlign;
		sizeImageAll = sizeImage;
		// Data directories follow the fixed part of the optional
		// header. pefile parity: when SizeOfOptionalHeader implies
		// more entries than NumberOfRvaAndSizes claims (by at most
		// the missing count to 16), trust the header size.
		size_t fixedOpt = plus ? 112 : 96;
		uint32_t dirCnt = numRva & 0x7FFFFFFFu;
		if (optSize > fixedOpt && dirCnt < 16) {
			uint32_t present = static_cast<uint32_t>((optSize - fixedOpt) / 8);
			if (present > dirCnt && present - dirCnt <= 16 - dirCnt)
				dirCnt = present;
		}
		uint32_t dirCount = std::min<uint32_t>(dirCnt, 16);
		for (uint32_t i = 0; i < dirCount; ++i) {
			size_t rel = fixedOpt + static_cast<size_t>(i) * 8;
			if (rel + 8 > optAvail)
				break;
			info.dataDirectories.push_back(o32(rel));
			dirSizes[i] = o32(rel + 4);
		}
		while (info.dataDirectories.size() < 16)
			info.dataDirectories.push_back(0);
		auto ver = [](uint16_t maj, uint16_t min) {
			return std::to_string(maj) + "." +
				(min < 10 ? "0" : "") + std::to_string(min);
		};
		(void)win32Ver; (void)dllChars;
		info.headerLeft = {
			{ "Count of sections", std::to_string(numSections) },
			{ "Symbol table", hexU(symTab, 8) + "[" + hexU(numSym, 8) + "]" },
			{ "Size of optional header", hexU(optSize, 4) },
			{ "Linker version",
				hexU(o16(2) & 0xFF, 2) + "." +
				hexU((o16(2) >> 8) & 0xFF, 2) },
			{ "Image version", ver(imgMaj, imgMin) },
			{ "Entry point", hexU(entryRva, 8) },
			{ "Size of init data", hexU(sizeInit, 8) },
			{ "Size of image", hexU(sizeImage, 8) },
			{ "Base of code", hexU(baseCode, 8) },
			{ "Image base", hexU(imageBase, plus ? 16 : 8) },
			{ "Section alignment", hexU(sectAlign, 8) },
			{ "Stack", hexU(stackReserve, 8) + "/" + hexU(stackCommit, 8) },
			{ "Checksum", hexU(checksum, 8) },
		};
		info.headerRight = {
			{ "Machine", machine == 0x8664 ? "AMD64"
				: machine == 0xaa64 ? "ARM64"
				: machine == 0x014c ? "I386"
				: (machine == 0x01c0 || machine == 0x01c4) ? "ARM"
				: hexU(machine, 4) },
			{ "Time/Date stamp", hexU(timeDate, 8) },
			{ "Magic optional header", hexU(magic, 4) },
			{ "OS version", ver(osMaj, osMin) },
			{ "Subsystem version", ver(subMaj, subMin) },
			{ "Size of code", hexU(sizeCode, 8) },
			{ "Size of uninit data", hexU(sizeUninit, 8) },
			{ "Size of header", hexU(sizeHeaders, 8) },
			{ "Base of data", hexU(baseData, 8) },
			{ "Subsystem", subsystemName(subsystem) },
			{ "File alignment", hexU(fileAlign, 8) },
			{ "Heap", hexU(heapReserve, 8) + "/" + hexU(heapCommit, 8) },
			{ "Number of dirs", std::to_string(numRva) },
		};
		info.description = plus ? "PE32+ executable" : "PE32 executable";
		if (info.isDynamic)
			info.description += " (DLL)";
		if (machine == 0x8664)
			info.description += " x86-64";
		else if (machine == 0x014c)
			info.description += " x86";
	}

	// Import table (directory 1 = imports, 13 = delay-load). Parsed
	// after sections below; needs RVA -> file-offset mapping.
	size_t secOff = optOff + (hasOptional ? optSize : 0);
	// pefile adjustments: PointerToRawData rounds down to the
	// 0x200 sector when SectionAlignment >= page size (when SA is
	// smaller, the loader uses the pointer as-is); section VA
	// rounds down to SectionAlignment (FileAlignment when SA <
	// page size).
	auto adjRawPtr = [&](uint32_t rawPtr) -> uint32_t {
		return sectAlignAll >= 0x1000 ? (rawPtr & ~0x1FFu) : rawPtr;
	};
	uint32_t vaAlign = sectAlignAll < 0x1000 ? fileAlignAll : sectAlignAll;
	auto adjVaRva = [&](uint32_t rva) -> uint32_t {
		return vaAlign ? rva - (rva % vaAlign) : rva;
	};
	std::vector<uint32_t> secRvas;
	std::vector<uint32_t> secRawPtrs; // unadjusted, for overlay scan
	// pefile caps section processing at MAX_SECTIONS=0x800 and
	// stops at the first all-zero section header.
	for (uint32_t i = 0; i < numSections && i < 0x800u; ++i) {
		size_t off = secOff + static_cast<size_t>(i) * 40;
		if (!rangeOk(d, off, 40))
			break;
		bool allZero = true;
		for (size_t k = 0; k < 40; ++k) {
			if (d[off + k]) {
				allZero = false;
				break;
			}
		}
		if (allZero)
			break;
		SectionInfo sec;
		sec.name = fixedString(d, off, 8);
		// COFF string-table names ('/123' -> string table entry),
		// resolved per pefile SectionStructure.get_name.
		if (sec.name.size() >= 2 && sec.name[0] == '/' &&
			std::all_of(sec.name.begin() + 1, sec.name.end(),
				[](char c) { return c >= '0' && c <= '9'; })) {
			uint32_t strNum = 0;
			for (size_t k = 1; k < sec.name.size(); ++k)
				strNum = strNum * 10 +
					static_cast<uint32_t>(sec.name[k] - '0');
			// String table follows the symbol table (18-byte entries).
			uint64_t table = static_cast<uint64_t>(symTab) +
				static_cast<uint64_t>(numSym) * 18;
			if (symTab && table + 4 <= d.size()) {
				uint32_t tsize = read32(d, static_cast<size_t>(table), true);
				if (tsize >= 4 && strNum >= 4 && strNum < tsize &&
					table + tsize <= d.size()) {
					std::string resolved = fixedString(d,
						static_cast<size_t>(table + strNum),
						tsize - strNum);
					if (!resolved.empty())
						sec.name = resolved;
				}
			}
		}
		if (sec.name.empty())
			sec.name = "sec";
		uint32_t vsize = read32(d, off + 8, true);
		uint32_t va = read32(d, off + 12, true);
		uint32_t rawSize = read32(d, off + 16, true);
		uint32_t rawPtr = read32(d, off + 20, true);
		uint32_t chars = read32(d, off + 36, true);
		uint32_t adjRaw = adjRawPtr(rawPtr);
		uint32_t adjVa = adjVaRva(va);
		// pefile sanity accounting: stop after 3 simultaneous
		// errors on one section (raw span past EOF, adjusted
		// pointer past EOF, absurd VirtualSize / VA).
		int errs = 0;
		if (static_cast<uint64_t>(rawPtr) + rawSize > d.size())
			++errs;
		if (static_cast<uint64_t>(adjRaw) > d.size())
			++errs;
		if (vsize > 0x10000000u)
			++errs;
		if (adjVa > 0x10000000u)
			++errs;
		if (errs >= 3)
			break;
		sec.virtualAddress = info.imageBase + adjVa;
		sec.virtualSize = vsize ? vsize : rawSize;
		sec.fileOffset = adjRaw;
		sec.fileSize = rawSize;
		sec.executable = (chars & 0x20000000u) != 0; // IMAGE_SCN_MEM_EXECUTE
		sec.writable = (chars & 0x80000000u) != 0; // IMAGE_SCN_MEM_WRITE
		sec.readable = (chars & 0x40000000u) != 0; // IMAGE_SCN_MEM_READ
		// Effective mapped span (pefile contains_rva): when the
		// raw data extends past EOF the section maps only
		// VirtualSize; otherwise max(VirtualSize, SizeOfRawData).
		uint64_t fileAvail = adjRaw < d.size() ? d.size() - adjRaw : 0;
		sec.mappedSize = fileAvail < rawSize
			? vsize
			: std::max<uint64_t>(vsize, rawSize);
		info.sections.push_back(sec);
		secRvas.push_back(adjVa);
		secRawPtrs.push_back(rawPtr);
	}
	// Cut each mapped span where the next section starts (pefile
	// next_section_virtual_address logic), so overlapping headers
	// do not shadow later sections.
	for (size_t i = 0; i < info.sections.size(); ++i) {
		uint32_t mine = secRvas[i];
		uint32_t nextVa = UINT32_MAX;
		for (uint32_t v : secRvas) {
			if (v > mine && v < nextVa)
				nextVa = v;
		}
		uint64_t span = info.sections[i].mappedSize;
		if (nextVa != UINT32_MAX && nextVa > mine &&
			static_cast<uint64_t>(nextVa - mine) < span)
			info.sections[i].mappedSize = nextVa - mine;
	}

	// Rich header (pefile parse_rich_header): XOR-encoded
	// "DanS" ... "Rich" block in the DOS stub area. Only trust
	// it when the repeated checksum validates.
	if (hasOptional && optOff > 0x50) {
		size_t scanEnd = std::min(optOff, d.size());
		size_t richIdx = std::string::npos;
		for (size_t i = 0x50; i + 4 <= scanEnd; ++i) {
			if (d[i] == 'R' && d[i + 1] == 'i' && d[i + 2] == 'c' &&
				d[i + 3] == 'h') {
				richIdx = i;
				break;
			}
		}
		if (richIdx != std::string::npos && richIdx + 8 <= d.size()) {
			uint32_t key = read32(d, richIdx + 4, true);
			constexpr uint32_t kDans = 0x536E6144u; // "DanS"
			constexpr uint32_t kRich = 0x68636952u; // "Rich"
			uint8_t pat[4];
			for (int k = 0; k < 4; ++k)
				pat[k] = static_cast<uint8_t>(
					((kDans >> (8 * k)) & 0xFF) ^
					((key >> (8 * k)) & 0xFF));
			size_t dansIdx = std::string::npos;
			for (size_t i = 0x40; i + 4 <= scanEnd; ++i) {
				if (d[i] == pat[0] && d[i + 1] == pat[1] &&
					d[i + 2] == pat[2] && d[i + 3] == pat[3]) {
					dansIdx = i;
					break;
				}
			}
			if (dansIdx == std::string::npos)
				dansIdx = 0x80; // pefile default-stub fallback
			if (dansIdx < richIdx) {
				size_t len = richIdx + 8 - dansIdx;
				len -= len % 4;
				std::vector<uint32_t> words;
				for (size_t o = dansIdx; o + 4 <= dansIdx + len;
					o += 4)
					words.push_back(read32(d, o, true));
				size_t richPos = std::string::npos;
				for (size_t i = 0; i < words.size(); ++i) {
					if (words[i] == kRich) {
						richPos = i;
						break;
					}
				}
				if (richPos != std::string::npos &&
					richPos > 4 && richPos + 1 < words.size() &&
					words[richPos + 1] == key &&
					words[0] == (kDans ^ key) &&
					words[1] == key && words[2] == key &&
					words[3] == key) {
					info.richChecksum = key;
					for (size_t i = 4; i + 1 < richPos; i += 2) {
						info.richValues.push_back({
							words[i] ^ key,
							words[i + 1] ^ key });
					}
				}
			}
		}
	}

	if (hasOptional && info.dataDirectories.size() > 1) {
		// RVA -> file offset with pefile's get_data fallbacks:
		// section mapping first, then any RVA inside the file
		// (header-resident directories and sectionless layouts
		// rely on this).
		auto rvaToOff = [&](uint64_t rva) -> std::optional<size_t> {
			if (auto off = addressToFileOffset(info, info.imageBase + rva))
				return off;
			if (rva < d.size())
				return static_cast<size_t>(rva);
			return std::nullopt;
		};
		auto vaToOff = [&](uint64_t va) -> std::optional<size_t> {
			if (auto off = addressToFileOffset(info, va))
				return off;
			if (va >= info.imageBase)
				return rvaToOff(va - info.imageBase);
			return rvaToOff(va);
		};
		auto cstrAt = [&](size_t off) -> std::string {
			std::string out;
			for (size_t i = off; i < d.size() && out.size() < 512; ++i) {
				uint8_t c = d[i];
				if (c == 0)
					break;
				out.push_back(c >= 0x20 && c < 0x7f
					? static_cast<char>(c) : '?');
			}
			return out;
		};
		auto rawAt = [&](size_t off, size_t maxLen) -> std::string {
			std::string out;
			for (size_t i = off; i < d.size() && out.size() < maxLen; ++i) {
				uint8_t c = d[i];
				if (c == 0)
					break;
				out.push_back(static_cast<char>(c));
			}
			return out;
		};
		// pefile name validity: DLL names must be plausible DOS
		// filenames; import names must use the mangled-name charset.
		auto validDosName = [](const std::string& s) -> bool {
			static const std::string allowed =
				"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
				"0123456789!#$%&'()-@^_`{}~+,.;=:[\\]/";
			return !s.empty() &&
				s.find_first_not_of(allowed) == std::string::npos;
		};
		auto validFuncName = [](const std::string& s) -> bool {
			static const std::string allowed =
				"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
				"0123456789$%&().:<>?@[]_";
			return !s.empty() &&
				s.find_first_not_of(allowed) == std::string::npos;
		};
		// Pre-VS6 delay-import descriptors store VAs, not RVAs.
		auto normalizeVa = [&](uint32_t va) -> uint32_t {
			if (sizeImageAll && va >= info.imageBase &&
				static_cast<uint64_t>(va) <
					info.imageBase + sizeImageAll)
				return va - static_cast<uint32_t>(info.imageBase);
			return va;
		};
		auto parseImports = [&](uint64_t dirRva, bool delayLoad) {
			auto descOffOpt = rvaToOff(dirRva & 0xFFFFFFFFULL);
			if (!descOffOpt)
				return;
			size_t descOff = *descOffOpt;
			bool plus64 = info.is64Bit;
			size_t thunkSize = plus64 ? 8 : 4;
			uint64_t ordFlag = plus64 ? (1ULL << 63) : (1ULL << 31);
			uint64_t addrMask = plus64 ? 0x7FFFFFFFFFFFFFFFULL
				: 0x7FFFFFFFULL;
			// Standard descriptors are 20 bytes; delay-load ones
			// are 32 with a different field layout (name at +4,
			// PINT at +16, PIAT at +12) — do not confuse them.
			size_t descSize = delayLoad ? 32 : 20;
			for (uint32_t di = 0; di < 256; ++di) {
				size_t entry = descOff + static_cast<size_t>(di) * descSize;
				if (!rangeOk(d, entry, descSize))
					return;
				uint32_t oft = 0, nameRva = 0, ft = 0;
				if (!delayLoad) {
					oft = read32(d, entry, true);
					nameRva = read32(d, entry + 12, true);
					ft = read32(d, entry + 16, true);
					if (oft == 0 && nameRva == 0 && ft == 0)
						return; // null descriptor
				} else {
					uint32_t grAttrs = read32(d, entry, true);
					nameRva = read32(d, entry + 4, true);
					ft = read32(d, entry + 12, true);   // pIAT
					oft = read32(d, entry + 16, true);  // pINT
					if (grAttrs == 0 && nameRva == 0 && ft == 0 &&
						oft == 0)
						return; // null descriptor
					if (!plus64 && grAttrs == 0) {
						nameRva = normalizeVa(nameRva);
						ft = normalizeVa(ft);
						oft = normalizeVa(oft);
					}
				}
				std::string dll;
				if (auto no = rvaToOff(nameRva)) {
					std::string raw = rawAt(*no, 512);
					dll = validDosName(raw) ? cstrAt(*no)
						: std::string("*invalid*");
				}
				uint32_t lookupRva = oft ? oft : ft;
				if (!lookupRva)
					continue;
				auto lookOpt = rvaToOff(lookupRva);
				if (!lookOpt)
					continue;
				size_t lookOff = *lookOpt;
				// pefile bounds the thunk scan by the distance
				// to the end of the descriptor array.
				uint64_t descEndRva = (dirRva & 0xFFFFFFFFULL) +
					static_cast<uint64_t>(di + 1) * descSize;
				uint32_t maxSlots = 65536;
				if (lookupRva < descEndRva)
					maxSlots = static_cast<uint32_t>(
						(descEndRva - lookupRva) / thunkSize);
				std::map<uint64_t, int> seenValues;
				uint64_t minVal = 0, maxVal = 0;
				bool haveBounds = false;
				int invalid = 0;
				for (uint32_t ti = 0; ti < maxSlots; ++ti) {
					size_t slot = lookOff +
						static_cast<size_t>(ti) * thunkSize;
					if (!rangeOk(d, slot, thunkSize))
						break;
					uint64_t value = plus64
						? read64(d, slot, true)
						: read32(d, slot, true);
					if (value == 0)
						break;
					ImportInfo imp;
					imp.dll = dll;
					imp.delay = delayLoad;
					imp.lookupFileOffset = slot;
					uint32_t iatRva = ft +
						ti * static_cast<uint32_t>(thunkSize);
					imp.address = ft
						? info.imageBase + iatRva
						: info.imageBase + lookupRva +
							ti * thunkSize;
					if (value & ordFlag) {
						// Corrupt ordinal entry (pefile aborts
						// the table); stop this descriptor.
						if ((value & addrMask) > 0xFFFF)
							break;
						imp.byOrdinal = true;
						imp.ordinal = value & 0xFFFF;
					} else {
						uint64_t hnRva = value & addrMask;
						// Thunk pointing back into its own
						// table is bogus (pefile guard).
						if (hnRva >= lookupRva &&
							hnRva <= lookupRva +
								static_cast<uint64_t>(ti) * thunkSize)
							break;
						if (++seenValues[hnRva] > 15)
							break;
						if (!haveBounds) {
							minVal = maxVal = hnRva;
							haveBounds = true;
						} else {
							minVal = std::min(minVal, hnRva);
							maxVal = std::max(maxVal, hnRva);
							if (maxVal - minVal > 128ull * 1024 * 1024)
								break;
						}
						bool ok = false;
						if (auto hn = rvaToOff(hnRva)) {
							if (rangeOk(d, *hn, 2)) {
								std::string rawName =
									rawAt(*hn + 2, 512);
								if (validFuncName(rawName)) {
									imp.nameFileOffset = *hn + 2;
									imp.ordinal = read16(d, *hn, true);
									imp.name = cstrAt(*hn + 2);
									ok = true;
								}
							}
						}
						if (!ok) {
							// pefile skips invalid names, with a
							// generous abort threshold.
							if (++invalid > 1000)
								break;
							continue;
						}
					}
					info.imports.push_back(std::move(imp));
					if (info.imports.size() > 100000)
						return;
				}
			}
		};
		if (info.dataDirectories.size() > 1)
			parseImports(info.dataDirectories[1], false);
		if (info.dataDirectories.size() > 13)
			parseImports(info.dataDirectories[13], true);

		// Exports (directory 0): named exports via the name/ordinal
		// arrays, plus any ordinal-only functions.
		if (!info.dataDirectories.empty() && info.dataDirectories[0]) {
			if (auto hdrOff = rvaToOff(info.dataDirectories[0])) {
				size_t h = *hdrOff;
				if (rangeOk(d, h, 40)) {
					uint32_t baseOrd = read32(d, h + 16, true);
					uint32_t numFuncs = read32(d, h + 20, true);
					uint32_t numNames = read32(d, h + 24, true);
					auto funcsOff = rvaToOff(read32(d, h + 28, true));
					auto namesOff = rvaToOff(read32(d, h + 32, true));
					auto ordsOff = rvaToOff(read32(d, h + 36, true));
					std::vector<bool> named(
						std::min<uint32_t>(numFuncs, 1000000), false);
					// A function RVA inside the export directory
					// range is a forwarder string, not code.
					uint64_t expDirRva = info.dataDirectories[0];
					uint64_t expDirEnd = expDirRva + dirSizes[0];
					auto fillExport = [&](ExportInfo& ex,
						uint32_t funcRva) {
						ex.address = info.imageBase + funcRva;
						if (dirSizes[0] && funcRva >= expDirRva &&
							funcRva < expDirEnd) {
							if (auto fo = rvaToOff(funcRva))
								ex.forwarder = cstrAt(*fo);
						}
						if (auto fo2 = vaToOff(ex.address))
							ex.fileOffset = *fo2;
					};
					std::map<std::pair<std::string, uint64_t>, int>
						seenNamed;
					if (funcsOff && namesOff && ordsOff) {
						uint32_t lim = std::min(numNames, 100000u);
						for (uint32_t i = 0; i < lim; ++i) {
							size_t no = *namesOff + static_cast<size_t>(i) * 4;
							size_t oo = *ordsOff + static_cast<size_t>(i) * 2;
							if (!rangeOk(d, no, 4) || !rangeOk(d, oo, 2))
								break;
							uint32_t ordIdx = read16(d, oo, true);
							if (ordIdx >= numFuncs)
								continue;
							size_t fo = *funcsOff
								+ static_cast<size_t>(ordIdx) * 4;
							if (!rangeOk(d, fo, 4))
								continue;
							uint32_t funcRva = read32(d, fo, true);
							if (!funcRva)
								continue;
							if (ordIdx < named.size())
								named[ordIdx] = true;
							ExportInfo ex;
							if (auto nOff = rvaToOff(read32(d, no, true)))
								ex.name = cstrAt(*nOff);
							ex.ordinal = baseOrd + ordIdx;
							fillExport(ex, funcRva);
							// pefile: >10 identical (name, addr)
							// entries means a corrupt directory.
							if (++seenNamed[{ ex.name,
									ex.address }] > 10)
								break;
							info.exports.push_back(std::move(ex));
						}
					}
					if (funcsOff) {
						uint32_t lim = std::min(numFuncs, 100000u);
						std::map<uint64_t, int> seenAddr;
						for (uint32_t i = 0; i < lim; ++i) {
							if (i < named.size() && named[i])
								continue;
							size_t fo = *funcsOff + static_cast<size_t>(i) * 4;
							if (!rangeOk(d, fo, 4))
								break;
							uint32_t funcRva = read32(d, fo, true);
							if (!funcRva)
								continue;
							if (++seenAddr[funcRva] > 120)
								break;
							ExportInfo ex;
							ex.ordinal = baseOrd + i;
							fillExport(ex, funcRva);
							info.exports.push_back(std::move(ex));
						}
					}
				}
			}
		}

		// Resource directory (directory 2): flatten the
		// type -> name -> language tree to leaves, with
		// pefile's guards (depth 32, 4096 entries per dir,
		// 0x8000 total, total data size <= file size, no
		// revisiting a directory). RT_STRING blocks are also
		// decoded into individual strings (pefile parse_strings).
		if (info.dataDirectories.size() > 2 && info.dataDirectories[2]) {
			auto decodeUtf16 = [&](size_t off, size_t bytes) {
				std::string out;
				size_t end = std::min(d.size(), off + bytes);
				auto pushCp = [&](uint32_t cp) {
					if (cp == 0)
						return;
					if (cp < 0x20 || cp == 0x7F) {
						out.push_back('?');
					} else if (cp < 0x80) {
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
				for (size_t i = off; i + 1 < end; i += 2) {
					uint16_t u = read16(d, i, true);
					uint32_t cp = u;
					if (u >= 0xD800 && u <= 0xDBFF && i + 3 < end) {
						uint16_t u2 = read16(d, i + 2, true);
						if (u2 >= 0xDC00 && u2 <= 0xDFFF) {
							cp = 0x10000 +
								((static_cast<uint32_t>(u) - 0xD800) << 10) +
								(static_cast<uint32_t>(u2) - 0xDC00);
							i += 2;
						}
					}
					pushCp(cp);
				}
				return out;
			};
			uint64_t baseRva = info.dataDirectories[2];
			std::vector<uint64_t> visitedDirs;
			uint64_t totalEntries = 0, totalBytes = 0;
			bool resStop = false;
			std::function<void(uint64_t, int, uint32_t, const std::string&,
				bool, uint32_t)> walk =
				[&](uint64_t relRva, int level, uint32_t typeId,
					const std::string& resName, bool resNameIsString,
					uint32_t resId) {
				if (resStop || level > 32)
					return;
				if (std::find(visitedDirs.begin(), visitedDirs.end(),
						relRva) != visitedDirs.end())
					return;
				auto dirOffOpt = rvaToOff(baseRva + relRva);
				if (!dirOffOpt)
					return;
				size_t dirOff = *dirOffOpt;
				if (!rangeOk(d, dirOff, 16))
					return;
				visitedDirs.push_back(relRva);
				uint32_t count = read16(d, dirOff + 12, true) +
					read16(d, dirOff + 14, true);
				if (count > 4096) {
					resStop = true;
					return;
				}
				totalEntries += count;
				if (totalEntries > 0x8000) {
					resStop = true;
					return;
				}
				for (uint32_t i = 0; i < count && !resStop; ++i) {
					size_t e = dirOff + 16 +
						static_cast<size_t>(i) * 8;
					if (!rangeOk(d, e, 8))
						return;
					uint32_t nameField = read32(d, e, true);
					uint32_t offField = read32(d, e + 4, true);
					bool isString = (nameField & 0x80000000u) != 0;
					uint32_t entryId = nameField & 0xFFFFu;
					std::string entryName;
					if (isString) {
						auto so = rvaToOff(baseRva +
							(nameField & 0x7FFFFFFFu));
						if (so && rangeOk(d, *so, 2)) {
							uint32_t chars = read16(d, *so, true);
							if (chars <= 1024)
								entryName = decodeUtf16(*so + 2,
									static_cast<size_t>(chars) * 2);
						}
					}
					if (offField & 0x80000000u) {
						walk(offField & 0x7FFFFFFFu, level + 1,
							level == 0 ? entryId : typeId,
							level == 1 ? entryName : resName,
							level == 1 ? isString : resNameIsString,
							level == 1 ? entryId : resId);
					} else {
						auto deOff = rvaToOff(baseRva +
							(offField & 0x7FFFFFFFu));
						if (!deOff || !rangeOk(d, *deOff, 16))
							continue;
						ResourceInfo ri;
						ri.typeId = level == 0 ? entryId : typeId;
						if (level == 1) {
							ri.name = entryName;
							ri.id = entryId;
							ri.nameIsString = isString;
						} else {
							ri.name = resName;
							ri.id = resId;
							ri.nameIsString = resNameIsString;
						}
						ri.lang = level == 2 ? (entryId & 0x3FFu) : 0;
						ri.sublang = level == 2 ? (entryId >> 10) : 0;
						ri.dataRva = read32(d, *deOff, true);
						ri.size = read32(d, *deOff + 4, true);
						ri.codePage = read32(d, *deOff + 8, true);
						ri.address = info.imageBase + ri.dataRva;
						if (auto fo = vaToOff(ri.address)) {
							ri.fileOffset = *fo;
							ri.hasFileOffset = true;
						}
						totalBytes += ri.size;
						if (totalBytes > d.size()) {
							resStop = true;
							return;
						}
						// RT_STRING: decode the 16-string block.
						if (ri.typeId == 6 && ri.hasFileOffset &&
							!ri.nameIsString && ri.id > 0) {
							size_t end = std::min(d.size(),
								ri.fileOffset + ri.size);
							size_t pos = ri.fileOffset;
							for (uint32_t slot = 0; slot < 16 &&
								pos + 2 <= end; ++slot) {
								uint32_t len = read16(d, pos, true);
								pos += 2;
								if (len == 0)
									continue;
								if (pos + static_cast<size_t>(len) * 2 > end)
									break;
								std::string text = decodeUtf16(pos,
									static_cast<size_t>(len) * 2);
								pos += static_cast<size_t>(len) * 2;
								if (!text.empty()) {
									ResourceStringInfo rs;
									rs.id = (ri.id - 1) * 16 + slot;
									rs.text = text;
									rs.fileOffset = ri.fileOffset;
									info.resourceStrings.push_back(
										std::move(rs));
								}
							}
						}
						info.resources.push_back(std::move(ri));
					}
				}
			};
			walk(0, 0, 0, std::string(), false, 0);
			std::sort(info.resourceStrings.begin(),
				info.resourceStrings.end(),
				[](const ResourceStringInfo& a,
					const ResourceStringInfo& b) {
					return a.id < b.id;
				});
		}

		// Debug directory (directory 6): first CodeView entry's
		// PDB path (RSDS = PDB 7.0, NB10 = PDB 2.0), pefile parity.
		if (info.dataDirectories.size() > 6 && info.dataDirectories[6] &&
			dirSizes[6] >= 28) {
			if (auto dbgOff = rvaToOff(info.dataDirectories[6])) {
				uint32_t count = std::min<uint32_t>(dirSizes[6] / 28, 256);
				for (uint32_t i = 0; i < count && info.pdbPath.empty(); ++i) {
					size_t e = *dbgOff + static_cast<size_t>(i) * 28;
					if (!rangeOk(d, e, 28))
						break;
					uint32_t type = read32(d, e + 12, true);
					uint32_t sizeData = read32(d, e + 16, true);
					uint32_t ptrRaw = read32(d, e + 24, true);
					if (type != 2 || !sizeData || ptrRaw >= d.size())
						continue;
					size_t hdr = 0;
					bool rsdsp = sizeData >= 24 && rangeOk(d, ptrRaw, 4) &&
						d[ptrRaw] == 'R' && d[ptrRaw + 1] == 'S' &&
						d[ptrRaw + 2] == 'D' && d[ptrRaw + 3] == 'S';
					bool nb10 = !rsdsp && sizeData >= 16 &&
						rangeOk(d, ptrRaw, 4) &&
						d[ptrRaw] == 'N' && d[ptrRaw + 1] == 'B' &&
						d[ptrRaw + 2] == '1' && d[ptrRaw + 3] == '0';
					if (rsdsp)
						hdr = 24;
					else if (nb10)
						hdr = 16;
					else
						continue;
					if (sizeData <= hdr)
						continue;
					size_t maxLen = std::min<size_t>(4096, sizeData - hdr);
					std::string p = rawAt(ptrRaw + hdr, maxLen);
					for (char& c : p) {
						if (static_cast<uint8_t>(c) < 0x20 ||
							static_cast<uint8_t>(c) >= 0x7f)
							c = '?';
					}
					if (!p.empty())
						info.pdbPath = p;
				}
			}
		}

		// Overlay (pefile get_overlay_data_start_offset): bytes
		// past the largest header/section/directory extent. A
		// section starting in-file but extending past EOF means
		// truncated, not overlay (pefile returns none then).
		{
			uint64_t largestEnd = 0;
			auto consider = [&](uint64_t off, uint64_t sz) {
				uint64_t end = off + sz;
				if (end > largestEnd && end <= d.size())
					largestEnd = end;
			};
			if (symTab) {
				uint64_t symBytes = static_cast<uint64_t>(numSym) * 18;
				uint64_t strTab = static_cast<uint64_t>(symTab) + symBytes;
				uint32_t strSize = (strTab + 4 <= d.size())
					? read32(d, static_cast<size_t>(strTab), true) : 4;
				consider(symTab, symBytes + strSize);
			}
			consider(optOff, optSize);
			consider(0, secOff + info.sections.size() * 40);
			bool truncated = false;
			for (size_t i = 0; i < info.sections.size(); ++i) {
				uint64_t rp = secRawPtrs[i];
				uint64_t rs = info.sections[i].fileSize;
				if (rp < d.size() && rp + rs > d.size())
					truncated = true;
				consider(rp, rs);
			}
			if (!truncated) {
				for (size_t i = 0; i < info.dataDirectories.size() &&
					i < 16; ++i) {
					uint64_t rva = info.dataDirectories[i];
					uint32_t sz = dirSizes[i];
					if (!rva || !sz)
						continue;
					if (auto off = rvaToOff(rva))
						consider(*off, sz);
				}
				if (largestEnd > 0 && largestEnd < d.size())
					info.overlayOffset =
						static_cast<size_t>(largestEnd);
			}
		}

		// TLS callbacks (directory 9): array of VAs terminated by 0.
		if (info.dataDirectories.size() > 9 && info.dataDirectories[9]) {
			if (auto tlsOff = rvaToOff(info.dataDirectories[9])) {
				bool plus64 = info.is64Bit;
				size_t cbField = *tlsOff + (plus64 ? 24 : 12);
				uint64_t cbVa = plus64 ? read64(d, cbField, true)
					: read32(d, cbField, true);
				if (cbVa) {
					if (auto cbOff = vaToOff(cbVa)) {
						size_t ptrSize = plus64 ? 8 : 4;
						for (uint32_t i = 0; i < 64; ++i) {
							size_t at = *cbOff + static_cast<size_t>(i) * ptrSize;
							if (!rangeOk(d, at, ptrSize))
								break;
							uint64_t va = plus64 ? read64(d, at, true)
								: read32(d, at, true);
							if (!va)
								break;
							info.tlsCallbacks.push_back(va);
						}
					}
				}
			}
		}
	}
	if (info.overlayOffset) {
		info.headerRight.push_back({ "Overlay offset",
			hexU(info.overlayOffset, 8) });
		info.description += " (overlay)";
	}
	if (!info.pdbPath.empty())
		info.headerRight.push_back({ "PDB path", info.pdbPath });
	if (info.richChecksum) {
		info.headerRight.push_back({ "Rich checksum",
			hexU(info.richChecksum, 8) });
		info.headerRight.push_back({ "Rich entries",
			std::to_string(info.richValues.size()) });
	}
	return info;
}

bool looksLikePe(const std::vector<uint8_t>& d) {
	if (d.size() < 0x40)
		return false;
	// MZ signature only. Bytes 2..3 are part of the DOS header
	// (e_cblp/e_cp) and are nonzero in real linkers' stubs
	// (e.g. 4D 5A 90 00 ...), so do not require them to be zero.
	if (d[0] != 'M' || d[1] != 'Z')
		return false;
	// PE signature offset (e_lfanew) is only trusted when it lands inside
	// the file and the signature actually matches.
	uint32_t peOff = read32(d, 0x3c, true);
	if (peOff == 0 || peOff + 4 > d.size())
		return false;
	return d[peOff] == 'P' && d[peOff + 1] == 'E' &&
		d[peOff + 2] == 0 && d[peOff + 3] == 0;
}

bool looksLikeCoff(const std::vector<uint8_t>& d) {
	if (d.size() < 20)
		return false;
	// A bare COFF object starts with a known machine type and a small
	// section count, with no MZ/ELF magic. Require the machine check so
	// arbitrary data rarely qualifies.
	uint16_t machine = read16(d, 0, true);
	uint16_t numSections = read16(d, 2, true);
	uint16_t optSize = read16(d, 16, true);
	bool knownMachine = machine == 0x014c || machine == 0x8664 ||
		machine == 0x01c0 || machine == 0x01c4 || machine == 0xaa64;
	return knownMachine && numSections > 0 && numSections <= 96 &&
		20u + static_cast<uint32_t>(optSize) <= d.size();
}

} // namespace

const SectionInfo* ExecutableInfo::firstExecutableSection() const {
	for (const SectionInfo& sec : sections) {
		if (sec.executable && sec.fileSize > 0)
			return &sec;
	}
	return nullptr;
}

const SectionInfo* ExecutableInfo::sectionForOffset(size_t offset) const {
	for (const SectionInfo& sec : sections) {
		uint64_t begin = sec.fileOffset;
		uint64_t end = begin + sec.fileSize;
		if (offset >= begin && offset < end)
			return &sec;
		// Virtual-only tail (BSS): no file bytes, so offsets past the
		// file content never match; that is exactly what we want.
	}
	return nullptr;
}

const SectionInfo* ExecutableInfo::sectionForAddress(uint64_t va) const {
	for (const SectionInfo& sec : sections) {
		// PE sections carry an effective mapped span (mappedSize);
		// other formats fall back to virtualSize.
		uint64_t span = sec.mappedSize ? sec.mappedSize : sec.virtualSize;
		if (span == 0)
			continue;
		uint64_t begin = sec.virtualAddress;
		uint64_t end = begin + span;
		if (va >= begin && va < end)
			return &sec;
	}
	return nullptr;
}

ExecutableInfo parseExecutable(const std::vector<uint8_t>& data) {
	ExecutableInfo empty;
	if (data.size() >= 4 && data[0] == 0x7f && data[1] == 'E' &&
		data[2] == 'L' && data[3] == 'F') {
		return parseElf(data);
	}
	if (looksLikePe(data)) {
		uint32_t peOff = read32(data, 0x3c, true);
		return parsePe(data, static_cast<size_t>(peOff) + 4);
	}
	if (data.size() >= 4
		&& (((data[0] == 0xCE || data[0] == 0xCF) && data[1] == 0xFA
				&& data[2] == 0xED && (data[3] == 0xFE || data[3] == 0xCF))
			|| (data[0] == 0xFE && data[1] == 0xED && data[2] == 0xFA
				&& (data[3] == 0xCE || data[3] == 0xCF))
			|| (data[0] == 0xCA && data[1] == 0xFE)))
		return parseMachO(data);
	if (data.size() >= 28 && data[0] == 'M' && data[1] == 'Z')
		return parseMz(data);
	if (looksLikeCoff(data))
		return parsePe(data, 0);
	return empty;
}

std::optional<uint64_t> fileOffsetToAddress(const ExecutableInfo& info,
	size_t offset) {
	const SectionInfo* sec = info.sectionForOffset(offset);
	if (!sec)
		return std::nullopt;
	return sec->virtualAddress + (offset - sec->fileOffset);
}

std::optional<size_t> addressToFileOffset(const ExecutableInfo& info,
	uint64_t va) {
	const SectionInfo* sec = info.sectionForAddress(va);
	if (!sec)
		return std::nullopt;
	uint64_t delta = va - sec->virtualAddress;
	// Addresses in the virtual-only (BSS) tail have no file backing.
	if (delta >= sec->fileSize)
		return std::nullopt;
	return static_cast<size_t>(sec->fileOffset + delta);
}

} // namespace xiew
