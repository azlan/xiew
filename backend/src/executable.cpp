// ELF and PE/COFF parsing. See executable.h for the design notes: every
// read is bounds-checked, every field is assembled from individual bytes
// so endianness and alignment of the host never matter.

#include "xiew/executable.h"

#include <algorithm>
#include <cstdio>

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
	bool hasOptional = optSize >= 2 && rangeOk(d, optOff, optSize);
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
		uint16_t magic = read16(d, optOff, true);
		bool plus = magic == 0x20b;
		info.is64Bit = plus;
		uint32_t entryRva = read32(d, optOff + 16, true);
		uint32_t baseCode = read32(d, optOff + 20, true);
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
			imageBase = read64(d, optOff + 24, true);
			sectAlign = read32(d, optOff + 32, true);
			fileAlign = read32(d, optOff + 36, true);
			osMaj = read16(d, optOff + 40, true);
			osMin = read16(d, optOff + 42, true);
			imgMaj = read16(d, optOff + 44, true);
			imgMin = read16(d, optOff + 46, true);
			subMaj = read16(d, optOff + 48, true);
			subMin = read16(d, optOff + 50, true);
			win32Ver = read32(d, optOff + 52, true);
			sizeImage = read32(d, optOff + 56, true);
			sizeHeaders = read32(d, optOff + 60, true);
			checksum = read32(d, optOff + 64, true);
			subsystem = read16(d, optOff + 68, true);
			dllChars = read16(d, optOff + 70, true);
			stackReserve = read64(d, optOff + 72, true);
			stackCommit = read64(d, optOff + 80, true);
			heapReserve = read64(d, optOff + 88, true);
			heapCommit = read64(d, optOff + 96, true);
			numRva = read32(d, optOff + 108, true);
			sizeCode = read32(d, optOff + 4, true);
			sizeInit = read32(d, optOff + 8, true);
			sizeUninit = read32(d, optOff + 12, true);
		} else {
			imageBase = read32(d, optOff + 28, true);
			sectAlign = read32(d, optOff + 32, true);
			fileAlign = read32(d, optOff + 36, true);
			osMaj = read16(d, optOff + 40, true);
			osMin = read16(d, optOff + 42, true);
			imgMaj = read16(d, optOff + 44, true);
			imgMin = read16(d, optOff + 46, true);
			subMaj = read16(d, optOff + 48, true);
			subMin = read16(d, optOff + 50, true);
			win32Ver = read32(d, optOff + 52, true);
			sizeImage = read32(d, optOff + 56, true);
			sizeHeaders = read32(d, optOff + 60, true);
			checksum = read32(d, optOff + 64, true);
			subsystem = read16(d, optOff + 68, true);
			dllChars = read16(d, optOff + 70, true);
			stackReserve = read32(d, optOff + 72, true);
			stackCommit = read32(d, optOff + 76, true);
			heapReserve = read32(d, optOff + 80, true);
			heapCommit = read32(d, optOff + 84, true);
			numRva = read32(d, optOff + 92, true);
			sizeCode = read32(d, optOff + 4, true);
			sizeInit = read32(d, optOff + 8, true);
			sizeUninit = read32(d, optOff + 12, true);
			baseData = read32(d, optOff + 24, true);
		}
		info.imageBase = imageBase;
		info.entryPoint = entryRva ? entryRva + imageBase : 0;
		// Data directories follow the fixed part of the optional header.
		size_t dirOff = optOff + (plus ? 112 : 96);
		uint32_t dirCount = std::min<uint32_t>(numRva, 16);
		for (uint32_t i = 0; i < dirCount; ++i) {
			size_t off = dirOff + static_cast<size_t>(i) * 8;
			if (!rangeOk(d, off, 8))
				break;
			info.dataDirectories.push_back(read32(d, off, true));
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
				hexU(read16(d, optOff + 2, true), 2) + "." +
				hexU(read16(d, optOff + 3, true), 2) },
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
	for (uint32_t i = 0; i < numSections; ++i) {
		size_t off = secOff + static_cast<size_t>(i) * 40;
		if (!rangeOk(d, off, 40))
			break;
		SectionInfo sec;
		sec.name = fixedString(d, off, 8);
		if (sec.name.empty())
			sec.name = "sec";
		uint32_t vsize = read32(d, off + 8, true);
		uint32_t va = read32(d, off + 12, true);
		uint32_t rawSize = read32(d, off + 16, true);
		uint32_t rawPtr = read32(d, off + 20, true);
		uint32_t chars = read32(d, off + 36, true);
		sec.virtualAddress = info.imageBase + va;
		sec.virtualSize = vsize ? vsize : rawSize;
		sec.fileOffset = rawPtr;
		sec.fileSize = rawSize;
		sec.executable = (chars & 0x20000000u) != 0; // IMAGE_SCN_MEM_EXECUTE
		sec.writable = (chars & 0x80000000u) != 0; // IMAGE_SCN_MEM_WRITE
		sec.readable = (chars & 0x40000000u) != 0; // IMAGE_SCN_MEM_READ
		info.sections.push_back(sec);
	}

	if (hasOptional && info.dataDirectories.size() > 1) {
		auto rvaToOff = [&](uint64_t rva) -> std::optional<size_t> {
			return addressToFileOffset(info, info.imageBase + rva);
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
		auto parseImports = [&](uint64_t dirRva, bool delayLoad) {
			auto descOffOpt = rvaToOff(dirRva & 0xFFFFFFFFULL);
			if (!descOffOpt)
				return;
			size_t descOff = *descOffOpt;
			bool plus64 = info.is64Bit;
			size_t thunkSize = plus64 ? 8 : 4;
			uint64_t ordFlag = plus64 ? (1ULL << 63) : (1ULL << 31);
			for (uint32_t di = 0; di < 256; ++di) {
				size_t entry = descOff + static_cast<size_t>(di) * 20;
				if (!rangeOk(d, entry, 20))
					return;
				uint32_t oft = read32(d, entry, true);
				uint32_t nameRva = read32(d, entry + 12, true);
				uint32_t ft = read32(d, entry + 16, true);
				if (oft == 0 && nameRva == 0 && ft == 0)
					return; // null descriptor
				std::string dll;
				if (auto no = rvaToOff(nameRva))
					dll = cstrAt(*no);
				uint32_t lookupRva = oft ? oft : ft;
				auto lookOpt = rvaToOff(lookupRva);
				if (!lookOpt)
					continue;
				size_t lookOff = *lookOpt;
				for (uint32_t ti = 0; ti < 65536; ++ti) {
					size_t slot = lookOff +
						static_cast<size_t>(ti) * thunkSize;
					if (!rangeOk(d, slot, thunkSize))
						return;
					uint64_t value = plus64
						? read64(d, slot, true)
						: read32(d, slot, true);
					if (value == 0)
						break;
					ImportInfo imp;
					imp.dll = dll;
					imp.delay = delayLoad;
					imp.lookupFileOffset = lookOff +
						static_cast<size_t>(ti) * thunkSize;
					uint32_t iatRva = ft + ti * static_cast<uint32_t>(thunkSize);
					imp.address = info.imageBase + iatRva;
					if (ft == 0)
						imp.address = info.imageBase + lookupRva +
							ti * thunkSize;
					if (value & ordFlag) {
						imp.byOrdinal = true;
						imp.ordinal = value & 0xFFFF;
					} else {
						uint64_t hnRva = value & 0xFFFFFFFFULL;
						if (auto hn = rvaToOff(hnRva)) {
							imp.nameFileOffset = *hn + 2;
							imp.ordinal = read16(d, *hn, true);
							imp.name = cstrAt(*hn + 2);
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
							ex.address = info.imageBase + funcRva;
							if (auto fo2 = addressToFileOffset(info, ex.address))
								ex.fileOffset = *fo2;
							info.exports.push_back(std::move(ex));
						}
					}
					if (funcsOff) {
						uint32_t lim = std::min(numFuncs, 100000u);
						for (uint32_t i = 0; i < lim; ++i) {
							if (i < named.size() && named[i])
								continue;
							size_t fo = *funcsOff + static_cast<size_t>(i) * 4;
							if (!rangeOk(d, fo, 4))
								break;
							uint32_t funcRva = read32(d, fo, true);
							if (!funcRva)
								continue;
							ExportInfo ex;
							ex.ordinal = baseOrd + i;
							ex.address = info.imageBase + funcRva;
							if (auto fo2 = addressToFileOffset(info, ex.address))
								ex.fileOffset = *fo2;
							info.exports.push_back(std::move(ex));
						}
					}
				}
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
					if (auto cbOff = addressToFileOffset(info, cbVa)) {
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
		if (sec.virtualSize == 0)
			continue;
		uint64_t begin = sec.virtualAddress;
		uint64_t end = begin + sec.virtualSize;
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
