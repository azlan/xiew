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

		for (uint32_t i = 0; i < shnum; ++i) {
			size_t off = shoff + static_cast<size_t>(i) * shentsize;
			if (!rangeOk(d, off, shentsize))
				break;
			uint32_t shName = read32(d, off, little);
			uint32_t shType = is64 ? read32(d, off + 4, little)
				: read32(d, off + 4, little);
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
	uint16_t machine = read16(d, coffOff, true);
	uint16_t numSections = read16(d, coffOff + 2, true);
	uint16_t optSize = read16(d, coffOff + 16, true);
	uint16_t characteristics = read16(d, coffOff + 18, true);

	switch (machine) {
	case 0x014c: info.arch = Arch::X86; break; // I386
	case 0x8664: info.arch = Arch::X86_64; break; // AMD64
	default: info.arch = Arch::Unknown; break;
	}
	info.isDynamic = (characteristics & 0x2000) != 0; // IMAGE_FILE_DLL
	info.isSharedObject = info.isDynamic;

	size_t optOff = coffOff + 20;
	bool hasOptional = optSize >= 2 && rangeOk(d, optOff, optSize);
	if (!hasOptional) {
		info.description = "COFF object";
		info.entryPoint = 0;
	} else {
		uint16_t magic = read16(d, optOff, true);
		bool plus = magic == 0x20b;
		info.is64Bit = plus;
		if (plus) {
			info.entryPoint = read32(d, optOff + 16, true);
			info.imageBase = read64(d, optOff + 24, true);
		} else {
			info.entryPoint = read32(d, optOff + 16, true);
			info.imageBase = read32(d, optOff + 28, true);
		}
		// Entry point RVA is relative to the image base.
		if (info.entryPoint)
			info.entryPoint += info.imageBase;
		info.description = plus ? "PE32+ executable" : "PE32 executable";
		if (info.isDynamic)
			info.description += " (DLL)";
		if (machine == 0x8664)
			info.description += " x86-64";
		else if (machine == 0x014c)
			info.description += " x86";
	}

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
	return info;
}

bool looksLikePe(const std::vector<uint8_t>& d) {
	if (d.size() < 0x40)
		return false;
	if (d[0] != 'M' || d[1] != 'Z' || d[2] != 0 || d[3] != 0)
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
