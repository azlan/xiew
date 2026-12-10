// Platform-independent summary of an ELF or PE/COFF executable.
//
// The parser intentionally understands only enough of each container to
// answer the questions an editor/disassembler needs: what kind of file is
// this, where does execution start, which sections contain code, and how
// do file offsets map to virtual addresses (and back)?  It works purely
// on the document bytes, so it shares the backend's portability: the same
// code will parse a Windows PE file when xiew runs on Windows (and vice
// versa) -- nothing here calls a platform loader API.
//
// All multi-byte fields are decoded byte-by-byte with explicit bounds
// checks, so a truncated or hostile file yields "not an executable"
// (or a partially-filled summary) instead of undefined behaviour.

#ifndef XIEW_EXECUTABLE_H
#define XIEW_EXECUTABLE_H

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace xiew {

enum class ExecutableFormat {
	None,
	Elf,
	Pecoff, // PE32 / PE32+ (and plain COFF object files)
	Mz, // DOS MZ executable (no PE signature)
	Ne, // OS/2 / Windows NE (16-bit new executable)
	LeLx, // OS/2 LE/LX linear executable
	Nlm, // NetWare Loadable Module
	MachO // Mach-O 32/64 (little-endian parsing, fat stub)
};

// One named header table (NE/LE/LX/NLM Ctrl+F* goto targets in
// the F8 dialog): the F-key number (1..12), Hiew's short label
// (SegTbl, RsrTbl, ...), and the table's file offset.
struct HeaderTableRef {
	int fkey = 0;
	std::string label;
	size_t fileOffset = 0;
};

enum class Arch {
	Unknown,
	X86,
	X86_64,
	ARM,
	ARM64
};

// One loadable/code-bearing region of the file.
struct SectionInfo {
	std::string name; // ".text", ".data", ...
	uint64_t virtualAddress = 0; // VA of the first byte (for PE: image base + RVA)
	uint64_t virtualSize = 0; // header VirtualSize (may exceed fileSize)
	uint64_t mappedSize = 0; // PE only: effective mapped span used for
	                         // VA containment (pefile contains_rva
	                         // semantics: VirtualSize vs raw size when
	                         // truncated, cut at the next section);
	                         // 0 = fall back to virtualSize
	uint64_t fileOffset = 0; // offset of the first byte in the file
	                         // (PE: PointerToRawData with pefile's
	                         // sector adjustment applied)
	uint64_t fileSize = 0; // bytes present in the file (SizeOfRawData)
	bool executable = false;
	bool writable = false;
	bool readable = true;
};

// One imported function (PE import table, F8 -> F7).
struct ImportInfo {
	uint64_t ordinal = 0; // export ordinal (hint for named imports, low 16 bits for by-ordinal)
	std::string name; // "" for by-ordinal imports
	std::string dll; // importing DLL name, e.g. "KERNEL32.dll"
	uint64_t address = 0; // IAT VA slot holding this import
	size_t nameFileOffset = 0; // file offset of the hint/name string (0 if none)
	size_t lookupFileOffset = 0; // file offset of the ILT/IAT slot for this import
	bool byOrdinal = false;
	bool delay = false; // delay-loaded import
};

// One PE export (F8 export view: Enter jumps to the function).
struct ExportInfo {
	std::string name; // "" for ordinal-only exports
	uint64_t ordinal = 0;
	uint64_t address = 0; // VA of the exported function
	size_t fileOffset = 0; // 0 when not mapped in the file
	// Non-empty when the function RVA points inside the export
	// directory: a forwarder string ("DLL.Function") instead of
	// code. address/fileOffset then refer to that string.
	std::string forwarder;
};

// One raw ELF section header (F8 SecTbl page): every entry,
// including the NULL section, in table order.
struct ElfSectionInfo {
	std::string name;
	uint32_t type = 0; // sh_type
	uint64_t flags = 0; // sh_flags
	uint64_t address = 0; // sh_addr
	uint64_t offset = 0; // sh_offset
	uint64_t size = 0; // sh_size
	uint32_t link = 0; // sh_link
	uint32_t info = 0; // sh_info
	size_t headerOffset = 0; // file offset of this header entry
};

// One raw ELF program header (F8 PrgTbl page).
struct ElfProgramInfo {
	uint32_t type = 0; // p_type
	uint32_t flags = 0; // p_flags
	uint64_t offset = 0; // p_offset
	uint64_t vaddr = 0; // p_vaddr
	uint64_t paddr = 0; // p_paddr
	uint64_t fileSize = 0; // p_filesz
	uint64_t memSize = 0; // p_memsz
	size_t headerOffset = 0; // file offset of this header entry
};

// One PE resource (F8 -> F12 resource list): a leaf of the
// resource directory tree (type -> name -> language -> data).
struct ResourceInfo {
	uint32_t typeId = 0; // RT_* id (1=cursor, 2=bitmap, 6=string, ...)
	std::string typeName; // named type string (e.g. "TYPELIB", "IMAGE")
	std::string name; // entry name when nameIsString
	uint32_t id = 0; // entry id when not nameIsString
	bool nameIsString = false;
	uint32_t lang = 0;
	uint32_t sublang = 0;
	uint32_t dataRva = 0;
	uint32_t size = 0;
	uint32_t codePage = 0;
	uint64_t address = 0; // VA of the resource data
	size_t fileOffset = 0; // valid only when hasFileOffset
	bool hasFileOffset = false;
};

// One decoded RT_STRING resource string (F8 Alt+F6 string table).
struct ResourceStringInfo {
	uint32_t id = 0; // (block id - 1) * 16 + slot
	std::string text;
	size_t fileOffset = 0; // offset of the containing string block
};

// One base-relocation entry (F8 reloc page): type is the
// IMAGE_REL_BASED_* kind (3=HIGHLOW, 10=DIR64, ...), offset the
// within-page offset; type 0 (ABSOLUTE padding) is not stored.
struct RelocationInfo {
	uint32_t rva = 0; // page RVA + offset (target RVA)
	uint16_t offset = 0; // within-page offset
	uint16_t type = 0;
	uint64_t address = 0; // VA of the relocation target
	size_t fileOffset = 0; // valid only when hasFileOffset
	bool hasFileOffset = false;
};

// PE load-config directory (F8 reloc page): the fields xiew
// surfaces (security cookie, SEH/CFG tables, guard flags).
// Zero when absent or past the declared directory size.
struct LoadConfigInfo {
	bool present = false;
	uint64_t securityCookie = 0;
	uint64_t seHandlerTable = 0;
	uint64_t seHandlerCount = 0;
	uint64_t guardCFCheckFunctionPointer = 0;
	uint64_t guardCFDispatchFunctionPointer = 0;
	uint64_t guardCFFunctionTable = 0;
	uint64_t guardCFFunctionCount = 0;
	uint32_t guardFlags = 0;
};

// One ELF symbol (F8 symbol table view).
struct SymbolInfo {
	std::string name;
	uint64_t address = 0; // VA (st_value)
	uint64_t size = 0;
};

// One "label  value" row of the F8 header dialog, formatted by the
// parser (e.g. PE: "Entry point", "00001000").
struct HeaderField {
	std::string label;
	std::string value;
};

struct ExecutableInfo {
	ExecutableFormat format = ExecutableFormat::None;
	Arch arch = Arch::Unknown;
	bool is64Bit = false;
	bool isLittleEndian = true;
	bool isDynamic = false; // ELF ET_DYN / PE DLL
	bool isSharedObject = false; // ELF ET_DYN as .so / PE DLL
	uint64_t entryPoint = 0; // VA (0 when the format has none, e.g. .o/.obj)
	uint64_t imageBase = 0; // preferred load base (0 for ELF)
	std::string description; // short human-readable summary for the UI
	std::vector<SectionInfo> sections;
	// F8 header-dialog fields, left/right columns in Hiew order.
	// Empty for raw files; the editor falls back to "Not an executable".
	std::vector<HeaderField> headerLeft;
	std::vector<HeaderField> headerRight;
	size_t headerOffset = 0; // file offset of the header structure (F3 edit target)
	size_t overlayOffset = 0; // MZ: offset past the load image; 0 = none
	uint16_t coffCharacteristics = 0; // PE COFF Characteristics (F8 Flags page)
	uint16_t dllCharacteristics = 0; // PE optional-header DllCharacteristics
	uint32_t loaderFlags = 0; // PE optional-header LoaderFlags
	size_t sectionTableOffset = 0; // PE: file offset of section headers
	size_t dataDirOffset = 0; // PE: file offset of data directory entries
	std::vector<uint32_t> dataDirSizes; // PE directory sizes (parallel to dataDirectories)
	// Data directories (PE): [export, import, resource, exception, cert,
	// reloc, debug, arch, globalptr, TLS, loadcfg, boundimp, IAT, delay,
	// CLR, reserved]; ELF leaves these empty.
	std::vector<uint64_t> dataDirectories;
	// PE import table entries in descriptor/thunk order (empty for ELF
	// and when the file has no import directory).
	std::vector<ImportInfo> imports;
	// PE exports (empty for ELF / no export directory).
	std::vector<ExportInfo> exports;
	// PE TLS callback VAs (empty when no TLS directory).
	std::vector<uint64_t> tlsCallbacks;
	// PE base relocations (directory 5) and load config
	// (directory 10), surfaced on the F8 reloc page.
	std::vector<RelocationInfo> relocations;
	LoadConfigInfo loadConfig;
	// PE Rich header (pefile parse_rich_header): XOR checksum and
	// decoded (tool id, build count) pairs; empty when absent or
	// the checksum does not validate.
	uint32_t richChecksum = 0;
	std::vector<std::pair<uint32_t, uint32_t>> richValues;
	// PE CodeView debug info: PDB path from the first RSDS/NB10
	// debug entry ("" when the file has no usable debug directory).
	std::string pdbPath;
	// PE resource directory leaves (F8 -> F12) and decoded
	// RT_STRING strings (F8 Alt+F6), in directory order (strings
	// sorted by id).
	std::vector<ResourceInfo> resources;
	std::vector<ResourceStringInfo> resourceStrings;
	// NE/LE/LX/NLM header tables for Ctrl+F* jumps in F8.
	std::vector<HeaderTableRef> headerTables;
	// NLM exit procedure file offset (0 = none); also used as
	// the F6 Exit target in the F8 dialog.
	uint64_t exitPoint = 0;
	// ELF raw section/program header tables (F8 SecTbl/PrgTbl).
	std::vector<ElfSectionInfo> elfSections;
	std::vector<ElfProgramInfo> elfPrograms;
	// ELF symbols from SHT_SYMTAB/DYNSYM sections.
	std::vector<SymbolInfo> symbols;
	// ELF DT_NEEDED library names + their string file offsets.
	std::vector<std::pair<std::string, size_t>> neededLibs;

	bool valid() const { return format != ExecutableFormat::None; }
	// Sections with code the disassembler can start from, in file order.
	const SectionInfo* firstExecutableSection() const;
	// Section containing a file offset, if any.
	const SectionInfo* sectionForOffset(size_t offset) const;
	// Section containing a virtual address, if any.
	const SectionInfo* sectionForAddress(uint64_t va) const;
};

// Random-access byte source for the parser (a whole-file
// vector, or a paged Document for large files).
struct ByteReader {
	virtual ~ByteReader() = default;
	virtual size_t size() const = 0;
	virtual uint8_t operator[](size_t index) const = 0;
};

// Parses data as ELF (32/64-bit, either endianness) or PE/COFF
// (PE32/PE32+, either endianness, plus plain COFF objects). Returns a
// default (invalid) summary when the bytes match neither format.
ExecutableInfo parseExecutable(const ByteReader& data);
ExecutableInfo parseExecutable(const std::vector<uint8_t>& data);

// VA <-> file-offset conversion helpers, built on the section table.
std::optional<uint64_t> fileOffsetToAddress(const ExecutableInfo& info,
	size_t offset);
std::optional<size_t> addressToFileOffset(const ExecutableInfo& info,
	uint64_t va);

} // namespace xiew

#endif // XIEW_EXECUTABLE_H
