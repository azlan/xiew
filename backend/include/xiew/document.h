// A file being edited. No GUI or OS-window dependencies: plain
// byte storage plus binary load/save using the C++ standard
// library only, so this file compiles unchanged on Linux and
// Windows.
//
// Storage modes:
// - Memory: whole file in a std::vector (files up to
//   kPagedThreshold, plus unnamed/devices). Fast path,
//   exactly the historical behavior.
// - Paged: piece table over the on-disk file (large regular
//   files). Pieces reference file ranges (read through a
//   bounded LRU page cache via seek+read) or immutable
//   in-memory buffers for edited regions. Structural edits
//   are piece splits, snapshots share buffers, and save
//   streams pieces out. This keeps multi-GB raw files
//   usable without loading them into RAM.

#ifndef XIEW_DOCUMENT_H
#define XIEW_DOCUMENT_H

#include <cstddef>
#include <cstdint>
#include <fstream>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace xiew {

// One segment of a paged document: either a range of the
// source file or a range of an immutable in-memory buffer.
struct DocumentPiece {
	bool fromFile = false;
	uint64_t fileOffset = 0; // valid when fromFile
	std::shared_ptr<const std::vector<uint8_t>> buffer; // when !fromFile
	size_t bufferOffset = 0; // valid when !fromFile
	size_t length = 0;
};

// Cheap snapshot of a Document (edit-session discard / undo):
// a shared-buffer piece list in paged mode, a vector copy in
// memory mode.
struct DocumentSnapshot {
	bool paged = false;
	std::vector<uint8_t> data; // memory mode
	std::vector<DocumentPiece> pieces; // paged mode
	uint64_t size = 0;
	bool modified = false;
};

// Not thread-safe: the page cache and stream are mutable
// caches mutated by const accessors. Use from a single thread
// (all frontends drive the editor from their UI thread).
class Document {
public:
	Document() = default;
	// Copies share piece buffers (paged) / copy the vector
	// (memory); the file stream is reopened, never shared.
	Document(const Document& other);
	Document& operator=(const Document& other);
	// Moves reset the source to an empty memory document.
	Document(Document&& other);
	Document& operator=(Document&& other);
	~Document() = default;

	// Replaces the contents with the file at path. Returns false and sets
	// error (when given) on failure; the document is left unchanged then.
	// Regular files larger than the paged threshold load in
	// paged mode (see isPaged()).
	bool load(const std::string& path, std::string* error = nullptr);
	bool save(std::string* error = nullptr);
	bool saveAs(const std::string& path, std::string* error = nullptr);

	size_t size() const { return paged_ ? static_cast<size_t>(pagedSize_) : data_.size(); }
	bool empty() const { return size() == 0; }
	bool modified() const { return modified_; }
	bool isPaged() const { return paged_; }
	const std::string& path() const { return path_; }
	// Memory mode: the live buffer. Paged mode: a materialized
	// copy (cached until the next mutation) — prefer
	// readRange()/byteAt() for large files; this exists for
	// the few whole-document consumers (search & replace).
	const std::vector<uint8_t>& data() const;
	DocumentSnapshot snapshot() const;
	bool restoreSnapshot(const DocumentSnapshot& snap);

	uint8_t byteAt(size_t offset) const;
	// Copy up to len bytes starting at offset into dst;
	// returns the number of bytes copied (clamped to size).
	size_t readRange(size_t offset, uint8_t* dst, size_t len) const;
	// Writes one byte within the current size. Returns true when the
	// byte actually changed.
	bool setByte(size_t offset, uint8_t value);
	// Resize/shift primitives for Hiew block operations and edit-mode
	// Trunc/insert. All mark the document modified when they change it.
	bool truncateTo(size_t size);
	bool insertBytesAt(size_t offset, const std::vector<uint8_t>& bytes);
	bool eraseRange(size_t offset, size_t count);
	// Overwrite starting at offset, extending the document if the
	// data runs past the current end.
	bool replaceAt(size_t offset, const std::vector<uint8_t>& bytes);
	// Replace the whole contents (search & replace with a different
	// match length). Marks modified when the data actually changes.
	// Switches the document to memory mode.
	bool setData(std::vector<uint8_t> data);

private:
	void copyFrom(const Document& other);
	bool writeTo(const std::string& path, std::string* error);
	bool writePagedTo(const std::string& path, std::string* error);

	// Paged-mode helpers.
	size_t findPiece(size_t offset, uint64_t& pieceStart) const;
	size_t splitAt(size_t pos);
	size_t materializeRange(size_t offset, size_t len);
	size_t readFileAt(uint64_t fileOffset, uint8_t* dst,
		size_t len) const;
	const std::vector<uint8_t>& loadPage(uint64_t pageNumber) const;
	void noteMutated() {
		materializedValid_ = false;
		lastPieceIdx_ = 0;
		lastPieceStart_ = 0;
	}

	// Memory-mode storage.
	std::vector<uint8_t> data_;

	// Paged-mode storage.
	bool paged_ = false;
	std::vector<DocumentPiece> pieces_;
	uint64_t pagedSize_ = 0;
	mutable std::ifstream fileIn_;
	struct Page {
		std::vector<uint8_t> bytes;
		uint64_t lastUse = 0;
	};
	mutable std::map<uint64_t, Page> pageCache_;
	mutable size_t pageCacheBytes_ = 0;
	mutable uint64_t pageClock_ = 0;
	mutable size_t lastPieceIdx_ = 0;
	mutable uint64_t lastPieceStart_ = 0;
	mutable std::vector<uint8_t> materialized_;
	mutable bool materializedValid_ = false;

	std::string path_;
	bool modified_ = false;
};

} // namespace xiew

#endif // XIEW_DOCUMENT_H
