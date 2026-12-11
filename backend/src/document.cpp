// Document implementation: in-memory storage for smaller
// files, paged piece-table storage (seek+read page cache)
// for large regular files. Plain C++ standard library only,
// so this file compiles unchanged on Linux and Windows.

#include "xiew/document.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <new>
#include <stdexcept>

namespace xiew {

namespace {

void setError(std::string* error, const std::string& message) {
	if (error)
		*error = message;
}

// Copy file `from` over `to` in place (truncate + stream).
// Fallback for temp+rename saves whose rename-replace is
// blocked (e.g. Windows: another Document copy holds the
// destination open without delete sharing).
bool copyFileOver(const std::string& from, const std::string& to) {
	std::ifstream in(from, std::ios::binary);
	std::ofstream out(to, std::ios::binary | std::ios::trunc);
	if (!in || !out)
		return false;
	std::array<char, 64 * 1024> buf;
	while (in) {
		in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
		std::streamsize got = in.gcount();
		if (got > 0)
			out.write(buf.data(), got);
	}
	out.flush();
	return static_cast<bool>(out) && !in.bad();
}

// Regular files larger than this load in paged mode instead
// of being read whole into RAM.
constexpr uint64_t kPagedThreshold = 16ull * 1024 * 1024;
// Page-cache geometry for paged file reads.
constexpr uint64_t kPageSize = 4ull * 1024 * 1024;
constexpr size_t kMaxCacheBytes = 256 * 1024 * 1024;

bool piecesEqual(const std::vector<DocumentPiece>& a,
	const std::vector<DocumentPiece>& b) {
	if (a.size() != b.size())
		return false;
	for (size_t i = 0; i < a.size(); ++i) {
		const DocumentPiece& x = a[i];
		const DocumentPiece& y = b[i];
		if (x.fromFile != y.fromFile || x.length != y.length)
			return false;
		if (x.fromFile) {
			if (x.fileOffset != y.fileOffset)
				return false;
		} else if (x.buffer != y.buffer ||
			x.bufferOffset != y.bufferOffset) {
			return false;
		}
	}
	return true;
}

} // namespace

Document::Document(const Document& other) {
	copyFrom(other);
}

Document& Document::operator=(const Document& other) {
	if (this != &other)
		copyFrom(other);
	return *this;
}

void Document::copyFrom(const Document& other) {
	paged_ = other.paged_;
	data_ = other.data_;
	pieces_ = other.pieces_;
	pagedSize_ = other.pagedSize_;
	path_ = other.path_;
	modified_ = other.modified_;
	pageCache_.clear();
	pageCacheBytes_ = 0;
	pageClock_ = 0;
	lastPieceIdx_ = 0;
	lastPieceStart_ = 0;
	materialized_ = other.materialized_;
	materializedValid_ = other.materializedValid_;
	fileIn_.close();
	fileIn_.clear();
	if (paged_ && !path_.empty())
		fileIn_.open(path_, std::ios::binary);
}

Document::Document(Document&& other)
	: data_(std::move(other.data_))
	, paged_(other.paged_)
	, pieces_(std::move(other.pieces_))
	, pagedSize_(other.pagedSize_)
	, fileIn_(std::move(other.fileIn_))
	, pageCache_(std::move(other.pageCache_))
	, pageCacheBytes_(other.pageCacheBytes_)
	, pageClock_(other.pageClock_)
	, lastPieceIdx_(other.lastPieceIdx_)
	, lastPieceStart_(other.lastPieceStart_)
	, materialized_(std::move(other.materialized_))
	, materializedValid_(other.materializedValid_)
	, path_(std::move(other.path_))
	, modified_(other.modified_) {
	other.paged_ = false;
	other.pagedSize_ = 0;
	other.pageCacheBytes_ = 0;
	other.pageClock_ = 0;
	other.lastPieceIdx_ = 0;
	other.lastPieceStart_ = 0;
	other.materializedValid_ = false;
	other.modified_ = false;
	other.path_.clear();
}

Document& Document::operator=(Document&& other) {
	if (this != &other) {
		data_ = std::move(other.data_);
		paged_ = other.paged_;
		pieces_ = std::move(other.pieces_);
		pagedSize_ = other.pagedSize_;
		fileIn_ = std::move(other.fileIn_);
		pageCache_ = std::move(other.pageCache_);
		pageCacheBytes_ = other.pageCacheBytes_;
		pageClock_ = other.pageClock_;
		lastPieceIdx_ = other.lastPieceIdx_;
		lastPieceStart_ = other.lastPieceStart_;
		materialized_ = std::move(other.materialized_);
		materializedValid_ = other.materializedValid_;
		path_ = std::move(other.path_);
		modified_ = other.modified_;
		other.paged_ = false;
		other.pagedSize_ = 0;
		other.pageCacheBytes_ = 0;
		other.pageClock_ = 0;
		other.lastPieceIdx_ = 0;
		other.lastPieceStart_ = 0;
		other.materializedValid_ = false;
		other.modified_ = false;
		other.path_.clear();
	}
	return *this;
}

bool Document::load(const std::string& path, std::string* error) {
	std::error_code ec;
	if (std::filesystem::is_directory(path, ec)) {
		setError(error, "Cannot open directory: " + path);
		return false;
	}

	// Large regular files: paged piece-table mode. The file
	// is opened once and read through the page cache on
	// demand; nothing is loaded wholesale.
	{
		std::error_code sec;
		bool regular = std::filesystem::is_regular_file(path, sec);
		uintmax_t fileSize = sec ? 0
			: std::filesystem::file_size(path, sec);
		if (!sec && regular &&
			fileSize > kPagedThreshold &&
			fileSize <= std::numeric_limits<size_t>::max()) {
			std::ifstream in(path, std::ios::binary);
			if (!in) {
				setError(error, "Cannot open file: " + path);
				return false;
			}
			paged_ = true;
			data_.clear();
			pieces_.clear();
			DocumentPiece only;
			only.fromFile = true;
			only.fileOffset = 0;
			only.length = static_cast<size_t>(fileSize);
			pieces_.push_back(only);
			pagedSize_ = static_cast<uint64_t>(fileSize);
			pageCache_.clear();
			pageCacheBytes_ = 0;
			pageClock_ = 0;
			lastPieceIdx_ = 0;
			lastPieceStart_ = 0;
			materialized_.clear();
			materializedValid_ = false;
			fileIn_ = std::move(in);
			path_ = path;
			modified_ = false;
			return true;
		}
	}

	std::ifstream in(path, std::ios::binary);
	if (!in) {
		setError(error, "Cannot open file: " + path);
		return false;
	}

	// Reserve by file size and read in chunks (the previous
	// istreambuf_iterator construction read byte-at-a-time,
	// ~250MB/s; chunked reads run at page-cache speed). The
	// append loop afterwards covers files that grew during
	// the read and streams whose size is unknown (devices).
	std::vector<uint8_t> data;
	try {
		{
			std::error_code sec;
			uintmax_t fileSize =
				std::filesystem::file_size(path, sec);
			if (!sec &&
				fileSize <= std::numeric_limits<size_t>::max())
				data.resize(static_cast<size_t>(fileSize));
		}
		size_t off = 0;
		while (off < data.size()) {
			size_t want = data.size() - off;
			in.read(reinterpret_cast<char*>(data.data() + off),
				static_cast<std::streamsize>(
					std::min(want, static_cast<size_t>(
						std::numeric_limits<
							std::streamsize>::max()))));
			std::streamsize got = in.gcount();
			if (got <= 0)
				break;
			off += static_cast<size_t>(got);
		}
		if (!in.bad()) {
			data.resize(off); // file shrank (or exact size)
			std::array<char, 64 * 1024> buf;
			while (in) {
				in.read(buf.data(),
					static_cast<std::streamsize>(buf.size()));
				std::streamsize got = in.gcount();
				if (got <= 0)
					break;
				data.insert(data.end(),
					reinterpret_cast<uint8_t*>(buf.data()),
					reinterpret_cast<uint8_t*>(
						buf.data() + got));
			}
		}
	} catch (const std::bad_alloc&) {
		setError(error,
			"Cannot read file (out of memory): " + path);
		return false;
	} catch (const std::length_error&) {
		setError(error,
			"Cannot read file (file too large): " + path);
		return false;
	}
	if (in.bad()) {
		setError(error, "Cannot read file: " + path);
		return false;
	}

	paged_ = false;
	pieces_.clear();
	pagedSize_ = 0;
	pageCache_.clear();
	pageCacheBytes_ = 0;
	fileIn_.close();
	fileIn_.clear();
	materialized_.clear();
	materializedValid_ = false;
	data_ = std::move(data);
	path_ = path;
	modified_ = false;
	return true;
}

bool Document::save(std::string* error) {
	if (path_.empty()) {
		setError(error, "File has no name; use Save As");
		return false;
	}
	return writeTo(path_, error);
}

bool Document::saveAs(const std::string& path, std::string* error) {
	if (path.empty()) {
		setError(error, "Empty file name");
		return false;
	}
	if (!writeTo(path, error))
		return false;
	path_ = path;
	modified_ = false;
	return true;
}

bool Document::writeTo(const std::string& path, std::string* error) {
	if (paged_)
		return writePagedTo(path, error);
	// Temp file + rename, like paged saves: a mid-write
	// failure (disk full) must not destroy the original.
	std::string tmp = path + ".xiewtmp";
	{
		std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
		if (!out) {
			setError(error, "Cannot create file: " + path);
			return false;
		}
		if (!data_.empty()) {
			out.write(reinterpret_cast<const char*>(data_.data()),
				static_cast<std::streamsize>(data_.size()));
		}
		out.flush();
		if (!out) {
			std::error_code ec;
			std::filesystem::remove(tmp, ec);
			setError(error, "Cannot write file: " + path);
			return false;
		}
	}
	std::error_code rec;
	std::filesystem::rename(tmp, path, rec);
	if (rec) {
		if (!copyFileOver(tmp, path)) {
			std::error_code ec;
			std::filesystem::remove(tmp, ec);
			setError(error, "Cannot write file: " + path);
			return false;
		}
		std::error_code ec;
		std::filesystem::remove(tmp, ec);
	}
	modified_ = false;
	return true;
}

bool Document::writePagedTo(const std::string& path,
	std::string* error) {
	// Write to a temporary sibling first: when saving over
	// the source file itself we must not truncate it while
	// file pieces still read from it.
	std::string tmp = path + ".xiewtmp";
	std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
	if (!out) {
		setError(error, "Cannot create file: " + path);
		return false;
	}
	std::array<uint8_t, 1024 * 1024> buf;
	for (const DocumentPiece& piece : pieces_) {
		if (piece.fromFile) {
			uint64_t remaining = piece.length;
			uint64_t off = piece.fileOffset;
			while (remaining > 0) {
				size_t chunk = static_cast<size_t>(
					std::min<uint64_t>(remaining, buf.size()));
				readFileAt(off, buf.data(), chunk);
				out.write(
					reinterpret_cast<const char*>(buf.data()),
					static_cast<std::streamsize>(chunk));
				off += chunk;
				remaining -= chunk;
			}
		} else if (piece.length > 0) {
			out.write(reinterpret_cast<const char*>(
				piece.buffer->data() + piece.bufferOffset),
				static_cast<std::streamsize>(piece.length));
		}
		if (!out)
			break;
	}
	out.flush();
	bool ok = static_cast<bool>(out);
	out.close();
	if (!ok) {
		std::error_code ec;
		std::filesystem::remove(tmp, ec);
		setError(error, "Cannot write file: " + path);
		return false;
	}
	bool sameFile = false;
	{
		std::error_code ec;
		if (!path_.empty() && std::filesystem::exists(path_, ec) &&
			std::filesystem::exists(path, ec))
			sameFile = std::filesystem::equivalent(path_, path, ec);
		else
			sameFile = (path_ == path);
	}
	if (sameFile)
		fileIn_.close();
	std::error_code rec;
	std::filesystem::rename(tmp, path, rec);
	if (rec) {
		// Rename-replace can fail on Windows when another
		// Document copy (e.g. a saved editor buffer) holds
		// the destination open without delete sharing. Fall
		// back to copying the temp file back over the
		// destination in place.
		bool copied = copyFileOver(tmp, path);
		std::error_code ec;
		std::filesystem::remove(tmp, ec);
		if (!copied) {
			if (sameFile && !path_.empty()) {
				fileIn_.clear();
				fileIn_.open(path_, std::ios::binary);
			}
			setError(error, "Cannot write file: " + path);
			return false;
		}
	}
	if (sameFile) {
		fileIn_.clear();
		fileIn_.open(path_, std::ios::binary);
	}
	// The destination now holds the pieces back-to-back, so
	// file pieces must be remapped to their new offsets and
	// the page cache (keyed by old-file offsets) dropped;
	// the stream switches to the destination file. Without
	// this, reads after a structural edit + save would pull
	// shifted bytes from the rewritten file at stale offsets.
	{
		uint64_t off = 0;
		for (DocumentPiece& piece : pieces_) {
			if (piece.fromFile)
				piece.fileOffset = off;
			off += piece.length;
		}
		pageCache_.clear();
		pageCacheBytes_ = 0;
		lastPieceIdx_ = 0;
		lastPieceStart_ = 0;
		fileIn_.close();
		fileIn_.clear();
		fileIn_.open(path, std::ios::binary);
	}
	modified_ = false;
	return true;
}

const std::vector<uint8_t>& Document::data() const {
	if (!paged_)
		return data_;
	if (!materializedValid_) {
		materialized_.assign(static_cast<size_t>(pagedSize_), 0);
		readRange(0, materialized_.data(), materialized_.size());
		materializedValid_ = true;
	}
	return materialized_;
}

DocumentSnapshot Document::snapshot() const {
	DocumentSnapshot snap;
	snap.paged = paged_;
	snap.size = paged_ ? pagedSize_
		: static_cast<uint64_t>(data_.size());
	snap.modified = modified_;
	if (paged_)
		snap.pieces = pieces_;
	else
		snap.data = data_;
	return snap;
}

bool Document::restoreSnapshot(const DocumentSnapshot& snap) {
	bool same = snap.paged == paged_ && snap.size == size();
	if (same) {
		if (paged_)
			same = piecesEqual(pieces_, snap.pieces);
		else
			same = (data_ == snap.data);
	}
	if (same) {
		// Content already matches; still adopt the snapshot's
		// modified flag (discarding a session that ends where
		// it started must not leave the document "modified").
		modified_ = snap.modified;
		return false;
	}
	if (snap.paged) {
		paged_ = true;
		pieces_ = snap.pieces;
		pagedSize_ = snap.size;
		data_.clear();
		pageCache_.clear();
		pageCacheBytes_ = 0;
		if (!fileIn_.is_open() && !path_.empty()) {
			fileIn_.clear();
			fileIn_.open(path_, std::ios::binary);
		}
	} else {
		paged_ = false;
		data_ = snap.data;
		pieces_.clear();
		pagedSize_ = 0;
		pageCache_.clear();
		pageCacheBytes_ = 0;
		fileIn_.close();
		fileIn_.clear();
	}
	modified_ = snap.modified;
	materializedValid_ = false;
	lastPieceIdx_ = 0;
	lastPieceStart_ = 0;
	return true;
}

// --- paged internals ---------------------------------------------------

size_t Document::findPiece(size_t offset, uint64_t& pieceStart) const {
	if (pieces_.empty()) {
		pieceStart = 0;
		return 0;
	}
	if (lastPieceIdx_ < pieces_.size()) {
		uint64_t s = lastPieceStart_;
		const DocumentPiece& p = pieces_[lastPieceIdx_];
		if (offset >= s && offset < s + p.length) {
			pieceStart = s;
			return lastPieceIdx_;
		}
	}
	uint64_t acc = 0;
	for (size_t i = 0; i < pieces_.size(); ++i) {
		const DocumentPiece& p = pieces_[i];
		if (offset < acc + p.length) {
			lastPieceIdx_ = i;
			lastPieceStart_ = acc;
			pieceStart = acc;
			return i;
		}
		acc += p.length;
	}
	pieceStart = acc;
	return pieces_.size();
}

size_t Document::splitAt(size_t pos) {
	lastPieceIdx_ = 0;
	lastPieceStart_ = 0;
	if (pos == 0)
		return 0;
	if (pos >= pagedSize_)
		return pieces_.size();
	uint64_t start = 0;
	size_t idx = findPiece(pos, start);
	if (idx >= pieces_.size() || start == pos)
		return idx;
	DocumentPiece left = pieces_[idx];
	DocumentPiece right = left;
	size_t leftLen = pos - static_cast<size_t>(start);
	left.length = leftLen;
	right.length -= leftLen;
	if (right.fromFile)
		right.fileOffset += leftLen;
	else
		right.bufferOffset += leftLen;
	pieces_[idx] = left;
	pieces_.insert(pieces_.begin() + static_cast<long>(idx) + 1, right);
	return idx + 1;
}

size_t Document::materializeRange(size_t offset, size_t len) {
	lastPieceIdx_ = 0;
	lastPieceStart_ = 0;
	if (offset >= pagedSize_)
		return pieces_.size();
	len = std::min(len, static_cast<size_t>(pagedSize_ - offset));
	size_t begin = splitAt(offset);
	size_t end = splitAt(offset + len);
	for (size_t i = begin; i < end; ++i) {
		DocumentPiece& p = pieces_[i];
		if (p.fromFile) {
			std::vector<uint8_t> buf(p.length);
			readFileAt(p.fileOffset, buf.data(), p.length);
			size_t pieceLen = p.length;
			p = DocumentPiece();
			p.buffer = std::make_shared<
				const std::vector<uint8_t>>(std::move(buf));
			p.bufferOffset = 0;
			p.length = pieceLen;
		} else if (p.buffer.use_count() > 1) {
			auto copy = std::make_shared<std::vector<uint8_t>>(
				p.buffer->begin() +
					static_cast<long>(p.bufferOffset),
				p.buffer->begin() +
					static_cast<long>(p.bufferOffset + p.length));
			p.buffer = copy;
			p.bufferOffset = 0;
		}
	}
	return begin;
}

size_t Document::readFileAt(uint64_t fileOffset, uint8_t* dst,
	size_t len) const {
	size_t done = 0;
	while (done < len) {
		uint64_t pageNo = fileOffset / kPageSize;
		size_t pageOff = static_cast<size_t>(fileOffset % kPageSize);
		const std::vector<uint8_t>& page = loadPage(pageNo);
		if (pageOff >= page.size()) {
			std::memset(dst + done, 0, len - done);
			return len;
		}
		size_t chunk = std::min(len - done, page.size() - pageOff);
		std::memcpy(dst + done, page.data() + pageOff, chunk);
		done += chunk;
		fileOffset += chunk;
	}
	return done;
}

const std::vector<uint8_t>& Document::loadPage(uint64_t pageNo) const {
	auto it = pageCache_.find(pageNo);
	if (it != pageCache_.end()) {
		it->second.lastUse = ++pageClock_;
		return it->second.bytes;
	}
	while (pageCacheBytes_ > kMaxCacheBytes &&
		pageCache_.size() > 1) {
		auto victim = pageCache_.begin();
		for (auto itr = pageCache_.begin();
			itr != pageCache_.end(); ++itr)
			if (itr->second.lastUse < victim->second.lastUse)
				victim = itr;
		pageCacheBytes_ -= victim->second.bytes.size();
		pageCache_.erase(victim);
	}
	Page page;
	page.bytes.resize(static_cast<size_t>(kPageSize));
	fileIn_.clear();
	fileIn_.seekg(static_cast<std::streamoff>(pageNo * kPageSize));
	if (fileIn_) {
		fileIn_.read(reinterpret_cast<char*>(page.bytes.data()),
			static_cast<std::streamsize>(page.bytes.size()));
		page.bytes.resize(
			static_cast<size_t>(std::max<std::streamsize>(
				fileIn_.gcount(), 0)));
	} else {
		page.bytes.clear();
	}
	page.lastUse = ++pageClock_;
	pageCacheBytes_ += page.bytes.size();
	auto inserted = pageCache_.emplace(pageNo, std::move(page));
	return inserted.first->second.bytes;
}

// --- unified accessors ---------------------------------------------------

uint8_t Document::byteAt(size_t offset) const {
	if (!paged_)
		return offset < data_.size() ? data_[offset] : 0;
	if (offset >= pagedSize_)
		return 0;
	uint64_t start = 0;
	size_t idx = findPiece(offset, start);
	if (idx >= pieces_.size())
		return 0;
	const DocumentPiece& p = pieces_[idx];
	size_t within = offset - static_cast<size_t>(start);
	if (p.fromFile) {
		uint8_t b = 0;
		readFileAt(p.fileOffset + within, &b, 1);
		return b;
	}
	return (*p.buffer)[p.bufferOffset + within];
}

size_t Document::readRange(size_t offset, uint8_t* dst, size_t len) const {
	if (!paged_) {
		if (offset >= data_.size())
			return 0;
		len = std::min(len, data_.size() - offset);
		std::memcpy(dst, data_.data() + offset, len);
		return len;
	}
	if (offset >= pagedSize_ || len == 0)
		return 0;
	len = std::min<uint64_t>(len, pagedSize_ - offset);
	uint64_t start = 0;
	size_t idx = findPiece(offset, start);
	size_t done = 0;
	while (done < len && idx < pieces_.size()) {
		const DocumentPiece& p = pieces_[idx];
		size_t within = offset + done - static_cast<size_t>(start);
		size_t chunk = std::min(len - done, p.length - within);
		if (p.fromFile) {
			readFileAt(p.fileOffset + within, dst + done, chunk);
		} else {
			std::memcpy(dst + done,
				p.buffer->data() + p.bufferOffset + within, chunk);
		}
		done += chunk;
		++idx;
		start += p.length;
	}
	return done;
}

bool Document::truncateTo(size_t size) {
	if (!paged_) {
		if (size == data_.size())
			return false;
		data_.resize(size);
		modified_ = true;
		return true;
	}
	if (size == pagedSize_)
		return false;
	noteMutated();
	if (size < pagedSize_) {
		size_t idx = splitAt(size);
		pieces_.resize(idx);
	} else {
		DocumentPiece pad;
		pad.buffer = std::make_shared<const std::vector<uint8_t>>(
			size - static_cast<size_t>(pagedSize_), 0);
		pad.length = size - static_cast<size_t>(pagedSize_);
		pieces_.push_back(pad);
	}
	pagedSize_ = size;
	modified_ = true;
	return true;
}

bool Document::insertBytesAt(size_t offset,
	const std::vector<uint8_t>& bytes) {
	if (bytes.empty())
		return false;
	if (!paged_) {
		offset = std::min(offset, data_.size());
		data_.insert(data_.begin() + static_cast<long>(offset),
			bytes.begin(), bytes.end());
		modified_ = true;
		return true;
	}
	noteMutated();
	offset = std::min(offset, static_cast<size_t>(pagedSize_));
	size_t idx = splitAt(offset);
	DocumentPiece piece;
	piece.buffer = std::make_shared<const std::vector<uint8_t>>(bytes);
	piece.length = bytes.size();
	pieces_.insert(pieces_.begin() + static_cast<long>(idx), piece);
	pagedSize_ += bytes.size();
	modified_ = true;
	return true;
}

bool Document::eraseRange(size_t offset, size_t count) {
	if (count == 0)
		return false;
	if (!paged_) {
		if (offset >= data_.size())
			return false;
		count = std::min(count, data_.size() - offset);
		data_.erase(data_.begin() + static_cast<long>(offset),
			data_.begin() + static_cast<long>(offset + count));
		modified_ = true;
		return true;
	}
	if (offset >= pagedSize_)
		return false;
	count = std::min(count,
		static_cast<size_t>(pagedSize_ - offset));
	noteMutated();
	size_t begin = splitAt(offset);
	size_t end = splitAt(offset + count);
	pieces_.erase(pieces_.begin() + static_cast<long>(begin),
		pieces_.begin() + static_cast<long>(end));
	pagedSize_ -= count;
	modified_ = true;
	return true;
}

bool Document::replaceAt(size_t offset,
	const std::vector<uint8_t>& bytes) {
	if (bytes.empty())
		return false;
	if (!paged_) {
		bool changed = offset + bytes.size() > data_.size();
		for (size_t i = 0; i < bytes.size(); ++i) {
			size_t at = offset + i;
			if (at >= data_.size()) {
				data_.push_back(bytes[i]);
				changed = true;
			} else if (data_[at] != bytes[i]) {
				data_[at] = bytes[i];
				changed = true;
			}
		}
		if (changed)
			modified_ = true;
		return changed;
	}
	bool extends = offset + bytes.size() > pagedSize_;
	bool changed = extends;
	for (size_t i = 0; i < bytes.size() && offset + i < pagedSize_; ++i)
		if (byteAt(offset + i) != bytes[i])
			changed = true;
	if (!changed)
		return false;
	noteMutated();
	if (extends && offset == static_cast<size_t>(pagedSize_) &&
		!pieces_.empty()) {
		// Append at EOF into a uniquely-owned trailing memory
		// piece (avoids a new piece per typed byte).
		DocumentPiece& last = pieces_.back();
		if (!last.fromFile && last.buffer.use_count() == 1 &&
			last.bufferOffset + last.length ==
				last.buffer->size()) {
			auto* buf = const_cast<std::vector<uint8_t>*>(
				last.buffer.get());
			buf->insert(buf->end(), bytes.begin(), bytes.end());
			last.length += bytes.size();
			pagedSize_ += bytes.size();
			modified_ = true;
			return true;
		}
	}
	if (extends) {
		size_t need = offset + bytes.size() -
			static_cast<size_t>(pagedSize_);
		DocumentPiece pad;
		pad.buffer = std::make_shared<const std::vector<uint8_t>>(
			need, 0);
		pad.length = need;
		pieces_.push_back(pad);
		pagedSize_ = offset + bytes.size();
	}
	size_t idx = materializeRange(offset, bytes.size());
	size_t done = 0;
	while (done < bytes.size()) {
		DocumentPiece& p = pieces_[idx];
		size_t chunk = std::min(p.length, bytes.size() - done);
		auto* buf = const_cast<std::vector<uint8_t>*>(p.buffer.get());
		std::memcpy(buf->data() + p.bufferOffset, bytes.data() + done,
			chunk);
		done += chunk;
		++idx;
	}
	modified_ = true;
	return true;
}

bool Document::setData(std::vector<uint8_t> data) {
	if (!paged_) {
		if (data == data_)
			return false;
	} else {
		if (this->data() == data)
			return false;
	}
	paged_ = false;
	pieces_.clear();
	pagedSize_ = 0;
	pageCache_.clear();
	pageCacheBytes_ = 0;
	fileIn_.close();
	fileIn_.clear();
	materialized_.clear();
	materializedValid_ = false;
	lastPieceIdx_ = 0;
	lastPieceStart_ = 0;
	data_ = std::move(data);
	modified_ = true;
	return true;
}

bool Document::setByte(size_t offset, uint8_t value) {
	if (!paged_) {
		if (offset >= data_.size() || data_[offset] == value)
			return false;
		data_[offset] = value;
		modified_ = true;
		return true;
	}
	if (offset >= pagedSize_ || byteAt(offset) == value)
		return false;
	noteMutated();
	size_t idx = materializeRange(offset, 1);
	DocumentPiece& p = pieces_[idx];
	auto* buf = const_cast<std::vector<uint8_t>*>(p.buffer.get());
	(*buf)[p.bufferOffset] = value;
	modified_ = true;
	return true;
}

} // namespace xiew
