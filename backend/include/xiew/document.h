// An in-memory file being edited. No GUI or OS-window dependencies:
// plain byte storage plus binary load/save using the C++ standard library.

#ifndef XIEW_DOCUMENT_H
#define XIEW_DOCUMENT_H

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace xiew {

class Document {
public:
	// Replaces the contents with the file at path. Returns false and sets
	// error (when given) on failure; the document is left unchanged then.
	bool load(const std::string& path, std::string* error = nullptr);
	bool save(std::string* error = nullptr);
	bool saveAs(const std::string& path, std::string* error = nullptr);

	size_t size() const { return data_.size(); }
	bool empty() const { return data_.empty(); }
	bool modified() const { return modified_; }
	const std::string& path() const { return path_; }
	const std::vector<uint8_t>& data() const { return data_; }
	std::optional<std::vector<uint8_t>> snapshot() const { return data_; }
	bool restoreSnapshot(std::optional<std::vector<uint8_t>> data) {
		if (!data || *data == data_)
			return false;
		data_ = std::move(*data);
		modified_ = true;
		return true;
	}

	uint8_t byteAt(size_t offset) const;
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
	bool setData(std::vector<uint8_t> data);

private:
	bool writeTo(const std::string& path, std::string* error);

	std::vector<uint8_t> data_;
	std::string path_;
	bool modified_ = false;
};

} // namespace xiew

#endif // XIEW_DOCUMENT_H
