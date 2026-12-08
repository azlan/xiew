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
	// Writes one byte (documents have a fixed size; editing overwrites).
	// Returns true when the byte actually changed.
	bool setByte(size_t offset, uint8_t value);

private:
	bool writeTo(const std::string& path, std::string* error);

	std::vector<uint8_t> data_;
	std::string path_;
	bool modified_ = false;
};

} // namespace xiew

#endif // XIEW_DOCUMENT_H
