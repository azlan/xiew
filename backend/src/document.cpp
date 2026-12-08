// Document implementation: plain binary load/save via the C++ standard
// library only, so this file compiles unchanged on Linux and Windows.

#include "xiew/document.h"

#include <filesystem>
#include <fstream>
#include <iterator>

namespace xiew {

namespace {

void setError(std::string* error, const std::string& message) {
	if (error)
		*error = message;
}

} // namespace

bool Document::load(const std::string& path, std::string* error) {
	std::error_code ec;
	if (std::filesystem::is_directory(path, ec)) {
		setError(error, "Cannot open directory: " + path);
		return false;
	}

	std::ifstream in(path, std::ios::binary);
	if (!in) {
		setError(error, "Cannot open file: " + path);
		return false;
	}

	std::vector<uint8_t> data((std::istreambuf_iterator<char>(in)),
		std::istreambuf_iterator<char>());
	if (in.bad()) {
		setError(error, "Cannot read file: " + path);
		return false;
	}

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
	std::ofstream out(path, std::ios::binary | std::ios::trunc);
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
		setError(error, "Cannot write file: " + path);
		return false;
	}
	modified_ = false;
	return true;
}

uint8_t Document::byteAt(size_t offset) const {
	return offset < data_.size() ? data_[offset] : 0;
}

bool Document::truncateTo(size_t size) {
	if (size == data_.size())
		return false;
	data_.resize(size);
	modified_ = true;
	return true;
}

bool Document::insertBytesAt(size_t offset,
	const std::vector<uint8_t>& bytes) {
	if (bytes.empty())
		return false;
	offset = std::min(offset, data_.size());
	data_.insert(data_.begin() + static_cast<long>(offset),
		bytes.begin(), bytes.end());
	modified_ = true;
	return true;
}

bool Document::eraseRange(size_t offset, size_t count) {
	if (offset >= data_.size() || count == 0)
		return false;
	count = std::min(count, data_.size() - offset);
	data_.erase(data_.begin() + static_cast<long>(offset),
		data_.begin() + static_cast<long>(offset + count));
	modified_ = true;
	return true;
}

bool Document::replaceAt(size_t offset,
	const std::vector<uint8_t>& bytes) {
	if (bytes.empty())
		return false;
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

bool Document::setData(std::vector<uint8_t> data) {
	if (data == data_)
		return false;
	data_ = std::move(data);
	modified_ = true;
	return true;
}

bool Document::setByte(size_t offset, uint8_t value) {
	if (offset >= data_.size() || data_[offset] == value)
		return false;
	data_[offset] = value;
	modified_ = true;
	return true;
}

} // namespace xiew
