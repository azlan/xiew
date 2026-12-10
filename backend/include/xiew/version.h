// xiew release version. Bump this on each tagged release and
// keep it in sync with the git tag (tag "v0.1.1" -> "0.1.1").
// Frontends print it for -v/--version (see Editor::
// versionRequested()).
#ifndef XIEW_VERSION_H
#define XIEW_VERSION_H

namespace xiew {

inline constexpr const char* kVersion = "0.1.2";

} // namespace xiew

#endif // XIEW_VERSION_H
