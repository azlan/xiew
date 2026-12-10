// Windows console input helpers for the terminal frontend
// (gui/terminal/main.cpp). The Win32 console reports key/mouse
// activity as INPUT_RECORDs rather than a byte stream, so this
// layer translates queued records into the byte sequences the
// shared escape-sequence parser (gui/terminal/input.cpp) expects:
// legacy VT forms (ESC[...), SGR mouse reports (ESC[<...), and
// control bytes for Ctrl+letter. Works on every console host
// from Windows XP up; no VT-input mode is required.

#ifndef XIEW_WINDOWS_TERM_H
#define XIEW_WINDOWS_TERM_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace xiewtermwin {

// Poll the console input queue for up to timeoutMs milliseconds.
// Translated bytes are written to data (at most cap bytes).
// Returns the byte count (> 0), 0 on timeout, or -1 on EOF/error.
int pollConsoleBytes(uint8_t* data, size_t cap, int timeoutMs);

// Run an interactive command shell (COMSPEC, usually cmd.exe)
// inheriting this process's standard handles, and wait for it to
// exit. Used to emulate Ctrl+Z job-control suspend on Windows,
// where there is no SIGTSTP: the caller leaves the terminal
// first and re-enters it afterwards. Returns false when the
// shell could not be started.
bool runSuspendedShell();

// Command-line arguments (excluding the program name) as UTF-8
// strings, parsed from the wide command line so paths with
// spaces or non-ANSI characters survive.
std::vector<std::string> commandLineArgsUtf8();

} // namespace xiewtermwin

#endif // XIEW_WINDOWS_TERM_H
