# xiew -- a Hiew-style hex editor / disassembler with a DOS look.
#
# Layout:
#   backend/        platform-independent editor core (no GUI types; this is
#                   the part that will be reused by a future Windows port)
#   gui/wayland/    Linux Wayland frontend built on the bundled wlgui library
#   wlgui/          local copy of the custom Wayland widget library
#
# Build:
#   cmake -S . -B build && cmake --build build

cmake_minimum_required(VERSION 3.16)
project(xiew CXX C)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD 11)

if(MSVC)
	# Static CRT (/MT, /MTd in Debug) so xiew.exe and the test run
	# without the Visual C++ redistributable, matching the MinGW
	# -static link used for the other Windows targets.
	set(CMAKE_MSVC_RUNTIME_LIBRARY
		"MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

if(NOT WIN32)
# ---------------------------------------------------------------------------
# Dependencies (Wayland frontend only; the Win32 frontend needs none)
# ---------------------------------------------------------------------------
find_package(PkgConfig REQUIRED)
pkg_check_modules(CAIRO REQUIRED cairo)
pkg_check_modules(WAYLAND_CLIENT REQUIRED wayland-client)
pkg_check_modules(XKBCOMMON REQUIRED xkbcommon)

# Capstone is loaded at runtime by the backend (dlopen), so it is not a
# build-time dependency.
# (dlopen/dlsym live in libdl on glibc < 2.34; harmless elsewhere.)
set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -ldl")
# (the -ldl flag above is inside the NOT WIN32 block)

# wayland-scanner + protocol XMLs needed by wlgui's generated code.
find_program(WAYLAND_SCANNER wayland-scanner REQUIRED)
execute_process(
	COMMAND ${PKG_CONFIG_EXECUTABLE} --variable=pkgdatadir wayland-protocols
	OUTPUT_VARIABLE WAYLAND_PROTOCOLS_DIR
	OUTPUT_STRIP_TRAILING_WHITESPACE)
if(NOT WAYLAND_PROTOCOLS_DIR)
	message(FATAL_ERROR "wayland-protocols pkg-config data dir not found")
endif()

set(WLGUI_PROTOCOL_DIR ${CMAKE_BINARY_DIR}/generated/wlgui-protocols)
file(MAKE_DIRECTORY ${WLGUI_PROTOCOL_DIR})

function(generate_wayland_protocol xml output_base)
	set(header ${WLGUI_PROTOCOL_DIR}/${output_base}-protocol.h)
	set(source ${WLGUI_PROTOCOL_DIR}/${output_base}-protocol.c)
	add_custom_command(
		OUTPUT ${header}
		COMMAND ${WAYLAND_SCANNER} client-header ${xml} ${header}
		DEPENDS ${xml}
		COMMENT "wayland-scanner client-header ${output_base}")
	add_custom_command(
		OUTPUT ${source}
		COMMAND ${WAYLAND_SCANNER} private-code ${xml} ${source}
		DEPENDS ${xml} ${header}
		COMMENT "wayland-scanner private-code ${output_base}")
	set(${output_base}_SOURCES ${source} PARENT_SCOPE)
	set(${output_base}_HEADERS ${header} PARENT_SCOPE)
endfunction()

generate_wayland_protocol(
	${WAYLAND_PROTOCOLS_DIR}/stable/xdg-shell/xdg-shell.xml
	xdg-shell)
generate_wayland_protocol(
	${WAYLAND_PROTOCOLS_DIR}/unstable/xdg-decoration/xdg-decoration-unstable-v1.xml
	xdg-decoration)
generate_wayland_protocol(
	${CMAKE_SOURCE_DIR}/wlgui/protocols/plasma-window-management.xml
	plasma-window-management)
endif() # NOT WIN32 (Wayland deps + protocol generation)

if(NOT WIN32)
# ---------------------------------------------------------------------------
# wlgui (bundled local copy)
# ---------------------------------------------------------------------------
add_library(wlgui STATIC
	wlgui/wlgui.cpp
	wlgui/input.cpp
	wlgui/widgets.cpp
	${xdg-shell_SOURCES}
	${xdg-decoration_SOURCES}
	${plasma-window-management_SOURCES}
	${xdg-shell_HEADERS}
	${xdg-decoration_HEADERS}
	${plasma-window-management_HEADERS})
target_include_directories(wlgui PUBLIC
	${CMAKE_SOURCE_DIR}            # so #include "wlgui/wlgui.h" resolves
	${WLGUI_PROTOCOL_DIR}
	${CAIRO_INCLUDE_DIRS}
	${WAYLAND_CLIENT_INCLUDE_DIRS}
	${XKBCOMMON_INCLUDE_DIRS})
target_link_libraries(wlgui PUBLIC
	${CAIRO_LIBRARIES}
	${WAYLAND_CLIENT_LIBRARIES}
	${XKBCOMMON_LIBRARIES})

# internal.h includes "wlgui/wlgui.h" and the generated protocol headers.
target_include_directories(wlgui PRIVATE ${CMAKE_SOURCE_DIR})
endif() # NOT WIN32 (wlgui)

# ---------------------------------------------------------------------------
# Backend (platform-independent; reuse this for the Windows frontend)
# ---------------------------------------------------------------------------
add_library(xiew_backend STATIC
	backend/src/document.cpp
	backend/src/disassembler.cpp
	backend/src/editor.cpp
	backend/src/executable.cpp)
target_include_directories(xiew_backend PUBLIC backend/include)
target_compile_options(xiew_backend PRIVATE
	$<$<CXX_COMPILER_ID:MSVC>:/W4>
	$<$<NOT:$<CXX_COMPILER_ID:MSVC>>:-Wall;-Wextra>)
if(WIN32)
	# Target Windows XP (NT 5.1): headers expose only XP APIs, so
	# anything newer fails to compile here instead of failing to
	# load on XP (the DPI APIs in the frontend are resolved
	# dynamically at runtime for exactly this reason).
	target_compile_definitions(xiew_backend PRIVATE
		_WIN32_WINNT=0x0501 WINVER=0x0501)
endif()

# ---------------------------------------------------------------------------
# Frontend: Win32 (pure Windows API) on Windows/MinGW, Wayland elsewhere
# ---------------------------------------------------------------------------
if(WIN32)
	add_executable(xiew WIN32 gui/windows/main.cpp)
	target_link_libraries(xiew PRIVATE xiew_backend shell32)
	target_compile_definitions(xiew PRIVATE
		_WIN32_WINNT=0x0501 WINVER=0x0501)
	# Self-contained binary for Wine/portable use: no MinGW runtime DLLs.
	# -s strips the DWARF debug sections the static MinGW libraries
	# drag in (~13 MB of the unstripped 16 MB exe; real code is ~1.7 MB).
	# Subsystem version 5.01 lets the loader accept the binary on XP.
	if(MINGW)
		target_link_options(xiew PRIVATE
			-static -static-libgcc -static-libstdc++ -s
			-Wl,--subsystem,windows:5.01)
	elseif(MSVC)
		target_link_options(xiew PRIVATE /SUBSYSTEM:WINDOWS,5.01)
	endif()
	target_compile_options(xiew PRIVATE
		$<$<CXX_COMPILER_ID:MSVC>:/W4>
		$<$<NOT:$<CXX_COMPILER_ID:MSVC>>:-Wall;-Wextra>)
else()
	add_executable(xiew gui/wayland/main.cpp)
	target_link_libraries(xiew PRIVATE xiew_backend wlgui)
	target_compile_options(xiew PRIVATE -Wall -Wextra)
endif()

# Terminal frontend: POSIX termios on Linux, Win32 console on
# Windows (the renderer/parser/plugin-free logic in
# gui/terminal/ is shared; gui/windows/term.cpp is the Win32
# console input layer). Same target name on both platforms, so
# the Windows build produces xiew-term.exe.
set(XIEW_TERM_PLATFORM_SRC "")
if(WIN32)
	set(XIEW_TERM_PLATFORM_SRC gui/windows/term.cpp)
endif()
add_executable(xiew-term gui/terminal/main.cpp gui/terminal/input.cpp
	${XIEW_TERM_PLATFORM_SRC})
target_include_directories(xiew-term PRIVATE gui)
target_link_libraries(xiew-term PRIVATE xiew_backend)
if(WIN32)
	# gui/windows/term.cpp uses CommandLineToArgvW (shell32);
	# MinGW links it implicitly, MSVC does not.
	target_link_libraries(xiew-term PRIVATE shell32)
endif()
if(WIN32)
	target_compile_definitions(xiew-term PRIVATE
		_WIN32_WINNT=0x0501 WINVER=0x0501 _CRT_SECURE_NO_WARNINGS)
	# Console subsystem pinned to 5.01 like the other Windows
	# targets so the loader accepts the binary on XP; statically
	# linked against the MinGW runtimes (MSVC gets /MT above).
	if(MINGW)
		target_link_options(xiew-term PRIVATE
			-static -static-libgcc -static-libstdc++ -s
			-Wl,--subsystem,console:5.01)
	elseif(MSVC)
		target_link_options(xiew-term PRIVATE /SUBSYSTEM:CONSOLE,5.01)
	endif()
endif()
target_compile_options(xiew-term PRIVATE
	$<$<CXX_COMPILER_ID:MSVC>:/W4>
	$<$<CXX_COMPILER_ID:MSVC>:/utf-8>
	$<$<NOT:$<CXX_COMPILER_ID:MSVC>>:-Wall;-Wextra>)

if(NOT WIN32)
	# dlopen("libcapstone.so.5") should find a bundled copy next
	# to the executable (release tarballs ship one) before the
	# system library; without one it falls through to the usual
	# system search. BUILD_RPATH also covers running from the
	# build tree with a libcapstone copied beside the binaries.
	set_target_properties(xiew xiew-term PROPERTIES
		BUILD_RPATH "\$ORIGIN" INSTALL_RPATH "\$ORIGIN")
endif()

# ---------------------------------------------------------------------------
# Backend smoke test (no display required; runs the editor logic headless)
# ---------------------------------------------------------------------------
enable_testing()
add_executable(xiew_backend_test tests/backend_test.cpp)
target_link_libraries(xiew_backend_test PRIVATE xiew_backend)
target_compile_options(xiew_backend_test PRIVATE
	$<$<CXX_COMPILER_ID:MSVC>:/W4>
	$<$<CXX_COMPILER_ID:MSVC>:/utf-8>
	$<$<NOT:$<CXX_COMPILER_ID:MSVC>>:-Wall;-Wextra>)
if(WIN32)
	target_compile_definitions(xiew_backend_test PRIVATE
		_WIN32_WINNT=0x0501 WINVER=0x0501)
endif()
if(WIN32 AND MINGW)
	# Same self-contained linking as the GUI, so the test runs under Wine
	# without MinGW runtime DLLs next to it.
	target_link_options(xiew_backend_test PRIVATE
		-static -static-libgcc -static-libstdc++ -s
		-Wl,--subsystem,console:5.01)
endif()
add_test(NAME backend COMMAND xiew_backend_test
	${CMAKE_BINARY_DIR}/xiew_backend_test_sample.bin)

# Terminal input parser tests (headless; POSIX frontend only).
if(NOT WIN32)
	add_executable(xiew_term_input_test
		tests/terminal_input_test.cpp gui/terminal/input.cpp)
	target_include_directories(xiew_term_input_test PRIVATE gui)
	target_link_libraries(xiew_term_input_test PRIVATE xiew_backend)
	target_compile_options(xiew_term_input_test PRIVATE -Wall -Wextra)
	add_test(NAME terminal_input COMMAND xiew_term_input_test)
endif()
