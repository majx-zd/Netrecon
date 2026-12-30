cmake_minimum_required(VERSION 3.16)
project(netrecon CXX RC)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
add_executable(netrecon
  src/main.cpp src/util.cpp src/dns.cpp src/winnet.cpp src/passive.cpp src/analyze.cpp src/report.cpp src/mikrotik.cpp src/webui.cpp src/audit.cpp src/snmp3.cpp
  res/netrecon.rc)
target_include_directories(netrecon PRIVATE src)
target_compile_definitions(netrecon PRIVATE UNICODE _UNICODE _WIN32_WINNT=0x0A00 _CRT_SECURE_NO_WARNINGS _WINSOCK_DEPRECATED_NO_WARNINGS)
target_link_libraries(netrecon PRIVATE ws2_32 iphlpapi winhttp crypt32 ole32 shell32 advapi32 bcrypt)
if(EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/res/oui_embedded.txt)   # optional, see tools/fetch_oui.py
  target_compile_definitions(netrecon PRIVATE HAVE_OUI)
endif()
if(MSVC)
  set_property(TARGET netrecon PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded")   # static CRT -> no VC++ redist needed
  target_compile_options(netrecon PRIVATE /utf-8 /W3 /EHsc)
  target_link_options(netrecon PRIVATE /MANIFEST:NO)                             # manifest is embedded via netrecon.rc
else()
  target_link_options(netrecon PRIVATE -static -static-libgcc -static-libstdc++ -s)
endif()
