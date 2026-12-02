cmake_minimum_required(VERSION 3.20)
project(Dissar C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded")

add_executable(Dissar WIN32
    main.cpp
    analyzer.cpp analyzer.h
    downloader.cpp downloader.h
    disasm.cpp disasm.h
    third_party/zydis/Zydis.c third_party/zydis/Zydis.h
    trustdb.cpp trustdb.h
    src/die_types.h src/die_scan.h src/die_api.h src/json_mini.h src/external_tool.h
    src/unpack.h src/filetype.h src/streaming.h src/plugin.h
    resources.rc resources.h version.h app.manifest
    fonts/Crumbline-Regular.ttf fonts/Crumbline-Bold.ttf
    icons.h
    assets/Dissar.ico)

target_include_directories(Dissar PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/third_party/zydis)
set_source_files_properties(third_party/zydis/Zydis.c PROPERTIES COMPILE_OPTIONS "$<$<C_COMPILER_ID:MSVC>:/W0>")
target_compile_options(Dissar PRIVATE /utf-8 /W3)
target_compile_definitions(Dissar PRIVATE UNICODE _UNICODE ZYDIS_STATIC_BUILD)
target_link_options(Dissar PRIVATE "/MANIFEST:NO")
target_link_libraries(Dissar PRIVATE
    user32 gdi32 gdiplus ole32 uuid comdlg32 shell32 comctl32 dwmapi
    wintrust crypt32 bcrypt winhttp)

set_target_properties(Dissar PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/$<CONFIG>")

if(CMAKE_VERSION VERSION_GREATER_EQUAL "3.26")
    set(DISSAR_COPY_MODE copy_directory_if_different)
else()
    set(DISSAR_COPY_MODE copy_directory)
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tools/die/diec.exe")
    add_custom_command(TARGET Dissar POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E ${DISSAR_COPY_MODE}
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/die"
                "$<TARGET_FILE_DIR:Dissar>/die"
        COMMENT "Bundling Detect It Easy runtime")
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tools/upx/upx.exe")
    add_custom_command(TARGET Dissar POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E ${DISSAR_COPY_MODE}
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/upx"
                "$<TARGET_FILE_DIR:Dissar>/upx"
        COMMENT "Bundling UPX unpacker")
endif()

add_subdirectory(updater)
