cmake_minimum_required(VERSION 3.20)
project(DissarUpdater CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(DissarUpdater WIN32
    main.cpp
    ../trustdb.cpp ../trustdb.h
    resources.rc resources.h
    ../app.manifest)

target_include_directories(DissarUpdater PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/..)
target_compile_definitions(DissarUpdater PRIVATE UNICODE _UNICODE)
target_compile_options(DissarUpdater PRIVATE /utf-8 /W3)
target_link_options(DissarUpdater PRIVATE "/MANIFEST:NO")
target_link_libraries(DissarUpdater PRIVATE
    winhttp bcrypt version gdiplus gdi32 user32 shell32)
set_target_properties(DissarUpdater PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/$<CONFIG>")
