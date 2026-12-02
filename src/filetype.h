#pragma once
// Определение типа файла по сигнатурам в первых байтах.
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

inline std::string detect_file_type(const uint8_t* d, size_t n) {
    if (!d || n < 2) return "unknown";
    if (d[0] == 'M' && d[1] == 'Z') return "pe";
    if (n >= 4 && std::memcmp(d, "\x7f""ELF", 4) == 0) return "elf";
    if (n >= 4 && std::memcmp(d, "PK\x03\x04", 4) == 0) return "zip";
    if (n >= 5 && std::memcmp(d, "%PDF-", 5) == 0) return "pdf";
    if (n >= 8 && std::memcmp(d, "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", 8) == 0) return "ole2";
    if (n >= 4 && std::memcmp(d, "Rar!", 4) == 0) return "rar";
    if (n >= 6 && std::memcmp(d, "7z\xBC\xAF\x27\x1C", 6) == 0) return "7z";
    if (n >= 2 && d[0] == '#' && d[1] == '!') return "script";
    return "unknown";
}
