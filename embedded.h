#pragma once



#include <cstddef>
#include <cstdint>
#include <cstring>




inline size_t count_embedded_pe(const uint8_t* d, size_t n) {
    size_t count = 0;
    if (!d || n < 0x40) return 0;
    for (size_t i = 1; i + 0x40 <= n; ++i) {
        if (d[i] != 'M' || d[i + 1] != 'Z') continue;
        uint32_t lfanew;
        std::memcpy(&lfanew, d + i + 0x3c, 4);
        if (lfanew < 0x40 || lfanew > 0x1000) continue;
        const size_t pe = i + lfanew;
        if (pe + 24 > n) continue;
        if (std::memcmp(d + pe, "PE\0\0", 4) != 0) continue;
        uint16_t machine, nsec;
        std::memcpy(&machine, d + pe + 4, 2);
        std::memcpy(&nsec, d + pe + 6, 2);
        const bool arch_ok = machine == 0x8664 || machine == 0x014c || machine == 0xAA64;
        if (!arch_ok || nsec == 0 || nsec > 96) continue;
        ++count;
        i += 0x3b; 
    }
    return count;
}
