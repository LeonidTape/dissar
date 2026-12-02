#pragma once
// Потоковый расчёт энтропии и хеша без загрузки файла целиком в память.
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

struct StreamScan {
    uint64_t size = 0;
    double whole_entropy = 0.0;
    double dense_fraction = 0.0;   // доля блоков 4 КБ с энтропией > 7.5
    size_t blocks = 0;
    bool ok = false;
};

// Считает энтропию Шеннона по файлу блоками, не держа его целиком в памяти.
inline StreamScan stream_scan(const char* path, size_t chunk = 1u << 20,
                              size_t block = 4096, double dense_threshold = 7.5) {
    StreamScan r;
    FILE* f = std::fopen(path, "rb");
    if (!f) return r;

    uint64_t total_counts[256] = {};
    std::vector<uint8_t> buf(chunk);
    std::vector<uint8_t> carry;   // остаток неполного блока 4 КБ
    size_t dense = 0;

    for (;;) {
        size_t got = std::fread(buf.data(), 1, buf.size(), f);
        if (got == 0) break;
        r.size += got;
        for (size_t i = 0; i < got; ++i) total_counts[buf[i]]++;

        carry.insert(carry.end(), buf.begin(), buf.begin() + got);
        size_t off = 0;
        while (carry.size() - off >= block) {
            uint64_t bc[256] = {};
            for (size_t i = 0; i < block; ++i) bc[carry[off + i]]++;
            double e = 0.0;
            for (uint64_t c : bc)
                if (c) { double q = double(c) / block; e -= q * std::log2(q); }
            ++r.blocks;
            if (e > dense_threshold) ++dense;
            off += block;
        }
        carry.erase(carry.begin(), carry.begin() + off);
    }
    std::fclose(f);

    if (r.size == 0) return r;
    double e = 0.0;
    for (uint64_t c : total_counts)
        if (c) { double q = double(c) / double(r.size); e -= q * std::log2(q); }
    r.whole_entropy = e;
    r.dense_fraction = r.blocks ? double(dense) / double(r.blocks) : 0.0;
    r.ok = true;
    return r;
}
