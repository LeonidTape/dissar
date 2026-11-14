#pragma once





#include <cmath>
#include <cstddef>
#include <cstdint>

struct EntropyProfile {
    double whole = 0.0;            
    double dense_fraction = 0.0;   
    size_t blocks = 0;             
};

inline double shannon_entropy(const uint8_t* p, size_t n) {
    if (!p || n == 0) return 0.0;
    size_t cnt[256] = {};
    for (size_t i = 0; i < n; ++i) cnt[p[i]]++;
    double e = 0.0;
    for (size_t c : cnt)
        if (c) { double q = double(c) / double(n); e -= q * std::log2(q); }
    return e;
}

inline EntropyProfile entropy_profile(const uint8_t* d, size_t n,
                                      size_t block = 4096, double dense_threshold = 7.5) {
    EntropyProfile r;
    if (!d || n == 0 || block == 0) return r;
    r.whole = shannon_entropy(d, n);
    size_t dense = 0;
    for (size_t off = 0; off + block <= n; off += block) {
        ++r.blocks;
        if (shannon_entropy(d + off, block) > dense_threshold) ++dense;
    }
    r.dense_fraction = r.blocks ? double(dense) / double(r.blocks) : 0.0;
    return r;
}
