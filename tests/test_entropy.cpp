#include "../entropy.h"
#include <cstdio>
#include <vector>
static int fails = 0;
static void check(const char* name, bool ok, double got) {
    std::printf("%s %-34s value=%.3f\n", ok ? "PASS" : "FAIL", name, got);
    if (!ok) ++fails;
}
int main() {
    
    EntropyProfile e0 = entropy_profile(nullptr, 0);
    check("empty input", e0.blocks == 0 && e0.dense_fraction == 0.0, e0.dense_fraction);

    
    std::vector<uint8_t> zeros(64 * 1024, 0);
    EntropyProfile z = entropy_profile(zeros.data(), zeros.size());
    check("zeros: not dense", z.dense_fraction == 0.0 && z.whole == 0.0, z.dense_fraction);

    
    std::vector<uint8_t> rnd(64 * 1024);
    uint32_t x = 12345;
    for (auto& b : rnd) { x = x * 1103515245u + 12345u; b = (uint8_t)(x >> 16); }
    EntropyProfile r = entropy_profile(rnd.data(), rnd.size());
    check("random: dense", r.dense_fraction > 0.9, r.dense_fraction);

    
    std::vector<uint8_t> txt;
    const char* s = "the quick brown fox jumps over the lazy dog 0123456789 ";
    while (txt.size() < 64 * 1024) txt.insert(txt.end(), s, s + 56);
    EntropyProfile t = entropy_profile(txt.data(), txt.size());
    check("text: not dense", t.dense_fraction == 0.0, t.dense_fraction);

    
    check("block count", r.blocks == 16, (double)r.blocks);

    std::printf("%s (%d failures)\n", fails ? "FAILED" : "ALL PASSED", fails);
    return fails ? 1 : 0;
}
