#include "../embedded.h"
#include <cstdio>
#include <vector>
#include <fstream>
#include <iterator>
static int fails = 0;
static void expect(const char* name, size_t got, size_t want) {
    bool ok = got == want;
    std::printf("%s %-40s got=%zu want=%zu\n", ok ? "PASS" : "FAIL", name, got, want);
    if (!ok) ++fails;
}
int main(int argc, char** argv) {
    
    expect("empty", count_embedded_pe(nullptr, 0), 0);
    std::vector<uint8_t> tiny(10, 0);
    expect("tiny buffer", count_embedded_pe(tiny.data(), tiny.size()), 0);

    
    if (argc > 1) {
        std::ifstream f(argv[1], std::ios::binary);
        std::vector<uint8_t> d((std::istreambuf_iterator<char>(f)), {});
        
        expect("undetek sample: one embedded PE", count_embedded_pe(d.data(), d.size()), 1);
    }

    
    std::vector<uint8_t> buf(0x400, 0);
    buf[0] = 'M'; buf[1] = 'Z';                      
    const size_t off = 0x200;
    buf[off] = 'M'; buf[off + 1] = 'Z';
    uint32_t lfanew = 0x80;
    std::memcpy(&buf[off + 0x3c], &lfanew, 4);
    std::memcpy(&buf[off + 0x80], "PE\0\0", 4);
    uint16_t machine = 0x8664, nsec = 4;
    std::memcpy(&buf[off + 0x84], &machine, 2);
    std::memcpy(&buf[off + 0x86], &nsec, 2);
    expect("synthetic embedded PE", count_embedded_pe(buf.data(), buf.size()), 1);

    
    std::vector<uint8_t> fake(0x400, 0);
    fake[0x100] = 'M'; fake[0x101] = 'Z';
    fake[0x100 + 0x3c] = 0x80;
    expect("fake MZ without PE", count_embedded_pe(fake.data(), fake.size()), 0);

    std::printf("%s (%d failures)\n", fails ? "FAILED" : "ALL PASSED", fails);
    return fails ? 1 : 0;
}
