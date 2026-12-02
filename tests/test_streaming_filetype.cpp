// Проверка потоковой энтропии и определения типов. Компилируется на любой ОС.
#include "../src/streaming.h"
#include "../src/filetype.h"
#include <cassert>
#include <cstdio>
#include <cstring>

int main() {
    // Файл из нулей: энтропия 0
    const char* zeros = "zeros.bin";
    { FILE* f = fopen(zeros, "wb"); std::vector<char> z(10000, 0); fwrite(z.data(), 1, z.size(), f); fclose(f); }
    auto s0 = stream_scan(zeros, 1000);   // маленький чанк проверяет склейку блоков
    assert(s0.ok && s0.size == 10000);
    assert(s0.whole_entropy < 1e-9);
    assert(s0.blocks == 2);               // 10000 / 4096 = 2 полных блока
    remove(zeros);

    // Все 256 байтов поровну: энтропия 8
    const char* all = "all.bin";
    { FILE* f = fopen(all, "wb");
      for (int r = 0; r < 64; ++r) for (int b = 0; b < 256; ++b) fputc(b, f);
      fclose(f); }
    auto s8 = stream_scan(all, 777);
    assert(s8.ok && s8.size == 16384);
    assert(s8.whole_entropy > 7.99);
    remove(all);

    assert(detect_file_type((const uint8_t*)"MZ\x90\x00", 4) == "pe");
    assert(detect_file_type((const uint8_t*)"PK\x03\x04xx", 6) == "zip");
    assert(detect_file_type((const uint8_t*)"%PDF-1.7", 8) == "pdf");
    assert(detect_file_type((const uint8_t*)"\x7f""ELF\x02", 5) == "elf");
    assert(detect_file_type((const uint8_t*)"hello", 5) == "unknown");

    std::puts("streaming and filetype: OK");
    return 0;
}
