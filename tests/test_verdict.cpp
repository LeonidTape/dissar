#include "../verdict.h"
#include <cstdio>
#include <cstdlib>
static int fails = 0;
static void expect(const char* name, VerdictInput in, const char* kind) {
    auto r = decide_verdict(in);
    bool ok = r.kind == kind;
    std::printf("%s %-42s -> %s [%s]\n", ok ? "PASS" : "FAIL", name, r.label.c_str(), r.kind.c_str());
    if (!ok) ++fails;
}
int main() {
    
    
    VerdictInput sample{8, false, 14, true, true, true, false, true};
    expect("sample: packed cs2 cheat-like", sample, "score");

    
    VerdictInput packed_only{6, false, 14, true, true, false, false, false};
    expect("packed unsigned, no behaviour", packed_only, "protected");

    
    VerdictInput clean{6, false, 0, false, false, false, false, false};
    expect("low score, no protection", clean, "clean");

    
    VerdictInput signed_packed{6, true, 14, true, true, false, false, false};
    expect("signed packed game (not flagged)", signed_packed, "clean");

    
    VerdictInput cheat{5, false, 0, false, false, true, true, false};
    expect("game target + memory access", cheat, "cheat");

    
    VerdictInput mal{15, false, 0, false, false, false, false, false};
    expect("score 15 -> malware", mal, "malware");

    
    VerdictInput weak{3, false, 3, false, false, false, false, false};
    expect("weak structural, clean with notes", weak, "clean_notes");

    
    VerdictInput overlay_noname{0, false, 0, false, false, false, false, true};
    expect("overlay without game name", overlay_noname, "clean");

    
    VerdictInput loader{6, false, 5, false, true, false, false, false};
    loader.no_imports = true; loader.embedded_pe = 1; loader.max_data_entropy = 6.14;
    expect("loader: no imports + embedded PE", loader, "hidden_loader");

    
    VerdictInput enc{2, false, 2, false, true, false, false, false};
    enc.no_imports = true; enc.max_data_entropy = 7.5;
    expect("no imports + encrypted data", enc, "hidden_loader");

    
    VerdictInput signed_loader{1, true, 0, false, true, false, false, false};
    signed_loader.no_imports = true; signed_loader.embedded_pe = 1;
    expect("signed loader-like not flagged", signed_loader, "clean");

    
    VerdictInput normal{1, false, 0, false, false, false, false, false};
    normal.embedded_pe = 0;
    expect("normal unsigned program", normal, "clean");

    std::printf("%s (%d failures)\n", fails ? "FAILED" : "ALL PASSED", fails);
    return fails ? 1 : 0;
}
