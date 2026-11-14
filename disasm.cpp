#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include "disasm.h"

#include "third_party/zydis/Zydis.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <deque>
#include <iomanip>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {




static std::string hex64(uint64_t v, int digits = 0) {
    std::ostringstream o;
    o << "0x" << std::hex << std::uppercase << std::setfill('0');
    if (digits > 0) o << std::setw(digits);
    o << v;
    return o.str();
}

static std::string hex_addr(uint64_t v, bool is64) {
    return hex64(v, is64 ? 16 : 8);
}

static bool starts_with(const std::string& s, const char* p) {
    const size_t n = std::strlen(p);
    return s.size() >= n && std::memcmp(s.data(), p, n) == 0;
}

static std::string lower_ascii(std::string s) {
    for (char& c : s) c = (char)std::tolower((unsigned char)c);
    return s;
}

template <class T>
static const T* pe_at(const std::vector<uint8_t>& d, size_t off) {
    if (off > d.size() || sizeof(T) > d.size() - off) return nullptr;
    return reinterpret_cast<const T*>(d.data() + off);
}

struct SectionInfo {
    std::string name;
    uint32_t va = 0;
    uint32_t vsize = 0;
    uint32_t rawoff = 0;
    uint32_t rawsize = 0;
    uint32_t chars = 0;
    bool exec = false;
};

struct PeCtx {
    const std::vector<uint8_t>* data = nullptr;
    uint64_t image_base = 0;
    uint16_t machine = 0;
    bool is64 = false;
    uint32_t entry_rva = 0;
    uint32_t headers_size = 0;
    std::vector<SectionInfo> sections;
    std::unordered_map<uint64_t, std::string> iat;      
    std::unordered_map<uint64_t, std::string> exports;  
    std::unordered_map<uint64_t, std::string> names;    
    std::vector<uint64_t> entries;

    bool va_to_rva(uint64_t va, uint32_t& rva) const {
        if (va < image_base) return false;
        const uint64_t r = va - image_base;
        if (r > 0xFFFFFFFFull) return false;
        rva = (uint32_t)r;
        return true;
    }

    bool rva_to_off(uint32_t rva, size_t need, size_t& off) const {
        if (rva < headers_size) {
            if ((uint64_t)rva + need > data->size()) return false;
            off = rva;
            return true;
        }
        for (const auto& s : sections) {
            const uint64_t span = std::max<uint64_t>(s.vsize, s.rawsize);
            if (rva < s.va || (uint64_t)rva >= (uint64_t)s.va + span) continue;
            const uint64_t delta = (uint64_t)rva - s.va;
            if (delta + need > s.rawsize) return false;
            const uint64_t pos = (uint64_t)s.rawoff + delta;
            if (pos + need > data->size()) return false;
            off = (size_t)pos;
            return true;
        }
        return false;
    }

    bool va_to_off(uint64_t va, size_t need, size_t& off) const {
        uint32_t rva = 0;
        return va_to_rva(va, rva) && rva_to_off(rva, need, off);
    }

    const SectionInfo* section_of_va(uint64_t va) const {
        uint32_t rva = 0;
        if (!va_to_rva(va, rva)) return nullptr;
        for (const auto& s : sections) {
            const uint64_t span = std::max<uint64_t>(s.vsize, s.rawsize);
            if (rva >= s.va && (uint64_t)rva < (uint64_t)s.va + span) return &s;
        }
        return nullptr;
    }

    bool readable(uint64_t va, size_t need = 1) const {
        size_t off = 0;
        return va_to_off(va, need, off);
    }

    bool executable(uint64_t va) const {
        const SectionInfo* s = section_of_va(va);
        return s && s->exec && readable(va);
    }

    bool read_u16_rva(uint32_t rva, uint16_t& v) const {
        size_t off = 0;
        if (!rva_to_off(rva, sizeof(v), off)) return false;
        std::memcpy(&v, data->data() + off, sizeof(v));
        return true;
    }

    bool read_u32_rva(uint32_t rva, uint32_t& v) const {
        size_t off = 0;
        if (!rva_to_off(rva, sizeof(v), off)) return false;
        std::memcpy(&v, data->data() + off, sizeof(v));
        return true;
    }

    bool read_u64_va(uint64_t va, uint64_t& v) const {
        size_t off = 0;
        if (!va_to_off(va, sizeof(v), off)) return false;
        std::memcpy(&v, data->data() + off, sizeof(v));
        return true;
    }

    bool read_ptr_va(uint64_t va, uint64_t& v) const {
        if (is64) return read_u64_va(va, v);
        size_t off = 0;
        if (!va_to_off(va, 4, off)) return false;
        uint32_t x = 0;
        std::memcpy(&x, data->data() + off, 4);
        v = x;
        return true;
    }

    std::string cstr_rva(uint32_t rva, size_t max = 192) const {
        size_t off = 0;
        if (!rva_to_off(rva, 1, off)) return {};
        std::string s;
        for (size_t i = 0; i < max && off + i < data->size(); ++i) {
            unsigned char c = (*data)[off + i];
            if (!c) break;
            if (c < 0x20 || c >= 0x7F) return {};
            s += (char)c;
        }
        return s;
    }

    std::string cstr_va(uint64_t va, size_t max = 192) const {
        uint32_t rva = 0;
        if (!va_to_rva(va, rva)) return {};
        return cstr_rva(rva, max);
    }

    std::string wide_va(uint64_t va, size_t max = 192) const {
        size_t off = 0;
        if (!va_to_off(va, 2, off)) return {};
        std::string s;
        for (size_t i = 0; i + 1 < max * 2 && off + i + 1 < data->size(); i += 2) {
            unsigned char lo = (*data)[off + i];
            unsigned char hi = (*data)[off + i + 1];
            if (!lo && !hi) break;
            if (hi || lo < 0x20 || lo >= 0x7F) return {};
            s += (char)lo;
        }
        return s;
    }

    std::string string_at(uint64_t va) const {
        std::string s = cstr_va(va);
        if (s.size() >= 3) return s;
        s = wide_va(va);
        return s.size() >= 3 ? s : std::string();
    }

    std::string api_at(uint64_t va) const {
        auto it = iat.find(va);
        return it == iat.end() ? std::string() : it->second;
    }
};

static std::string strip_module(const std::string& api) {
    const size_t p = api.find('!');
    return p == std::string::npos ? api : api.substr(p + 1);
}

static bool api_is(const std::string& full, const char* name) {
    std::string s = strip_module(full);
    if (s == name) return true;
    if (s == std::string(name) + "A" || s == std::string(name) + "W") return true;
    
    if (!s.empty() && s[0] == '_') s.erase(s.begin());
    return s == name;
}

static void add_name(PeCtx& pe, uint64_t va, const std::string& name) {
    if (!name.empty() && pe.names.find(va) == pe.names.end()) pe.names.emplace(va, name);
    if (pe.executable(va)) pe.entries.push_back(va);
}



static void parse_exports(PeCtx& pe, uint32_t dir_rva, uint32_t dir_size) {
    if (!dir_rva) return;
    size_t off = 0;
    if (!pe.rva_to_off(dir_rva, sizeof(IMAGE_EXPORT_DIRECTORY), off)) return;
    const auto* ed = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(pe.data->data() + off);
    const uint32_t base_ord = ed->Base;
    const uint32_t nfunc = std::min<uint32_t>(ed->NumberOfFunctions, 100000);
    const uint32_t nnames = std::min<uint32_t>(ed->NumberOfNames, 100000);

    for (uint32_t i = 0; i < nnames; ++i) {
        uint32_t name_rva = 0, func_rva = 0;
        uint16_t ordinal = 0;
        if (!pe.read_u32_rva(ed->AddressOfNames + i * 4u, name_rva)) continue;
        if (!pe.read_u16_rva(ed->AddressOfNameOrdinals + i * 2u, ordinal)) continue;
        if (ordinal >= nfunc) continue;
        if (!pe.read_u32_rva(ed->AddressOfFunctions + (uint32_t)ordinal * 4u, func_rva)) continue;
        if (!func_rva) continue;
        
        if (dir_size && func_rva >= dir_rva &&
            (uint64_t)func_rva < (uint64_t)dir_rva + dir_size) continue;
        const std::string name = pe.cstr_rva(name_rva);
        if (name.empty()) continue;
        add_name(pe, pe.image_base + func_rva, name);
    }
    (void)base_ord;
}

static void parse_tls(PeCtx& pe, uint32_t dir_rva) {
    if (!dir_rva) return;
    uint64_t callbacks = 0;
    size_t off = 0;
    if (pe.is64) {
        if (!pe.rva_to_off(dir_rva, sizeof(IMAGE_TLS_DIRECTORY64), off)) return;
        const auto* t = reinterpret_cast<const IMAGE_TLS_DIRECTORY64*>(pe.data->data() + off);
        callbacks = t->AddressOfCallBacks;
    } else {
        if (!pe.rva_to_off(dir_rva, sizeof(IMAGE_TLS_DIRECTORY32), off)) return;
        const auto* t = reinterpret_cast<const IMAGE_TLS_DIRECTORY32*>(pe.data->data() + off);
        callbacks = t->AddressOfCallBacks;
    }
    for (int i = 0; i < 64 && callbacks; ++i) {
        uint64_t cb = 0;
        if (!pe.read_ptr_va(callbacks + (uint64_t)i * (pe.is64 ? 8 : 4), cb) || !cb) break;
        if (pe.executable(cb)) {
            pe.entries.push_back(cb);
            if (pe.names.find(cb) == pe.names.end())
                pe.names.emplace(cb, "TlsCallback_" + std::to_string(i));
        }
    }
}

static void parse_pdata(PeCtx& pe, uint32_t dir_rva, uint32_t dir_size) {
    if (!dir_rva || !dir_size) return;
    const uint32_t count = std::min<uint32_t>(dir_size / sizeof(RUNTIME_FUNCTION), 200000);
    for (uint32_t i = 0; i < count; ++i) {
        size_t off = 0;
        if (!pe.rva_to_off(dir_rva + i * (uint32_t)sizeof(RUNTIME_FUNCTION),
                           sizeof(RUNTIME_FUNCTION), off)) break;
        const auto* rf = reinterpret_cast<const RUNTIME_FUNCTION*>(pe.data->data() + off);
        if (!rf->BeginAddress) continue;
        const uint64_t va = pe.image_base + rf->BeginAddress;
        if (!pe.executable(va)) continue;
        pe.entries.push_back(va);
        if (pe.names.find(va) == pe.names.end())
            pe.names.emplace(va, "sub_" + hex64(va, 16));
    }
}

static void parse_import_table(PeCtx& pe, uint32_t thunk_rva, uint32_t iat_rva,
                               const std::string& module) {
    size_t toff = 0;
    if (!thunk_rva || !pe.rva_to_off(thunk_rva, 1, toff)) return;
    const size_t ts = pe.is64 ? 8 : 4;
    for (size_t i = 0; i < 65536; ++i) {
        if (toff + i * ts + ts > pe.data->size()) break;
        uint64_t val = 0;
        std::memcpy(&val, pe.data->data() + toff + i * ts, ts);
        if (!val) break;
        const bool ordinal = pe.is64 ? ((val >> 63) != 0) : ((val >> 31) != 0);
        std::string fname;
        if (ordinal) {
            fname = "#" + std::to_string((unsigned)(val & 0xFFFF));
        } else {
            const uint64_t name_rva = pe.is64 ? (val & 0x7FFFFFFFFFFFFFFFull) : (val & 0x7FFFFFFFull);
            if (name_rva > 0xFFFFFFFFull) continue;
            size_t noff = 0;
            if (!pe.rva_to_off((uint32_t)name_rva, 2, noff)) continue;
            fname = pe.cstr_rva((uint32_t)name_rva + 2);
            if (fname.empty()) continue;
        }
        if (iat_rva) {
            const uint64_t slot = pe.image_base + iat_rva + i * ts;
            pe.iat[slot] = module.empty() ? fname : module + "!" + fname;
        }
    }
}

static void parse_imports(PeCtx& pe, uint32_t dir_rva) {
    if (!dir_rva) return;
    size_t off = 0;
    if (!pe.rva_to_off(dir_rva, 1, off)) return;
    for (size_t i = 0; i < 4096; ++i) {
        auto* desc = pe_at<IMAGE_IMPORT_DESCRIPTOR>(*pe.data, off + i * sizeof(IMAGE_IMPORT_DESCRIPTOR));
        if (!desc || !desc->Name) break;
        const std::string module = pe.cstr_rva(desc->Name);
        uint32_t thunk = desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk;
        parse_import_table(pe, thunk, desc->FirstThunk, module);
    }
}

struct DelayDesc {
    DWORD Attributes;
    DWORD DllNameRVA;
    DWORD ModuleHandleRVA;
    DWORD ImportAddressTableRVA;
    DWORD ImportNameTableRVA;
    DWORD BoundImportAddressTableRVA;
    DWORD UnloadInformationTableRVA;
    DWORD TimeDateStamp;
};

static void parse_delay_imports(PeCtx& pe, uint32_t dir_rva) {
    if (!dir_rva) return;
    size_t off = 0;
    if (!pe.rva_to_off(dir_rva, 1, off)) return;
    for (size_t i = 0; i < 4096; ++i) {
        auto* desc = pe_at<DelayDesc>(*pe.data, off + i * sizeof(DelayDesc));
        if (!desc || (!desc->DllNameRVA && !desc->ImportNameTableRVA)) break;
        const bool rva_based = (desc->Attributes & 1) != 0;
        auto fix = [&](DWORD v) -> uint32_t {
            if (!v) return 0;
            if (rva_based) return v;
            return (uint32_t)(v - (DWORD)pe.image_base);
        };
        const std::string module = pe.cstr_rva(fix(desc->DllNameRVA));
        parse_import_table(pe, fix(desc->ImportNameTableRVA),
                           fix(desc->ImportAddressTableRVA), module);
    }
}


static bool prepare_pe(const std::vector<uint8_t>& data, DisasmResult& out, PeCtx& pe) {
    out.attempted = true;
    pe.data = &data;

    auto dos = pe_at<IMAGE_DOS_HEADER>(data, 0);
    if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE) {
        out.status = "Дизассемблирование доступно только для PE-файлов";
        return false;
    }
    const size_t nt = dos->e_lfanew;
    auto sig = pe_at<DWORD>(data, nt);
    if (!sig || *sig != IMAGE_NT_SIGNATURE) {
        out.status = "Дизассемблирование доступно только для PE-файлов";
        return false;
    }
    auto fh = pe_at<IMAGE_FILE_HEADER>(data, nt + 4);
    if (!fh) {
        out.status = "Повреждённый PE-заголовок";
        return false;
    }
    pe.machine = fh->Machine;
    pe.is64 = fh->Machine == IMAGE_FILE_MACHINE_AMD64;

    if (fh->Machine != IMAGE_FILE_MACHINE_I386 && fh->Machine != IMAGE_FILE_MACHINE_AMD64) {
        out.status = "архитектура не поддерживается";
        out.machine = fh->Machine;
        return false;
    }
    out.machine = fh->Machine;

    const size_t opt = nt + 4 + sizeof(IMAGE_FILE_HEADER);
    auto magic = pe_at<WORD>(data, opt);
    if (!magic) {
        out.status = "Повреждённый PE-заголовок";
        return false;
    }
    if (pe.is64 && *magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        out.status = "Повреждённый PE-заголовок (не PE32+)";
        return false;
    }
    if (!pe.is64 && *magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        out.status = "Повреждённый PE-заголовок (не PE32)";
        return false;
    }

    uint32_t import_rva = 0, export_rva = 0, export_size = 0, tls_rva = 0,
             exc_rva = 0, exc_size = 0, delay_rva = 0;
    if (pe.is64) {
        auto oh = pe_at<IMAGE_OPTIONAL_HEADER64>(data, opt);
        if (!oh) {
            out.status = "Повреждённый PE-заголовок";
            return false;
        }
        pe.image_base = oh->ImageBase;
        pe.entry_rva = oh->AddressOfEntryPoint;
        pe.headers_size = oh->SizeOfHeaders;
        const uint32_t n = std::min<DWORD>(oh->NumberOfRvaAndSizes, IMAGE_NUMBEROF_DIRECTORY_ENTRIES);
        if (n > IMAGE_DIRECTORY_ENTRY_IMPORT) import_rva = oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        if (n > IMAGE_DIRECTORY_ENTRY_EXPORT) {
            export_rva = oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
            export_size = oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
        }
        if (n > IMAGE_DIRECTORY_ENTRY_TLS) tls_rva = oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress;
        if (n > IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
            exc_rva = oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress;
            exc_size = oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size;
        }
        if (n > IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT) delay_rva = oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].VirtualAddress;
    } else {
        auto oh = pe_at<IMAGE_OPTIONAL_HEADER32>(data, opt);
        if (!oh) {
            out.status = "Повреждённый PE-заголовок";
            return false;
        }
        pe.image_base = oh->ImageBase;
        pe.entry_rva = oh->AddressOfEntryPoint;
        pe.headers_size = oh->SizeOfHeaders;
        const uint32_t n = std::min<DWORD>(oh->NumberOfRvaAndSizes, IMAGE_NUMBEROF_DIRECTORY_ENTRIES);
        if (n > IMAGE_DIRECTORY_ENTRY_IMPORT) import_rva = oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        if (n > IMAGE_DIRECTORY_ENTRY_EXPORT) {
            export_rva = oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
            export_size = oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
        }
        if (n > IMAGE_DIRECTORY_ENTRY_TLS) tls_rva = oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress;
        if (n > IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
            exc_rva = oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress;
            exc_size = oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size;
        }
        if (n > IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT) delay_rva = oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].VirtualAddress;
    }

    const size_t sec_start = opt + fh->SizeOfOptionalHeader;
    for (unsigned i = 0; i < fh->NumberOfSections; ++i) {
        auto h = pe_at<IMAGE_SECTION_HEADER>(data, sec_start + i * sizeof(IMAGE_SECTION_HEADER));
        if (!h) break;
        SectionInfo s;
        size_t name_len = 0;
        while (name_len < 8 && h->Name[name_len]) ++name_len;
        s.name.assign((const char*)h->Name, name_len);
        s.va = h->VirtualAddress;
        s.vsize = h->Misc.VirtualSize;
        s.rawoff = h->PointerToRawData;
        s.rawsize = h->SizeOfRawData;
        s.chars = h->Characteristics;
        s.exec = (s.chars & IMAGE_SCN_MEM_EXECUTE) != 0;
        pe.sections.push_back(s);
    }

    if (pe.entry_rva) {
        const uint64_t entry_va = pe.image_base + pe.entry_rva;
        if (pe.executable(entry_va)) {
            pe.entries.push_back(entry_va);
            if (pe.names.find(entry_va) == pe.names.end()) pe.names.emplace(entry_va, "EntryPoint");
        }
    }

    parse_exports(pe, export_rva, export_size);
    parse_tls(pe, tls_rva);
    if (pe.is64) parse_pdata(pe, exc_rva, exc_size);
    parse_imports(pe, import_rva);
    parse_delay_imports(pe, delay_rva);

    std::sort(pe.entries.begin(), pe.entries.end());
    pe.entries.erase(std::unique(pe.entries.begin(), pe.entries.end()), pe.entries.end());
    if (pe.entries.empty()) {
        out.status = "в файле не найдено исполняемых точек входа";
        return false;
    }

    out.is64 = pe.is64;
    out.arch = pe.is64 ? "x64" : "x86";
    return true;
}




struct Value {
    bool known = false;
    uint64_t v = 0;
    std::string str;
    std::string api;   
};

static bool value_string(const Value& v, std::string& s) {
    if (!v.str.empty()) { s = v.str; return true; }
    return false;
}

struct CallEvent {
    uint64_t addr = 0;
    uint64_t func = 0;
    uint64_t direct_target = 0;
    std::string api;
    std::vector<Value> args;
};

struct IndirectCall {
    uint64_t addr = 0;
    uint64_t func = 0;
    std::string text;
};

struct LoopInfo {
    uint64_t func = 0;
    uint64_t start = 0;
    uint64_t end = 0;       
    std::string evidence;
};

struct FuncInfo {
    uint64_t start = 0;
    std::string name;
    std::vector<CallEvent> calls;
    bool has_mem_write = false;
    bool has_write_exec = false;
    bool has_dynamic_api = false;
};


enum InsnFlag : uint8_t {
    IF_MEM_WRITE = 1,
    IF_CRYPTO_MEM = 2,
    IF_ARITH_MEM = 4,
    IF_COND_BRANCH = 8,
    IF_INDIRECT_BRANCH = 16,
};

struct State {
    std::unordered_map<ZydisRegister, Value> regs;
    std::map<int64_t, Value> stack;
    std::vector<Value> pushes;
};

class Engine {
public:
    Engine(const std::vector<uint8_t>& data, const DisasmOptions& options,
           DisasmResult& out, PeCtx& pe, const ProgressFn& progress)
        : data_(data), opt_(options), out_(out), pe_(pe), progress_(progress) {}

    void run() {
        if (!init_decoder()) {
            out_.status = "не удалось инициализировать декодер";
            return;
        }

        started_ = GetTickCount64();
        for (uint64_t va : pe_.entries) enqueue_func(va);

        size_t processed = 0;
        while (!func_q_.empty() && !stop_) {
            if (out_.function_count >= opt_.max_functions) {
                partial("превышен лимит функций (" + std::to_string(opt_.max_functions) + ")");
                break;
            }
            const uint64_t start = func_q_.front();
            func_q_.pop_front();
            if (!pe_.executable(start) || decoded_funcs_.count(start)) continue;
            decoded_funcs_.insert(start);
            ++out_.function_count;

            FuncInfo& fi = funcs_[start];
            fi.start = start;
            fi.name = func_label(start);
            process_function(fi);

            ++processed;
            if (progress_ && (processed & 31) == 0) {
                const int pct = 20 + (int)(70ull * std::min<size_t>(processed, 4096) / 4096);
                progress_(std::min(94, pct), L"Рекурсивный обход кода");
            }
        }

        finalize();
    }

private:
    const std::vector<uint8_t>& data_;
    const DisasmOptions& opt_;
    DisasmResult& out_;
    PeCtx& pe_;
    const ProgressFn& progress_;

    ZydisDecoder decoder_{};
    ZydisFormatter formatter_{};

    std::deque<uint64_t> func_q_;
    std::unordered_set<uint64_t> queued_funcs_;
    std::unordered_set<uint64_t> decoded_funcs_;
    std::unordered_map<uint64_t, FuncInfo> funcs_;
    std::unordered_map<uint64_t, size_t> insn_idx_;
    std::map<uint64_t, uint8_t> insn_len_;
    std::map<uint64_t, uint8_t> insn_flags_;
    std::map<uint64_t, uint64_t> branch_target_;
    std::unordered_map<uint64_t, std::string> thunk_api_;
    std::vector<IndirectCall> indirect_calls_;
    std::vector<LoopInfo> loops_;
    std::set<std::string> finding_keys_;
    bool dynamic_api_seen_ = false;
    bool dynamic_api_unknown_ = false;

    ULONGLONG started_ = 0;
    uint64_t insn_count_ = 0;
    bool stop_ = false;
    bool listing_capped_ = false;

    bool init_decoder() {
        const ZydisMachineMode mode = pe_.is64 ? ZYDIS_MACHINE_MODE_LONG_64
                                               : ZYDIS_MACHINE_MODE_LONG_COMPAT_32;
        const ZydisStackWidth stack = pe_.is64 ? ZYDIS_STACK_WIDTH_64 : ZYDIS_STACK_WIDTH_32;
        if (!ZYAN_SUCCESS(ZydisDecoderInit(&decoder_, mode, stack))) return false;
        if (!ZYAN_SUCCESS(ZydisFormatterInit(&formatter_, ZYDIS_FORMATTER_STYLE_INTEL))) return false;
        ZydisFormatterSetProperty(&formatter_, ZYDIS_FORMATTER_PROP_FORCE_RELATIVE_BRANCHES, ZYAN_FALSE);
        ZydisFormatterSetProperty(&formatter_, ZYDIS_FORMATTER_PROP_HEX_UPPERCASE, ZYAN_TRUE);
        return true;
    }

    std::string func_label(uint64_t va) const {
        auto it = pe_.names.find(va);
        if (it != pe_.names.end()) return it->second;
        return "sub_" + hex64(va, pe_.is64 ? 16 : 8);
    }

    bool timeout() const {
        return GetTickCount64() - started_ >= opt_.timeout_ms;
    }

    void partial(const std::string& reason) {
        out_.partial = true;
        if (out_.partial_reason.empty()) out_.partial_reason = reason;
    }

    void enqueue_func(uint64_t va) {
        if (!pe_.executable(va)) return;
        if (queued_funcs_.count(va)) return;
        if (queued_funcs_.size() >= opt_.max_functions) {
            partial("превышен лимит функций (" + std::to_string(opt_.max_functions) + ")");
            stop_ = true;
            return;
        }
        queued_funcs_.insert(va);
        func_q_.push_back(va);
    }

    bool inside_instruction(uint64_t va, uint64_t& owner) const {
        auto it = insn_len_.upper_bound(va);
        if (it == insn_len_.begin()) return false;
        --it;
        if (va > it->first && va < it->first + it->second) {
            owner = it->first;
            return true;
        }
        return false;
    }

    static bool is_jcc(ZydisMnemonic m) {
        switch (m) {
        case ZYDIS_MNEMONIC_JB: case ZYDIS_MNEMONIC_JBE: case ZYDIS_MNEMONIC_JL:
        case ZYDIS_MNEMONIC_JLE: case ZYDIS_MNEMONIC_JNB: case ZYDIS_MNEMONIC_JNBE:
        case ZYDIS_MNEMONIC_JNL: case ZYDIS_MNEMONIC_JNLE: case ZYDIS_MNEMONIC_JNO:
        case ZYDIS_MNEMONIC_JNP: case ZYDIS_MNEMONIC_JNS: case ZYDIS_MNEMONIC_JNZ:
        case ZYDIS_MNEMONIC_JO: case ZYDIS_MNEMONIC_JP: case ZYDIS_MNEMONIC_JS:
        case ZYDIS_MNEMONIC_JZ: case ZYDIS_MNEMONIC_JCXZ: case ZYDIS_MNEMONIC_JECXZ:
        case ZYDIS_MNEMONIC_JRCXZ:
            return true;
        default:
            return false;
        }
    }

    static bool is_loop(ZydisMnemonic m) {
        return m == ZYDIS_MNEMONIC_LOOP || m == ZYDIS_MNEMONIC_LOOPE ||
               m == ZYDIS_MNEMONIC_LOOPNE;
    }

    static bool is_ret(ZydisMnemonic m) {
        return m == ZYDIS_MNEMONIC_RET || m == ZYDIS_MNEMONIC_IRET ||
               m == ZYDIS_MNEMONIC_IRETD || m == ZYDIS_MNEMONIC_IRETQ;
    }

    static bool is_stop(ZydisMnemonic m) {
        return is_ret(m) || m == ZYDIS_MNEMONIC_INT3 || m == ZYDIS_MNEMONIC_HLT ||
               m == ZYDIS_MNEMONIC_UD0 || m == ZYDIS_MNEMONIC_UD1 || m == ZYDIS_MNEMONIC_UD2;
    }

    static bool is_crypto(ZydisMnemonic m) {
        switch (m) {
        case ZYDIS_MNEMONIC_XOR: case ZYDIS_MNEMONIC_ROL: case ZYDIS_MNEMONIC_ROR:
        case ZYDIS_MNEMONIC_NOT: case ZYDIS_MNEMONIC_SHL: case ZYDIS_MNEMONIC_SHR:
        case ZYDIS_MNEMONIC_SAR:
            return true;
        default:
            return false;
        }
    }

    static bool is_arith(ZydisMnemonic m) {
        switch (m) {
        case ZYDIS_MNEMONIC_ADD: case ZYDIS_MNEMONIC_SUB: case ZYDIS_MNEMONIC_ADC:
        case ZYDIS_MNEMONIC_SBB: case ZYDIS_MNEMONIC_INC: case ZYDIS_MNEMONIC_DEC:
            return true;
        default:
            return false;
        }
    }

    ZydisRegister canon(ZydisRegister r) const {
        if (r == ZYDIS_REGISTER_NONE || r == ZYDIS_REGISTER_RIP || r == ZYDIS_REGISTER_EIP) return r;
        const ZydisMachineMode mode = pe_.is64 ? ZYDIS_MACHINE_MODE_LONG_64
                                               : ZYDIS_MACHINE_MODE_LONG_COMPAT_32;
        return ZydisRegisterGetLargestEnclosing(mode, r);
    }

    Value reg_value(const State& st, ZydisRegister r) const {
        auto it = st.regs.find(canon(r));
        return it == st.regs.end() ? Value{} : it->second;
    }

    void set_reg(State& st, ZydisRegister r, const Value& v) const {
        if (r == ZYDIS_REGISTER_NONE) return;
        st.regs[canon(r)] = v;
    }

    bool calc_abs(const ZydisDecodedInstruction& ins, const ZydisDecodedOperand& op,
                  uint64_t runtime, uint64_t& abs) const {
        uint64_t a = 0;
        if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&ins, &op, runtime, &a))) return false;
        abs = a;
        return true;
    }

    std::string note_for_mem(const ZydisDecodedInstruction& ins, const ZydisDecodedOperand& op,
                             uint64_t runtime) const {
        if (op.type != ZYDIS_OPERAND_TYPE_MEMORY) return {};
        uint64_t abs = 0;
        if (!calc_abs(ins, op, runtime, abs)) return {};
        const std::string api = pe_.api_at(abs);
        if (!api.empty()) return "IAT: " + api;
        const std::string s = pe_.string_at(abs);
        if (!s.empty()) return "str: \"" + s.substr(0, 80) + "\"";
        if (pe_.names.count(abs)) return "-> " + pe_.names.at(abs);
        return {};
    }

    void annotate(DisasmInsn& di, const ZydisDecodedInstruction& ins,
                  const ZydisDecodedOperand* ops, uint64_t runtime,
                  const std::string& api, uint64_t direct_target) {
        auto add_note = [&](const std::string& n) {
            if (n.empty()) return;
            if (!di.note.empty()) di.note += "; ";
            di.note += n;
        };
        if (!api.empty()) add_note("API: " + api);
        if (direct_target) {
            auto it = pe_.names.find(direct_target);
            if (it != pe_.names.end()) add_note("-> " + it->second);
            else add_note("-> " + hex_addr(direct_target, pe_.is64));
        }
        for (uint8_t i = 0; i < ins.operand_count_visible && i < ZYDIS_MAX_OPERAND_COUNT; ++i)
            add_note(note_for_mem(ins, ops[i], runtime));
    }

    Value operand_value(State& st, const ZydisDecodedInstruction& ins,
                        const ZydisDecodedOperand& op, uint64_t runtime, bool lea) {
        Value v;
        if (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            v.known = true;
            v.v = op.imm.value.u;
            const std::string s = pe_.string_at(v.v);
            if (s.size() >= 3) v.str = s;
            return v;
        }
        if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
            return reg_value(st, op.reg.value);
        }
        if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
            uint64_t abs = 0;
            if (!calc_abs(ins, op, runtime, abs)) return v;
            v.known = true;
            v.v = abs;
            const std::string api = pe_.api_at(abs);
            if (!api.empty()) { v.api = api; return v; }
            if (lea) {
                const std::string s = pe_.string_at(abs);
                if (!s.empty()) v.str = s;
                return v;
            }
            
            
            uint64_t pv = 0;
            if (pe_.read_ptr_va(abs, pv)) {
                v.v = pv;
                const std::string s = pe_.string_at(pv);
                if (!s.empty()) v.str = s;
            }
            return v;
        }
        return v;
    }

    Value stack_value(const State& st, int64_t disp) const {
        auto it = st.stack.find(disp);
        return it == st.stack.end() ? Value{} : it->second;
    }

    std::vector<Value> capture_args(const State& st) const {
        std::vector<Value> args(8);
        if (pe_.is64) {
            args[0] = reg_value(st, ZYDIS_REGISTER_RCX);
            args[1] = reg_value(st, ZYDIS_REGISTER_RDX);
            args[2] = reg_value(st, ZYDIS_REGISTER_R8);
            args[3] = reg_value(st, ZYDIS_REGISTER_R9);
            for (int i = 4; i < 8; ++i) {
                args[i] = stack_value(st, (int64_t)(0x28 + (i - 4) * 8));
                if (!args[i].known && !st.pushes.empty()) {
                    const size_t n = st.pushes.size();
                    const size_t k = (size_t)(i - 4);
                    if (k < n) args[i] = st.pushes[n - 1 - k];
                }
            }
        } else {
            if (!st.pushes.empty()) {
                const size_t n = st.pushes.size();
                for (size_t i = 0; i < 8 && i < n; ++i) args[i] = st.pushes[n - 1 - i];
            } else {
                for (int i = 0; i < 8; ++i) args[i] = stack_value(st, 4 + i * 4);
            }
        }
        return args;
    }

    std::string arg_text(const Value& v) {
        if (!v.known) return "?";
        if (!v.str.empty()) return "\"" + v.str.substr(0, 48) + "\"";
        return hex64(v.v);
    }

    void add_finding(uint64_t addr, uint64_t func, DisasmKind kind, const std::string& type,
                     bool exact, const std::string& evidence, const std::string& explanation) {
        if (out_.findings.size() >= 5000) return;
        const std::string key = hex64(addr) + "|" + std::to_string((int)kind) + "|" + type;
        if (!finding_keys_.insert(key).second) return;
        DisasmFinding f;
        f.addr = addr;
        f.func = func;
        f.function = func_label(func);
        f.kind = kind;
        f.type = type;
        f.exact = exact;
        f.evidence = evidence;
        f.explanation = explanation;
        out_.findings.push_back(std::move(f));
    }

    std::string insn_text(uint64_t addr) const {
        auto it = insn_idx_.find(addr);
        if (it == insn_idx_.end() || it->second >= out_.insns.size()) return hex64(addr);
        return hex64(addr) + "  " + out_.insns[it->second].text;
    }

    void process_function(FuncInfo& fi) {
        std::deque<uint64_t> blocks;
        std::unordered_set<uint64_t> block_seen;
        blocks.push_back(fi.start);
        block_seen.insert(fi.start);

        auto add_block = [&](uint64_t target) {
            if (!pe_.executable(target)) return;
            uint64_t owner = 0;
            if (inside_instruction(target, owner)) {
                add_finding(target, fi.start, DisasmKind::Obfuscation,
                    "Переход в середину инструкции",
                    true, insn_text(owner) + " ; target " + hex64(target),
                    "Цель перехода указывает внутрь уже декодированной инструкции. "
                    "Это признак обфускации или ручной сборки кода, но сам по себе не доказывает вред.");
                out_.has_obfuscation = true;
                return;
            }
            if (!insn_len_.count(target) && block_seen.insert(target).second)
                blocks.push_back(target);
        };

        while (!blocks.empty() && !stop_) {
            const uint64_t block = blocks.front();
            blocks.pop_front();
            if (!pe_.executable(block)) continue;
            State st;
            uint64_t pc = block;
            size_t block_insns = 0;
            int last_ssn = -1;
            int ssn_age = 1000;
            int last_rdtsc_age = 1000;
            uint64_t last_rdtsc_addr = 0;
            size_t last_rdtsc_finding = (size_t)-1;
            int peb_age = 1000;
            ZydisRegister peb_reg = ZYDIS_REGISTER_NONE;
            size_t peb_finding = (size_t)-1;
            uint64_t last_mov_eax_addr = 0;

            while (!stop_) {
                if (++insn_count_ > opt_.max_instructions) {
                    partial("превышен лимит инструкций (" + std::to_string(opt_.max_instructions) + ")");
                    stop_ = true;
                    break;
                }
                if ((insn_count_ & 4095) == 0 && timeout()) {
                    partial("превышено время разбора (" + std::to_string(opt_.timeout_ms / 1000) + " с)");
                    stop_ = true;
                    break;
                }
                if (++block_insns > 200000) {
                    partial("слишком длинный линейный блок кода");
                    break;
                }
                if (!pe_.executable(pc)) break;
                if (insn_len_.count(pc)) break;
                uint64_t owner = 0;
                if (inside_instruction(pc, owner)) break;

                size_t off = 0;
                if (!pe_.va_to_off(pc, 1, off)) break;
                const size_t avail = std::min<size_t>(15, data_.size() - off);
                ZydisDecodedInstruction ins{};
                ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
                const ZyanStatus zs = ZydisDecoderDecodeFull(&decoder_, data_.data() + off,
                                                             avail, &ins, ops);
                if (!ZYAN_SUCCESS(zs) || !ins.length) {
                    const std::string why = "неизвестная инструкция по адресу " + hex_addr(pc, pe_.is64);
                    partial(why);
                    if (block == fi.start) {
                        std::ostringstream b;
                        b << std::hex << std::uppercase << std::setw(2) << std::setfill('0')
                          << (unsigned)data_[off];
                        add_finding(pc, fi.start, DisasmKind::UnknownCode,
                            "Неизвестные байты в точке входа", false, "0x" + b.str(),
                            "Декодер не смог разобрать инструкцию. Возможен мусор, "
                            "обфускация или данные в потоке кода.");
                    }
                    break;
                }

                DisasmInsn di;
                di.addr = pc;
                di.func = fi.start;
                di.len = ins.length;
                char text[320] = {};
                if (ZYAN_SUCCESS(ZydisFormatterFormatInstruction(&formatter_, &ins, ops,
                        ins.operand_count_visible, text, sizeof(text), pc, nullptr))) {
                    di.text = text;
                } else {
                    di.text = "db ?";
                }
                std::ostringstream bytes;
                for (uint8_t k = 0; k < ins.length; ++k) {
                    if (k) bytes << ' ';
                    bytes << std::hex << std::uppercase << std::setw(2) << std::setfill('0')
                          << (unsigned)data_[off + k];
                }
                di.bytes = bytes.str();

                
                const ZydisMnemonic mn = ins.mnemonic;
                Value src;
                if (ins.operand_count_visible >= 2) src = operand_value(st, ins, ops[1], pc, false);

                if (mn == ZYDIS_MNEMONIC_MOV || mn == ZYDIS_MNEMONIC_MOVZX ||
                    mn == ZYDIS_MNEMONIC_MOVSX || mn == ZYDIS_MNEMONIC_MOVSXD) {
                    if (ins.operand_count_visible >= 2 && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                        Value v = src;
                        
                        if (ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY) {
                            uint64_t abs = 0;
                            if (calc_abs(ins, ops[1], pc, abs)) {
                                const std::string api = pe_.api_at(abs);
                                if (!api.empty()) v.api = api;
                            }
                        }
                        set_reg(st, ops[0].reg.value, v);
                    }
                    if (ins.operand_count_visible >= 2 && ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
                        const auto& m = ops[0].mem;
                        if (m.base == ZYDIS_REGISTER_RSP || m.base == ZYDIS_REGISTER_ESP ||
                            m.base == ZYDIS_REGISTER_RBP || m.base == ZYDIS_REGISTER_EBP) {
                            st.stack[(int64_t)m.disp.value] = src;
                        }
                        uint64_t abs = 0;
                        if (calc_abs(ins, ops[0], pc, abs)) {
                            const SectionInfo* sec = pe_.section_of_va(abs);
                            if (sec && !(m.base == ZYDIS_REGISTER_RSP || m.base == ZYDIS_REGISTER_ESP ||
                                         m.base == ZYDIS_REGISTER_RBP || m.base == ZYDIS_REGISTER_EBP)) {
                                fi.has_mem_write = true;
                                if (sec->exec) fi.has_write_exec = true;
                            }
                        }
                    }
                } else if (mn == ZYDIS_MNEMONIC_LEA) {
                    if (ins.operand_count_visible >= 2 && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                        Value v = operand_value(st, ins, ops[1], pc, true);
                        set_reg(st, ops[0].reg.value, v);
                    }
                } else if (mn == ZYDIS_MNEMONIC_XOR) {
                    if (ins.operand_count_visible >= 2 &&
                        ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                        ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                        canon(ops[0].reg.value) == canon(ops[1].reg.value)) {
                        Value z; z.known = true; z.v = 0;
                        set_reg(st, ops[0].reg.value, z);
                    }
                } else if (mn == ZYDIS_MNEMONIC_PUSH) {
                    Value v;
                    if (ins.operand_count_visible >= 1) v = operand_value(st, ins, ops[0], pc, false);
                    st.pushes.push_back(v);
                    if (st.pushes.size() > 16) st.pushes.erase(st.pushes.begin());
                } else if (mn == ZYDIS_MNEMONIC_POP) {
                    if (!st.pushes.empty()) st.pushes.pop_back();
                    if (ins.operand_count_visible >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                        Value v; 
                        set_reg(st, ops[0].reg.value, v);
                    }
                } else if (mn == ZYDIS_MNEMONIC_ADD || mn == ZYDIS_MNEMONIC_SUB) {
                    if (ins.operand_count_visible >= 2 &&
                        ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                        ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                        Value cur = reg_value(st, ops[0].reg.value);
                        if (cur.known) {
                            cur.v = mn == ZYDIS_MNEMONIC_ADD ? cur.v + ops[1].imm.value.u
                                                             : cur.v - ops[1].imm.value.u;
                            cur.str.clear();
                            set_reg(st, ops[0].reg.value, cur);
                        }
                    }
                }

                
                std::string api;
                uint64_t direct_target = 0;
                bool indirect = false;
                bool call_or_jmp = (mn == ZYDIS_MNEMONIC_CALL || mn == ZYDIS_MNEMONIC_JMP);

                if (call_or_jmp && ins.operand_count_visible >= 1) {
                    const auto& op = ops[0];
                    if (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                        if (calc_abs(ins, op, pc, direct_target)) {
                            
                        }
                    } else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
                        uint64_t abs = 0;
                        if (calc_abs(ins, op, pc, abs)) {
                            api = pe_.api_at(abs);
                            if (api.empty()) indirect = true;
                        } else {
                            indirect = true;
                        }
                    } else if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
                        Value rv = reg_value(st, op.reg.value);
                        if (!rv.api.empty()) api = rv.api;
                        else if (rv.known && pe_.executable(rv.v)) direct_target = rv.v;
                        else indirect = true;
                    }
                }

                const uint8_t iflags = (uint8_t)((mn == ZYDIS_MNEMONIC_MOV || mn == ZYDIS_MNEMONIC_MOVZX ||
                    mn == ZYDIS_MNEMONIC_MOVSX || mn == ZYDIS_MNEMONIC_MOVSXD ||
                    mn == ZYDIS_MNEMONIC_XOR || mn == ZYDIS_MNEMONIC_ADD || mn == ZYDIS_MNEMONIC_SUB ||
                    mn == ZYDIS_MNEMONIC_ROL || mn == ZYDIS_MNEMONIC_ROR || mn == ZYDIS_MNEMONIC_NOT ||
                    mn == ZYDIS_MNEMONIC_SHL || mn == ZYDIS_MNEMONIC_SHR || mn == ZYDIS_MNEMONIC_SAR)
                    && ins.operand_count_visible >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY
                    ? IF_MEM_WRITE : 0);
                uint8_t flags = iflags;
                if (ins.operand_count_visible >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
                    if (is_crypto(mn)) flags |= IF_CRYPTO_MEM;
                    if (is_arith(mn)) flags |= IF_ARITH_MEM;
                }
                if (is_jcc(mn) || is_loop(mn)) flags |= IF_COND_BRANCH;
                if (call_or_jmp && indirect) flags |= IF_INDIRECT_BRANCH;

                
                
                if ((flags & IF_MEM_WRITE) && ins.operand_count_visible >= 1 &&
                    ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
                    const auto& m = ops[0].mem;
                    if (m.base != ZYDIS_REGISTER_RSP && m.base != ZYDIS_REGISTER_ESP &&
                        m.base != ZYDIS_REGISTER_RBP && m.base != ZYDIS_REGISTER_EBP) {
                        fi.has_mem_write = true;
                    }
                }

                annotate(di, ins, ops, pc, api, direct_target);

                if (ins.operand_count_visible >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                    (mn == ZYDIS_MNEMONIC_MOV || mn == ZYDIS_MNEMONIC_MOVZX ||
                     mn == ZYDIS_MNEMONIC_MOVSX || mn == ZYDIS_MNEMONIC_MOVSXD)) {
                    uint64_t abs = 0;
                    if (calc_abs(ins, ops[0], pc, abs)) {
                        const SectionInfo* sec = pe_.section_of_va(abs);
                        if (sec) {
                            fi.has_mem_write = true;
                            if (sec->exec) fi.has_write_exec = true;
                        }
                    }
                }

                
                if (mn == ZYDIS_MNEMONIC_MOV && ins.operand_count_visible >= 2 &&
                    ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                    ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
                    (canon(ops[0].reg.value) == ZYDIS_REGISTER_EAX ||
                     canon(ops[0].reg.value) == ZYDIS_REGISTER_RAX)) {
                    last_ssn = (int)ops[1].imm.value.u;
                    last_mov_eax_addr = pc;
                    ssn_age = 0;
                } else if (ssn_age < 1000) {
                    ++ssn_age;
                }

                if (mn == ZYDIS_MNEMONIC_SYSCALL || mn == ZYDIS_MNEMONIC_SYSENTER ||
                    mn == ZYDIS_MNEMONIC_SYSRET || mn == ZYDIS_MNEMONIC_SYSEXIT ||
                    (mn == ZYDIS_MNEMONIC_INT && ins.operand_count_visible >= 1 &&
                     ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && ops[0].imm.value.u == 0x2E)) {
                    if (mn == ZYDIS_MNEMONIC_SYSCALL || mn == ZYDIS_MNEMONIC_SYSENTER ||
                        (mn == ZYDIS_MNEMONIC_INT && ops[0].imm.value.u == 0x2E)) {
                        std::string ev = di.text;
                        if (ssn_age <= 20 && last_mov_eax_addr)
                            ev = insn_text(last_mov_eax_addr) + " ; " + ev;
                        const std::string type = last_ssn >= 0
                            ? "Прямой системный вызов (SSN " + hex64((uint64_t)last_ssn) + ")"
                            : "Прямой системный вызов";
                        add_finding(pc, fi.start, DisasmKind::DirectSyscall, type, last_ssn >= 0,
                            ev, "Вызов ядра напрямую (syscall/sysenter/int 2Eh) в обход ntdll. "
                                "Сам по себе не доказывает вред, но вместе с инъекцией или "
                                "расшифровкой повышает риск.");
                        out_.has_direct_syscall = true;
                    }
                }

                if (mn == ZYDIS_MNEMONIC_RDTSC || mn == ZYDIS_MNEMONIC_RDTSCP) {
                    std::ostringstream ex;
                    ex << "Часто используется для тайминг-проверок и обнаружения отладчика.";
                    add_finding(pc, fi.start, DisasmKind::TimingCheck, "RDTSC (тайминг-проверка)",
                        false, di.text, ex.str());
                    last_rdtsc_finding = out_.findings.size() - 1;
                    last_rdtsc_addr = pc;
                    last_rdtsc_age = 0;
                    out_.has_timing_check = true;
                } else if (last_rdtsc_age < 1000) {
                    ++last_rdtsc_age;
                    if (last_rdtsc_age <= 12 && (mn == ZYDIS_MNEMONIC_SUB || mn == ZYDIS_MNEMONIC_CMP)) {
                        if (last_rdtsc_finding < out_.findings.size()) {
                            auto& f = out_.findings[last_rdtsc_finding];
                            if (f.addr == last_rdtsc_addr) {
                                f.exact = true;
                                f.type = "RDTSC + сравнение (тайминг-проверка)";
                                f.evidence = insn_text(f.addr) + " ; " + di.text;
                                f.explanation = "Измерение времени и последующее сравнение. "
                                    "Типичный приём антиотладки/антиэмуляции.";
                            }
                        }
                    }
                }

                
                
                
                
                for (uint8_t oi = 0; oi < ins.operand_count_visible; ++oi) {
                    if (ops[oi].type != ZYDIS_OPERAND_TYPE_MEMORY) continue;
                    const auto& m = ops[oi].mem;
                    const bool fs_gs = m.segment == ZYDIS_REGISTER_FS ||
                                       m.segment == ZYDIS_REGISTER_GS;
                    const int64_t want = pe_.is64 ? 0x60 : 0x30;
                    if (!fs_gs || !m.disp.has_displacement || m.disp.value != want) continue;
                    add_finding(pc, fi.start, DisasmKind::PebAccess,
                        "Доступ к PEB (возможная проверка отладчика)", false, di.text,
                        "Чтение PEB через сегмент FS/GS. Часто используется для проверки "
                        "BeingDebugged, но может быть и штатным обращением.");
                    out_.has_peb_access = true;
                    peb_finding = out_.findings.size() - 1;
                    peb_reg = ZYDIS_REGISTER_NONE;
                    if (ins.operand_count_visible >= 2 &&
                        ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER)
                        peb_reg = ops[0].reg.value;
                    peb_age = 0;
                    break;
                }
                if (peb_age < 1000) {
                    ++peb_age;
                    if (peb_age <= 8 && ins.operand_count_visible >= 2 &&
                        ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                        peb_reg != ZYDIS_REGISTER_NONE &&
                        canon(ops[0].reg.value) == canon(peb_reg) &&
                        ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                        ops[1].mem.disp.has_displacement && ops[1].mem.disp.value == 2) {
                        out_.has_debugger_check = true;
                        if (peb_finding < out_.findings.size()) {
                            auto& f = out_.findings[peb_finding];
                            f.kind = DisasmKind::DebuggerCheck;
                            f.type = "Проверка PEB.BeingDebugged";
                            f.exact = true;
                            f.evidence = insn_text(f.addr) + " ; " + di.text;
                            f.explanation = "Чтение поля BeingDebugged (PEB+2). "
                                "Признак проверки отладчика.";
                        }
                    }
                }

                
                if (mn == ZYDIS_MNEMONIC_CALL && direct_target &&
                    direct_target == pc + ins.length) {
                    add_finding(pc, fi.start, DisasmKind::CallPop,
                        "call + pop (получение адреса текущей инструкции)", true,
                        di.text, "Позиционно-независимый приём: call $+5 и последующий pop. "
                                 "Встречается в обфусцированном и шелл-коде, но не является "
                                 "доказательством вреда.");
                    out_.has_call_pop = true;
                    out_.has_obfuscation = true;
                }

                
                if (out_.insns.size() < opt_.max_listing_instructions) {
                    insn_idx_[pc] = out_.insns.size();
                    out_.insns.push_back(std::move(di));
                } else if (!listing_capped_) {
                    listing_capped_ = true;
                    partial("листинг ограничен " + std::to_string(opt_.max_listing_instructions) +
                            " инструкциями");
                }
                insn_len_[pc] = ins.length;
                insn_flags_[pc] = flags;
                if (is_jcc(mn) || is_loop(mn) || mn == ZYDIS_MNEMONIC_JMP) {
                    if (direct_target) branch_target_[pc] = direct_target;
                }

                
                if (call_or_jmp) {
                    if (mn == ZYDIS_MNEMONIC_CALL) {
                        if (!api.empty()) {
                            CallEvent ev;
                            ev.addr = pc;
                            ev.func = fi.start;
                            ev.api = api;
                            ev.args = capture_args(st);
                            fi.calls.push_back(std::move(ev));
                        } else if (direct_target) {
                            CallEvent ev;
                            ev.addr = pc;
                            ev.func = fi.start;
                            ev.direct_target = direct_target;
                            ev.args = capture_args(st);
                            fi.calls.push_back(std::move(ev));
                            if (pe_.executable(direct_target)) enqueue_func(direct_target);
                        } else if (indirect) {
                            IndirectCall ic;
                            ic.addr = pc;
                            ic.func = fi.start;
                            ic.text = insn_text(pc);
                            indirect_calls_.push_back(std::move(ic));
                        }
                        
                        st.regs.clear();
                        st.stack.clear();
                        st.pushes.clear();
                        ssn_age = 1000;
                        last_rdtsc_age = 1000;
                        last_rdtsc_addr = 0;
                        peb_age = 1000;
                        pc += ins.length;
                        continue;
                    }

                    
                    if (mn == ZYDIS_MNEMONIC_JMP && api.empty() == false) {
                        if (pc == fi.start) thunk_api_[fi.start] = api;
                    }
                    if (direct_target) {
                        if (mn == ZYDIS_MNEMONIC_JMP) {
                            add_block(direct_target);
                            break; 
                        }
                    }
                    
                    break;
                }

                if (is_jcc(mn) || is_loop(mn)) {
                    if (direct_target) {
                        add_block(direct_target);
                        
                        if (direct_target < pc && pc + ins.length - direct_target <= 512) {
                            size_t crypto = 0, arith = 0, cnt = 0;
                            for (auto it = insn_flags_.lower_bound(direct_target);
                                 it != insn_flags_.end() && it->first < pc + ins.length; ++it) {
                                ++cnt;
                                if (it->second & IF_CRYPTO_MEM) ++crypto;
                                if (it->second & IF_ARITH_MEM) ++arith;
                            }
                            if (cnt >= 2 && (crypto > 0 || arith >= 2)) {
                                std::ostringstream ev;
                                ev << hex64(direct_target) << ".." << hex64(pc + ins.length)
                                   << ": " << crypto << " операций XOR/ROL/ROR и "
                                   << arith << " арифметических операций с памятью";
                                bool dup = false;
                                for (const auto& l : loops_)
                                    if (l.func == fi.start && l.start == direct_target && l.end == pc)
                                        dup = true;
                                if (!dup) {
                                    loops_.push_back({fi.start, direct_target, pc, ev.str()});
                                    add_finding(direct_target, fi.start, DisasmKind::DecryptLoop,
                                        "Цикл расшифровки/распаковки", true, ev.str(),
                                        "Короткий обратный цикл изменяет память операциями "
                                        "XOR/ADD/ROL. Это сильный признак распаковки или "
                                        "шифрованного полезного кода.");
                                    out_.has_decrypt_loop = true;
                                }
                            }
                        }
                    }
                    pc += ins.length;
                    continue;
                }

                if (mn == ZYDIS_MNEMONIC_JMP) {
                    add_block(direct_target);
                    break;
                }

                if (is_stop(mn)) break;
                pc += ins.length;
            }
        }
    }

    
    
    
    bool protect_is_exec(uint64_t v) const {
        return v == 0x10 || v == 0x20 || v == 0x40 || v == 0x80 ||
               (v & 0x40) != 0; 
    }

    int protect_arg_index(const std::string& api) const {
        if (api_is(api, "VirtualAlloc") || api_is(api, "VirtualAllocEx")) return 4;
        if (api_is(api, "NtAllocateVirtualMemory")) return 5;
        if (api_is(api, "VirtualProtect")) return 2;
        if (api_is(api, "VirtualProtectEx")) return 3;
        if (api_is(api, "NtProtectVirtualMemory")) return 3;
        return -1;
    }

    bool args_contain_exec_protect(const CallEvent& ev, int idx, bool& known) const {
        known = false;
        if (idx < 0 || (size_t)idx >= ev.args.size()) return false;
        const Value& v = ev.args[(size_t)idx];
        if (!v.known) return false;
        known = true;
        return protect_is_exec(v.v);
    }

    static bool likely_process_access(uint64_t v) {
        return (v & 0x1F0FFF) == 0x1F0FFF || (v & 0x1FFFFF) == 0x1FFFFF ||
               (v & 0x0F0FFF) == 0x0F0FFF;
    }

    void detect_injection(FuncInfo& fi) {
        std::vector<CallEvent*> calls;
        for (auto& c : fi.calls) {
            if (c.api.empty() && c.direct_target) {
                auto it = thunk_api_.find(c.direct_target);
                if (it != thunk_api_.end()) c.api = it->second;
            }
            if (!c.api.empty()) calls.push_back(&c);
        }
        std::stable_sort(calls.begin(), calls.end(),
                         [](const CallEvent* a, const CallEvent* b) { return a->addr < b->addr; });

        int stage = 0;
        bool args_ok = true;
        uint64_t first = 0;
        std::string detail;
        std::vector<CallEvent*> chain;

        auto push_detail = [&](const CallEvent* c, const std::string& what, const std::string& arg) {
            if (!detail.empty()) detail += " -> ";
            detail += what;
            if (!arg.empty()) detail += "(" + arg + ")";
            (void)c;
        };

        for (CallEvent* c : calls) {
            if (api_is(c->api, "OpenProcess") || api_is(c->api, "NtOpenProcess")) {
                if (stage == 0) {
                    stage = 1;
                    first = c->addr;
                    chain.clear();
                    chain.push_back(c);
                    const int idx = api_is(c->api, "NtOpenProcess") ? 1 : 0;
                    bool access_ok = false;
                    if ((size_t)idx < c->args.size() && c->args[(size_t)idx].known) {
                        access_ok = likely_process_access(c->args[(size_t)idx].v);
                        if (!access_ok) args_ok = false;
                    } else {
                        args_ok = false;
                    }
                    push_detail(c, strip_module(c->api),
                        "access=" + arg_text(c->args[(size_t)idx]));
                }
            } else if (stage == 1 &&
                       (api_is(c->api, "VirtualAllocEx") || api_is(c->api, "NtAllocateVirtualMemory"))) {
                stage = 2;
                chain.push_back(c);
                bool known = false;
                const int pidx = protect_arg_index(c->api);
                const bool exec = args_contain_exec_protect(*c, pidx, known);
                if (!known || !exec) args_ok = false;
                const std::string ptext = (pidx >= 0 && (size_t)pidx < c->args.size())
                    ? arg_text(c->args[(size_t)pidx]) : "?";
                push_detail(c, strip_module(c->api), "protect=" + ptext);
            } else if (stage >= 2 &&
                       (api_is(c->api, "WriteProcessMemory") || api_is(c->api, "NtWriteVirtualMemory"))) {
                stage = 3;
                chain.push_back(c);
                push_detail(c, strip_module(c->api), "");
            } else if (stage >= 3 &&
                       (api_is(c->api, "CreateRemoteThread") || api_is(c->api, "NtCreateThreadEx") ||
                        api_is(c->api, "SetThreadContext") || api_is(c->api, "QueueUserAPC"))) {
                stage = 4;
                chain.push_back(c);
                push_detail(c, strip_module(c->api), "");
                break;
            }
        }

        if (stage >= 4) {
            out_.has_injection = true;
            out_.injection_args = args_ok;
            out_.injection_detail = detail;
            std::ostringstream ev;
            for (size_t i = 0; i < chain.size(); ++i) {
                if (i) ev << " -> ";
                ev << hex64(chain[i]->addr) << " " << strip_module(chain[i]->api);
            }
            add_finding(first, fi.start, DisasmKind::Injection,
                args_ok ? "Цепочка внедрения в чужой процесс"
                        : "Возможная цепочка внедрения (аргументы не восстановлены)",
                args_ok, ev.str(),
                std::string("Последовательность вызовов в одной функции: ") + detail +
                (args_ok ? ". Аргументы доступа и защиты памяти восстановлены."
                         : ". Часть аргументов не восстановлена, поэтому цепочка "
                           "считается возможной и не даёт полного вклада."));
        } else if (stage >= 2) {
            out_.has_injection_partial = true;
            std::ostringstream ev;
            for (size_t i = 0; i < chain.size(); ++i) {
                if (i) ev << " -> ";
                ev << hex64(chain[i]->addr) << " " << strip_module(chain[i]->api);
            }
            add_finding(first, fi.start, DisasmKind::Injection,
                "Неполная цепочка внедрения", false, ev.str(),
                "Найдены отдельные шаги работы с чужим процессом, но не хватает "
                "завершающего вызова. Баллы не начисляются.");
        }
    }

    void detect_dynamic_api(FuncInfo& fi) {
        std::set<std::string> seen;
        for (auto& c : fi.calls) {
            if (c.api.empty()) continue;
            int name_idx = -1;
            if (api_is(c.api, "GetProcAddress") || api_is(c.api, "LdrGetProcedureAddress"))
                name_idx = 1;
            else if (api_is(c.api, "LoadLibrary") || api_is(c.api, "LoadLibraryEx"))
                name_idx = 0;
            else if (api_is(c.api, "LdrLoadDll"))
                name_idx = 2;
            if (name_idx < 0) continue;

            out_.has_dynamic_api = true;
            fi.has_dynamic_api = true;
            dynamic_api_seen_ = true;
            std::string name;
            if ((size_t)name_idx < c.args.size()) {
                Value v = c.args[(size_t)name_idx];
                if (v.str.empty() && v.known) v.str = pe_.string_at(v.v);
                value_string(v, name);
            }
            if (!name.empty()) {
                if (!seen.insert(name).second) continue;
                add_finding(c.addr, fi.start, DisasmKind::DynamicApi,
                    "Динамическое получение API: " + name, true,
                    insn_text(c.addr) + " ; \"" + name + "\"",
                    "Адрес функции получается через GetProcAddress/LoadLibrary. "
                    "Само по себе не вредно, но часто используется для скрытия импортов.");
            } else {
                dynamic_api_unknown_ = true;
                add_finding(c.addr, fi.start, DisasmKind::DynamicApi,
                    "Динамическое получение API (имя скрыто)", false, insn_text(c.addr),
                    "Аргумент-имя функции не восстановлен. Возможно использование "
                    "стека, XOR-строки или хэш-резолвинга для скрытия API.");
            }
        }
    }

    void detect_syscall_iat(FuncInfo& fi) {
        std::set<std::string> seen;
        for (auto& c : fi.calls) {
            if (!starts_with(strip_module(c.api), "Nt") &&
                !starts_with(strip_module(c.api), "Zw")) continue;
            const std::string n = strip_module(c.api);
            if (!seen.insert(n).second) continue;
            out_.has_nt_iat = true;
            add_finding(c.addr, fi.start, DisasmKind::DirectSyscall,
                "Nt*/Zw* через IAT: " + n, true, insn_text(c.addr),
                "Вызов нативного API напрямую, минуя Win32-обёртку. "
                "Может использоваться для обхода хуков EDR.");
            if (seen.size() >= 8) break;
        }
    }

    void detect_rwx(FuncInfo& fi) {
        for (auto& c : fi.calls) {
            const int idx = protect_arg_index(c.api);
            if (idx < 0) continue;
            bool known = false;
            const bool exec = args_contain_exec_protect(c, idx, known);
            if (!exec) {
                if (known) continue;
                if (!fi.has_mem_write) continue;
                add_finding(c.addr, fi.start, DisasmKind::RwxTransition,
                    "Смена защиты памяти (аргумент не восстановлен)", false,
                    insn_text(c.addr),
                    "Вызов смены защиты после записи в память. Аргумент защиты "
                    "не восстановлен, поэтому находка помечена как возможная.");
                continue;
            }
            if (!fi.has_mem_write && !fi.has_write_exec) continue;
            out_.has_rwx_transition = true;
            add_finding(c.addr, fi.start, DisasmKind::RwxTransition,
                "Исполняемая защита памяти после записи", true,
                insn_text(c.addr) + " ; " + strip_module(c.api) + " protect=" +
                    arg_text(c.args[(size_t)idx]),
                "Память сначала изменяется, затем ей выдаётся PAGE_EXECUTE_*. "
                "Типичный признак распаковки в памяти или самомодифицирующегося кода.");
        }
        if (fi.has_write_exec) {
            out_.has_obfuscation = true;
        }
    }

    void detect_decrypt_jump(FuncInfo& fi) {
        for (const auto& l : loops_) {
            if (l.func != fi.start) continue;
            bool jumped = false;
            uint64_t jump_addr = 0;
            int after = 0;
            for (auto it = insn_flags_.upper_bound(l.end);
                 it != insn_flags_.end() && after < 32; ++it, ++after) {
                if (it->first > l.end + 512) break;
                if (it->second & IF_INDIRECT_BRANCH) {
                    jumped = true;
                    jump_addr = it->first;
                    break;
                }
                auto bt = branch_target_.find(it->first);
                if (bt != branch_target_.end() &&
                    bt->second >= l.start && bt->second <= l.end) {
                    jumped = true;
                    jump_addr = it->first;
                    break;
                }
            }
            if (jumped) {
                out_.decrypt_then_jump = true;
                add_finding(jump_addr, fi.start, DisasmKind::DecryptLoop,
                    "Переход в расшифрованный код", true,
                    insn_text(l.end) + " ; " + insn_text(jump_addr),
                    "После цикла расшифровки управление передаётся в изменённую "
                    "область. Это завершённая цепочка распаковки.");
                break;
            }
        }
    }

    void detect_indirect_calls(const FuncInfo& fi) {
        if (!fi.has_dynamic_api) return;
        int n = 0;
        for (const auto& ic : indirect_calls_) {
            if (ic.func != fi.start) continue;
            add_finding(ic.addr, fi.start, DisasmKind::DynamicApi,
                "Непрямой вызов API", false, ic.text,
                "Вызов через регистр или память не из IAT. В функции есть "
                "динамическое получение API, поэтому адрес мог быть вычислен "
                "через GetProcAddress или строку.");
            if (++n >= 6) break;
        }
    }

    
    
    
    void resolve_thunks() {
        for (int pass = 0; pass < 4; ++pass) {
            bool changed = false;
            for (auto& kv : funcs_) {
                for (auto& c : kv.second.calls) {
                    if (!c.api.empty() || !c.direct_target) continue;
                    auto it = thunk_api_.find(c.direct_target);
                    if (it != thunk_api_.end() && !it->second.empty()) {
                        c.api = it->second;
                        changed = true;
                    }
                }
            }
            if (!changed) break;
        }
    }

    void finalize() {
        resolve_thunks();

        for (auto& kv : funcs_) {
            FuncInfo& fi = kv.second;
            detect_injection(fi);
            detect_dynamic_api(fi);
            detect_syscall_iat(fi);
            detect_rwx(fi);
            detect_decrypt_jump(fi);
            detect_indirect_calls(fi);
        }

        out_.dynamic_api_strings = dynamic_api_seen_ && !dynamic_api_unknown_;

        out_.instruction_count = insn_count_;
        std::stable_sort(out_.insns.begin(), out_.insns.end(),
                         [](const DisasmInsn& a, const DisasmInsn& b) { return a.addr < b.addr; });
        std::stable_sort(out_.findings.begin(), out_.findings.end(),
                         [](const DisasmFinding& a, const DisasmFinding& b) {
                             return a.addr < b.addr;
                         });
        out_.ok = true;
    }
};

} 

const char* disasm_kind_name(DisasmKind kind) {
    switch (kind) {
    case DisasmKind::Injection: return "внедрение";
    case DisasmKind::DynamicApi: return "динамический API";
    case DisasmKind::DirectSyscall: return "системный вызов";
    case DisasmKind::DebuggerCheck: return "антиотладка";
    case DisasmKind::TimingCheck: return "тайминг";
    case DisasmKind::PebAccess: return "PEB";
    case DisasmKind::DecryptLoop: return "расшифровка";
    case DisasmKind::RwxTransition: return "защита памяти";
    case DisasmKind::Obfuscation: return "обфускация";
    case DisasmKind::CallPop: return "call/pop";
    case DisasmKind::UnknownCode: return "неизвестный код";
    default: return "признак";
    }
}

bool disassemble_pe(const std::vector<uint8_t>& data, const DisasmOptions& options,
                    DisasmResult& out, const ProgressFn& progress) {
    out = DisasmResult{};
    out.attempted = true;

    if (progress) progress(0, L"Подготовка PE к дизассемблированию");
    PeCtx pe;
    if (!prepare_pe(data, out, pe)) return false;

    if (progress) progress(8, L"Карта секций и таблица импорта");
    Engine engine(data, options, out, pe, progress);
    engine.run();
    if (progress) progress(100, L"Дизассемблирование завершено");
    return out.ok;
}
