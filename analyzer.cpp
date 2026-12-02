#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <wintrust.h>
#include <softpub.h>
#include <wincrypt.h>
#include <bcrypt.h>

#include "analyzer.h"
#include "verdict.h"
#include "embedded.h"
#include "entropy.h"
#include "src/filetype.h"
#include "src/die_scan.h"
#include "src/unpack.h"
#include "disasm.h"
#include "trustdb.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <mutex>
#include <set>
#include <sstream>
#include <stdexcept>


static constexpr uint32_t IPV4(uint32_t a, uint32_t b, uint32_t c, uint32_t d) {
    return (a << 24) | (b << 16) | (c << 8) | d;
}





static const char* const INJECT_OPEN[] = {"OpenProcess", "NtOpenProcess"};
static const char* const INJECT_ALLOC[] = {"VirtualAllocEx", "NtAllocateVirtualMemory"};
static const char* const INJECT_WRITE[] = {"WriteProcessMemory", "NtWriteVirtualMemory"};
static const char* const INJECT_EXEC[] = {"CreateRemoteThread", "NtCreateThreadEx",
                                          "QueueUserAPC", "SetThreadContext"};
static const char* const KEYLOG_APIS[] = {"GetAsyncKeyState", "GetKeyboardState",
                                           "SetWindowsHookExA", "SetWindowsHookExW"};
static const char* const PERSIST_APIS[] = {"RegSetValueExA", "RegSetValueExW",
                                            "CreateServiceA", "CreateServiceW"};
static const char* const CRYPTO_APIS[] = {"CryptEncrypt", "BCryptEncrypt"};
static const char* const EXEC_APIS[] = {
    "WinExec", "ShellExecuteA", "ShellExecuteW", "CreateProcessA", "CreateProcessW",
    "CreateProcessAsUserA", "CreateProcessAsUserW",
};

static const char* const DOWNLOAD_APIS[] = {
    "URLDownloadToFileA", "URLDownloadToFileW", "InternetOpenA", "InternetOpenW",
    "InternetOpenUrlA", "InternetOpenUrlW", "InternetReadFile",
    "WinHttpOpen", "WinHttpConnect", "WinHttpReadData", "WinHttpSendRequest",
    "HttpSendRequestA", "HttpSendRequestW",
};


static const char* const NETWORK_APIS[] = {
    "WSAStartup", "WSASocketA", "WSASocketW", "socket", "connect", "send", "recv",
    "getaddrinfo", "gethostbyname", "inet_addr", "InternetOpenA", "InternetOpenW",
    "WinHttpOpen", "URLDownloadToFileA", "URLDownloadToFileW",
};


static const char* const WATCH_APIS[] = {
    "OpenProcess", "NtOpenProcess", "VirtualAllocEx", "NtAllocateVirtualMemory",
    "WriteProcessMemory", "NtWriteVirtualMemory", "CreateRemoteThread", "NtCreateThreadEx",
    "QueueUserAPC", "SetThreadContext", "NtUnmapViewOfSection",
    "SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyboardState",
    "WinExec", "ShellExecuteA", "ShellExecuteW", "CreateProcessA", "CreateProcessW",
    "CreateProcessAsUserA", "CreateProcessAsUserW",
    "RegSetValueExA", "RegSetValueExW", "CreateServiceA", "CreateServiceW",
    "CryptEncrypt", "BCryptEncrypt", "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
    "NtQuerySystemInformation", "CreateToolhelp32Snapshot",
};

template <size_t N>
static bool has_any(const std::set<std::string>& names, const char* const (&apis)[N]) {
    for (size_t i = 0; i < N; ++i)
        if (names.count(apis[i])) return true;
    return false;
}

template <size_t N>
static std::string collect_hits(const std::set<std::string>& names, const char* const (&apis)[N]) {
    std::string s;
    for (size_t i = 0; i < N; ++i) {
        if (!names.count(apis[i])) continue;
        if (!s.empty()) s += ", ";
        s += apis[i];
    }
    return s;
}

static const std::set<std::string> PACKER_SECTIONS = {
    "UPX0", "UPX1", "UPX2", ".themida", ".vmp0", ".vmp1", ".vmp2",
    ".enigma1", ".enigma2", ".MPRESS1", ".MPRESS2", ".petite",
};

struct StrRule { const char* needle; int points; const char* desc; };

static const StrRule STRING_RULES[] = {
    {"discord.com/api/webhooks", 4, "Discord webhook (возможная утечка данных)"},
    {"discordapp.com/api/webhooks", 4, "Discord webhook (возможная утечка данных)"},
    {".onion", 3, "Tor-адрес (.onion)"},
    {"vssadmin delete shadows", 5, "Удаление теневых копий"},
    {"bcdedit /set", 5, "Изменение загрузки системы (bcdedit)"},
    {"wbadmin delete", 5, "Удаление резервных копий"},
    {"your files have been encrypted", 5, "Текст выкупа (ransomware)"},
    {"decrypt your files", 5, "Текст выкупа (ransomware)"},
    {"downloadstring", 4, "PowerShell загружает и исполняет код (DownloadString)"},
    {"certutil -urlcache", 4, "Загрузка через certutil"},
    {"bitsadmin /transfer", 4, "Загрузка через bitsadmin"},
    {"mshta http", 4, "Запуск HTA из сети"},
    {"regsvr32 /s /u /i:http", 5, "Squiblydoo: regsvr32 загружает скрипт из сети"},
    {"frombase64string", 2, "Декодирование Base64 (возможна обфускация)"},
};





static const char* const STRONG_STRINGS[] = {
    "vssadmin delete shadows",
    "bcdedit /set",
    "wbadmin delete",
    "your files have been encrypted",
    "decrypt your files",
    "regsvr32 /s /u /i:http",
};



static const char* const SOFT_STRINGS[] = {
    "currentversion\\run", "invoke-webrequest", "downloadfile", "start-bitstransfer",
    "vmware", "virtualbox", "vmtoolsd", "wireshark", "procmon",
};


static const char* const SCRIPT_DOWNLOAD[] = {
    "invoke-webrequest", "downloadstring", "downloadfile", "start-bitstransfer",
    "certutil -urlcache", "bitsadmin /transfer", "mshta http", "curl ", "wget ",
};
static const char* const SCRIPT_EXEC[] = {
    "start-process", "invoke-expression", "iex ", "createobject", "wscript.shell",
    "cmd /c", "cmd.exe /c", "powershell -enc", "-executionpolicy bypass", "mshta http",
};


enum class Sig { Valid, Unsigned, Invalid };



struct Features {
    bool net = false;              
    bool download = false;         
    bool exec = false;             
    bool keylog = false;           
    bool persist = false;          
    bool crypto = false;           
    bool vm = false;               
    bool ransom_text = false;      
    bool destructive = false;      
    bool exfil = false;            
    bool obfuscated = false;       

    
    
    
    struct UrlRef {
        std::string url;
        std::string host;
        bool trusted = false;
        bool payload = false;     
        bool update_like = false; 
    };
    std::vector<UrlRef> urls;

    bool inject = false;           
    int inject_stages = 0;
    std::string download_apis;
    std::string inject_detail;

    
    int structural_points = 0;     
    bool packed_entry = false;     
    bool hidden_imports = false;   
    bool memory_access = false;    
    bool overlay = false;          
    bool game_target = false;      
    bool no_imports = false;       
    int embedded_pe = 0;           
    double max_data_entropy = 0.0; 
};

struct Result {
    int score = 0;
    std::vector<std::pair<int, std::string>> findings;
    std::vector<std::string> info;
    void add(int p, const std::string& t) { score += p; findings.push_back({p, t}); }
};





struct Structural {
    int total = 0;
    std::vector<std::pair<int, std::string>> items;
    void add(int p, const std::string& t) { total += p; items.push_back({p, t}); }
};

struct Section {
    std::string name;
    uint32_t va = 0, vsize = 0, rawoff = 0, rawsize = 0, chars = 0;
    double entropy = 0;
};


static std::string to_utf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), s.data(), n, nullptr, nullptr);
    return s;
}

static std::string lower(std::string s) {
    for (auto& c : s) c = (char)std::tolower((unsigned char)c);
    return s;
}





static std::string utf16le_ascii(const std::string& raw) {
    std::string out;
    out.reserve(raw.size() / 2 + 16);
    size_t run = 0;
    for (size_t i = 0; i + 1 < raw.size(); ++i) {
        unsigned char c = (unsigned char)raw[i];
        unsigned char hi = (unsigned char)raw[i + 1];
        if (hi == 0 && c >= 0x20 && c < 0x7F) {
            out += (char)c;
            ++run;
            ++i;  
        } else {
            if (run >= 3) out += '\n';
            run = 0;
        }
    }
    return out;
}




static std::string strip_exe_suffixes(std::string s) {
    static const std::string mark = ".exe";
    for (size_t p = s.find(mark); p != std::string::npos; p = s.find(mark, p))
        s.erase(p, mark.size());
    return s;
}

static std::string sha256_hex(const std::vector<uint8_t>& d, const ProgressFn& progress) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE h = nullptr;
    DWORD objLen = 0, cb = 0;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return "?";
    if (BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&objLen, sizeof(objLen), &cb, 0) != 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return "?";
    }
    std::vector<UCHAR> obj(objLen);
    if (BCryptCreateHash(alg, &h, obj.data(), objLen, nullptr, 0, 0) != 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return "?";
    }

    
    const size_t chunk = 4u << 20;
    for (size_t off = 0; off < d.size();) {
        size_t n = std::min(chunk, d.size() - off);
        if (BCryptHashData(h, (PUCHAR)(d.data() + off), (ULONG)n, 0) != 0) {
            BCryptDestroyHash(h);
            BCryptCloseAlgorithmProvider(alg, 0);
            return "?";
        }
        off += n;
        if (progress) progress(90 + (int)(9ull * off / d.size()), L"Вычисление SHA-256");
    }

    UCHAR hash[32];
    BCryptFinishHash(h, hash, 32, 0);
    BCryptDestroyHash(h);
    BCryptCloseAlgorithmProvider(alg, 0);
    std::ostringstream o;
    for (UCHAR c : hash) o << std::hex << std::setw(2) << std::setfill('0') << (int)c;
    return o.str();
}


static std::wstring module_path() {
    wchar_t buf[32768];
    DWORD n = GetModuleFileNameW(nullptr, buf, (DWORD)(sizeof(buf) / sizeof(buf[0])));
    if (n == 0 || n >= sizeof(buf) / sizeof(buf[0])) return {};
    return std::wstring(buf, n);
}

static std::wstring full_path(const std::wstring& p) {
    DWORD n = GetFullPathNameW(p.c_str(), 0, nullptr, nullptr);
    if (!n) return p;
    std::wstring out(n, L'\0');
    DWORD m = GetFullPathNameW(p.c_str(), n, out.data(), nullptr);
    if (!m || m >= n) return p;
    out.resize(m);
    return out;
}

static bool same_path(const std::wstring& a, const std::wstring& b) {
    std::wstring fa = full_path(a), fb = full_path(b);
    if (fa.empty() || fb.empty()) return false;
    return CompareStringOrdinal(fa.c_str(), -1, fb.c_str(), -1, TRUE) == CSTR_EQUAL;
}



static std::string self_sha256() {
    static std::once_flag once;
    static std::string hash;
    std::call_once(once, [] {
        std::wstring p = module_path();
        if (p.empty()) return;
        std::ifstream in(p, std::ios::binary | std::ios::ate);
        if (!in) return;
        auto sz = in.tellg();
        if (sz <= 0) return;
        in.seekg(0);
        std::vector<uint8_t> d((size_t)sz);
        in.read(reinterpret_cast<char*>(d.data()), (std::streamsize)d.size());
        if (in.gcount() != (std::streamsize)d.size()) return;
        hash = sha256_hex(d, ProgressFn());
    });
    return hash;
}



static std::string signer_name(WINTRUST_DATA& wd) {
    CRYPT_PROVIDER_DATA* prov = WTHelperProvDataFromStateData(wd.hWVTStateData);
    if (!prov) return {};
    CRYPT_PROVIDER_SGNR* sgnr = WTHelperGetProvSignerFromChain(prov, 0, FALSE, 0);
    if (!sgnr) return {};
    CRYPT_PROVIDER_CERT* pc = WTHelperGetProvCertFromChain(sgnr, 0);
    if (!pc || !pc->pCert) return {};
    const DWORD n = CertGetNameStringW(pc->pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, nullptr, 0);
    if (n <= 1) return {};
    std::wstring w(n, L'\0');
    CertGetNameStringW(pc->pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, w.data(), n);
    w.resize(n - 1);
    return to_utf8(w);
}

static Sig check_signature(const std::wstring& path, std::string& signer) {
    WINTRUST_FILE_INFO fi{};
    fi.cbStruct = sizeof(fi);
    fi.pcwszFilePath = path.c_str();

    WINTRUST_DATA wd{};
    wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;

    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG r = WinVerifyTrust(nullptr, &action, &wd);
    if (wd.hWVTStateData) signer = signer_name(wd);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &action, &wd);

    if (r == 0) return Sig::Valid;
    if (r == static_cast<LONG>(TRUST_E_NOSIGNATURE)) return Sig::Unsigned;
    return Sig::Invalid;
}

static double entropy(const uint8_t* p, size_t n) {
    if (!n) return 0.0;
    size_t cnt[256] = {};
    for (size_t i = 0; i < n; ++i) cnt[p[i]]++;
    double e = 0;
    for (size_t c : cnt) if (c) { double q = double(c) / n; e -= q * std::log2(q); }
    return e;
}

static std::string cstr_at(const std::vector<uint8_t>& d, size_t off, size_t max = 256) {
    std::string s;
    for (size_t i = off; i < d.size() && i < off + max && d[i]; ++i) s += (char)d[i];
    return s;
}

template <class T>
static const T* at(const std::vector<uint8_t>& d, size_t off) {
    if (off > d.size() || sizeof(T) > d.size() - off) return nullptr;
    return reinterpret_cast<const T*>(d.data() + off);
}



static bool has_pe_header(const std::vector<uint8_t>& d) {
    auto dos = at<IMAGE_DOS_HEADER>(d, 0);
    if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    auto s = at<DWORD>(d, dos->e_lfanew);
    return s && *s == IMAGE_NT_SIGNATURE;
}

static bool rva2off(const std::vector<Section>& secs, uint32_t rva, size_t& off) {
    for (auto& s : secs) {
        uint32_t size = std::max(s.vsize, s.rawsize);
        if (rva >= s.va && rva < s.va + size) {
            off = s.rawoff + (rva - s.va);
            return true;
        }
    }
    return false;
}






static bool valid_hostname(const std::string& h) {
    if (h.size() < 4 || h.size() > 253) return false;

    int labels = 0;
    size_t start = 0;
    std::string tld;
    for (size_t i = 0; i <= h.size(); ++i) {
        if (i != h.size() && h[i] != '.') continue;
        size_t len = i - start;
        if (len == 0 || len > 63) return false;   
        for (size_t k = start; k < i; ++k) {
            unsigned char c = (unsigned char)h[k];
            if (!std::isalnum(c) && c != '-' && c != '_') return false;
        }
        if (h[start] == '-' || h[i - 1] == '-') return false;
        tld.assign(h, start, len);
        ++labels;
        start = i + 1;
    }
    if (labels < 2) return false;
    if (tld.size() < 2 || tld.size() > 24) return false;
    bool punycode = tld.compare(0, 4, "xn--") == 0;
    if (!punycode)
        for (char c : tld)
            if (!std::isalpha((unsigned char)c)) return false;
    
    
    
    
    return trustdb::tld_known(tld);
}




static bool url_ends_with_payload(const std::string& low, size_t pos) {
    size_t end = pos;
    while (end < low.size() && end - pos < 512) {
        unsigned char c = (unsigned char)low[end];
        if (!std::isalnum(c) && c != '/' && c != '.' && c != '-' && c != '_' && c != '?' &&
            c != '&' && c != '=' && c != '%' && c != '+' && c != '~' && c != '#')
            break;
        ++end;
    }
    const std::string tail = low.substr(pos, end - pos);
    static const char* const EXTS[] = {
        ".exe", ".dll", ".scr", ".msi", ".msp", ".bat", ".cmd",
        ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta",
        ".lnk", ".jar", ".pif", ".reg", ".docm", ".xlsm", ".pptm",
        ".cpl", ".sys", ".ocx",
    };
    for (const char* e : EXTS) {
        size_t n = std::strlen(e);
        for (size_t p = tail.find(e); p != std::string::npos; p = tail.find(e, p + 1)) {
            size_t after = p + n;
            if (after == tail.size()) return true;
            char c = tail[after];
            
            
            
            if (c == '?' || c == '&' || c == '#' || c == '/' || c == '=' || c == '%')
                return true;
        }
    }
    return false;
}


static bool update_like_url(const std::string& low, size_t from, size_t len) {
    static const char* const WORDS[] = {
        "upd", "update", "patch", "latest", "version", "setup", "install", "release",
    };
    std::string chunk = low.substr(from, std::min<size_t>(len, low.size() - from));
    for (const char* w : WORDS)
        if (chunk.find(w) != std::string::npos) return true;
    return false;
}

static bool is_private_ip(uint32_t ip) {
    return (ip >> 24) == 10 || (ip >> 24) == 127 || (ip >> 24) == 0 || (ip >> 24) >= 224 ||
           (ip >> 16) == (IPV4(192,168,0,0) >> 16) ||
           (ip >> 20) == (IPV4(172,16,0,0) >> 20);
}



static bool plausible_ip(uint32_t ip) {
    int zeros = 0;
    for (int shift = 0; shift < 32; shift += 8)
        if (((ip >> shift) & 0xFF) == 0) zeros++;
    return zeros < 2;
}

static bool parse_ipv4(const std::string& s, size_t i, uint32_t& out, size_t& end) {
    if (i > 0 && (std::isdigit((unsigned char)s[i - 1]) || s[i - 1] == '.')) return false;
    uint32_t parts[4];
    size_t p = i;
    for (int k = 0; k < 4; ++k) {
        size_t st = p;
        uint32_t v = 0;
        while (p < s.size() && std::isdigit((unsigned char)s[p]) && p - st < 3) {
            v = v * 10 + (s[p] - '0');
            ++p;
        }
        if (p == st || v > 255) return false;
        parts[k] = v;
        if (k < 3) {
            if (p >= s.size() || s[p] != '.') return false;
            ++p;
        }
    }
    if (p < s.size() && (std::isdigit((unsigned char)s[p]) || s[p] == '.')) return false;
    out = IPV4(parts[0], parts[1], parts[2], parts[3]);
    end = p;
    return true;
}


static bool looks_like_version(const std::string& raw, size_t start) {
    size_t from = start >= 48 ? start - 48 : 0;
    std::string ctx = lower(raw.substr(from, start - from));
    return ctx.find("version") != std::string::npos ||
           ctx.find("assembly") != std::string::npos ||
           ctx.find("identity") != std::string::npos;
}



static bool network_context(const std::string& raw, const std::string& low,
                            size_t start, size_t end) {
    if (start >= 3 && raw.compare(start - 3, 3, "://") == 0) return true;
    if (start >= 1 && raw[start - 1] == '@') return true;
    if (end + 1 < raw.size() && raw[end] == ':' && std::isdigit((unsigned char)raw[end + 1])) return true;

    size_t from = start >= 16 ? start - 16 : 0;
    std::string ctx = low.substr(from, start - from);
    static const char* keys[] = {"connect", "socket", "http", "host", "server", "dns"};
    for (const char* k : keys)
        if (ctx.find(k) != std::string::npos) return true;
    return false;
}


static void analyze_pe(const std::vector<uint8_t>& d, Result& R, Features& F, Sig sig,
                       const ProgressFn& progress) {
    auto dos = at<IMAGE_DOS_HEADER>(d, 0);
    if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE) return;

    size_t nt = dos->e_lfanew;
    auto sigPE = at<DWORD>(d, nt);
    if (!sigPE || *sigPE != IMAGE_NT_SIGNATURE) { R.add(2, "Повреждённый PE-заголовок"); return; }

    auto fh = at<IMAGE_FILE_HEADER>(d, nt + 4);
    if (!fh) { R.add(2, "Повреждённый PE-заголовок"); return; }

    size_t opt = nt + 4 + sizeof(IMAGE_FILE_HEADER);
    auto magic = at<WORD>(d, opt);
    if (!magic) { R.add(2, "Повреждённый PE-заголовок"); return; }
    bool is64 = *magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC;

    uint32_t entry = 0;
    IMAGE_DATA_DIRECTORY imp{};
    if (is64) {
        auto o = at<IMAGE_OPTIONAL_HEADER64>(d, opt);
        if (!o) return;
        entry = o->AddressOfEntryPoint;
        imp = o->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    } else {
        auto o = at<IMAGE_OPTIONAL_HEADER32>(d, opt);
        if (!o) return;
        entry = o->AddressOfEntryPoint;
        imp = o->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    }
    R.info.push_back(std::string("Формат: ") + (is64 ? "PE64" : "PE32"));

    bool signed_ok = sig == Sig::Valid;
    if (sig == Sig::Unsigned) R.add(1, "Цифровой подписи нет");
    else if (sig == Sig::Invalid) R.add(3, "Подпись есть, но невалидна или не доверена");

    Structural S;
    if (fh->TimeDateStamp == 0) S.add(1, "Нулевой TimeDateStamp");

    
    std::vector<Section> secs;
    size_t sec_start = opt + fh->SizeOfOptionalHeader;
    int ep_hits = 0;
    std::string ep_name;

    for (unsigned i = 0; i < fh->NumberOfSections; ++i) {
        auto h = at<IMAGE_SECTION_HEADER>(d, sec_start + i * sizeof(IMAGE_SECTION_HEADER));
        if (!h) break;
        if (progress && fh->NumberOfSections)
            progress(33 + (int)(10ull * i / fh->NumberOfSections), L"Разбор секций");

        Section s;
        s.name = std::string((const char*)h->Name, strnlen((const char*)h->Name, 8));
        s.va = h->VirtualAddress;
        s.vsize = h->Misc.VirtualSize;
        s.rawoff = h->PointerToRawData;
        s.rawsize = h->SizeOfRawData;
        s.chars = h->Characteristics;

        size_t avail = s.rawoff < d.size() ? std::min<size_t>(s.rawsize, d.size() - s.rawoff) : 0;
        s.entropy = entropy(avail ? d.data() + s.rawoff : nullptr, avail);
        secs.push_back(s);
        
        
        if (!(s.chars & IMAGE_SCN_MEM_EXECUTE) && avail >= 4096)
            F.max_data_entropy = std::max(F.max_data_entropy, s.entropy);

        bool exec = s.chars & IMAGE_SCN_MEM_EXECUTE;
        bool write = s.chars & IMAGE_SCN_MEM_WRITE;

        if (exec && write) S.add(3, "Секция " + s.name + " записываемая и исполняемая (RWX)");
        if (PACKER_SECTIONS.count(s.name)) S.add(2, "Имя секции от упаковщика: " + s.name);

        if (avail >= 512 && s.entropy > 7.2 && exec) {
            std::ostringstream e;
            e << std::fixed << std::setprecision(2) << s.entropy;
            if (signed_ok)
                S.add(1, "Сжатая секция " + s.name + " (энтропия " + e.str() + "), файл подписан");
            else
                S.add(3, "Исполняемая секция " + s.name + " с высокой энтропией без подписи");
        }

        if (s.rawsize == 0 && s.vsize > 0 && exec)
            S.add(2, "Исполняемая секция " + s.name + " распаковывается в памяти");

        if (entry >= s.va && entry < s.va + std::max(s.vsize, s.rawsize)) {
            ep_hits++;
            ep_name = s.name;
            
            if (exec && ((avail >= 512 && s.entropy > 7.2) || (s.rawsize == 0 && s.vsize > 0)))
                F.packed_entry = true;
        }
    }

    if (entry != 0 && ep_hits == 0) S.add(3, "Точка входа не попадает ни в одну секцию");
    else if (entry != 0 && ep_name != ".text" && ep_name != "CODE" && ep_name != ".code")
        S.add(1, "Точка входа в нестандартной секции: " + ep_name);

    
    size_t epoff;
    if (rva2off(secs, entry, epoff) && epoff < d.size()) {
        size_t n = std::min<size_t>(256, d.size() - epoff);
        const uint8_t* p = d.data() + epoff;
        static const uint8_t PEB64[] = {0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00};
        static const uint8_t PEB32[] = {0x64, 0xA1, 0x30, 0x00, 0x00, 0x00};
        auto has = [&](const uint8_t* pat, size_t len) {
            for (size_t i = 0; i + len <= n; ++i)
                if (std::memcmp(p + i, pat, len) == 0) return true;
            return false;
        };
        if (has(PEB64, sizeof PEB64) || has(PEB32, sizeof PEB32))
            S.add(2, "В начале кода есть доступ к PEB (возможен обход API)");
    }

    
    std::set<std::string> names;
    size_t impOff;
    if (imp.VirtualAddress && rva2off(secs, imp.VirtualAddress, impOff)) {
        for (size_t di = impOff; ; di += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
            auto desc = at<IMAGE_IMPORT_DESCRIPTOR>(d, di);
            if (!desc || desc->Name == 0) break;

            uint32_t thunkRva = desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk;
            size_t t;
            if (!rva2off(secs, thunkRva, t)) continue;

            size_t ts = is64 ? 8 : 4;
            for (size_t ti = t; ; ti += ts) {
                if (ti + ts > d.size()) break;
                uint64_t v = 0;
                std::memcpy(&v, d.data() + ti, ts);
                if (v == 0) break;
                bool ordinal = is64 ? (v >> 63) : (v >> 31);
                if (ordinal) continue;
                size_t nameOff;
                if (rva2off(secs, (uint32_t)v, nameOff))
                    names.insert(cstr_at(d, nameOff + 2));
            }
        }
    }

    int totalImports = (int)names.size();
    F.hidden_imports = totalImports < 30;
    F.no_imports = totalImports == 0;
    if (F.no_imports) S.add(2, "Нет таблицы импорта: функции Windows не объявлены");
    F.embedded_pe = (int)count_embedded_pe(d.data(), d.size());
    if (F.embedded_pe > 0)
        S.add(3, "Вложенный PE-образ внутри файла (" + std::to_string(F.embedded_pe) + " шт.)");
    if (F.max_data_entropy > 7.0)
        S.add(2, "Неисполняемая секция с данными очень высокой энтропии (" +
                 std::to_string(F.max_data_entropy).substr(0, 4) + ")");
    F.memory_access = names.count("ReadProcessMemory") || names.count("WriteProcessMemory") ||
                      names.count("NtReadVirtualMemory") || names.count("NtWriteVirtualMemory");
    F.overlay = (names.count("DwmSetWindowAttribute") || names.count("ImmSetCompositionWindow")) &&
                (names.count("D3D11CreateDevice") || names.count("D3DCompile"));

    
    
    F.net = has_any(names, NETWORK_APIS);
    F.download = has_any(names, DOWNLOAD_APIS);
    F.download_apis = collect_hits(names, DOWNLOAD_APIS);
    F.exec = has_any(names, EXEC_APIS);
    F.keylog = has_any(names, KEYLOG_APIS);
    F.persist = has_any(names, PERSIST_APIS);
    F.crypto = has_any(names, CRYPTO_APIS);

    {
        bool open = has_any(names, INJECT_OPEN);
        bool alloc = has_any(names, INJECT_ALLOC);
        bool write = has_any(names, INJECT_WRITE);
        bool run = has_any(names, INJECT_EXEC);
        if (open) { F.inject_detail += "открыть процесс"; ++F.inject_stages; }
        if (alloc) { F.inject_detail += F.inject_detail.empty() ? "" : " -> "; F.inject_detail += "выделить память"; ++F.inject_stages; }
        if (write) { F.inject_detail += F.inject_detail.empty() ? "" : " -> "; F.inject_detail += "записать код"; ++F.inject_stages; }
        if (run) { F.inject_detail += F.inject_detail.empty() ? "" : " -> "; F.inject_detail += "запустить поток"; ++F.inject_stages; }
        F.inject = open && run && (alloc || write);
    }

    std::string watched = collect_hits(names, WATCH_APIS);
    if (!watched.empty())
        R.info.push_back("Потенциально опасные импорты (по одному не оцениваются): " + watched);

    size_t loaders = names.count("LoadLibraryA") + names.count("LoadLibraryW") + names.count("GetProcAddress");
    if (totalImports < 5 && loaders)
        S.add(3, "Мало импортов при LoadLibrary/GetProcAddress (динамическое скрытие API)");

    
    
    
    F.structural_points = S.total;
    if (S.total > 0) {
        if (signed_ok) {
            for (const auto& it : S.items)
                R.info.push_back("Структурный признак (файл подписан, не оценивается): " + it.second);
        } else if (S.total <= 5) {
            for (const auto& it : S.items) R.add(it.first, it.second);
        } else {
            for (const auto& it : S.items)
                R.info.push_back("  +" + std::to_string(it.first) + " " + it.second);
            R.add(5, "Структурные признаки упаковки/защиты (суммарно " +
                     std::to_string(S.total) + ", вклад ограничен 5)");
        }
    }

    
    
    
    {
        const EntropyProfile ep = entropy_profile(d.data(), d.size());
        if (!signed_ok && d.size() >= 64 * 1024 && ep.dense_fraction >= 0.6)
            R.add(2, "Большая часть файла похожа на зашифрованные или сжатые данные (плотных блоков " +
                     std::to_string((int)(ep.dense_fraction * 100)) + "%)");
        else if (ep.dense_fraction >= 0.6)
            R.info.push_back("Большая часть файла плотная (шифрование или сжатие), подписанный файл не оценивается");
    }

    if (progress) progress(44, L"Разбор импортов");
    R.info.push_back("Импортов: " + std::to_string(totalImports));
    if (!F.download_apis.empty()) R.info.push_back("Умеет качать из сети: " + F.download_apis);
    else if (F.net) R.info.push_back("Использует сетевые API");
}


static void analyze_network_and_strings(const std::vector<uint8_t>& d, Result& R, Features& F,
                                        const ProgressFn& progress) {
    std::set<std::string> seen;          
    std::set<std::string> seen_payload;  

    std::vector<std::string> unknown_hosts;
    std::vector<std::string> trusted_hosts;
    std::vector<std::string> unknown_ips;
    std::vector<std::string> trusted_ips;
    int last_pct = -1;
    auto tick = [&](int pct, const wchar_t* stage) {
        if (progress && pct != last_pct) { last_pct = pct; progress(pct, stage); }
    };

    
    
    tick(45, L"Подготовка данных");
    std::string raw(d.begin(), d.end());
    std::string low = lower(raw);

    
    
    std::string u16 = utf16le_ascii(raw);
    std::string ulow = lower(u16);

    
    
    std::string norm = strip_exe_suffixes(low);
    std::string unorm = strip_exe_suffixes(ulow);

    auto has_text = [&](const char* needle) {
        return low.find(needle) != std::string::npos ||
               ulow.find(needle) != std::string::npos ||
               norm.find(needle) != std::string::npos ||
               unorm.find(needle) != std::string::npos;
    };

    
    
    static const char* const GAME_TARGETS[] = {
        "cs2.exe", "csgo.exe", "valorant.exe", "r5apex.exe", "gta5.exe", "dota2.exe",
    };
    for (const char* g : GAME_TARGETS)
        if (has_text(g)) { F.game_target = true; break; }

    
    
    auto scan_urls = [&](const std::string& text, bool report_progress) {
        for (size_t pos = text.find("://"); pos != std::string::npos;
             pos = text.find("://", pos + 3)) {
            bool https = pos >= 5 && text.compare(pos - 5, 5, "https") == 0;
            bool http = !https && pos >= 4 && text.compare(pos - 4, 4, "http") == 0;
            if (!https && !http) continue;
            if (report_progress && !text.empty())
                tick(46 + (int)(18ull * pos / text.size()), L"Поиск адресов в файле");

            size_t hs = pos + 3, he = hs;
            while (he < text.size() &&
                   (std::isalnum((unsigned char)text[he]) || text[he] == '.' || text[he] == '-'))
                ++he;
            std::string host = text.substr(hs, he - hs);
            if (host.empty()) continue;

            uint32_t ip = 0;
            size_t ipend = 0;
            bool is_ip = parse_ipv4(host, 0, ip, ipend) && ipend == host.size();
            if (!is_ip && !valid_hostname(host)) continue;
            if (is_ip && (is_private_ip(ip) || !plausible_ip(ip))) continue;

            
            
            
            const bool first_host = seen.insert(host).second;
            bool trusted = is_ip ? trustdb::ip_trusted(ip) : trustdb::domain_trusted(host);

            
            
            
            size_t tail = he;
            if (tail < text.size() && text[tail] == ':') {
                ++tail;
                while (tail < text.size() && std::isdigit((unsigned char)text[tail])) ++tail;
            }
            if (url_ends_with_payload(text, tail)) {
                std::string key = host + "\n" +
                                  text.substr(tail, std::min<size_t>(96, text.size() - tail));
                if (seen_payload.insert(key).second) {
                    Features::UrlRef u;
                    const size_t begin = https ? pos - 5 : pos - 4;
                    size_t end = tail;
                    while (end < text.size() && end - begin < 2048) {
                        const unsigned char c = (unsigned char)text[end];
                        if (c <= 0x20 || c == '"' || c == '\'' || c == '<' || c == '>') break;
                        ++end;
                    }
                    u.url = text.substr(begin, end - begin);
                    u.host = host;
                    u.trusted = trusted;
                    u.payload = true;
                    u.update_like = update_like_url(text, hs, he - hs + 96);
                    F.urls.push_back(u);
                }
            }
            if (trusted) {
                if (first_host) (is_ip ? trusted_ips : trusted_hosts).push_back(host);
                continue;
            }

            if (first_host) (is_ip ? unknown_ips : unknown_hosts).push_back(host);
        }
    };
    scan_urls(low, true);
    if (!ulow.empty()) scan_urls(ulow, false);

    
    
    
    for (size_t i = 0; i < raw.size(); ++i) {
        if (!std::isdigit((unsigned char)raw[i])) continue;

        uint32_t ip;
        size_t end;
        if (!parse_ipv4(raw, i, ip, end)) continue;

        size_t start = i;
        i = end - 1;

        if (is_private_ip(ip) || !plausible_ip(ip)) continue;
        if (looks_like_version(raw, start)) continue;
        if (!network_context(raw, low, start, end)) continue;

        std::string txt = raw.substr(start, end - start);
        const bool first_host = seen.insert(txt).second;

        if (trustdb::ip_trusted(ip)) {
            if (first_host) trusted_ips.push_back(txt);
        } else {
            if (first_host) unknown_ips.push_back(txt);
            
            size_t tail = end;
            if (tail < low.size() && low[tail] == ':') {
                ++tail;
                while (tail < low.size() && std::isdigit((unsigned char)low[tail])) ++tail;
            }
            if (url_ends_with_payload(low, tail)) {
                std::string key = txt + "\n" +
                                  low.substr(tail, std::min<size_t>(96, low.size() - tail));
                if (seen_payload.insert(key).second) {
                    Features::UrlRef u;
                    u.host = txt;
                    u.payload = true;
                    u.update_like = update_like_url(low, start, end - start + 96);
                    F.urls.push_back(u);
                }
            }
        }
        tick(66 + (int)(16ull * i / raw.size()), L"Поиск IP-адресов");
    }

    if (!trusted_hosts.empty()) {
        std::string line = "Доверенные адреса (" + std::to_string(trusted_hosts.size()) + "): ";
        for (size_t i = 0; i < trusted_hosts.size() && i < 8; ++i) {
            if (i) line += ", ";
            line += trusted_hosts[i];
        }
        if (trusted_hosts.size() > 8) line += " ...";
        R.info.push_back(line);
    }
    if (!unknown_hosts.empty()) {
        R.info.push_back("Адреса вне базы доверия (сами по себе не оцениваются):");
        size_t listed = 0;
        for (const auto& h : unknown_hosts) {
            if (listed == 20) {
                R.info.push_back("  ... ещё " + std::to_string(unknown_hosts.size() - listed));
                break;
            }
            R.info.push_back("  " + h);
            ++listed;
        }
    }
    if (!trusted_ips.empty()) {
        std::string line = "Доверенные IP (" + std::to_string(trusted_ips.size()) + "): ";
        for (size_t i = 0; i < trusted_ips.size() && i < 6; ++i) {
            if (i) line += ", ";
            line += trusted_ips[i];
        }
        if (trusted_ips.size() > 6) line += " ...";
        R.info.push_back(line);
    }
    if (!unknown_ips.empty()) {
        R.info.push_back("IP вне базы доверия (сами по себе не оцениваются):");
        size_t listed = 0;
        for (const auto& ip : unknown_ips) {
            if (listed == 10) {
                R.info.push_back("  ... ещё " + std::to_string(unknown_ips.size() - listed));
                break;
            }
            R.info.push_back("  " + ip);
            ++listed;
        }
    }

    tick(83, L"Проверка подозрительных строк");

    
    
    
    
    std::vector<const StrRule*> str_hits;
    for (auto& rule : STRING_RULES)
        if (has_text(rule.needle)) str_hits.push_back(&rule);
    if (str_hits.size() >= 8) {
        int strong_pts = 0;
        std::string strong_list;
        for (const StrRule* rule : str_hits) {
            bool strong = false;
            for (const char* s : STRONG_STRINGS)
                if (std::strcmp(rule->needle, s) == 0) { strong = true; break; }
            if (!strong) continue;
            strong_pts += rule->points;
            if (!strong_list.empty()) strong_list += ", ";
            strong_list += rule->desc;
        }
        R.info.push_back("Найдено " + std::to_string(str_hits.size()) +
                         " строк-сигнатур — похоже на базу антивируса/анализатора; "
                         "обычные строки не оцениваются");
        if (strong_pts > 0) {
            int capped = std::min(strong_pts, 15);
            R.add(capped, "Высоконадёжные строки-сигнатуры: " + strong_list +
                          (capped < strong_pts ? " (вклад ограничен)" : ""));
        }
    } else {
        for (const StrRule* rule : str_hits) R.add(rule->points, rule->desc);
    }

    F.ransom_text = has_text("your files have been encrypted") ||
                    has_text("decrypt your files");
    F.destructive = has_text("vssadmin delete shadows") ||
                    has_text("bcdedit /set") || has_text("wbadmin delete");
    F.exfil = has_text("discord.com/api/webhooks") ||
              has_text("discordapp.com/api/webhooks") || has_text(".onion");
    F.obfuscated = has_text("frombase64string") ||
                   (has_text("powershell") &&
                    (has_text("-enc") || has_text("-windowstyle hidden")));

    
    for (const char* s : SCRIPT_DOWNLOAD)
        if (has_text(s)) { F.download = true; break; }
    for (const char* s : SCRIPT_EXEC)
        if (has_text(s)) { F.exec = true; break; }
    if (F.download) F.net = true;

    
    std::string soft;
    for (const char* s : SOFT_STRINGS) {
        if (!has_text(s)) continue;
        if (!soft.empty()) soft += ", ";
        soft += s;
        if (std::strcmp(s, "currentversion\\run") == 0) F.persist = true;
        if (std::strcmp(s, "vmware") == 0 || std::strcmp(s, "virtualbox") == 0 ||
            std::strcmp(s, "vmtoolsd") == 0)
            F.vm = true;
    }
    if (!soft.empty()) R.info.push_back("Двусмысленные строки (не оцениваются): " + soft);

    tick(87, L"Проверка подозрительных строк");
}




static void url_payload_state(const Features& F, bool& bad, bool& update_like) {
    bad = false;
    update_like = false;
    for (const auto& u : F.urls) {
        if (!u.payload) continue;
        if (u.trusted) continue;
        if (u.update_like) update_like = true;
        else bad = true;
    }
}

static void score_chains(Result& R, const Features& F, bool signed_ok) {
    
    if (F.game_target && F.memory_access)
        R.add(5, "Цепочка: чтение/запись памяти процесса игры (признак чита)");
    else if (F.game_target && F.overlay && !signed_ok)
        R.add(2, "Оверлей поверх окна игры без подписи (возможный чит)");

    bool bad_url = false, update_url = false;
    url_payload_state(F, bad_url, update_url);
    const bool bad_dropper = F.download && F.exec && bad_url;

    if (F.inject) {
        int pts = signed_ok ? 3 : 14;
        R.add(pts, "Цепочка: внедрение в чужой процесс (" + F.inject_detail + ")" +
                       (signed_ok ? " — файл подписан" : ""));
    }

    if (F.crypto && F.ransom_text)
        R.add(10, "Цепочка: шифрование файлов + текст выкупа");

    if (F.destructive && (F.crypto || F.ransom_text))
        R.add(8, "Цепочка: удаление теней/бэкапов + шифрование/текст выкупа");

    
    
    if (F.keylog && (F.net || F.exfil)) {
        if (F.persist)
            R.add(6, "Цепочка: перехват ввода + закрепление + отправка данных");
        else
            R.add(6, "Цепочка: перехват ввода + отправка данных");
    } else if (F.keylog && (F.inject || F.ransom_text)) {
        R.add(3, "Цепочка: перехват ввода вместе с внедрением/шифрованием");
    }

    if (F.obfuscated && F.exec)
        R.add(4, "Цепочка: обфусцированный/скрытый запуск PowerShell");

    
    
    
    if (F.persist && (F.inject || bad_dropper))
        R.add(6, "Цепочка: закрепление в системе после скачивания/внедрения");

    if (bad_dropper && !signed_ok)
        R.add(8, "Цепочка: скачивание исполняемого файла с адреса вне базы доверия и его запуск");

    
    if (F.download && F.exec) {
        std::string src;
        if (bad_url) src = "вне базы доверия";
        else if (update_url) src = "вне базы доверия, но путь похож на обновление";
        else src = "доверенный или без прямой ссылки на файл";
        R.info.push_back("Цепочка: скачивание -> запуск (источник " + src +
                         (signed_ok ? ", файл подписан" : "") + ")");
    } else if (F.download || F.exec) {
        R.info.push_back(std::string("Цепочка: ") + (F.download ? "скачивание" : "запуск") +
                         " без второй половины — не оценивается");
    }

    if (F.inject_stages > 0 && !F.inject)
        R.info.push_back("Неполная цепочка внедрения (" + F.inject_detail + ") — не оценивается");
    if (F.keylog && !(F.net || F.exfil) && !(F.inject || F.ransom_text))
        R.info.push_back("Перехват ввода без отправки/внедрения — не оценивается");
    if (F.crypto && !F.ransom_text && !F.destructive)
        R.info.push_back("Шифрование без признаков ransomware — не оценивается");
    if (F.destructive && !(F.crypto || F.ransom_text))
        R.info.push_back("Удаление теней/бэкапов без шифрования/выкупа — не оценивается");
    if (F.exfil && !(F.keylog || F.download))
        R.info.push_back("Канал утечки без сбора/загрузки данных — не оценивается");
    const bool persist_scored = F.persist && (F.inject || bad_dropper);
    if (F.persist && !persist_scored)
        R.info.push_back("Автозагрузка/служба без опасной цепочки — не оценивается");
    if (F.vm)
        R.info.push_back("Поиск виртуальной машины/анализатора — не оценивается");
}







static void score_disasm(Result& R, DisasmResult& D, bool import_injection, bool signed_ok) {
    if (!D.attempted || !D.ok) return;

    
    
    auto mark = [&](DisasmKind kind, bool exact_only, int pts) {
        for (auto& f : D.findings) {
            if (f.kind != kind) continue;
            if (exact_only && !f.exact) continue;
            f.points = pts;
            f.scored = pts > 0;
            return true;
        }
        return false;
    };

    if (D.has_injection && !import_injection) {
        if (signed_ok) {
            mark(DisasmKind::Injection, true, 0);
            mark(DisasmKind::Injection, false, 0);
            R.info.push_back("Дизассемблирование: цепочка внедрения найдена, "
                             "но файл подписан — баллы не начисляются");
        } else if (D.injection_args) {
            if (mark(DisasmKind::Injection, true, 14))
                R.add(14, "Цепочка: внедрение в чужой процесс по коду (" +
                          D.injection_detail + ")");
            else
                mark(DisasmKind::Injection, false, 14);
        } else {
            
            
            if (mark(DisasmKind::Injection, false, 7))
                R.add(7, "Цепочка: внедрение по коду, аргументы не полностью "
                         "восстановлены (" + D.injection_detail + ")");
        }
    } else if (D.has_injection && import_injection) {
        mark(DisasmKind::Injection, false, 0);
        R.info.push_back("Дизассемблирование: цепочка внедрения подтверждена кодом, "
                         "баллы уже начислены по импортам");
    } else if (D.has_injection_partial) {
        mark(DisasmKind::Injection, false, 0);
        R.info.push_back("Дизассемблирование: неполная цепочка внедрения — не оценивается");
    }

    if (signed_ok) {
        
        if (D.has_direct_syscall) mark(DisasmKind::DirectSyscall, false, 0);
        if (D.has_decrypt_loop) mark(DisasmKind::DecryptLoop, false, 0);
        if (D.has_dynamic_api) mark(DisasmKind::DynamicApi, false, 0);
        if (D.has_direct_syscall || D.has_decrypt_loop || D.has_dynamic_api)
            R.info.push_back("Дизассемблирование: файл подписан, баллы за цепочки кода "
                             "не начисляются");
        return;
    }

    if (D.has_direct_syscall && (D.has_injection || D.has_decrypt_loop)) {
        if (mark(DisasmKind::DirectSyscall, false, 10))
            R.add(10, "Цепочка: прямой системный вызов вместе с внедрением/расшифровкой");
    }

    if (D.has_decrypt_loop && D.decrypt_then_jump) {
        if (mark(DisasmKind::DecryptLoop, false, 6))
            R.add(6, "Цепочка: цикл расшифровки и переход в расшифрованный код");
    }

    if (D.has_dynamic_api && (D.has_injection || D.has_decrypt_loop)) {
        if (mark(DisasmKind::DynamicApi, false, 4))
            R.add(4, "Цепочка: динамическое получение API вместе с внедрением/расшифровкой");
    }
}


static void clear_disasm_scores(DisasmResult& D) {
    for (auto& f : D.findings) {
        f.points = 0;
        f.scored = false;
    }
}


Report analyze_file(const std::wstring& path, const ProgressFn& progress, bool disassemble) {
    auto report = [&](int pct, const wchar_t* stage) {
        if (progress) progress(pct, stage);
    };

    report(1, L"Чтение файла");
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) throw std::runtime_error("Не могу открыть файл");
    auto sz = in.tellg();
    if (sz < 0) throw std::runtime_error("Не удалось определить размер файла");
    in.seekg(0);

    
    std::vector<uint8_t> data((size_t)sz);
    const size_t read_chunk = 4u << 20;
    size_t done = 0;
    int last_pct = -1;
    while (done < data.size()) {
        size_t n = std::min(read_chunk, data.size() - done);
        in.read(reinterpret_cast<char*>(data.data() + done), (std::streamsize)n);
        if (in.gcount() != (std::streamsize)n)
            throw std::runtime_error("Не удалось прочитать файл целиком");
        done += n;
        int pct = 2 + (int)(16ull * done / data.size());
        if (pct != last_pct) { last_pct = pct; report(pct, L"Чтение файла"); }
    }

    // Хеш считается до распаковки: в отчёте остаются данные исходного файла.
    report(18, L"Вычисление SHA-256");
    const std::string original_hash = sha256_hex(data, ProgressFn());
    const size_t original_size = data.size();

    if (same_path(path, module_path())) {
        Report rep;
        rep.path = to_utf8(path);
        rep.size = original_size;
        rep.sha256 = original_hash;
        rep.signature = "это сам Dissar";
        rep.score = 0;
        
        
        if (disassemble) {
            report(88, L"Disassembling code");
            ProgressFn dprog;
            if (progress) {
                dprog = [progress](int pct, const std::wstring& stage) {
                    progress(88 + std::clamp(pct, 0, 100) * 7 / 100, stage);
                };
            }
            disassemble_pe(data, DisasmOptions{}, rep.disasm, dprog);
            clear_disasm_scores(rep.disasm);
        }
        rep.verdict = "ЧИСТЫЙ по статическим признакам";
        rep.info.push_back("Проверяется собственный исполняемый файл Dissar.");
        rep.info.push_back("Строки-сигнатуры из его таблицы правил не являются признаками заражения.");
        report(100, L"Готово");
        return rep;
    }

    // Detect It Easy до анализа: результат нужен, чтобы решить, распаковывать ли файл.
    std::vector<DieDetect> die_detects;
    std::string die_filetype, die_status, die_pack_names;
    bool die_packing = false;
    bool die_encrypted = false;
    bool unpack_ok = false;
    std::string unpack_status, unpack_tool, unpack_sha256;
    size_t unpack_size = 0;
    {
        report(20, L"Detect It Easy");
        const std::wstring mp = module_path();
        const size_t slash = mp.find_last_of(L"\\/");
        const std::wstring dir = (slash == std::wstring::npos ? std::wstring() : mp.substr(0, slash + 1));
        die_status = die_scan_file(dir, path, die_detects, die_filetype);

        // Упаковщики и протекторы важнее компилятора, поэтому идут первыми.
        std::stable_sort(die_detects.begin(), die_detects.end(),
            [](const DieDetect& a, const DieDetect& b) {
                return die_type_is_protection(a.type) && !die_type_is_protection(b.type);
            });

        for (const DieDetect& x : die_detects) {
            if (!die_type_is_packing(x.type)) continue;
            die_packing = true;
            if (die_detect_is_encrypted(x)) die_encrypted = true;
            std::string name = x.name;
            if (!x.version.empty()) name += " " + x.version;
            if (!die_pack_names.empty()) die_pack_names += ", ";
            die_pack_names += name;
        }

        if (die_packing) {
            if (die_encrypted) {
                // Неподдерживаемое шифрование: не делаем вид, что расшифровали.
                unpack_status = "не удалось распаковать: файл зашифрован, автоматическая расшифровка не поддерживается";
            } else {
                report(23, L"Распаковка UPX");
                std::vector<uint8_t> unpacked;
                std::string why;
                if (unpack_with_upx(dir, path, unpacked, why)) {
                    unpack_ok = true;
                    unpack_tool = "UPX";
                    unpack_size = unpacked.size();
                    unpack_sha256 = sha256_hex(unpacked, ProgressFn());
                    data = std::move(unpacked);
                    unpack_status = "UPX: распаковано; анализ по распакованному файлу; файл не зашифрован, расшифровка не требовалась";
                } else {
                    unpack_status = "не удалось распаковать";
                    if (!die_pack_names.empty()) unpack_status += " (" + die_pack_names + ")";
                    if (!why.empty()) unpack_status += ": " + why;
                }
            }
        }
    }

    report(26, L"Загрузка базы доверенных адресов");
    trustdb::ensure_loaded();

    
    
    const bool pe = has_pe_header(data);

    report(28, L"Проверка цифровой подписи");
    std::string signer;
    Sig sig = pe ? check_signature(path, signer) : Sig::Unsigned;

    report(30, L"Разбор PE-структуры");
    Result R;
    Features F;
    analyze_pe(data, R, F, sig, progress);
    analyze_network_and_strings(data, R, F, progress);
    score_chains(R, F, sig == Sig::Valid);

    // Упаковка учитывается баллами только если распаковать не удалось;
    // после успешной распаковки анализируется уже реальный код.
    if (die_packing && !unpack_ok && !die_pack_names.empty() && sig != Sig::Valid) {
        const int cap = 5;
        const int room = cap - std::min(F.structural_points, cap);
        if (room > 0) {
            R.add(room, "DIE: " + die_pack_names +
                        " (структурный признак упаковки/защиты)");
            F.structural_points += room;
        }
    }

    
    
    DisasmResult dres;
    if (disassemble) {
        report(88, L"Дизассемблирование кода");
        ProgressFn dprog;
        if (progress) {
            dprog = [progress](int pct, const std::wstring& stage) {
                const int p = std::clamp(pct, 0, 100);
                progress(88 + p * 7 / 100, stage);
            };
        }
        disassemble_pe(data, DisasmOptions{}, dres, dprog);
        score_disasm(R, dres, F.inject, sig == Sig::Valid);
    }

    if (original_hash != "?" && !original_hash.empty()) {
        std::string self = self_sha256();
        if (!self.empty() && original_hash == self) {
            R.score = 0;
            R.findings.clear();
            clear_disasm_scores(dres);
            R.info.insert(R.info.begin(),
                "Файл совпадает с самим Dissar (копия) — оценка признаков пропущена.");
        }
    }

    R.info.push_back("База доверия: " + std::to_string(trustdb::domain_count()) +
                     " доменов, " + std::to_string(trustdb::net_count()) + " диапазонов IP");

    Report rep;
    rep.path = to_utf8(path);
    rep.size = original_size;
    rep.sha256 = original_hash;
    rep.signature = !pe ? "не PE"
                  : sig == Sig::Valid ? "валидна"
                  : sig == Sig::Unsigned ? "нет"
                  : "невалидна";
    rep.signer = signer;
    rep.score = R.score;
    rep.findings = R.findings;
    rep.info = R.info;
    rep.die_filetype = die_filetype;
    rep.die = std::move(die_detects);
    rep.die_status = die_status;
    rep.unpack_ok = unpack_ok;
    rep.unpack_status = unpack_status;
    rep.unpack_tool = unpack_tool;
    rep.unpack_sha256 = unpack_sha256;
    rep.unpack_size = unpack_size;
    rep.info.insert(rep.info.begin(), "Тип файла: " + detect_file_type(data.data(), data.size()));
    for (const auto& u : F.urls) {
        if (u.payload && !u.url.empty())
            rep.downloads.push_back({u.url, u.host, u.payload, u.update_like});
    }
    rep.disasm = std::move(dres);
    VerdictInput vin;
    vin.score = R.score;
    vin.signed_ok = sig == Sig::Valid;
    vin.structural_points = F.structural_points;
    vin.packed_entry = F.packed_entry;
    vin.hidden_imports = F.hidden_imports;
    vin.game_target = F.game_target;
    vin.memory_access = F.memory_access;
    vin.overlay = F.overlay;
    vin.no_imports = F.no_imports;
    vin.embedded_pe = F.embedded_pe;
    vin.max_data_entropy = F.max_data_entropy;
    const VerdictResult vr = decide_verdict(vin);
    rep.verdict = vr.label;
    if (!vr.note.empty()) rep.info.push_back("Пояснение вердикта: " + vr.note);
    report(100, L"Готово");
    return rep;
}

std::string format_report(const Report& r) {
    std::ostringstream o;
    o << "Файл:    " << r.path << "\n";
    o << "Размер:  " << r.size << " байт   Подпись: " << r.signature << "\n";
    if (!r.signer.empty()) o << "Издатель подписи: " << r.signer << "\n";
    o << "SHA-256: " << r.sha256 << "\n";
    o << "----------------------------------------------------------\n";

    for (auto& s : r.info) o << "  [ i] " << s << "\n";

    o << "\nDetect It Easy";
    if (!r.die_filetype.empty()) o << " (" << r.die_filetype << ")";
    o << ":\n";
    if (!r.die_status.empty()) {
        o << "  [!] " << r.die_status << "\n";
    } else if (r.die.empty()) {
        o << "  Ничего не распознано.\n";
    } else {
        for (const DieDetect& d : r.die) {
            o << "  [" << die_type_label(d.type) << "] " << d.name;
            if (!d.version.empty()) o << " " << d.version;
            if (!d.info.empty()) o << " (" << d.info << ")";
            o << "\n";
        }
    }

    if (!r.unpack_status.empty()) {
        o << "\nРаспаковка: " << r.unpack_status << "\n";
        if (r.unpack_ok) {
            o << "  Размер распакованного файла: " << r.unpack_size << " байт\n";
            if (!r.unpack_sha256.empty())
                o << "  SHA-256 распакованного файла: " << r.unpack_sha256 << "\n";
        }
    }

    if (!r.downloads.empty()) {
        o << "\nВозможные загрузки (не скачивались автоматически):\n";
        for (const auto& u : r.downloads)
            o << "  [URL] " << u.url << "\n";
    }

    if (!r.findings.empty()) {
        o << "\nПризнаки:\n";
        auto sorted = r.findings;
        std::stable_sort(sorted.begin(), sorted.end(),
                         [](auto& a, auto& b) { return a.first > b.first; });
        for (auto& [pts, txt] : sorted)
            o << "  [+" << std::setw(2) << pts << "] " << txt << "\n";
    } else {
        o << "\nПризнаков не найдено.\n";
    }

    o << "\n----------------------------------------------------------\n";
    o << "Баллы: " << r.score << "\n";
    o << "ВЕРДИКТ: " << r.verdict << "\n";
    return o.str();
}

std::string format_disasm_report(const Report& r) {
    std::ostringstream o;
    o << format_report(r);
    o << "\n================ ДИЗАССЕМБЛИРОВАНИЕ ================\n";

    const DisasmResult& d = r.disasm;
    if (!d.attempted) {
        o << "Дизассемблирование не выполнялось.\n";
        return o.str();
    }
    if (!d.ok) {
        o << "Статус: " << d.status << "\n";
        return o.str();
    }

    auto hexva = [&](uint64_t v) {
        std::ostringstream h;
        h << "0x" << std::hex << std::uppercase << std::setfill('0')
          << std::setw(d.is64 ? 16 : 8) << v;
        return h.str();
    };

    o << "Архитектура: " << (d.is64 ? "x64" : "x86");
    if (d.machine)
        o << " (machine 0x" << std::hex << std::uppercase << std::setfill('0')
          << std::setw(4) << d.machine << std::dec << ")";
    o << "\n";
    o << "Функций: " << d.function_count
      << "   Инструкций: " << d.instruction_count << "\n";
    if (d.partial)
        o << "РАЗБОР НЕ ПОЛНЫЙ: " << d.partial_reason << "\n";

    if (d.findings.empty()) {
        o << "\nНаходок в коде не найдено.\n";
    } else {
        auto items = d.findings;
        std::stable_sort(items.begin(), items.end(),
            [](const DisasmFinding& a, const DisasmFinding& b) {
                if (a.points != b.points) return a.points > b.points;
                return a.addr < b.addr;
            });
        o << "\nНаходки в коде:\n";
        for (const auto& f : items) {
            o << "\n  ";
            if (f.points > 0)
                o << "[+" << std::setw(2) << f.points << "] ";
            else
                o << "[без баллов] ";
            o << f.type << "\n";
            o << "    Адрес:    " << hexva(f.addr) << "\n";
            o << "    Функция:  " << f.function << " (" << hexva(f.func) << ")\n";
            o << "    Тип:      " << disasm_kind_name(f.kind)
              << (f.exact ? ", точно" : ", возможно") << "\n";
            if (!f.evidence.empty())
                o << "    Код:      " << f.evidence << "\n";
            if (!f.explanation.empty())
                o << "    Почему:   " << f.explanation << "\n";
        }
    }

    o << "\n---------------- Листинг ----------------\n";
    if (d.insns.empty()) {
        o << "Листинг пуст.\n";
        return o.str();
    }
    uint64_t last_func = (uint64_t)-1;
    for (const auto& in : d.insns) {
        if (in.func != last_func) {
            last_func = in.func;
            o << "\n; --- " << hexva(in.func) << " ---\n";
        }
        o << hexva(in.addr) << "  " << in.bytes << "  " << in.text;
        if (!in.note.empty()) o << "  ; " << in.note;
        o << "\n";
    }
    return o.str();
}
