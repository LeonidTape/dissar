#pragma once
#include <cstdint>
#include <functional>
#include <string>
#include <utility>
#include <vector>

#include "src/die_types.h"




struct DisasmInsn {
    uint64_t addr = 0;       
    uint64_t func = 0;       
    uint8_t len = 0;         
    std::string bytes;       
    std::string text;        
    std::string note;        
};

enum class DisasmKind {
    Injection,        
    DynamicApi,       
    DirectSyscall,    
    DebuggerCheck,    
    TimingCheck,      
    PebAccess,        
    DecryptLoop,      
    RwxTransition,    
    Obfuscation,      
    CallPop,          
    UnknownCode,      
};

struct DisasmFinding {
    uint64_t addr = 0;       
    uint64_t func = 0;       
    std::string function;    
    DisasmKind kind = DisasmKind::UnknownCode;
    std::string type;        
    bool exact = true;       
    std::string evidence;    
    std::string explanation; 
    int points = 0;          
    bool scored = false;     
};

struct DisasmResult {
    bool attempted = false;       
    bool ok = false;              
    bool partial = false;         
    std::string status;           
    std::string partial_reason;   
    bool is64 = false;
    uint16_t machine = 0;
    std::string arch;             
    std::vector<DisasmInsn> insns;
    std::vector<DisasmFinding> findings;

    
    bool has_injection = false;
    bool injection_args = false;
    std::string injection_detail;
    bool has_injection_partial = false;
    bool has_dynamic_api = false;
    bool dynamic_api_strings = false;
    bool has_direct_syscall = false;
    bool has_decrypt_loop = false;
    bool decrypt_then_jump = false;
    bool has_debugger_check = false;
    bool has_timing_check = false;
    bool has_peb_access = false;
    bool has_obfuscation = false;
    bool has_call_pop = false;
    bool has_rwx_transition = false;
    bool has_nt_iat = false;

    size_t function_count = 0;
    size_t instruction_count = 0;
};

struct DisasmOptions {
    uint64_t max_instructions = 2000000;
    uint64_t max_functions = 50000;
    uint32_t timeout_ms = 20000;
    size_t max_listing_instructions = 200000; 
};




struct DownloadCandidate {
    std::string url;
    std::string host;
    bool payload = false;
    bool update_like = false;
};


struct Report {
    std::string path;                 
    size_t size = 0;
    std::string sha256;
    std::string signature;            
    std::string signer;               
    int score = 0;
    std::vector<std::pair<int, std::string>> findings;
    std::vector<std::string> info;
    std::string verdict;

    // Detect It Easy: общий формат и найденные компиляторы/упаковщики/защиты.
    std::string die_filetype;
    std::vector<DieDetect> die;
    std::string die_status;           // пусто, если DIE отработал

    // Распаковка: status пуст, если распаковка не требовалась.
    bool unpack_ok = false;
    std::string unpack_status;
    std::string unpack_tool;
    std::string unpack_sha256;
    size_t unpack_size = 0;

    std::vector<DownloadCandidate> downloads;

    DisasmResult disasm;              
};


using ProgressFn = std::function<void(int percent, const std::wstring& stage)>;



Report analyze_file(const std::wstring& path, const ProgressFn& progress = ProgressFn(),
                    bool disassemble = false);


std::string format_report(const Report& r);


std::string format_disasm_report(const Report& r);
