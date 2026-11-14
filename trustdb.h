#pragma once
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>












namespace trustdb {

using ProgressFn = std::function<void(int percent, const std::wstring& stage)>;




constexpr unsigned kAutoConnectTimeoutMs = 5000;
constexpr unsigned kManualConnectTimeoutMs = 60000;


void ensure_loaded();





bool domain_trusted(const std::string& host);
bool ip_trusted(uint32_t ip);




bool tld_known(const std::string& tld);

size_t domain_count();
size_t net_count();


std::wstring storage_dir();
std::wstring domains_path();
std::wstring nets_path();

struct UpdateResult {
    size_t domains = 0;
    size_t nets = 0;
    
    bool complete = false;
    std::wstring summary;
};







UpdateResult update(const ProgressFn& progress, unsigned connect_timeout_ms);

}  
