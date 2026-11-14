#pragma once
#include <functional>
#include <string>




std::wstring download_for_analysis(const std::string& url_utf8,
                                  const std::function<void(int, const std::wstring&)>& progress);
