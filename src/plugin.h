#pragma once
// Общий интерфейс модулей: Analyze(file) -> findings.
#include <string>
#include <vector>

struct PluginFinding {
    std::string source;   // имя модуля
    int points = 0;
    std::string text;
};

class AnalysisPlugin {
public:
    virtual ~AnalysisPlugin() = default;
    virtual std::string name() const = 0;
    virtual std::vector<PluginFinding> analyze(const std::string& path) = 0;
};
