#pragma once
#include <cstdint>
#include <vector>

#include "analyzer.h"







bool disassemble_pe(const std::vector<uint8_t>& data, const DisasmOptions& options,
                    DisasmResult& out, const ProgressFn& progress);


const char* disasm_kind_name(DisasmKind kind);
