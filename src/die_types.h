#pragma once
// Общие типы результатов Detect It Easy. Заголовок не зависит от Windows,
// чтобы его можно было использовать в analyzer.h и тестах на других ОС.
#include <cctype>
#include <string>

struct DieDetect {
    std::string type;     // packer, protector, compiler, linker, tool, ...
    std::string name;     // UPX, Themida/Winlicense, Microsoft Visual C/C++ ...
    std::string version;  // 3.96, 14.51.36260, ...
    std::string info;     // уточнение от DIE, например "C++"
};

inline std::string die_lower(std::string s) {
    for (char& c : s) c = (char)std::tolower((unsigned char)c);
    return s;
}

// Типы DIE, которые означают скрытый/упакованный код.
inline bool die_type_is_protection(const std::string& type) {
    const std::string t = die_lower(type);
    return t == "packer" || t == "protector" || t == "protection" ||
           t == "crypter" || t == "cryptor";
}

// Есть ли по данным DIE упаковка, защита или шифрование.
inline bool die_type_is_packing(const std::string& type) {
    return die_type_is_protection(type);
}

// Явное шифрование: crypter/cryptor или подпись с "crypt/encrypt"
// у упаковщика/протектора. Обычный UPX сюда не попадает.
inline bool die_detect_is_encrypted(const DieDetect& d) {
    const std::string t = die_lower(d.type);
    if (t == "crypter" || t == "cryptor" || t == "encryptor") return true;
    if (t != "packer" && t != "protector" && t != "protection") return false;
    const std::string name = die_lower(d.name);
    return name.find("crypt") != std::string::npos ||
           name.find("encrypt") != std::string::npos;
}

// Русская подпись типа для отчёта и вкладки DIE.
inline std::string die_type_label(const std::string& type) {
    const std::string t = die_lower(type);
    if (t == "packer") return "упаковщик";
    if (t == "protector") return "протектор";
    if (t == "protection") return "защита";
    if (t == "crypter" || t == "cryptor") return "шифратор";
    if (t == "compiler") return "компилятор";
    if (t == "linker") return "линкер";
    if (t == "library") return "библиотека";
    if (t == "tool") return "инструмент";
    if (t == "format") return "формат";
    if (t == "sfx") return "SFX";
    if (t == "installer") return "установщик";
    if (t == "joiner") return "объединитель";
    if (t == "debug data") return "отладочные данные";
    if (t == "sign tool") return "средство подписи";
    if (t == "marker") return "маркер";
    if (t == "overlay") return "оверлей";
    if (t == "player") return "плеер";
    if (t == "package") return "пакет";
    if (t.empty()) return "DIE";
    std::string out = type;
    out[0] = (char)std::toupper((unsigned char)out[0]);
    return out;
}
