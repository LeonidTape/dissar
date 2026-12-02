#pragma once
// Минимальный JSON-парсер для разбора вывода внешних утилит (diec --json).
#include <cstdlib>
#include <cstring>
#include <cctype>
#include <string>
#include <vector>

struct JVal {
    enum Kind { Null, Bool, Num, Str, Arr, Obj } kind = Null;
    std::string s;                 // строка или текст числа
    std::vector<JVal> arr;         // элементы массива
    std::vector<std::string> keys; // ключи объекта
    std::vector<JVal> vals;        // значения объекта (параллельно keys)

    const JVal* get(const std::string& k) const {
        if (kind != Obj) return nullptr;
        for (size_t i = 0; i < keys.size(); ++i)
            if (keys[i] == k) return &vals[i];
        return nullptr;
    }
};

class JParser {
public:
    explicit JParser(const std::string& text) : p_(text) {}

    bool parse(JVal& out) {
        skip();
        return value(out, 0);
    }

private:
    static constexpr int kMaxDepth = 64;
    const std::string& p_;
    size_t i_ = 0;

    void skip() {
        while (i_ < p_.size() && std::isspace((unsigned char)p_[i_])) ++i_;
    }

    bool lit(const char* w) {
        const size_t n = std::strlen(w);
        if (p_.compare(i_, n, w) == 0) { i_ += n; return true; }
        return false;
    }

    static void put_utf8(std::string& out, unsigned cp) {
        if (cp < 0x80) out += (char)cp;
        else if (cp < 0x800) { out += (char)(0xC0 | (cp >> 6)); out += (char)(0x80 | (cp & 0x3F)); }
        else { out += (char)(0xE0 | (cp >> 12)); out += (char)(0x80 | ((cp >> 6) & 0x3F)); out += (char)(0x80 | (cp & 0x3F)); }
    }

    bool str(std::string& out) {
        if (i_ >= p_.size() || p_[i_] != '"') return false;
        ++i_;
        while (i_ < p_.size()) {
            char c = p_[i_++];
            if (c == '"') return true;
            if (c != '\\') { out += c; continue; }
            if (i_ >= p_.size()) return false;
            char e = p_[i_++];
            switch (e) {
                case '"': out += '"'; break;
                case '\\': out += '\\'; break;
                case '/': out += '/'; break;
                case 'b': out += '\b'; break;
                case 'f': out += '\f'; break;
                case 'n': out += '\n'; break;
                case 'r': out += '\r'; break;
                case 't': out += '\t'; break;
                case 'u': {
                    if (i_ + 4 > p_.size()) return false;
                    unsigned cp = (unsigned)std::strtoul(p_.substr(i_, 4).c_str(), nullptr, 16);
                    i_ += 4;
                    put_utf8(out, cp);
                    break;
                }
                default: return false;
            }
        }
        return false;
    }

    bool value(JVal& v, int depth) {
        if (depth > kMaxDepth) return false;
        skip();
        if (i_ >= p_.size()) return false;
        const char c = p_[i_];
        if (c == '{') return object(v, depth);
        if (c == '[') return array(v, depth);
        if (c == '"') { v.kind = JVal::Str; return str(v.s); }
        if (lit("true")) { v.kind = JVal::Bool; return true; }
        if (lit("false")) { v.kind = JVal::Bool; return true; }
        if (lit("null")) { v.kind = JVal::Null; return true; }
        if (c == '-' || std::isdigit((unsigned char)c)) {
            const size_t st = i_;
            while (i_ < p_.size() && (std::isdigit((unsigned char)p_[i_]) || std::strchr("+-.eE", p_[i_])))
                ++i_;
            v.kind = JVal::Num;
            v.s = p_.substr(st, i_ - st);
            return true;
        }
        return false;
    }

    bool object(JVal& v, int depth) {
        v.kind = JVal::Obj;
        ++i_;
        skip();
        if (i_ < p_.size() && p_[i_] == '}') { ++i_; return true; }
        for (;;) {
            skip();
            std::string key;
            if (!str(key)) return false;
            skip();
            if (i_ >= p_.size() || p_[i_] != ':') return false;
            ++i_;
            JVal child;
            if (!value(child, depth + 1)) return false;
            v.keys.push_back(std::move(key));
            v.vals.push_back(std::move(child));
            skip();
            if (i_ >= p_.size()) return false;
            if (p_[i_] == ',') { ++i_; continue; }
            if (p_[i_] == '}') { ++i_; return true; }
            return false;
        }
    }

    bool array(JVal& v, int depth) {
        v.kind = JVal::Arr;
        ++i_;
        skip();
        if (i_ < p_.size() && p_[i_] == ']') { ++i_; return true; }
        for (;;) {
            JVal child;
            if (!value(child, depth + 1)) return false;
            v.arr.push_back(std::move(child));
            skip();
            if (i_ >= p_.size()) return false;
            if (p_[i_] == ',') { ++i_; continue; }
            if (p_[i_] == ']') { ++i_; return true; }
            return false;
        }
    }
};

inline bool json_parse(const std::string& text, JVal& out) {
    JParser p(text);
    return p.parse(out);
}
