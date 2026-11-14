#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <winhttp.h>

#include "trustdb.h"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <fstream>
#include <iterator>
#include <mutex>
#include <shared_mutex>
#include <stdexcept>
#include <string>
#include <vector>

namespace {





const char kBuiltinDomains[] = R"DOMAINS(
google.com
youtube.com
ytimg.com
googlevideo.com
ggpht.com
googleusercontent.com
googleapis.com
gstatic.com
google-analytics.com
googletagmanager.com
googlesyndication.com
doubleclick.net
gvt1.com
gvt2.com
recaptcha.net
withgoogle.com
android.com
chromium.org
chrome.com
blogger.com
blogspot.com
gmail.com
googlemail.com
anaconda.com
anaconda.org
conda.io
conda-forge.org
python.org
pythonhosted.org
pypi.org
pypa.io
readthedocs.io
readthedocs.org
jupyter.org
numpy.org
scipy.org
pandas.pydata.org
matplotlib.org
pytorch.org
tensorflow.org
keras.io
scikit-learn.org
huggingface.co
hf.co
ollama.com
ollama.ai
openai.com
chatgpt.com
oaistatic.com
oaiusercontent.com
anthropic.com
claude.ai
mistral.ai
cohere.ai
r-project.org
cran.r-project.org
bioconductor.org
julialang.org
racket-lang.org
perl.org
cpan.org
ruby-lang.org
rubygems.org
php.net
packagist.org
golang.org
go.dev
proxy.golang.org
rust-lang.org
crates.io
docs.rs
nodejs.org
npmjs.com
npmjs.org
yarnpkg.com
pnpm.io
deno.land
electronjs.org
github.com
githubusercontent.com
github.io
githubassets.com
ghcr.io
gitlab.com
gitlab.io
bitbucket.org
sourceforge.net
nuget.org
maven.org
apache.org
gradle.org
jetbrains.com
jetbrains.net
eclipse.org
visualstudio.com
vsassets.io
microsoft.com
microsoftonline.com
microsoft365.com
office.com
office.net
sharepoint.com
onedrive.com
azure.com
azureedge.net
azurewebsites.net
cloudapp.net
trafficmanager.net
windows.com
windowsupdate.com
windows.net
msedge.net
msftncsi.com
msftconnecttest.com
live.com
bing.com
msn.com
msecnd.net
aspnetcdn.com
xbox.com
xboxlive.com
apple.com
icloud.com
mzstatic.com
apple-dns.net
cdn-apple.com
apple-cloudkit.com
adobe.com
adobelogin.com
adobe.io
macromedia.com
mozilla.org
mozilla.net
mozilla.com
firefox.com
mozillademos.org
discord.com
discordapp.com
discordapp.net
discord.gg
discord.media
telegram.org
telegram.me
t.me
telesco.pe
tdesktop.com
telegra.ph
telegram-cdn.org
whatsapp.com
whatsapp.net
facebook.com
fbcdn.net
fb.com
instagram.com
cdninstagram.com
messenger.com
twitter.com
x.com
t.co
twimg.com
reddit.com
redd.it
redditmedia.com
redditstatic.com
linkedin.com
licdn.com
pinterest.com
pinimg.com
tiktok.com
tiktokcdn.com
byteoversea.com
snapchat.com
sc-cdn.net
tumblr.com
vk.com
vk.ru
userapi.com
mycdn.me
ok.ru
mail.ru
yandex.ru
yandex.net
yandex.com
ya.ru
yastatic.net
kinopoisk.ru
ozon.ru
wildberries.ru
avito.ru
sber.ru
sberbank.ru
tinkoff.ru
tbank.ru
gosuslugi.ru
netflix.com
nflxvideo.net
nflximg.net
nflxext.com
spotify.com
scdn.co
spotifycdn.com
soundcloud.com
sndcdn.com
twitch.tv
ttvnw.net
jtvnw.net
vimeo.com
vimeocdn.com
dailymotion.com
dmcdn.net
rumble.com
steampowered.com
steamcontent.com
steamstatic.com
steamcommunity.com
valvesoftware.com
valve.net
epicgames.com
epicgames.dev
unrealengine.com
fortnite.com
easyanticheat.net
battleye.com
blizzard.com
battle.net
bnetcmp.com
blizzardcdn.com
riotgames.com
riotcdn.net
leagueoflegends.com
ea.com
origin.com
ubisoft.com
ubisoftconnect.com
gog.com
gog-statics.com
rockstargames.com
take2games.com
minecraft.net
mojang.com
roblox.com
rbxcdn.com
unity3d.com
unity.com
unitycdn.com
godotengine.org
cloudflare.com
cloudflare-dns.com
workers.dev
pages.dev
akamai.net
akamaihd.net
akamaized.net
akamaiedge.net
edgekey.net
edgesuite.net
fastly.net
fastlylb.net
jsdelivr.net
unpkg.com
cdnjs.com
bootstrapcdn.com
fontawesome.com
gravatar.com
amazonaws.com
cloudfront.net
awsstatic.com
amazon.com
media-amazon.com
ssl-images-amazon.com
aws.dev
nvidia.com
nvidiagrid.net
geforce.com
amd.com
intel.com
dell.com
hp.com
lenovo.com
asus.com
msi.com
acer.com
samsung.com
sony.com
lg.com
logitech.com
corsair.com
razer.com
realtek.com
avast.com
avira.com
kaspersky.com
kaspersky-labs.com
eset.com
malwarebytes.com
bitdefender.com
drweb.com
sophos.com
trendmicro.com
mcafee.com
norton.com
symantec.com
comodo.com
clamav.net
virustotal.com
digicert.com
verisign.com
symcb.com
symcd.com
globalsign.com
sectigo.com
usertrust.com
godaddy.com
entrust.net
thawte.com
letsencrypt.org
certum.pl
identrust.com
comodoca.com
starfieldtech.com
amazontrust.com
paypal.com
paypalobjects.com
stripe.com
stripe.network
squareup.com
shopify.com
shopifycloud.com
ebay.com
aliexpress.com
alibaba.com
alicdn.com
aliexpress-media.com
etsy.com
wikipedia.org
wikimedia.org
wiktionary.org
wikidata.org
stackoverflow.com
stackexchange.com
sstatic.net
medium.com
notion.so
figma.com
slack.com
slack-edge.com
zoom.us
zoomgov.com
webex.com
dropbox.com
dropboxusercontent.com
box.com
boxcdn.net
mega.nz
mediafire.com
archive.org
speedtest.net
ookla.com
fast.com
pool.ntp.org
ntp.org
publicsuffix.org
iana.org
icann.org
ietf.org
rfc-editor.org
w3.org
schema.org
xmlsoap.org
openxmlformats.org
json.org
example.com
invalid
test
wordpress.com
wp.com
wix.com
squarespace.com
oracle.com
java.com
java.net
sap.com
salesforce.com
force.com
ibm.com
redhat.com
docker.com
docker.io
quay.io
virtualbox.org
vmware.com
broadcom.com
citrix.com
teamviewer.com
anydesk.com
rustdesk.com
postman.com
insomnia.rest
git-scm.com
tortoisegit.org
openssl.org
gnu.org
debian.org
ubuntu.com
kernel.org
archlinux.org
fedoraproject.org
centos.org
opensuse.org
linuxmint.com
manjaro.org
freebsd.org
msys2.org
cygwin.com
mingw-w64.org
libreoffice.org
openoffice.org
gimp.org
inkscape.org
blender.org
videolan.org
ffmpeg.org
7-zip.org
notepad-plus-plus.org
)DOMAINS";


constexpr uint32_t ip4(uint32_t a, uint32_t b, uint32_t c, uint32_t d) {
    return (a << 24) | (b << 16) | (c << 8) | d;
}

struct Net {
    uint32_t net = 0;
    uint32_t mask = 0;
};

struct BuiltinNet {
    uint32_t ip;
    int prefix;
};

const BuiltinNet kBuiltinNets[] = {
    
    {ip4(91, 108, 4, 0), 22},   {ip4(91, 108, 8, 0), 22},
    {ip4(91, 108, 12, 0), 22},  {ip4(91, 108, 16, 0), 22},
    {ip4(91, 108, 20, 0), 22},  {ip4(91, 108, 56, 0), 22},
    {ip4(149, 154, 160, 0), 20},
    
    {ip4(1, 1, 1, 1), 32},      {ip4(1, 0, 0, 1), 32},
    {ip4(8, 8, 8, 8), 32},      {ip4(8, 8, 4, 4), 32},
    {ip4(9, 9, 9, 9), 32},      {ip4(149, 112, 112, 112), 32},
    {ip4(208, 67, 222, 222), 32}, {ip4(208, 67, 220, 220), 32},
    
    {ip4(173, 245, 48, 0), 20}, {ip4(103, 21, 244, 0), 22},
    {ip4(103, 22, 200, 0), 22}, {ip4(103, 31, 4, 0), 22},
    {ip4(141, 101, 64, 0), 18}, {ip4(108, 162, 192, 0), 18},
    {ip4(190, 93, 240, 0), 20}, {ip4(188, 114, 96, 0), 20},
    {ip4(197, 234, 240, 0), 22}, {ip4(198, 41, 128, 0), 17},
    {ip4(162, 158, 0, 0), 15},  {ip4(104, 16, 0, 0), 13},
    {ip4(104, 24, 0, 0), 14},   {ip4(172, 64, 0, 0), 13},
    {ip4(131, 0, 72, 0), 22},
    
    {ip4(8, 34, 208, 0), 20},   {ip4(8, 35, 192, 0), 20},
    {ip4(74, 125, 0, 0), 16},   {ip4(64, 233, 160, 0), 19},
    {ip4(66, 102, 0, 0), 15},   {ip4(209, 85, 128, 0), 17},
    {ip4(216, 58, 192, 0), 19}, {ip4(172, 217, 0, 0), 16},
    {ip4(142, 250, 0, 0), 15},  {ip4(142, 251, 0, 0), 16},
    {ip4(173, 194, 0, 0), 16},  {ip4(108, 177, 0, 0), 17},
    
    {ip4(151, 101, 0, 0), 16},  {ip4(199, 232, 0, 0), 16},
    {ip4(23, 235, 32, 0), 20},  {ip4(43, 249, 72, 0), 22},
    {ip4(103, 244, 50, 0), 24}, {ip4(103, 245, 222, 0), 23},
    {ip4(104, 156, 80, 0), 20}, {ip4(140, 248, 0, 0), 16},
    {ip4(146, 75, 0, 0), 16},   {ip4(157, 52, 64, 0), 18},
    {ip4(167, 82, 0, 0), 17},   {ip4(172, 111, 64, 0), 18},
    {ip4(185, 31, 16, 0), 22},  {ip4(199, 27, 72, 0), 21},
};




const char* const kCommonTlds[] = {
    "com", "org", "net", "edu", "gov", "mil", "int", "info", "biz", "pro", "name", "mobi",
    "io", "ai", "co", "me", "tv", "us", "uk", "de", "fr", "ru", "ua", "by", "kz", "jp",
    "cn", "kr", "in", "br", "au", "ca", "es", "it", "nl", "pl", "se", "no", "fi", "dk",
    "cz", "ch", "at", "be", "pt", "gr", "tr", "il", "ae", "sa", "za", "mx", "ar", "cl",
    "nz", "app", "dev", "cloud", "site", "online", "xyz", "tech", "store", "shop",
    "blog", "news", "live", "top", "club", "space", "website", "fun", "icu", "vip",
    "work", "life", "today", "email", "digital", "agency", "solutions", "services",
    "network", "software", "download", "link", "host", "press", "media", "studio",
    "design", "photo", "art", "gifts", "market", "finance", "school", "education",
    "academy", "church", "charity", "foundation", "community", "social", "team",
    "company", "business", "group", "center", "world", "games", "video", "music",
    "travel", "money", "law", "health", "care", "zone", "city", "global", "one",
    "page", "wiki", "support", "tools", "works", "family", "house", "land", "farm",
    "garden", "coffee", "pizza", "restaurant", "bar", "food", "cars", "auto", "bike",
    "run", "fit", "dance", "film", "sport", "football", "soccer", "tennis", "golf",
    "racing", "review", "tips", "tours", "wtf", "lol", "mom", "dad", "porn", "sex",
    "casino", "poker", "bet", "win", "bid",
};


struct Store {
    std::vector<std::string> domains;  
    std::vector<std::string> tlds;     
    std::vector<Net> nets;
    bool loaded = false;
};

std::shared_mutex g_mu;
Store g_store;


std::string to_lower(std::string s) {
    for (auto& c : s) c = (char)std::tolower((unsigned char)c);
    return s;
}

std::string trim(std::string s) {
    size_t b = 0, e = s.size();
    while (b < e && (unsigned char)s[b] <= ' ') ++b;
    while (e > b && (unsigned char)s[e - 1] <= ' ') --e;
    return s.substr(b, e - b);
}

std::string to_utf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), s.data(), n, nullptr, nullptr);
    return s;
}

std::wstring exe_dir() {
    wchar_t buf[1024];
    DWORD n = GetModuleFileNameW(nullptr, buf, 1024);
    if (!n || n >= 1024) return L".";
    std::wstring p(buf, n);
    size_t slash = p.find_last_of(L"\\/");
    if (slash == std::wstring::npos) return L".";
    return p.substr(0, slash);
}

std::wstring local_storage_dir() {
    wchar_t buf[1024];
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", buf, 1024);
    std::wstring dir;
    if (n > 0 && n < 1024)
        dir.assign(buf, n) += L"\\Dissar";
    else
        dir = exe_dir() + L"\\Dissar";
    CreateDirectoryW(dir.c_str(), nullptr);
    return dir;
}

std::wstring local_domains_path() { return local_storage_dir() + L"\\domains.txt"; }
std::wstring local_nets_path() { return local_storage_dir() + L"\\nets.txt"; }

bool read_text_file(const std::wstring& path, size_t max_bytes, std::string& out) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) return false;
    auto sz = in.tellg();
    if (sz <= 0 || (uint64_t)sz > max_bytes) return false;
    out.resize((size_t)sz);
    in.seekg(0);
    in.read(out.data(), (std::streamsize)out.size());
    return (bool)in;
}


std::string normalize_domain(std::string s) {
    s = to_lower(trim(s));
    size_t p = s.find("://");
    if (p != std::string::npos) s.erase(0, p + 3);
    p = s.find('/');
    if (p != std::string::npos) s.erase(p);
    p = s.rfind('@');
    if (p != std::string::npos) s.erase(0, p + 1);
    p = s.find(':');
    if (p != std::string::npos) s.erase(p);
    while (!s.empty() && s.back() == '.') s.pop_back();
    return s;
}





const char* const kSharedHosting[] = {
    "github.io",       "gitlab.io",      "pages.dev",      "workers.dev",
    "blogspot.com",    "blogspot.ru",    "azurewebsites.net", "amazonaws.com",
    "cloudfront.net",  "netlify.app",    "vercel.app",     "herokuapp.com",
    "web.app",         "firebaseapp.com","appspot.com",    "000webhostapp.com",
    "weebly.com",      "wixsite.com",    "wordpress.com",  "tumblr.com",
    "myshopify.com",   "onrender.com",   "glitch.me",      "r2.dev",
};

bool is_shared_hosting(const std::string& h) {
    for (const char* z : kSharedHosting) {
        std::string zone(z);
        if (h == zone) return true;
        if (h.size() > zone.size() &&
            h.compare(h.size() - zone.size(), zone.size(), zone) == 0 &&
            h[h.size() - zone.size() - 1] == '.')
            return true;
    }
    return false;
}

bool looks_like_domain(const std::string& d) {
    if (d.size() < 4 || d.size() > 253) return false;
    size_t dot = d.rfind('.');
    if (dot == std::string::npos || dot == 0 || dot + 2 > d.size()) return false;
    for (size_t i = dot + 1; i < d.size(); ++i) {
        char c = d[i];
        if (!std::isalpha((unsigned char)c) && c != '-') return false;
    }
    for (char c : d)
        if (!std::isalnum((unsigned char)c) && c != '.' && c != '-' && c != '_') return false;
    if (d.find("..") != std::string::npos) return false;
    if (d.front() == '.' || d.back() == '.') return false;
    return true;
}


std::string domain_from_line(const std::string& raw) {
    std::string line = trim(raw);
    if (line.empty() || line[0] == '#') return {};
    if (line.size() >= 3 && (unsigned char)line[0] == 0xEF &&
        (unsigned char)line[1] == 0xBB && (unsigned char)line[2] == 0xBF)
        line.erase(0, 3);

    if (line.find(',') != std::string::npos) {
        size_t pos = 0;
        while (pos <= line.size()) {
            size_t comma = line.find(',', pos);
            if (comma == std::string::npos) comma = line.size();
            std::string field = normalize_domain(line.substr(pos, comma - pos));
            if (looks_like_domain(field)) return field;
            pos = comma + 1;
        }
        return {};
    }

    std::string d = normalize_domain(line);
    return looks_like_domain(d) ? d : std::string();
}

void parse_domains(const std::string& text, std::vector<std::string>& out) {
    size_t pos = 0;
    while (pos < text.size()) {
        size_t nl = text.find('\n', pos);
        if (nl == std::string::npos) nl = text.size();
        if (nl > pos) out.push_back(domain_from_line(text.substr(pos, nl - pos)));
        else out.emplace_back();
        pos = nl + 1;
    }
    out.erase(std::remove(out.begin(), out.end(), std::string()), out.end());
}


void extract_nets(const std::string& text, std::vector<Net>& out) {
    size_t i = 0;
    while (i < text.size()) {
        if (!std::isdigit((unsigned char)text[i])) { ++i; continue; }

        size_t p = i;
        uint32_t parts[4] = {};
        bool ok = true;
        for (int k = 0; k < 4; ++k) {
            size_t st = p;
            uint32_t v = 0;
            while (p < text.size() && std::isdigit((unsigned char)text[p]) && p - st < 3) {
                v = v * 10 + (uint32_t)(text[p] - '0');
                ++p;
            }
            if (p == st || v > 255) { ok = false; break; }
            parts[k] = v;
            if (k < 3) {
                if (p >= text.size() || text[p] != '.') { ok = false; break; }
                ++p;
            }
        }
        if (!ok) { ++i; continue; }

        int prefix = 32;
        if (p < text.size() && text[p] == '/') {
            size_t q = p + 1, st = q;
            uint32_t v = 0;
            while (q < text.size() && std::isdigit((unsigned char)text[q]) && q - st < 2) {
                v = v * 10 + (uint32_t)(text[q] - '0');
                ++q;
            }
            if (q > st && v <= 32) { prefix = (int)v; p = q; }
        }
        if (p < text.size() && (std::isdigit((unsigned char)text[p]) || text[p] == '.')) {
            i = p;
            continue;
        }
        if (prefix >= 8) {
            uint32_t ip = ip4(parts[0], parts[1], parts[2], parts[3]);
            uint32_t mask = prefix == 32 ? 0xFFFFFFFFu : (0xFFFFFFFFu << (32 - prefix));
            out.push_back({ip & mask, mask});
        }
        i = p > i ? p : i + 1;
    }
}

Net mk_net(uint32_t ip, int prefix) {
    uint32_t mask = prefix <= 0 ? 0u : (prefix >= 32 ? 0xFFFFFFFFu : (0xFFFFFFFFu << (32 - prefix)));
    return {ip & mask, mask};
}

std::string net_to_string(const Net& n) {
    uint32_t ip = n.net;
    int prefix = 0;
    uint32_t m = n.mask;
    while (m & 0x80000000u) { ++prefix; m <<= 1; }
    return std::to_string((ip >> 24) & 255) + "." + std::to_string((ip >> 16) & 255) + "." +
           std::to_string((ip >> 8) & 255) + "." + std::to_string(ip & 255) + "/" +
           std::to_string(prefix);
}

std::string join_lines(const std::vector<std::string>& v) {
    std::string out;
    size_t total = 0;
    for (const auto& s : v) total += s.size() + 1;
    out.reserve(total);
    for (const auto& s : v) { out += s; out += '\n'; }
    return out;
}

bool write_text_file(const std::wstring& path, const std::string& text, std::wstring& err) {
    std::wstring tmp = path + L".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) { err = L"Не могу создать " + tmp; return false; }
        out.write(text.data(), (std::streamsize)text.size());
        out.flush();
        if (!out) { err = L"Не могу записать " + tmp; return false; }
    }
    if (!MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        err = L"Не могу переименовать " + tmp;
        DeleteFileW(tmp.c_str());
        return false;
    }
    return true;
}

Store build_store() {
    Store s;

    parse_domains(kBuiltinDomains, s.domains);
    for (const auto& n : kBuiltinNets) s.nets.push_back(mk_net(n.ip, n.prefix));

    
    
    
    
    const std::wstring dirs[1] = {local_storage_dir()};
    const wchar_t* domain_files[2] = {L"custom_domains.txt", L"domains.txt"};
    const wchar_t* net_files[2] = {L"custom_nets.txt", L"nets.txt"};

    for (const auto& dir : dirs) {
        for (const wchar_t* f : domain_files) {
            std::string text;
            if (read_text_file(dir + L"\\" + f, 512u << 20, text)) parse_domains(text, s.domains);
        }
        for (const wchar_t* f : net_files) {
            std::string text;
            if (read_text_file(dir + L"\\" + f, 64u << 20, text)) extract_nets(text, s.nets);
        }
    }

    std::sort(s.domains.begin(), s.domains.end());
    s.domains.erase(std::unique(s.domains.begin(), s.domains.end()), s.domains.end());

    
    
    for (const char* t : kCommonTlds) s.tlds.push_back(t);
    for (const auto& d : s.domains) {
        size_t dot = d.rfind('.');
        if (dot != std::string::npos && dot + 1 < d.size()) s.tlds.push_back(d.substr(dot + 1));
    }
    std::sort(s.tlds.begin(), s.tlds.end());
    s.tlds.erase(std::unique(s.tlds.begin(), s.tlds.end()), s.tlds.end());

    std::sort(s.nets.begin(), s.nets.end(), [](const Net& a, const Net& b) {
        if (a.net != b.net) return a.net < b.net;
        return a.mask < b.mask;
    });
    s.nets.erase(std::unique(s.nets.begin(), s.nets.end(),
                             [](const Net& a, const Net& b) {
                                 return a.net == b.net && a.mask == b.mask;
                             }),
                 s.nets.end());

    s.loaded = true;
    return s;
}

void reload() {
    Store fresh = build_store();
    std::unique_lock<std::shared_mutex> lk(g_mu);
    g_store = std::move(fresh);
}


struct UrlParts {
    std::wstring host;
    std::wstring path;
    bool https = true;
};

bool crack_url(const wchar_t* url, UrlParts& out) {
    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256] = {};
    wchar_t path[2048] = {};
    uc.lpszHostName = host;
    uc.dwHostNameLength = 255;
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = 2047;
    if (!WinHttpCrackUrl(url, 0, 0, &uc)) return false;
    out.host.assign(host, uc.dwHostNameLength);
    out.path.assign(path, uc.dwUrlPathLength);
    out.https = uc.nScheme == INTERNET_SCHEME_HTTPS;
    
    return out.https && !out.host.empty();
}




bool approved_update_host(const std::wstring& host) {
    static const wchar_t* const kHosts[] = {
        L"downloads.majestic.com", L"www.cloudflare.com", L"www.gstatic.com",
        L"api.fastly.com", L"ip-ranges.amazonaws.com", L"api.github.com",
        L"core.telegram.org",
    };
    for (const wchar_t* allowed : kHosts) {
        if (CompareStringOrdinal(host.c_str(), -1, allowed, -1, TRUE) == CSTR_EQUAL)
            return true;
    }
    return false;
}

struct InternetHandle {
    HINTERNET h = nullptr;
    InternetHandle() = default;
    InternetHandle(const InternetHandle&) = delete;
    InternetHandle& operator=(const InternetHandle&) = delete;
    ~InternetHandle() { if (h) WinHttpCloseHandle(h); }
};

std::wstring winerr(const wchar_t* what) {
    return std::wstring(what) + L" (код " + std::to_wstring(GetLastError()) + L")";
}


bool http_get(const wchar_t* url, unsigned connect_timeout_ms, size_t max_bytes, size_t max_lines,
              std::string& out, std::wstring& err, const std::function<void(size_t, size_t)>& on_chunk) {
    UrlParts u;
    if (!crack_url(url, u)) { err = L"некорректный URL"; return false; }
    if (!approved_update_host(u.host)) { err = L"неразрешённый источник обновления"; return false; }

    InternetHandle session, connect, request;
    session.h = WinHttpOpen(L"Dissar/1.0 (static analyzer)", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                            WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session.h) { err = winerr(L"WinHttpOpen"); return false; }
    
    
    const int ct = (int)connect_timeout_ms;
    WinHttpSetTimeouts(session.h, ct, ct, 30000, 30000);

    connect.h = WinHttpConnect(session.h, u.host.c_str(),
                               u.https ? INTERNET_DEFAULT_HTTPS_PORT : INTERNET_DEFAULT_HTTP_PORT, 0);
    if (!connect.h) { err = winerr(L"WinHttpConnect"); return false; }

    request.h = WinHttpOpenRequest(connect.h, L"GET", u.path.empty() ? L"/" : u.path.c_str(), nullptr,
                                   WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                   u.https ? WINHTTP_FLAG_SECURE : 0);
    if (!request.h) { err = winerr(L"WinHttpOpenRequest"); return false; }

    
    
    DWORD policy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    WinHttpSetOption(request.h, WINHTTP_OPTION_REDIRECT_POLICY, &policy, sizeof(policy));
    WinHttpAddRequestHeaders(request.h, L"User-Agent: Dissar/1.0\r\nAccept: */*\r\n", (DWORD)-1,
                             WINHTTP_ADDREQ_FLAG_ADD);

    if (!WinHttpSendRequest(request.h, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0)) {
        err = winerr(L"WinHttpSendRequest");
        return false;
    }
    if (!WinHttpReceiveResponse(request.h, nullptr)) {
        err = winerr(L"WinHttpReceiveResponse");
        return false;
    }

    DWORD status = 0, len = sizeof(status);
    if (!WinHttpQueryHeaders(request.h, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX, &status, &len, WINHTTP_NO_HEADER_INDEX)) {
        err = winerr(L"WinHttpQueryHeaders");
        return false;
    }
    if (status != 200) {
        err = L"HTTP " + std::to_wstring(status);
        return false;
    }

    std::vector<char> buf(64 * 1024);
    size_t lines = 0;
    for (;;) {
        DWORD got = 0;
        if (!WinHttpReadData(request.h, buf.data(), (DWORD)buf.size(), &got)) {
            err = winerr(L"WinHttpReadData");
            return false;
        }
        if (got == 0) break;
        out.append(buf.data(), got);
        lines += (size_t)std::count(buf.begin(), buf.begin() + (std::ptrdiff_t)got, '\n');
        if (on_chunk) on_chunk(out.size(), lines);
        if (out.size() >= max_bytes) break;
        if (max_lines && lines >= max_lines) break;
    }
    return true;
}

}  


namespace trustdb {

void ensure_loaded() {
    {
        std::shared_lock<std::shared_mutex> lk(g_mu);
        if (g_store.loaded) return;
    }
    Store fresh = build_store();
    std::unique_lock<std::shared_mutex> lk(g_mu);
    if (!g_store.loaded) g_store = std::move(fresh);
}

bool domain_trusted(const std::string& host) {
    ensure_loaded();
    std::string h = normalize_domain(host);
    if (h.empty()) return false;
    std::shared_lock<std::shared_mutex> lk(g_mu);

    
    
    if (is_shared_hosting(h))
        return std::binary_search(g_store.domains.begin(), g_store.domains.end(), h);

    while (!h.empty()) {
        if (std::binary_search(g_store.domains.begin(), g_store.domains.end(), h)) return true;
        size_t dot = h.find('.');
        if (dot == std::string::npos) break;
        h.erase(0, dot + 1);
    }
    return false;
}

bool tld_known(const std::string& tld) {
    ensure_loaded();
    std::string t = to_lower(trim(tld));
    if (t.size() < 2 || t.size() > 24) return false;
    std::shared_lock<std::shared_mutex> lk(g_mu);
    return std::binary_search(g_store.tlds.begin(), g_store.tlds.end(), t);
}

bool ip_trusted(uint32_t ip) {
    ensure_loaded();
    std::shared_lock<std::shared_mutex> lk(g_mu);
    for (const auto& n : g_store.nets)
        if ((ip & n.mask) == n.net) return true;
    return false;
}

size_t domain_count() {
    ensure_loaded();
    std::shared_lock<std::shared_mutex> lk(g_mu);
    return g_store.domains.size();
}

size_t net_count() {
    ensure_loaded();
    std::shared_lock<std::shared_mutex> lk(g_mu);
    return g_store.nets.size();
}

std::wstring storage_dir() { return local_storage_dir(); }
std::wstring domains_path() { return local_domains_path(); }
std::wstring nets_path() { return local_nets_path(); }

UpdateResult update(const ProgressFn& progress, unsigned connect_timeout_ms) {
    auto report = [&](int pct, const wchar_t* stage) {
        if (progress) progress(pct, stage);
    };

    const size_t kRows = 200000;
    const wchar_t* kDomainUrl = L"https://downloads.majestic.com/majestic_million.csv";

    report(2, L"Загрузка списка доменов (Majestic Million)");
    std::string csv;
    std::wstring err;
    std::wstring failures;
    bool domain_ok = http_get(
        kDomainUrl, connect_timeout_ms, 64u << 20, kRows, csv, err, [&](size_t, size_t lines) {
            size_t capped = std::min<size_t>(lines, kRows);
            report(3 + (int)(45 * capped / kRows), L"Загрузка списка доменов (Majestic Million)");
        });
    if (!domain_ok) {
        
        
        failures += L"список доменов: " + err;
    } else {
        report(50, L"Разбор списка доменов");
        std::vector<std::string> domains;
        parse_domains(csv, domains);
        std::sort(domains.begin(), domains.end());
        domains.erase(std::unique(domains.begin(), domains.end()), domains.end());
        if (domains.size() < 1000) {
            domain_ok = false;
            failures += L"список доменов пуст или повреждён";
        } else {
            report(55, L"Сохранение списка доменов");
            if (!write_text_file(domains_path(), join_lines(domains), err)) {
                domain_ok = false;
                failures += L"не удалось сохранить список доменов: " + err;
            }
        }
    }

    static const wchar_t* kNetUrls[] = {
        L"https://www.cloudflare.com/ips-v4",
        L"https://www.gstatic.com/ipranges/goog.json",
        L"https://api.fastly.com/public-ip-list",
        L"https://ip-ranges.amazonaws.com/ip-ranges.json",
        L"https://api.github.com/meta",
        L"https://core.telegram.org/resources/cidr.txt",
    };
    const size_t net_sources = sizeof(kNetUrls) / sizeof(kNetUrls[0]);

    std::vector<Net> nets;
    size_t ok_sources = 0;

    for (size_t i = 0; i < net_sources; ++i) {
        report(58 + (int)(34 * i / net_sources), L"Загрузка диапазонов IP (CDN и облака)");
        std::string body;
        std::wstring e;
        if (http_get(kNetUrls[i], connect_timeout_ms, 24u << 20, 0, body, e, nullptr)) {
            extract_nets(body, nets);
            ++ok_sources;
        } else {
            if (!failures.empty()) failures += L"; ";
            failures += e;
        }
    }

    std::sort(nets.begin(), nets.end(), [](const Net& a, const Net& b) {
        if (a.net != b.net) return a.net < b.net;
        return a.mask < b.mask;
    });
    nets.erase(std::unique(nets.begin(), nets.end(),
                           [](const Net& a, const Net& b) {
                               return a.net == b.net && a.mask == b.mask;
                           }),
               nets.end());

    bool nets_saved = false;
    if (!nets.empty()) {
        report(93, L"Сохранение диапазонов IP");
        std::vector<std::string> lines;
        lines.reserve(nets.size());
        for (const auto& n : nets) lines.push_back(net_to_string(n));
        if (write_text_file(nets_path(), join_lines(lines), err))
            nets_saved = true;
        else {
            if (!failures.empty()) failures += L"; ";
            failures += L"не удалось сохранить nets.txt";
        }
    }

    
    if (!domain_ok && !nets_saved) {
        throw std::runtime_error(to_utf8(L"Не удалось обновить базу доверия: " + failures));
    }

    report(96, L"Перезагрузка базы доверия");
    reload();

    UpdateResult res;
    res.domains = domain_count();
    res.complete = domain_ok && nets_saved && ok_sources == net_sources;
    res.nets = net_count();
    res.summary = L"Доменов в базе: " + std::to_wstring(res.domains) + L"\n";
    res.summary += L"Диапазонов IP: " + std::to_wstring(res.nets) + L"\n";
    res.summary += L"Источники: ";
    bool first_source = true;
    if (domain_ok) {
        res.summary += L"Majestic Million";
        first_source = false;
    }
    if (ok_sources) {
        if (!first_source) res.summary += L", ";
        res.summary += L"IP-диапазоны (" + std::to_wstring(ok_sources) + L" из " +
                       std::to_wstring(net_sources) + L")";
        first_source = false;
    }
    if (first_source) res.summary += L"нет";
    res.summary += L".";
    if (!failures.empty()) res.summary += L"\nНедоступно: " + failures;
    return res;
}

}  
