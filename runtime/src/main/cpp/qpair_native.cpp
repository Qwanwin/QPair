// QPair native (C++) Supabase client.
//
// The Supabase URL, anon key and RPC path are XOR-encoded into this library
// at build time (tools/gen_native_config.py, from CI secrets) and decoded
// only here, in memory, while the RPC runs. Nothing Supabase-related is in
// Java, the jar manifest or runtime env vars, and `strings` on the .so or
// the jar does not reveal the link. This is obfuscation, not encryption:
// anyone who can run the jar can in principle extract it, so keep RLS /
// RPC checks on the Supabase side as the real gate.
//
// HTTPS is done with the system libcurl, loaded dynamically (dlopen) so
// the jar needs no extra bundled dependency beyond libcurl.so.4 / .dylib.
#include <jni.h>

#include <cstddef>
#include <string>

#include "qpair_config.h"  // generated, gitignored - never commit

#if defined(_WIN32)
#include <windows.h>
#else
#include <dlfcn.h>
#endif

namespace {

std::string decode(const unsigned char* enc, unsigned int len) {
    std::string out;
    out.resize(len);
    for (unsigned int i = 0; i < len; i++) {
        out[i] = static_cast<char>(enc[i] ^ ((QPAIR_SEED ^ (i * 167u + 41u)) & 0xFFu));
    }
    return out;
}

void wipe(std::string& s) {
    for (char& c : s) c = 0;
}

std::string jsonEscape(const std::string& s) {
    std::string out;
    for (char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    const char* hex = "0123456789abcdef";
                    out += "\\u00";
                    out += hex[(c >> 4) & 0xF];
                    out += hex[c & 0xF];
                } else {
                    out += c;
                }
        }
    }
    return out;
}

// Minimal extraction of "key_b64":"..." from the RPC JSON response.
std::string extractKeyB64(const std::string& body) {
    std::size_t pos = body.find("\"key_b64\"");
    if (pos == std::string::npos) return "";
    pos = body.find(':', pos);
    if (pos == std::string::npos) return "";
    pos = body.find('"', pos);
    if (pos == std::string::npos) return "";
    std::string out;
    for (std::size_t i = pos + 1; i < body.size(); i++) {
        char c = body[i];
        if (c == '"') return out;
        if (c == '\\' && i + 1 < body.size()) {
            char n = body[++i];
            if (n == 'n') out += '\n';
            else if (n == 't') out += '\t';
            else if (n == 'r') out += '\r';
            else out += n;  // covers \" \\ \/
        } else {
            out += c;
        }
    }
    return "";
}

void* openLib(const char* name) {
#if defined(_WIN32)
    return reinterpret_cast<void*>(LoadLibraryA(name));
#else
    return dlopen(name, RTLD_NOW | RTLD_LOCAL);
#endif
}

void* sym(void* handle, const char* name) {
#if defined(_WIN32)
    return reinterpret_cast<void*>(
        GetProcAddress(reinterpret_cast<HMODULE>(handle), name));
#else
    return dlsym(handle, name);
#endif
}

using EasyInit = void* (*)();
using EasySetopt = int (*)(void*, int, ...);
using EasyPerform = int (*)(void*);
using EasyGetinfo = int (*)(void*, int, ...);
using EasyCleanup = void (*)(void*);
using SlistAppend = void* (*)(void*, const char*);
using SlistFreeAll = void (*)(void*);

struct Curl {
    EasyInit init = nullptr;
    EasySetopt setopt = nullptr;
    EasyPerform perform = nullptr;
    EasyGetinfo getinfo = nullptr;
    EasyCleanup cleanup = nullptr;
    SlistAppend slistAppend = nullptr;
    SlistFreeAll slistFreeAll = nullptr;
};

bool loadCurl(Curl& c) {
    const char* names[] = {"libcurl.so.4", "libcurl.so", "libcurl.4.dylib",
                           "libcurl.dylib", "libcurl.dll", "curl.dll", nullptr};
    void* handle = nullptr;
    for (int i = 0; names[i] != nullptr && handle == nullptr; i++) {
        handle = openLib(names[i]);
    }
    if (handle == nullptr) return false;
    c.init = reinterpret_cast<EasyInit>(sym(handle, "curl_easy_init"));
    c.setopt = reinterpret_cast<EasySetopt>(sym(handle, "curl_easy_setopt"));
    c.perform = reinterpret_cast<EasyPerform>(sym(handle, "curl_easy_perform"));
    c.getinfo = reinterpret_cast<EasyGetinfo>(sym(handle, "curl_easy_getinfo"));
    c.cleanup = reinterpret_cast<EasyCleanup>(sym(handle, "curl_easy_cleanup"));
    c.slistAppend = reinterpret_cast<SlistAppend>(sym(handle, "curl_slist_append"));
    c.slistFreeAll = reinterpret_cast<SlistFreeAll>(sym(handle, "curl_slist_free_all"));
    return c.init && c.setopt && c.perform && c.getinfo && c.cleanup
        && c.slistAppend && c.slistFreeAll;
}

std::size_t writeCb(char* ptr, std::size_t size, std::size_t nmemb, void* userdata) {
    auto* out = static_cast<std::string*>(userdata);
    out->append(ptr, size * nmemb);
    return size * nmemb;
}

// libcurl option numbers (stable ABI), avoids needing curl headers at build.
constexpr int kOptUrl = 10002;
constexpr int kOptPost = 47;
constexpr int kOptPostFields = 10015;
constexpr int kOptPostFieldSize = 60;
constexpr int kOptHttpHeader = 10023;
constexpr int kOptWriteFunction = 20011;
constexpr int kOptWriteData = 10001;
constexpr int kOptTimeout = 13;
constexpr int kOptConnectTimeout = 78;
constexpr int kOptNoSignal = 172;
constexpr int kInfoResponseCode = 2097154;  // CURLINFO_RESPONSE_CODE

std::string fetch(const std::string& appId, const std::string& license) {
    std::string url = decode(QPAIR_URL_ENC, QPAIR_URL_ENC_LEN);
    std::string anon = decode(QPAIR_ANON_ENC, QPAIR_ANON_ENC_LEN);
    std::string rpc = decode(QPAIR_RPC_ENC, QPAIR_RPC_ENC_LEN);
    if (url.empty() || anon.empty()) {
        wipe(url); wipe(anon); wipe(rpc);
        return "ERR:Supabase link not baked into this build; set the "
               "QPAIR_SUPABASE_URL / QPAIR_SUPABASE_ANON_KEY build secrets "
               "and rebuild (./build.sh)";
    }
    std::string endpoint = url + rpc;
    std::string body = "{\"p_app_id\":\"" + jsonEscape(appId)
        + "\",\"p_license_key\":\"" + jsonEscape(license) + "\"}";
    std::string headerApiKey = "apikey: " + anon;
    std::string headerAuth = "Authorization: Bearer " + anon;

    Curl curl;
    std::string result;
    if (!loadCurl(curl)) {
        result = "ERR:system libcurl not found (install libcurl4 / curl)";
    } else {
        void* easy = curl.init();
        if (easy == nullptr) {
            result = "ERR:curl_easy_init failed";
        } else {
            void* headers = nullptr;
            headers = curl.slistAppend(headers, headerApiKey.c_str());
            headers = curl.slistAppend(headers, headerAuth.c_str());
            headers = curl.slistAppend(headers, "Content-Type: application/json");
            headers = curl.slistAppend(headers, "Accept: application/json");
            std::string response;
            curl.setopt(easy, kOptUrl, endpoint.c_str());
            curl.setopt(easy, kOptPost, 1L);
            curl.setopt(easy, kOptPostFields, body.c_str());
            curl.setopt(easy, kOptPostFieldSize, static_cast<long>(body.size()));
            curl.setopt(easy, kOptHttpHeader, headers);
            curl.setopt(easy, kOptWriteFunction, reinterpret_cast<void*>(&writeCb));
            curl.setopt(easy, kOptWriteData, static_cast<void*>(&response));
            curl.setopt(easy, kOptTimeout, 15L);
            curl.setopt(easy, kOptConnectTimeout, 10L);
            curl.setopt(easy, kOptNoSignal, 1L);
            int rc = curl.perform(easy);
            long status = 0;
            curl.getinfo(easy, kInfoResponseCode, &status);
            curl.slistFreeAll(headers);
            curl.cleanup(easy);
            if (rc != 0) {
                result = "ERR:network error calling Supabase (curl "
                    + std::to_string(rc) + ")";
            } else if (status < 200 || status >= 300) {
                result = "ERR:Supabase RPC HTTP " + std::to_string(status)
                    + ": " + response.substr(0, 300);
            } else {
                std::string key = extractKeyB64(response);
                result = key.empty()
                    ? "ERR:key_b64 missing in Supabase RPC response: "
                          + response.substr(0, 300)
                    : "OK:" + key;
            }
        }
    }
    wipe(url); wipe(anon); wipe(rpc); wipe(endpoint);
    wipe(headerApiKey); wipe(headerAuth);
    return result;
}

jstring toJ(JNIEnv* env, const std::string& s) {
    return env->NewStringUTF(s.c_str());
}

std::string fromJ(JNIEnv* env, jstring s) {
    if (s == nullptr) return "";
    const char* chars = env->GetStringUTFChars(s, nullptr);
    std::string out = chars != nullptr ? chars : "";
    if (chars != nullptr) env->ReleaseStringUTFChars(s, chars);
    return out;
}

}  // namespace

extern "C" {

JNIEXPORT jboolean JNICALL
Java_io_qpair_core_NativeSupabase_isConfigured(JNIEnv*, jclass) {
    return (QPAIR_URL_ENC_LEN > 0 && QPAIR_ANON_ENC_LEN > 0) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jstring JNICALL
Java_io_qpair_core_NativeSupabase_version(JNIEnv* env, jclass) {
    return toJ(env, "qpair-native/1 (C++)");
}

JNIEXPORT jstring JNICALL
Java_io_qpair_core_NativeSupabase_fetchKeyB64(JNIEnv* env, jclass,
                                              jstring appId, jstring license) {
    try {
        return toJ(env, fetch(fromJ(env, appId), fromJ(env, license)));
    } catch (...) {
        return toJ(env, "ERR:native exception");
    }
}

}  // extern "C"
