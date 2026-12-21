// QPair native (C++) layer - PairIP-style stub core.
//
// The Supabase URL, anon key and RPC path are XOR-encoded into this library
// at build time (tools/gen_native_config.py, from CI secrets) and decoded
// only here, in memory. Java bytecode, the APK/JAR manifest and the string
// table never reveal the link. This is obfuscation, not a vault: anyone who
// can run the app can in principle instrument it, so the Supabase RPC checks
// (license, expiry, revocation, device binding) are the real gate.
//
// Stronger than v1:
//  * The server returns the key share wrapped per-device
//    (HMAC-SHA256 keystream keyed by license+app+device); the raw share
//    never crosses the wire or touches Java.
//  * The payload key is split: payload = serverShare XOR nativeShare, where
//    nativeShare is patched into this library by the packer per pack.
//  * The SHA-256 of the config-signing public key is patched in per pack;
//    a swapped config/pubkey pair is rejected here.
//  * An integrity VM (tiny register bytecode interpreter) binds package
//    name + pinned signing certificate + patched slots and refuses
//    debugger-traced processes (and, in strict mode, root/emulator).
//
// HTTPS: desktop dlopens the system libcurl; Android has no public libcurl,
// so native builds the request and moves bytes through a JNI transport
// (HttpURLConnection) - secrets still originate and end in native code.
#include <jni.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "qpair_config.h"  // generated, gitignored - see tools/gen_native_config.py

#if defined(_WIN32)
#include <windows.h>
#else
#include <dlfcn.h>
#include <unistd.h>
#endif
#if defined(__ANDROID__)
#include <sys/system_properties.h>
#endif

namespace {

thread_local std::string g_error = "NETWORK: not attempted";

void setError(const std::string& e) { g_error = e; }

void secureZero(void* p, size_t n) {
  volatile unsigned char* v = static_cast<volatile unsigned char*>(p);
  while (n--) *v++ = 0;
}
void secureZero(std::string& s) {
  if (!s.empty()) secureZero(&s[0], s.size());
  s.clear();
}

// ---- patched slots (packer writes 32 bytes after each 16-byte magic) ----
// Kept as plain byte arrays with external visibility so the packer can find
// the magic in the .so/.dll/.dylib and patch the slot in place.
}  // namespace

extern "C" {
__attribute__((used, visibility("default")))
volatile unsigned char qpair_share_slot[64] = {
    'Q','P','A','I','R','S','H','A','R','E','v','1',0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
__attribute__((used, visibility("default")))
volatile unsigned char qpair_pubhash_slot[64] = {
    'Q','P','A','I','R','P','U','B','H','A','S','H','v','1',0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
}  // extern "C"

namespace {

bool slotIsZero(const volatile unsigned char* slot) {
  for (int i = 16; i < 48; i++) if (slot[i] != 0) return false;
  return true;
}

// ---- SHA-256 / HMAC-SHA256 (self-contained, no OpenSSL dependency) ----
struct Sha256 {
  uint32_t h[8];
  uint64_t len = 0;
  unsigned char buf[64];
  size_t bufLen = 0;
  Sha256() { reset(); }
  void reset() {
    h[0]=0x6a09e667; h[1]=0xbb67ae85; h[2]=0x3c6ef372; h[3]=0xa54ff53a;
    h[4]=0x510e527f; h[5]=0x9b05688c; h[6]=0x1f83d9ab; h[7]=0x5be0cd19;
    len = 0; bufLen = 0;
  }
  static uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
  void block(const unsigned char* p) {
    static const uint32_t K[64] = {
      0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
      0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
      0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
      0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
      0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
      0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
      0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
      0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
      w[i] = (uint32_t(p[i*4]) << 24) | (uint32_t(p[i*4+1]) << 16) |
             (uint32_t(p[i*4+2]) << 8) | uint32_t(p[i*4+3]);
    for (int i = 16; i < 64; i++) {
      uint32_t s0 = rotr(w[i-15],7) ^ rotr(w[i-15],18) ^ (w[i-15] >> 3);
      uint32_t s1 = rotr(w[i-2],17) ^ rotr(w[i-2],19) ^ (w[i-2] >> 10);
      w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
    for (int i = 0; i < 64; i++) {
      uint32_t S1 = rotr(e,6) ^ rotr(e,11) ^ rotr(e,25);
      uint32_t ch = (e & f) ^ (~e & g);
      uint32_t t1 = hh + S1 + ch + K[i] + w[i];
      uint32_t S0 = rotr(a,2) ^ rotr(a,13) ^ rotr(a,22);
      uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      uint32_t t2 = S0 + maj;
      hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
  }
  void update(const unsigned char* p, size_t n) {
    len += n;
    while (n) {
      size_t take = 64 - bufLen;
      if (take > n) take = n;
      memcpy(buf + bufLen, p, take);
      bufLen += take; p += take; n -= take;
      if (bufLen == 64) { block(buf); bufLen = 0; }
    }
  }
  void finish(unsigned char out[32]) {
    uint64_t bits = len * 8;
    unsigned char pad = 0x80;
    update(&pad, 1);
    unsigned char zero = 0;
    while (bufLen != 56) update(&zero, 1);
    unsigned char lenBytes[8];
    for (int i = 0; i < 8; i++) lenBytes[i] = (unsigned char)(bits >> (56 - i * 8));
    // Feed length without counting it: temporarily restore len accounting.
    uint64_t saved = len;
    update(lenBytes, 8);
    len = saved;
    for (int i = 0; i < 8; i++) {
      out[i*4] = (unsigned char)(h[i] >> 24);
      out[i*4+1] = (unsigned char)(h[i] >> 16);
      out[i*4+2] = (unsigned char)(h[i] >> 8);
      out[i*4+3] = (unsigned char)(h[i]);
    }
  }
};

void sha256(const unsigned char* p, size_t n, unsigned char out[32]) {
  Sha256 s; s.update(p, n); s.finish(out);
}

void hmacSha256(const unsigned char* key, size_t keyLen,
                const unsigned char* msg, size_t msgLen, unsigned char out[32]) {
  unsigned char k[64] = {0};
  if (keyLen > 64) sha256(key, keyLen, k);
  else memcpy(k, key, keyLen);
  unsigned char pad[64];
  Sha256 inner;
  for (int i = 0; i < 64; i++) pad[i] = (unsigned char)(k[i] ^ 0x36);
  inner.update(pad, 64);
  inner.update(msg, msgLen);
  unsigned char innerHash[32];
  inner.finish(innerHash);
  Sha256 outer;
  for (int i = 0; i < 64; i++) pad[i] = (unsigned char)(k[i] ^ 0x5c);
  outer.update(pad, 64);
  outer.update(innerHash, 32);
  outer.finish(out);
  secureZero(k, sizeof(k));
  secureZero(pad, sizeof(pad));
}

std::string hexOf(const unsigned char* p, size_t n) {
  static const char* digits = "0123456789abcdef";
  std::string out;
  out.reserve(n * 2);
  for (size_t i = 0; i < n; i++) { out += digits[p[i] >> 4]; out += digits[p[i] & 15]; }
  return out;
}

bool base64Decode(const std::string& in, std::vector<unsigned char>& out) {
  static const signed char T[256] = {
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,-1,63,
    52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-1,-1,-1,-1,0,1,2,3,4,5,6,7,8,9,
    10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,-1,-1,
    26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1};
  int val = 0, bits = -8;
  out.clear();
  for (unsigned char c : in) {
    if (c == '=' || c == ' ' || c == '\n' || c == '\r' || c == '\t') continue;
    signed char d = T[c];
    if (d < 0) return false;
    val = (val << 6) | d;
    bits += 6;
    if (bits >= 0) {
      out.push_back((unsigned char)((val >> bits) & 0xff));
      bits -= 8;
    }
  }
  return true;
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
        if ((unsigned char)c < 0x20) {
          char buf[8];
          snprintf(buf, sizeof(buf), "\\u%04x", c);
          out += buf;
        } else out += c;
    }
  }
  return out;
}

// Extracts a top-level string field from a flat JSON object (PostgREST RPC
// responses are flat here). Returns false when absent/not a string.
bool jsonStringField(const std::string& json, const std::string& field, std::string& out) {
  std::string needle = "\"" + field + "\"";
  size_t pos = json.find(needle);
  if (pos == std::string::npos) return false;
  pos = json.find(':', pos + needle.size());
  if (pos == std::string::npos) return false;
  pos = json.find('"', pos);
  if (pos == std::string::npos) return false;
  out.clear();
  for (size_t i = pos + 1; i < json.size(); i++) {
    char c = json[i];
    if (c == '\\' && i + 1 < json.size()) { out += json[++i]; continue; }
    if (c == '"') return true;
    out += c;
  }
  return false;
}

std::string decodeConfig(const unsigned char* enc, size_t len) {
  std::string out;
  out.resize(len);
  uint32_t state = QPAIR_XOR_SEED;
  for (size_t i = 0; i < len; i++) {
    state = state * 1664525u + 1013904223u;
    out[i] = (char)(enc[i] ^ (unsigned char)(state >> 24));
  }
  return out;
}

bool configured() { return QPAIR_URL_LEN > 0 && QPAIR_ANON_LEN > 0; }

std::string fromJString(JNIEnv* env, jstring s) {
  if (!s) return "";
  const char* chars = env->GetStringUTFChars(s, nullptr);
  std::string out = chars ? chars : "";
  if (chars) env->ReleaseStringUTFChars(s, chars);
  return out;
}

struct HttpResult { long status = 0; std::string body; bool transportOk = false; };

#if defined(__ANDROID__)
HttpResult httpPost(JNIEnv* env, const std::string& url, const std::string& anon,
                    const std::string& json) {
  HttpResult result;
  jclass cls = env->FindClass("io/qpair/core/NativeTransport");
  if (!cls) { env->ExceptionClear(); return result; }
  jmethodID post = env->GetStaticMethodID(
      cls, "post",
      "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;");
  if (!post) { env->ExceptionClear(); return result; }
  jstring jUrl = env->NewStringUTF(url.c_str());
  jstring jAnon = env->NewStringUTF(anon.c_str());
  jstring jJson = env->NewStringUTF(json.c_str());
  auto* jResp = (jstring)env->CallStaticObjectMethod(cls, post, jUrl, jAnon, jJson);
  env->DeleteLocalRef(jUrl);
  env->DeleteLocalRef(jAnon);
  env->DeleteLocalRef(jJson);
  if (env->ExceptionCheck()) { env->ExceptionClear(); return result; }
  if (!jResp) return result;
  std::string resp = fromJString(env, jResp);
  env->DeleteLocalRef(jResp);
  size_t nl = resp.find('\n');
  if (nl == std::string::npos) return result;
  result.status = strtol(resp.substr(0, nl).c_str(), nullptr, 10);
  result.body = resp.substr(nl + 1);
  result.transportOk = result.status > 0;
  secureZero(resp);
  return result;
}
#else
// Desktop: dlopen system libcurl (no link-time dependency, no headers).
using CurlEasyInit = void* (*)();
using CurlEasySetopt = int (*)(void*, int, ...);
using CurlEasyPerform = int (*)(void*);
using CurlEasyGetinfo = int (*)(void*, int, ...);
using CurlEasyCleanup = void (*)(void*);
using CurlSlistAppend = void* (*)(void*, const char*);
using CurlSlistFreeAll = void (*)(void*);
using CurlGlobalInit = int (*)(long);

size_t writeCallback(char* ptr, size_t size, size_t nmemb, void* userdata) {
  auto* body = static_cast<std::string*>(userdata);
  size_t total = size * nmemb;
  if (body->size() + total > 65536) return 0;  // bounded response
  body->append(ptr, total);
  return total;
}

void* loadCurl() {
#if defined(_WIN32)
  const char* names[] = {"libcurl.dll", "curl.dll"};
  for (const char* n : names) if (void* h = (void*)LoadLibraryA(n)) return h;
  return nullptr;
#else
  const char* names[] = {"libcurl.so.4", "libcurl.so", "libcurl.dylib",
                         "/opt/homebrew/opt/curl/lib/libcurl.dylib",
                         "/usr/local/opt/curl/lib/libcurl.dylib"};
  for (const char* n : names) if (void* h = dlopen(n, RTLD_NOW)) return h;
  return nullptr;
#endif
}

template <typename T> T sym(void* handle, const char* name) {
#if defined(_WIN32)
  return reinterpret_cast<T>((void*)GetProcAddress((HMODULE)handle, name));
#else
  return reinterpret_cast<T>(dlsym(handle, name));
#endif
}

HttpResult httpPost(JNIEnv*, const std::string& url, const std::string& anon,
                    const std::string& json) {
  HttpResult result;
  void* handle = loadCurl();
  if (!handle) { setError("NETWORK: libcurl not found on this system"); return result; }
  auto globalInit = sym<CurlGlobalInit>(handle, "curl_global_init");
  auto easyInit = sym<CurlEasyInit>(handle, "curl_easy_init");
  auto setopt = sym<CurlEasySetopt>(handle, "curl_easy_setopt");
  auto perform = sym<CurlEasyPerform>(handle, "curl_easy_perform");
  auto getinfo = sym<CurlEasyGetinfo>(handle, "curl_easy_getinfo");
  auto cleanup = sym<CurlEasyCleanup>(handle, "curl_easy_cleanup");
  auto slistAppend = sym<CurlSlistAppend>(handle, "curl_slist_append");
  auto slistFree = sym<CurlSlistFreeAll>(handle, "curl_slist_free_all");
  if (!easyInit || !setopt || !perform || !getinfo || !cleanup || !slistAppend) {
    setError("NETWORK: libcurl symbols missing");
    return result;
  }
  if (globalInit) globalInit(3 /* CURL_GLOBAL_ALL */);
  void* curl = easyInit();
  if (!curl) return result;
  void* headers = nullptr;
  headers = slistAppend(headers, "Content-Type: application/json");
  headers = slistAppend(headers, "Accept: application/json");
  std::string apikey = "apikey: " + anon;
  std::string auth = "Authorization: Bearer " + anon;
  headers = slistAppend(headers, apikey.c_str());
  headers = slistAppend(headers, auth.c_str());
  headers = slistAppend(headers, "X-Client-Info: qpair/2");
  setopt(curl, 10002 /*URL*/, url.c_str());
  setopt(curl, 47 /*POST*/, 1L);
  setopt(curl, 10015 /*POSTFIELDS*/, json.c_str());
  setopt(curl, 60 /*POSTFIELDSIZE*/, (long)json.size());
  setopt(curl, 10023 /*HTTPHEADER*/, headers);
  setopt(curl, 20011 /*WRITEFUNCTION*/, (void*)&writeCallback);
  setopt(curl, 10001 /*WRITEDATA*/, (void*)&result.body);
  setopt(curl, 13 /*TIMEOUT*/, 10L);
  setopt(curl, 78 /*CONNECTTIMEOUT*/, 8L);
  setopt(curl, 64 /*SSL_VERIFYPEER*/, 1L);
  setopt(curl, 81 /*SSL_VERIFYHOST*/, 2L);
  setopt(curl, 52 /*FOLLOWLOCATION*/, 0L);
  setopt(curl, 172 /*NOSIGNAL*/, 1L);
  int rc = perform(curl);
  long status = 0;
  getinfo(curl, 2097154 /*RESPONSE_CODE*/, &status);
  result.status = status;
  result.transportOk = (rc == 0 && status > 0);
  if (slistFree) slistFree(headers);
  cleanup(curl);
  secureZero(apikey);
  secureZero(auth);
  if (!result.transportOk && g_error.rfind("NETWORK:", 0) != 0) {
    setError("NETWORK: HTTPS request failed (curl " + std::to_string(rc) + ")");
  } else if (!result.transportOk) {
    setError("NETWORK: HTTPS request failed (curl " + std::to_string(rc) + ")");
  }
  return result;
}
#endif

int tracerPid() {
#if defined(__linux__) || defined(__ANDROID__)
  FILE* f = fopen("/proc/self/status", "r");
  if (!f) return 0;
  char line[256];
  int pid = 0;
  while (fgets(line, sizeof(line), f)) {
    if (strncmp(line, "TracerPid:", 10) == 0) { pid = atoi(line + 10); break; }
  }
  fclose(f);
  return pid;
#else
  return 0;
#endif
}

bool looksRootedOrEmulator() {
#if defined(__ANDROID__)
  const char* paths[] = {"/system/bin/su", "/system/xbin/su", "/sbin/su",
                         "/data/local/xbin/su", "/data/local/bin/su",
                         "/system/app/Superuser.apk", "/sbin/.magisk"};
  for (const char* p : paths) if (access(p, F_OK) == 0) return true;
  char value[PROP_VALUE_MAX] = {0};
  if (__system_property_get("ro.kernel.qemu", value) > 0 && strcmp(value, "1") == 0)
    return true;
  if (__system_property_get("ro.build.fingerprint", value) > 0 &&
      (strstr(value, "generic") || strstr(value, "emulator") || strstr(value, "sdk_gphone")))
    return true;
  return false;
#else
  return false;
#endif
}

// ---- integrity VM ----
// A deliberately small register machine. The check program is data, not
// straight-line C++, so patching one conditional in a decompiler does not
// flip the verdict; the token it emits is bound to package + certificate +
// patched slots. This is PairIP-inspired obfuscation of the *check*, not a
// claim of PairIP-equivalent virtualization of the app itself.
enum VmOp : uint8_t { VM_HALT=0, VM_LOAD=1, VM_XOR=2, VM_ADD=3, VM_ROT=4, VM_MUL=5, VM_STORE=6 };
struct VmInstr { uint8_t op, a, b, c; };
const VmInstr kIntegrityProgram[] = {
    {VM_LOAD,0,0,0},{VM_LOAD,1,1,0},{VM_LOAD,2,2,0},{VM_LOAD,3,3,0},
    {VM_XOR,0,1,0},{VM_ROT,0,13,0},{VM_ADD,0,2,0},{VM_MUL,0,3,0},
    {VM_XOR,1,2,0},{VM_ROT,1,29,0},{VM_ADD,1,0,0},{VM_MUL,1,2,0},
    {VM_XOR,2,3,0},{VM_ROT,2,7,0},{VM_ADD,2,1,0},{VM_XOR,3,0,0},
    {VM_ROT,3,41,0},{VM_ADD,3,2,0},{VM_XOR,0,3,0},{VM_ROT,0,19,0},
    {VM_STORE,0,0,0},{VM_STORE,1,1,0},{VM_STORE,2,2,0},{VM_STORE,3,3,0},
    {VM_HALT,0,0,0}};

void runVm(const uint64_t inputs[4], uint64_t outputs[4]) {
  uint64_t r[4] = {0,0,0,0};
  for (const VmInstr& in : kIntegrityProgram) {
    switch (in.op) {
      case VM_LOAD: r[in.a] = inputs[in.b & 3]; break;
      case VM_XOR: r[in.a] ^= r[in.b & 3]; break;
      case VM_ADD: r[in.a] += r[in.b & 3] + 0x9e3779b97f4a7c15ULL; break;
      case VM_MUL: r[in.a] *= (r[in.b & 3] | 1ULL); break;
      case VM_ROT: {
        int n = in.b & 63;
        r[in.a] = (r[in.a] << n) | (r[in.a] >> ((64 - n) & 63));
        break;
      }
      case VM_STORE: outputs[in.b & 3] = r[in.a]; break;
      default: return;
    }
  }
}

}  // namespace

extern "C" {

JNIEXPORT jboolean JNICALL
Java_io_qpair_core_NativeSupabase_nativeCheck(JNIEnv*, jclass) {
  return configured() ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jstring JNICALL
Java_io_qpair_core_NativeSupabase_nativeVersion(JNIEnv* env, jclass) {
  return env->NewStringUTF("qpair-native/2");
}

JNIEXPORT jstring JNICALL
Java_io_qpair_core_NativeSupabase_nativeLastError(JNIEnv* env, jclass) {
  return env->NewStringUTF(g_error.c_str());
}

JNIEXPORT jboolean JNICALL
Java_io_qpair_core_NativeSupabase_nativeVerifyConfigKey(JNIEnv* env, jclass,
                                                         jbyteArray pubKey) {
  if (slotIsZero(qpair_pubhash_slot)) return JNI_TRUE;  // unpatched dev build
  if (!pubKey) return JNI_FALSE;
  jsize len = env->GetArrayLength(pubKey);
  std::vector<unsigned char> bytes((size_t)len);
  env->GetByteArrayRegion(pubKey, 0, len, reinterpret_cast<jbyte*>(bytes.data()));
  unsigned char digest[32];
  sha256(bytes.data(), bytes.size(), digest);
  unsigned char diff = 0;
  for (int i = 0; i < 32; i++) diff |= (unsigned char)(digest[i] ^ qpair_pubhash_slot[16 + i]);
  return diff == 0 ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jstring JNICALL
Java_io_qpair_core_NativeSupabase_nativeIntegrityToken(JNIEnv* env, jclass,
                                                       jstring packageName,
                                                       jstring certSha256,
                                                       jboolean strict) {
  if (tracerPid() > 0) {
    setError("INTEGRITY: debugger/tracer attached");
    return nullptr;
  }
  if (strict && looksRootedOrEmulator()) {
    setError("INTEGRITY: rooted or emulator environment (strict mode)");
    return nullptr;
  }
  std::string material = fromJString(env, packageName) + "|" + fromJString(env, certSha256) + "|";
  for (int i = 16; i < 48; i++) material += (char)qpair_share_slot[i];
  for (int i = 16; i < 48; i++) material += (char)qpair_pubhash_slot[i];
  unsigned char digest[32];
  sha256((const unsigned char*)material.data(), material.size(), digest);
  secureZero(material);
  uint64_t inputs[4], outputs[4];
  for (int i = 0; i < 4; i++) {
    uint64_t w = 0;
    for (int j = 0; j < 8; j++) w = (w << 8) | digest[i * 8 + j];
    inputs[i] = w;
  }
  runVm(inputs, outputs);
  unsigned char tokenBytes[32];
  for (int i = 0; i < 4; i++)
    for (int j = 0; j < 8; j++)
      tokenBytes[i * 8 + j] = (unsigned char)(outputs[i] >> (56 - j * 8));
  return env->NewStringUTF(hexOf(tokenBytes, 32).c_str());
}

JNIEXPORT jbyteArray JNICALL
Java_io_qpair_core_NativeSupabase_nativeFetchKey(JNIEnv* env, jclass, jstring appId,
                                                 jstring license, jstring deviceId,
                                                 jstring platform, jstring sig, jstring build) {
  if (!configured()) {
    setError("CONFIG: no Supabase link baked into the native library");
    return nullptr;
  }
  std::string app = fromJString(env, appId);
  std::string lic = fromJString(env, license);
  std::string device = fromJString(env, deviceId);
  std::string plat=fromJString(env,platform); std::string sigh=fromJString(env,sig); std::string buildh=fromJString(env,build);
  std::string url = decodeConfig(QPAIR_URL_ENC, QPAIR_URL_LEN) +
                    decodeConfig(QPAIR_RPC_ENC, QPAIR_RPC_LEN);
  std::string anon = decodeConfig(QPAIR_ANON_ENC, QPAIR_ANON_LEN);
  std::string json = "{\"p_app_id\":\"" + jsonEscape(app) +
                     "\",\"p_license_key\":\"" + jsonEscape(lic) +
                     "\",\"p_device_id\":\"" + jsonEscape(device) +
                     "\",\"p_platform\":\"" + jsonEscape(plat)+"\",\"p_sig_hash\":\""+jsonEscape(sigh)+"\",\"p_build_hash\":\""+jsonEscape(buildh)+"\"}";
  HttpResult http = httpPost(env, url, anon, json);
  secureZero(url); secureZero(anon); secureZero(json);
  if (!http.transportOk) {
    if (g_error.rfind("NETWORK:", 0) != 0) setError("NETWORK: HTTPS request failed");
    secureZero(lic);
    return nullptr;
  }
  if (http.status < 200 || http.status >= 300) {
    std::string message;
    jsonStringField(http.body, "message", message);
    if (message.empty()) jsonStringField(http.body, "error", message);
    if (http.status == 401 || http.status == 403 || http.status == 404) {
      setError("LICENSE: " + (message.empty() ? "license rejected" : message));
    } else if (http.status == 429) {
      setError("NETWORK: rate limited by server, try again later");
    } else {
      setError("NETWORK: server returned HTTP " + std::to_string(http.status));
    }
    secureZero(lic); secureZero(http.body);
    return nullptr;
  }
  // PostgREST may return an object or a one-element array of objects.
  std::vector<unsigned char> serverShare;
  std::string wrappedB64, nonceB64, plainB64;
  if (jsonStringField(http.body, "wrapped_key_b64", wrappedB64) &&
      jsonStringField(http.body, "nonce_b64", nonceB64)) {
    std::vector<unsigned char> wrapped, nonce;
    if (!base64Decode(wrappedB64, wrapped) || !base64Decode(nonceB64, nonce) ||
        wrapped.size() != 32 || nonce.empty()) {
      setError("NETWORK: malformed wrapped key from server");
      secureZero(lic); secureZero(http.body);
      return nullptr;
    }
    // derive = HMAC(license, appId|deviceId); stream = HMAC(derive, nonce||0)
    std::string deriveMsg = app + "|" + device;
    unsigned char derive[32];
    hmacSha256((const unsigned char*)lic.data(), lic.size(),
               (const unsigned char*)deriveMsg.data(), deriveMsg.size(), derive);
    std::vector<unsigned char> streamMsg = nonce;
    streamMsg.push_back(0);
    unsigned char stream[32];
    hmacSha256(derive, 32, streamMsg.data(), streamMsg.size(), stream);
    serverShare.resize(32);
    for (int i = 0; i < 32; i++) serverShare[i] = (unsigned char)(wrapped[i] ^ stream[i]);
    secureZero(derive, sizeof(derive));
    secureZero(stream, sizeof(stream));
    secureZero(deriveMsg);
  } else if (jsonStringField(http.body, "key_b64", plainB64)) {
    // v1 server fallback (plain share over TLS).
    if (!base64Decode(plainB64, serverShare) || serverShare.size() != 32) {
      setError("NETWORK: malformed key from server");
      secureZero(lic); secureZero(http.body);
      return nullptr;
    }
  } else {
    std::string message;
    jsonStringField(http.body, "message", message);
    setError("LICENSE: " + (message.empty() ? "no key returned for this license" : message));
    secureZero(lic); secureZero(http.body);
    return nullptr;
  }
  secureZero(lic); secureZero(http.body);
  // payload key = server share XOR pack-time native share.
  unsigned char payloadKey[32];
  for (int i = 0; i < 32; i++)
    payloadKey[i] = (unsigned char)(serverShare[i] ^ qpair_share_slot[16 + i]);
  secureZero(serverShare.data(), serverShare.size());
  jbyteArray out = env->NewByteArray(32);
  env->SetByteArrayRegion(out, 0, 32, reinterpret_cast<const jbyte*>(payloadKey));
  secureZero(payloadKey, sizeof(payloadKey));
  setError("OK");
  return out;
}

}  // extern "C"
