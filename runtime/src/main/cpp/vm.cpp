//
// Created by Qwanwin
//

#include <jni.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <string>
#include <vector>
#include <cstring>
#include <dlfcn.h>

#include "vm_header.h"
#include "curl_transport.h"
#include "certcheck.h"
#include "oxorany.h"

#include <unistd.h>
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


}

extern "C" {
__attribute__((used, visibility("default")))
volatile unsigned char qpair_share_slot[64] = {
    'Q','P','A','I','R','S','H','A','R','E','v','1',0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
__attribute__((used, visibility("default")))
volatile unsigned char qpair_pubhash_slot[64] = {
    'Q','P','A','I','R','P','U','B','H','A','S','H','v','1',0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
}

namespace {

bool slotIsZero(const volatile unsigned char* slot) {
  for (int i = 16; i < 48; i++) if (slot[i] != 0) return false;
  return true;
}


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

static std::string decodeKey(std::initializer_list<unsigned char> bytes) { std::string out; for (unsigned char b : bytes) out.push_back(static_cast<char>(b ^ 0x5a)); return out; }
std::string decodeVm(const unsigned char* enc, size_t len) {
  std::string out;
  out.resize(len);
  uint32_t state = QPAIR_XOR_SEED;
  for (size_t i = 0; i < len; i++) {
    state = state * 1664525u + 1013904223u;
    out[i] = (char)(enc[i] ^ (unsigned char)(state >> 24));
  }
  return out;
}

std::string g_cfg_origin;
std::string g_cfg_edge;
std::string g_cfg_k2;
std::string g_cfg_verify;
std::string cfgOrigin() {
  return g_cfg_origin.empty() ? decodeVm(QPAIR_U2_ENC, QPAIR_U2_LEN) : g_cfg_origin;
}
std::string cfgEdge() {
  return g_cfg_edge.empty() ? decodeVm(QPAIR_E2_ENC, QPAIR_E2_LEN) : g_cfg_edge;
}
std::string cfgK2() {
  return g_cfg_k2.empty() ? decodeVm(QPAIR_K2_ENC, QPAIR_K2_LEN) : g_cfg_k2;
}
std::string cfgVerify() {
  return g_cfg_verify.empty() ? decodeVm(QPAIR_VERIFY_ENC, QPAIR_VERIFY_LEN) : g_cfg_verify;
}
std::string cfgRpcPath() {
  std::string baked = decodeVm(QPAIR_P2_ENC, QPAIR_P2_LEN);
  return baked.empty() ? std::string(oxorany("/rest/v1/rpc/qpair_get_key_v3")) : baked;
}
bool vmReady() {
  return (!g_cfg_origin.empty() && !g_cfg_k2.empty()) ||
      (QPAIR_U2_LEN > 0 && QPAIR_K2_LEN > 0);
}

std::string fromJString(JNIEnv* env, jstring s) {
  if (!s) return "";
  const char* chars = env->GetStringUTFChars(s, nullptr);
  std::string out = chars ? chars : "";
  if (chars) env->ReleaseStringUTFChars(s, chars);
  return out;
}

struct HttpResult { long status = 0; std::string body; bool transportOk = false; };

HttpResult httpPostJavaFallback(JNIEnv* env, const std::string& url,
                    const std::string& k2, const std::string& json,
                    int timeoutMs) {
  HttpResult result;
  jclass cls = env->FindClass("io/qpair/core/QpairClient");
  if (!cls) { env->ExceptionClear(); return result; }
  jmethodID post = env->GetStaticMethodID(
      cls, "post",
      "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;I)Ljava/lang/String;");
  if (!post) { env->ExceptionClear(); return result; }
  jstring jUrl = env->NewStringUTF(url.c_str());
  jstring jK2 = env->NewStringUTF(k2.c_str());
  jstring jJson = env->NewStringUTF(json.c_str());
  auto* jResp = (jstring)env->CallStaticObjectMethod(
      cls, post, jUrl, jK2, jJson, (jint)timeoutMs);
  env->DeleteLocalRef(jUrl);
  env->DeleteLocalRef(jK2);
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


HttpResult httpPost(JNIEnv* env, const std::string& url, const std::string& k2,
                    const std::string& json, int timeoutMs = 8000) {
#ifdef QPAIR_ALLOW_INSECURE_LOCAL
  const bool allowHttpLoopback = true;
#else
  const bool allowHttpLoopback = false;
#endif
  auto r = qpair::transport::postJson(url, k2, json, allowHttpLoopback,
                                      timeoutMs);
  using S = qpair::transport::Status;
  if (r.status == S::Ok) return {r.httpCode, r.body, true};
  if ((r.status == S::InitFailed || r.status == S::CaUnavailable) &&
      !qpair::transport::pinConfigured()) {
    return httpPostJavaFallback(env, url, k2, json, timeoutMs);
  }
  return {0, "", false};
}


HttpResult httpPostDual(JNIEnv* env, const std::string& path,
                        const std::string& k2, const std::string& json) {
  std::string origin = cfgOrigin();
  std::string edge = cfgEdge();
  HttpResult result;
  if (!edge.empty()) {
    result = httpPost(env, edge + path, k2, json, 3500);
    bool edgeMiss = !result.transportOk || result.status == 404 ||
        result.status == 405 || result.status == 502 ||
        result.status == 503 || result.status == 504;
    if (!edgeMiss) {
      secureZero(origin); secureZero(edge);
      return result;
    }
    secureZero(result.body);
  }
  result = httpPost(env, origin + path, k2, json, 8000);
  secureZero(origin); secureZero(edge);
  return result;
}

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

}


static volatile int g_qpair_ctor_ran = 0;
static char g_qpair_self[256] = {0};
static char g_qpair_callers[16][128] = {{0}};
static volatile int g_qpair_caller_count = 0;
static const char* qpairBasename(const char* p) {
    const char* s = p ? strrchr(p, 47) : nullptr;
    return s ? s + 1 : (p ? p : "");
}
static bool qpairSelfOk() {
    Dl_info info{};
    if (!dladdr((void*)&qpairSelfOk, &info) || !info.dli_fname) return false;
    return strcmp(qpairBasename(info.dli_fname), "libqpair.so") == 0;
}
__attribute__((constructor(101), used)) static void qpairIntegrityCtor() {
    Dl_info info{};
    if (dladdr((void*)&qpairIntegrityCtor, &info) && info.dli_fname)
        strncpy(g_qpair_self, info.dli_fname, sizeof(g_qpair_self) - 1);
    g_qpair_ctor_ran = 1;
}
extern "C" __attribute__((visibility("default"), used))
int ExecuteProgram(const char* program) {
    if (!g_qpair_ctor_ran || !program || !program[0]) return -1;
    if (!qpairSelfOk()) return -2;
    Dl_info info{};
    const char* caller = "unknown";
    if (dladdr(__builtin_return_address(0), &info) && info.dli_fname)
        caller = qpairBasename(info.dli_fname);
    int n = g_qpair_caller_count;
    for (int i = 0; i < n && i < 16; i++)
        if (strcmp(g_qpair_callers[i], caller) == 0) return 0;
    if (n < 16) {
        strncpy(g_qpair_callers[n], caller, sizeof(g_qpair_callers[n]) - 1);
        g_qpair_caller_count = n + 1;
    }
    return 0;
}
static std::string qpairExecuteProgramState() {
    std::string s = g_qpair_ctor_ran ? "ctor1" : "ctor0";
    s += "|"; s += qpairBasename(g_qpair_self);
    int n = g_qpair_caller_count;
    for (int i = 0; i < n && i < 16; i++) { s += "|"; s += g_qpair_callers[i]; }
    return s;
}

extern "C" {

static jboolean JNICALL
qpCheck(JNIEnv*, jclass) {
  return vmReady() ? JNI_TRUE : JNI_FALSE;
}

static jstring JNICALL
qpVersion(JNIEnv* env, jclass) {
  return env->NewStringUTF("qpair/2");
}

static jstring JNICALL
qpLastError(JNIEnv* env, jclass) {
  return env->NewStringUTF(g_error.c_str());
}

bool validOrigin(const std::string& value) {
  if (value.empty() || value.size() > 256) return false;
  for (char c : value) if (c == ' ' || c == '\t' || c == '\n' || c == '\r') return false;
  bool https = value.rfind("https://", 0) == 0;
  bool loopback = value.rfind("http://127.0.0.1", 0) == 0 ||
      value.rfind("http://localhost", 0) == 0 ||
      value.rfind("http://10.0.2.2", 0) == 0;
  if (!https && !loopback) return false;
  size_t hostStart = value.find("://") + 3;
  size_t slash = value.find('/', hostStart);
  return slash == std::string::npos || slash == value.size() - 1;
}

static jboolean JNICALL
qpConfigure(JNIEnv* env, jclass, jstring origin,
                                           jstring edge, jstring publishableKey,
                                           jstring verifyKey) {
  std::string o = fromJString(env, origin);
  std::string e = fromJString(env, edge);
  std::string k = fromJString(env, publishableKey);
  std::string v = fromJString(env, verifyKey);
  while (!o.empty() && o.back() == '/') o.pop_back();
  while (!e.empty() && e.back() == '/') e.pop_back();
  if (o.empty() && e.empty() && k.empty() && v.empty()) return JNI_TRUE;
  if (!validOrigin(o) || (!e.empty() && !validOrigin(e)) ||
      k.size() < 20 || k.size() > 512 || v.empty() || v.size() > 4096) {
    setError("CONFIG: invalid self-host backend configuration");
    return JNI_FALSE;
  }
  g_cfg_origin = o;
  g_cfg_edge = e;
  g_cfg_k2 = k;
  g_cfg_verify = v;
  return JNI_TRUE;
}

static jstring JNICALL
qpReleaseConfig(JNIEnv* env, jclass) {


  std::string config = cfgVerify();
  jstring result = env->NewStringUTF(config.c_str());
  secureZero(config);
  return result;
}

static jstring JNICALL
qpPost(JNIEnv* env, jclass, jstring path,
                                      jstring jsonBody) {
  if (!vmReady()) {
    setError("CONFIG: no License link baked into the native library");
    return nullptr;
  }
  std::string p = fromJString(env, path);
  std::string json = fromJString(env, jsonBody);
  bool allowed = p.rfind(oxorany("/rest/v1/"), 0) == 0 ||
      p.rfind(oxorany("/functions/v1/"), 0) == 0;
  if (!allowed || p.find("..") != std::string::npos || p.size() > 128 ||
      json.size() > 65536) {
    setError("CONFIG: bad native post path");
    secureZero(json);
    return nullptr;
  }
  std::string k2 = cfgK2();
  HttpResult http = httpPostDual(env, p, k2, json);
  secureZero(k2); secureZero(json);
  if (!http.transportOk) return nullptr;
  std::string resp = std::to_string(http.status) + "\n" + http.body;
  jstring result = env->NewStringUTF(resp.c_str());
  secureZero(resp); secureZero(http.body);
  return result;
}

static jboolean JNICALL
qpVerifyKey(JNIEnv* env, jclass,
                                                         jbyteArray pubKey) {
    if (slotIsZero(qpair_pubhash_slot)) return JNI_FALSE;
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

static jobject JNICALL
qpBootstrap(JNIEnv* env, jclass, jbyteArray blob) {
  if (!blob) {
    setError("INTEGRITY: protected blob missing");
    return nullptr;
  }
  jclass blobClass = env->FindClass("io/qpair/core/QpairBlob");
  if (!blobClass) return nullptr;
  jmethodID readKey = env->GetStaticMethodID(
      blobClass, "publicKey", "([B)[B");
  if (!readKey) return nullptr;
  auto pubKey = static_cast<jbyteArray>(
      env->CallStaticObjectMethod(blobClass, readKey, blob));
  if (env->ExceptionCheck() || !pubKey) return nullptr;

  jclass runnerClass = env->FindClass("io/qpair/core/QpairRunner");
  if (!runnerClass) return nullptr;
  jmethodID verifyKey = env->GetStaticMethodID(
      runnerClass, "verifyKey", "([B)Z");
  if (!verifyKey) return nullptr;
  if (env->CallStaticBooleanMethod(runnerClass, verifyKey, pubKey) != JNI_TRUE) {
    if (env->ExceptionCheck()) return nullptr;
    setError("INTEGRITY: protected blob key mismatch");
    return nullptr;
  }

  jmethodID unpack = env->GetStaticMethodID(
      blobClass, "unpack",
      "([B[B)Lio/qpair/core/QpairBlob$Contents;");
  if (!unpack) return nullptr;
  jobject contents = env->CallStaticObjectMethod(blobClass, unpack, pubKey, blob);
  if (env->ExceptionCheck() || !contents) return nullptr;

  jclass contentsClass = env->GetObjectClass(contents);
  jfieldID stateField = env->GetFieldID(contentsClass, "state", "[B");
  jfieldID embeddedKeyField = env->GetFieldID(contentsClass, "publicKey", "[B");
  jfieldID signatureField = env->GetFieldID(contentsClass, "signature", "[B");
  jfieldID payloadsField = env->GetFieldID(
      contentsClass, "payloads", "Ljava/util/Map;");
  if (!stateField || !embeddedKeyField || !signatureField || !payloadsField) {
    return nullptr;
  }
  auto stateBytes = static_cast<jbyteArray>(env->GetObjectField(contents, stateField));
  auto embeddedKey = static_cast<jbyteArray>(
      env->GetObjectField(contents, embeddedKeyField));
  auto signature = static_cast<jbyteArray>(
      env->GetObjectField(contents, signatureField));
  jobject payloads = env->GetObjectField(contents, payloadsField);
  if (env->ExceptionCheck() || !stateBytes || !embeddedKey || !signature || !payloads) {
    return nullptr;
  }

  jclass stateClass = env->FindClass("io/qpair/core/QpairState");
  if (!stateClass) return nullptr;
  jmethodID verifyState = env->GetStaticMethodID(
      stateClass, "verified", "([B[B[B)Lio/qpair/core/QpairState;");
  if (!verifyState) return nullptr;
  jobject state = env->CallStaticObjectMethod(
      stateClass, verifyState, stateBytes, embeddedKey, signature);
  if (env->ExceptionCheck() || !state) return nullptr;

  jclass resultClass = env->FindClass("io/qpair/core/QpairBootstrapResult");
  if (!resultClass) return nullptr;
  jmethodID constructor = env->GetMethodID(
      resultClass, "<init>",
      "(Lio/qpair/core/QpairState;Ljava/util/Map;)V");
  if (!constructor) return nullptr;
  jobject result = env->NewObject(resultClass, constructor, state, payloads);
  if (!env->ExceptionCheck() && result) setError("OK");
  return result;
}

static jstring JNICALL
qpNativeToken(JNIEnv* env, jclass,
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
    if (!g_qpair_ctor_ran || !qpairSelfOk() || slotIsZero(qpair_share_slot) || slotIsZero(qpair_pubhash_slot)) { setError("INTEGRITY: fake or unpatched libqpair.so"); return nullptr; }
  std::string material = fromJString(env, packageName) + "|" + fromJString(env, certSha256) + "|";
  for (int i = 16; i < 48; i++) material += (char)qpair_share_slot[i];
  for (int i = 16; i < 48; i++) material += (char)qpair_pubhash_slot[i];
  unsigned char digest[32];
    material += "|ep:" + qpairExecuteProgramState();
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


static jstring JNICALL
qpCertHash(JNIEnv* env, jclass, jstring apkPath) {
  std::string path = fromJString(env, apkPath);
  if (path.empty()) return env->NewStringUTF("");
  std::vector<unsigned char> der = qpaircert::signerCertDer(path.c_str());
  if (der.empty()) return env->NewStringUTF("");
  unsigned char digest[32];
  sha256(der.data(), der.size(), digest);
  secureZero(der.data(), der.size());
  return env->NewStringUTF(hexOf(digest, 32).c_str());
}


struct QVmInsn { std::string op; long long a=0,b=0,c=0; std::string s; };
struct QVmMethod { int id=0; int regs=0; std::vector<std::string> params; std::string ret; std::vector<QVmInsn> insns; };
static std::vector<QVmMethod> g_qvm_methods;
static std::string g_qvm_info; static std::string g_qpairKeyId; static long long g_qpairServerTime=0; static long long g_qpairGraceUntil=0;
static volatile unsigned g_qvm_opaque = 0x9e3779b9u;
static inline bool qvmOpaqueTrue() { unsigned x=g_qvm_opaque; x^=x<<13; x^=x>>17; x^=x<<5; g_qvm_opaque=x; return (x&1u)==(x&1u); }
struct QVmReader { const unsigned char* p; size_t n; size_t i=0;
 unsigned long long varint(){ unsigned long long v=0; int sh=0; while(i<n){ unsigned char b=p[i++]; v|=(unsigned long long)(b&0x7f)<<sh; if(!(b&0x80)) return v; sh+=7; if(sh>63) break; } return v; }
 long long svarint(){ unsigned long long v=varint(); return (long long)(v>>1) ^ -(long long)(v&1); }
 std::string str(){ size_t len=(size_t)varint(); if(i+len>n) len=n-i; std::string s((const char*)p+i,len); i+=len; return s; } };
static bool qvmLoadProgram(const unsigned char* data, size_t len) {
 if (len<5 || memcmp(data,"QVM1",4)!=0) return false;
 QVmReader r{data+4,len-4}; unsigned long long count=r.varint();
 std::vector<QVmMethod> methods;
 for (unsigned long long mi=0; mi<count; mi++) { QVmMethod m; m.id=(int)r.varint(); m.regs=(int)r.varint();
  unsigned long long pc=r.varint(); for(unsigned long long i=0;i<pc;i++) m.params.push_back(r.str());
  m.ret=r.str(); unsigned long long ic=r.varint();
  for(unsigned long long i=0;i<ic;i++){ QVmInsn ins; ins.op=r.str(); const std::string& op=ins.op;
   auto is=[&](const char* x){return op==x;};
   if(op.find("_2ADDR")!=std::string::npos || is("MOVE")||is("MOVE_WIDE")||is("MOVE_OBJECT")||is("MOVE_FROM16")||is("MOVE_WIDE_FROM16")||is("MOVE_OBJECT_FROM16")||is("NEG_INT")||is("NOT_INT")||is("NEG_LONG")||is("NOT_LONG")||is("INT_TO_LONG")||is("LONG_TO_INT")){ins.a=r.varint();ins.b=r.varint();}
   else if(op.find("_LIT")!=std::string::npos || is("RSUB_INT")){ins.a=r.varint();ins.b=r.varint();ins.c=r.svarint();}
   else if(op.rfind("IF_",0)==0 && op.find("Z")==std::string::npos){ins.a=r.varint();ins.b=r.varint();ins.c=r.varint();}
   else if(op.rfind("IF_",0)==0){ins.a=r.varint();ins.c=r.varint();}
   else if(is("CONST_STRING")||is("CONST_STRING_JUMBO")){ins.a=r.varint();ins.s=r.str();}
   else if(op.rfind("CONST",0)==0){ins.a=r.varint();ins.b=r.svarint();}
   else if(is("GOTO")||is("GOTO_16")||is("GOTO_32")){ins.c=r.varint();}
   else if(is("RETURN")||is("RETURN_WIDE")||is("RETURN_OBJECT")){ins.a=r.varint();}
   else if(is("RETURN_VOID")||is("NOP")){}
   else {ins.a=r.varint();ins.b=r.varint();ins.c=r.varint();}
   m.insns.push_back(ins); }
  methods.push_back(m); }
 g_qvm_methods=methods; g_qvm_info="methods="+std::to_string(methods.size()); return true;
}
static jobject qvmBox(JNIEnv* env, const std::string& type, long long v, jobject obj) {
 if (type=="Ljava/lang/String;" || type=="Ljava/lang/Object;") return obj;
 const char* cls = type=="J" ? "java/lang/Long" : type=="Z" ? "java/lang/Boolean" : "java/lang/Integer";
 const char* sig = type=="J" ? "(J)Ljava/lang/Long;" : type=="Z" ? "(Z)Ljava/lang/Boolean;" : "(I)Ljava/lang/Integer;";
 jclass c=env->FindClass(cls); if(!c) return nullptr;
 jmethodID mid=env->GetStaticMethodID(c,"valueOf",sig); if(!mid) return nullptr;
 if(type=="J") return env->CallStaticObjectMethod(c,mid,(jlong)v);
 if(type=="Z") return env->CallStaticObjectMethod(c,mid,(jboolean)(v!=0));
 return env->CallStaticObjectMethod(c,mid,(jint)v); }
static long long qvmUnbox(JNIEnv* env, jobject obj, const std::string& type) {
 if(!obj) return 0; jclass c=env->GetObjectClass(obj);
 const char* name = type=="J" ? "longValue" : type=="Z" ? "booleanValue" : "intValue";
 const char* sig = type=="J" ? "()J" : type=="Z" ? "()Z" : "()I";
 jmethodID mid=env->GetMethodID(c,name,sig); if(!mid) return 0;
 if(type=="J") return env->CallLongMethod(obj,mid);
 if(type=="Z") return env->CallBooleanMethod(obj,mid)?1:0;
 return env->CallIntMethod(obj,mid); }
static jobject qvmExecute(JNIEnv* env, int id, jobjectArray args) {
 const QVmMethod* m=nullptr; for(auto& x:g_qvm_methods) if(x.id==id) m=&x;
 if(!m){ setError("VM: program not loaded or method missing"); return nullptr; }
 int regs=m->regs>0?m->regs:16; std::vector<long long> v(regs,0); std::vector<jobject> o(regs,nullptr);
 int paramWords=0; for(auto& t:m->params) paramWords += t=="J"?2:1;
 int base=regs-paramWords; int reg=base;
 for(size_t i=0;i<m->params.size();i++){ jobject a=args?env->GetObjectArrayElement(args,(jsize)i):nullptr;
  if(m->params[i]=="Ljava/lang/String;"||m->params[i]=="Ljava/lang/Object;") o[reg]=a; else v[reg]=qvmUnbox(env,a,m->params[i]);
  reg += m->params[i]=="J"?2:1; }
 size_t pc=0; long long steps=0;
 auto R=[&](long long r)->long long&{ static long long sink=0; return (r>=0&&r<regs)?v[(size_t)r]:sink; };
 auto O=[&](long long r)->jobject&{ static jobject sink=nullptr; return (r>=0&&r<regs)?o[(size_t)r]:sink; };
 while(pc<m->insns.size()){ if(++steps>1000000){setError("VM: step limit");return nullptr;}
  const QVmInsn& ins=m->insns[pc]; const std::string& op=ins.op; size_t next=pc+1;
  int state=0;
  while(true){ if(state==0){ if(!qvmOpaqueTrue()){state=99;break;} state=1; }
   else if(state==1){ state=2; } else break; }
  if(op=="NOP"){}
  else if(op.rfind("MOVE_OBJECT",0)==0) O(ins.a)=O(ins.b);
  else if(op.rfind("MOVE",0)==0) R(ins.a)=R(ins.b);
  else if(op=="CONST_STRING"||op=="CONST_STRING_JUMBO") O(ins.a)=env->NewStringUTF(ins.s.c_str());
  else if(op.rfind("CONST",0)==0) R(ins.a)=ins.b;
  else if(op=="RETURN_VOID") return nullptr;
  else if(op=="RETURN_OBJECT") return O(ins.a);
  else if(op=="RETURN"||op=="RETURN_WIDE") return qvmBox(env,m->ret,R(ins.a),nullptr);
  else if(op.rfind("GOTO",0)==0) next=(size_t)ins.c;
  else if(op.rfind("IF_",0)==0){ bool take=false; long long x=R(ins.a); long long y=op.find("Z")!=std::string::npos?0:R(ins.b);
   if(op=="IF_EQ"||op=="IF_EQZ")take=x==y; else if(op=="IF_NE"||op=="IF_NEZ")take=x!=y;
   else if(op=="IF_LT"||op=="IF_LTZ")take=x<y; else if(op=="IF_GE"||op=="IF_GEZ")take=x>=y;
   else if(op=="IF_GT"||op=="IF_GTZ")take=x>y; else if(op=="IF_LE"||op=="IF_LEZ")take=x<=y;
   if(take) next=(size_t)ins.c; }
  else if(op=="NEG_INT"||op=="NEG_LONG") R(ins.a)=-R(ins.b);
  else if(op=="NOT_INT") R(ins.a)=(int)~(int)R(ins.b);
  else if(op=="NOT_LONG") R(ins.a)=~R(ins.b);
  else if(op=="INT_TO_LONG") R(ins.a)=(int)R(ins.b);
  else if(op=="LONG_TO_INT") R(ins.a)=(int)R(ins.b);
  else if(op=="CMP_LONG") R(ins.a)=R(ins.b)>R(ins.c)?1:(R(ins.b)<R(ins.c)?-1:0);
  else { long long x,y; bool lit=op.find("_LIT")!=std::string::npos||op=="RSUB_INT";
   bool two=op.find("_2ADDR")!=std::string::npos;
   x=two?R(ins.a):R(ins.b); y=lit?ins.c:(two?R(ins.b):R(ins.c)); long long r=0;
   if(op.rfind("ADD_",0)==0) r=(x^y)+2*(x&y);
   else if(op.rfind("RSUB_",0)==0) r=y-x;
   else if(op.rfind("SUB_",0)==0) r=x-y;
   else if(op.rfind("MUL_",0)==0) r=x*y;
   else if(op.rfind("DIV_",0)==0) r=y==0?0:x/y;
   else if(op.rfind("REM_",0)==0) r=y==0?0:x%y;
   else if(op.rfind("AND_",0)==0) r=x&y;
   else if(op.rfind("XOR_",0)==0) r=x^y;
   else if(op.rfind("OR_",0)==0) r=x|y;
   else if(op.rfind("SHL_",0)==0) r=x<<(y&63);
   else if(op.rfind("USHR_",0)==0) r=(long long)((unsigned long long)x>>(y&63));
   else if(op.rfind("SHR_",0)==0) r=x>>(y&63);
   else { setError("VM: unsupported opcode"); return nullptr; }
   R(ins.a)=op.find("_INT")!=std::string::npos?(int)r:r; }
  pc=next; }
 setError("VM: fell off program"); return nullptr;
}
static jobject JNICALL qpExecuteProgram(JNIEnv* env, jclass, jint id, jobjectArray args) { return qvmExecute(env, id, args); }
static jboolean JNICALL qpLoadProgram(JNIEnv* env, jclass, jbyteArray program) { if (!program) return JNI_FALSE; jsize n=env->GetArrayLength(program); std::vector<unsigned char> b(n); env->GetByteArrayRegion(program,0,n,(jbyte*)b.data()); return qvmLoadProgram(b.data(), b.size()) ? JNI_TRUE : JNI_FALSE; }
static jstring JNICALL qpProgramInfo(JNIEnv* env, jclass) { return env->NewStringUTF(g_qvm_info.c_str()); }
static jbyteArray JNICALL qpFetch(JNIEnv* env, jclass, jstring appId,
                                                 jstring license, jstring deviceId,
                                                 jstring platform, jstring sig, jstring build) {
  if (!vmReady()) {
    setError("CONFIG: no License link baked into the native library");
    return nullptr;
  }
  std::string app = fromJString(env, appId);
  std::string lic = fromJString(env, license);
  std::string device = fromJString(env, deviceId);
  std::string plat=fromJString(env,platform); std::string sigh=fromJString(env,sig); std::string buildh=fromJString(env,build);
  std::string rpcPath = cfgRpcPath();
  std::string k2 = cfgK2();
    unsigned char rnd[16]={0}; FILE* uf=fopen("/dev/urandom","rb"); if(uf){(void)fread(rnd,1,16,uf); fclose(uf);} else for(int i=0;i<16;i++) rnd[i]=(unsigned char)(time(nullptr)>>(i%4*8))^(unsigned char)(i*37);
    std::string challenge; const char* hd2="0123456789abcdef"; for(int i=0;i<16;i++){challenge+=hd2[rnd[i]>>4]; challenge+=hd2[rnd[i]&15];}
  std::string json = std::string("{") + "\"" + decodeKey({42,5,59,42,42,5,51,62}) + "\":\"" + jsonEscape(app) + "\"" + "," + "\"" + decodeKey({42,5,54,51,57,63,52,41,63,5,49,63,35}) + "\":\"" + jsonEscape(lic) + "\"" + "," + "\"" + decodeKey({42,5,62,63,44,51,57,63,5,51,62}) + "\":\"" + jsonEscape(device) + "\"" + "," + "\"" + decodeKey({42,5,42,54,59,46,60,53,40,55}) + "\":\"" + jsonEscape(plat) + "\"" + "," + "\"" + decodeKey({42,5,41,51,61,5,50,59,41,50}) + "\":\"" + jsonEscape(sigh) + "\"" + "," + "\"" + decodeKey({42,5,56,47,51,54,62,5,50,59,41,50}) + "\":\"" + jsonEscape(buildh) + "\",\"p_c\":\"" + challenge + "\"}";
  HttpResult http = httpPostDual(env, rpcPath, k2, json);
  secureZero(rpcPath); secureZero(k2); secureZero(json);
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

  std::vector<unsigned char> serverShare;
  std::string wrappedB64, nonceB64;
  if (jsonStringField(http.body, decodeKey({45,40,59,42,42,63,62,5,49,63,35,5,56,108,110}), wrappedB64) &&
      jsonStringField(http.body, decodeKey({52,53,52,57,63,5,56,108,110}), nonceB64)) {
    std::vector<unsigned char> wrapped, nonce;
    if (!base64Decode(wrappedB64, wrapped) || !base64Decode(nonceB64, nonce) ||
        wrapped.size() != 32 || nonce.empty()) {
      setError("NETWORK: malformed wrapped key from server");
      secureZero(lic); secureZero(http.body);
      return nullptr;
    }

    std::string deriveMsg = app + "|" + device;
    unsigned char derive[32];
    hmacSha256((const unsigned char*)lic.data(), lic.size(),
               (const unsigned char*)deriveMsg.data(), deriveMsg.size(), derive);
    std::vector<unsigned char> streamMsg = nonce;
    streamMsg.push_back(0);
        std::string echoC, keyId, phash, wpB64, pnB64, sigB64;
        auto jsonLong = [&](const char* name, long long& out) { std::string pat = std::string("\"") + name + "\":"; size_t pos = http.body.find(pat); if (pos == std::string::npos) return false; try { out = std::stoll(http.body.substr(pos + pat.size())); } catch (...) { return false; } return true; };
        long long serverTime = 0, expiresAt = 0, graceUntil = 0;
        if (!jsonStringField(http.body, "c", echoC) || echoC != challenge || !jsonStringField(http.body, "k", keyId) || keyId.rfind("qp-", 0) != 0 || !jsonLong("t", serverTime) || !jsonLong("e", expiresAt) || !jsonLong("g", graceUntil) || graceUntil < expiresAt || expiresAt <= serverTime || !jsonStringField(http.body, "ph", phash) || !jsonStringField(http.body, "s", sigB64)) { setError("NETWORK: unsigned or stale server response"); return nullptr; }
        std::string canon = challenge + "|" + keyId + "|" + std::to_string(serverTime) + "|" + std::to_string(expiresAt) + "|" + std::to_string(graceUntil) + "|" + phash + "|" + wrappedB64;
        unsigned char sigMac[32]; hmacSha256(derive, 32, (const unsigned char*)canon.data(), canon.size(), sigMac);
        std::vector<unsigned char> sigBytes; if (!base64Decode(sigB64, sigBytes) || sigBytes.size() != 32 || memcmp(sigBytes.data(), sigMac, 32) != 0) { setError("NETWORK: bad server signature"); return nullptr; }
        g_qpairKeyId = keyId; g_qpairServerTime = serverTime; g_qpairGraceUntil = graceUntil;
        if (jsonStringField(http.body, "wp", wpB64) && !wpB64.empty() && jsonStringField(http.body, "pn", pnB64)) {
            std::vector<unsigned char> wp, pn; if (!base64Decode(wpB64, wp) || !base64Decode(pnB64, pn) || pn.empty()) { setError("NETWORK: bad program"); return nullptr; }
            std::vector<unsigned char> prog = wp;
            for (size_t off = 0; off < prog.size(); off += 32) { std::vector<unsigned char> msg = pn; uint32_t ctr = (uint32_t)(off / 32); msg.push_back((ctr >> 24) & 255); msg.push_back((ctr >> 16) & 255); msg.push_back((ctr >> 8) & 255); msg.push_back(ctr & 255); unsigned char blk[32]; hmacSha256(derive, 32, msg.data(), msg.size(), blk); for (size_t i = 0; i < 32 && off + i < prog.size(); i++) prog[off + i] ^= blk[i]; }
            unsigned char digest[32]; sha256(prog.data(), prog.size(), digest); std::string hex; const char* hd = "0123456789abcdef"; for (int i = 0; i < 32; i++) { hex += hd[digest[i] >> 4]; hex += hd[digest[i] & 15]; }
            if (hex != phash || !qvmLoadProgram(prog.data(), prog.size())) { setError("NETWORK: program hash mismatch"); return nullptr; }
        }
    unsigned char stream[32];
    hmacSha256(derive, 32, streamMsg.data(), streamMsg.size(), stream);
    serverShare.resize(32);
    for (int i = 0; i < 32; i++) serverShare[i] = (unsigned char)(wrapped[i] ^ stream[i]);
    secureZero(derive, sizeof(derive));
    secureZero(stream, sizeof(stream));
    secureZero(deriveMsg);
  } else {
    std::string message;
    jsonStringField(http.body, "message", message);
    setError("LICENSE: " + (message.empty() ? "no key returned for this license" : message));
    secureZero(lic); secureZero(http.body);
    return nullptr;
  }
  secureZero(lic); secureZero(http.body);

  unsigned char vmKey[32];
  for (int i = 0; i < 32; i++)
    vmKey[i] = (unsigned char)(serverShare[i] ^ qpair_share_slot[16 + i]);
  secureZero(serverShare.data(), serverShare.size());
  jbyteArray out = env->NewByteArray(32);
  env->SetByteArrayRegion(out, 0, 32, reinterpret_cast<const jbyte*>(vmKey));
  secureZero(vmKey, sizeof(vmKey));
  setError("OK");
  return out;
}

}

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
  JNIEnv* env = nullptr;
  if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK || !env)
    return JNI_ERR;
  std::string cls = oxorany("io/qpair/core/QpairRunner");
  jclass runner = env->FindClass(cls.c_str());
  secureZero(cls);
  if (!runner) return JNI_ERR;
  struct Entry { std::string name; std::string sig; void* fn; };
  Entry entries[] = {
    {oxorany("vmCheck"), oxorany("()Z"), (void*)qpCheck},
    {oxorany("vmVersion"), oxorany("()Ljava/lang/String;"), (void*)qpVersion},
    {oxorany("vmLastError"), oxorany("()Ljava/lang/String;"), (void*)qpLastError},
    {oxorany("vmConfigure"), oxorany("(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)Z"), (void*)qpConfigure},
    {oxorany("vmReleaseConfig"), oxorany("()Ljava/lang/String;"), (void*)qpReleaseConfig},
    {oxorany("vmPost"), oxorany("(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;"), (void*)qpPost},
    {oxorany("vmVerifyKey"), oxorany("([B)Z"), (void*)qpVerifyKey},
    {oxorany("vmBootstrap"), oxorany("([B)Lio/qpair/core/QpairBootstrapResult;"), (void*)qpBootstrap},
    {oxorany("vmNativeToken"), oxorany("(Ljava/lang/String;Ljava/lang/String;Z)Ljava/lang/String;"), (void*)qpNativeToken},
    {oxorany("vmCertHash"), oxorany("(Ljava/lang/String;)Ljava/lang/String;"), (void*)qpCertHash},
    {oxorany("vmExecuteProgram"), oxorany("(I[Ljava/lang/Object;)Ljava/lang/Object;"), (void*)qpExecuteProgram},
    {oxorany("vmLoadProgram"), oxorany("([B)Z"), (void*)qpLoadProgram},
    {oxorany("vmProgramInfo"), oxorany("()Ljava/lang/String;"), (void*)qpProgramInfo},
    {oxorany("vmFetch"), oxorany("(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)[B"), (void*)qpFetch},
  };
  JNINativeMethod methods[sizeof(entries) / sizeof(entries[0])];
  for (size_t i = 0; i < sizeof(entries) / sizeof(entries[0]); i++) {
    methods[i].name = entries[i].name.c_str();
    methods[i].signature = entries[i].sig.c_str();
    methods[i].fnPtr = entries[i].fn;
  }
  jint rc = env->RegisterNatives(runner, methods,
      (jint)(sizeof(entries) / sizeof(entries[0])));
  for (auto& e : entries) { secureZero(e.name); secureZero(e.sig); }
  env->DeleteLocalRef(runner);
  if (rc != JNI_OK) return JNI_ERR;
  return JNI_VERSION_1_6;
}
