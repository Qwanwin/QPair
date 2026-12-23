#include "curl_transport.h"

#include <curl/curl.h>
#include <dirent.h>
#include <sys/stat.h>

#include <cstdio>
#include <cstring>
#include <mutex>

namespace qpair::transport {
namespace {

constexpr size_t kMaxResponseBytes = 1u << 20;  // 1 MiB, pairing JSON is tiny
constexpr const char* kAndroidCaDir = "/system/etc/security/cacerts";

void wipe(std::string& s) {
  if (!s.empty()) {
    volatile char* p = s.data();
    for (size_t i = 0; i < s.size(); ++i) p[i] = 0;
  }
  s.clear();
}

bool startsWith(const std::string& s, const char* prefix) {
  return s.rfind(prefix, 0) == 0;
}

bool isLoopbackHttp(const std::string& url) {
  return startsWith(url, "http://127.0.0.1") ||
         startsWith(url, "http://localhost") ||
         startsWith(url, "http://[::1]") || startsWith(url, "http://10.0.2.2");  // emulator host, test builds only
}

// CA trust comes from the Android system store, read natively at runtime:
// zero consumer setup, no bundled CA file to go stale, roots update with the
// OS. The PEM files are concatenated once and handed to libcurl as an
// in-memory blob (CURLOPT_CAINFO_BLOB, supported by the mbedTLS backend).
// User-installed CAs are intentionally NOT trusted.
const std::string& systemCaBundle() {
  static std::string bundle;
  static std::once_flag once;
  std::call_once(once, [] {
    DIR* dir = opendir(kAndroidCaDir);
    if (!dir) return;
    std::string out;
    int certs = 0;
    while (dirent* e = readdir(dir)) {
      if (e->d_name[0] == '.') continue;
      std::string path = std::string(kAndroidCaDir) + "/" + e->d_name;
      struct stat st;
      if (stat(path.c_str(), &st) != 0 || !S_ISREG(st.st_mode) ||
          st.st_size <= 0 || st.st_size > 65536) continue;
      FILE* f = fopen(path.c_str(), "rb");
      if (!f) continue;
      std::string pem(static_cast<size_t>(st.st_size), '\0');
      size_t got = fread(pem.data(), 1, pem.size(), f);
      fclose(f);
      pem.resize(got);
      if (pem.find("BEGIN CERTIFICATE") == std::string::npos) continue;
      out += pem;
      out += '\n';
      ++certs;
      if (out.size() > (2u << 20)) break;
    }
    closedir(dir);
    if (certs >= 10) bundle = std::move(out);  // else leave empty: fail closed
  });
  return bundle;
}

struct Sink {
  std::string body;
  bool tooLarge = false;
};

size_t writeCb(char* ptr, size_t size, size_t nmemb, void* userdata) {
  auto* sink = static_cast<Sink*>(userdata);
  size_t len = size * nmemb;
  if (sink->body.size() + len > kMaxResponseBytes) {
    sink->tooLarge = true;
    return 0;
  }
  sink->body.append(ptr, len);
  return len;
}

}  // namespace

bool pinConfigured() {
#ifdef QPAIR_TLS_PIN
  return std::strlen(QPAIR_TLS_PIN) > 0;
#else
  return false;
#endif
}

Result postJson(const std::string& url, const std::string& k2Key,
                const std::string& jsonBody, bool allowHttpLoopback) {
  Result result;
  const bool https = startsWith(url, "https://");
  if (!https && !(allowHttpLoopback && isLoopbackHttp(url))) {
    result.status = Status::InvalidUrl;
    return result;
  }

  static std::once_flag globalOnce;
  static bool globalOk = false;
  std::call_once(globalOnce,
                 [] { globalOk = curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK; });
  if (!globalOk) {
    result.status = Status::InitFailed;
    return result;
  }

  const std::string& ca = systemCaBundle();
  if (https && ca.empty()) {
    result.status = Status::CaUnavailable;
    return result;
  }

  CURL* curl = curl_easy_init();
  if (!curl) {
    result.status = Status::InitFailed;
    return result;
  }

  std::string apikeyHeader = "apikey: " + k2Key;
  std::string authHeader = "Authorization: Bearer " + k2Key;
  curl_slist* headers = nullptr;
  headers = curl_slist_append(headers, "Content-Type: application/json");
  headers = curl_slist_append(headers, "Accept: application/json");
  headers = curl_slist_append(headers, apikeyHeader.c_str());
  headers = curl_slist_append(headers, authHeader.c_str());
  headers = curl_slist_append(headers, "Expect:");

  Sink sink;
  curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
  curl_easy_setopt(curl, CURLOPT_POST, 1L);
  curl_easy_setopt(curl, CURLOPT_POSTFIELDS, jsonBody.data());
  curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE,
                   static_cast<long>(jsonBody.size()));
  curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
  curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, writeCb);
  curl_easy_setopt(curl, CURLOPT_WRITEDATA, &sink);
  curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
  curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR,
                   allowHttpLoopback ? "https,http" : "https");
  curl_easy_setopt(curl, CURLOPT_HTTP_VERSION, CURL_HTTP_VERSION_1_1);
  curl_easy_setopt(curl, CURLOPT_ACCEPT_ENCODING, "identity");
  curl_easy_setopt(curl, CURLOPT_USERAGENT, "QPair");
  curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 10L);
  curl_easy_setopt(curl, CURLOPT_TIMEOUT, 20L);
  // Certificate verification is never optional.
  curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
  curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
  curl_easy_setopt(curl, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);
  if (https) {
    curl_blob blob{const_cast<char*>(ca.data()), ca.size(), CURL_BLOB_COPY};
    curl_easy_setopt(curl, CURLOPT_CAINFO_BLOB, &blob);
#ifdef QPAIR_TLS_PIN
    if (pinConfigured())
      curl_easy_setopt(curl, CURLOPT_PINNEDPUBLICKEY, QPAIR_TLS_PIN);
#endif
  }

  CURLcode rc = curl_easy_perform(curl);
  long code = 0;
  curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
  result.httpCode = code;

  curl_slist_free_all(headers);
  curl_easy_cleanup(curl);
  wipe(apikeyHeader);
  wipe(authHeader);

  if (rc == CURLE_OK) {
    result.status = Status::Ok;
    result.body = (code == 204) ? "{}" : std::move(sink.body);
    return result;
  }
  wipe(sink.body);
  switch (rc) {
    case CURLE_PEER_FAILED_VERIFICATION:
    case CURLE_SSL_CERTPROBLEM:
    case CURLE_SSL_CACERT_BADFILE:
    case CURLE_SSL_ISSUER_ERROR:
      result.status = Status::TlsVerify;
      break;
    case CURLE_SSL_PINNEDPUBKEYNOTMATCH:
      result.status = Status::PinVerify;
      break;
    case CURLE_URL_MALFORMAT:
    case CURLE_UNSUPPORTED_PROTOCOL:
      result.status = Status::InvalidUrl;
      break;
    case CURLE_WRITE_ERROR:
      result.status = sink.tooLarge ? Status::TooLarge : Status::Network;
      break;
    case CURLE_FAILED_INIT:
    case CURLE_OUT_OF_MEMORY:
      result.status = Status::InitFailed;
      break;
    default:
      result.status = Status::Network;
      break;
  }
  return result;
}

}  // namespace qpair::transport
