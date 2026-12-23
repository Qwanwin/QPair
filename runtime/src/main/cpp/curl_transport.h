#pragma once
// Native HTTPS transport (static libcurl + mbedTLS, linked into libqpair.so).
// The endpoint, paths, headers and body stay in native code; the curl path
// never hands the URL to Java. See docs/native-curl.md for the fallback matrix.
#include <string>

namespace qpair::transport {

enum class Status {
  Ok,             // HTTP response received (any status code), body filled
  InitFailed,     // curl could not start; request was NOT sent (fallback-safe)
  CaUnavailable,  // Android system CA store unreadable; NOT sent (fallback-safe)
  TlsVerify,      // certificate/hostname verification failed; fail closed
  PinVerify,      // SPKI pin mismatch; fail closed
  Network,        // DNS/connect/timeout/reset; may have reached server, no retry
  TooLarge,       // response exceeded cap; fail closed
  InvalidUrl,     // non-HTTPS (or non-loopback http in test builds); fail closed
};

struct Result {
  Status status = Status::InitFailed;
  long httpCode = 0;
  std::string body;
};

// True when a build-time SPKI pin (QPAIR_TLS_PIN) is compiled in. When true,
// callers must not fall back to any other transport.
bool pinConfigured();

// POST jsonBody to url with the same headers the Java transport used
// (Content-Type/Accept: application/json, apikey + Authorization: Bearer k2).
// allowHttpLoopback must be true only for QPAIR_TEST_ENDPOINT test builds.
Result postJson(const std::string& url, const std::string& k2Key,
                const std::string& jsonBody, bool allowHttpLoopback);

}  // namespace qpair::transport
