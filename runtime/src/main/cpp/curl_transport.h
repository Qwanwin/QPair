//
// Created by Qwanwin
//

#pragma once


#include <string>

namespace qpair::transport {

enum class Status {
  Ok,
  InitFailed,
  CaUnavailable,
  TlsVerify,
  PinVerify,
  Network,
  TooLarge,
  InvalidUrl,
};

struct Result {
  Status status = Status::InitFailed;
  long httpCode = 0;
  std::string body;
};


bool pinConfigured();


Result postJson(const std::string& url, const std::string& k2Key,
                const std::string& jsonBody, bool allowHttpLoopback,
                long timeoutMs = 20000);

}
