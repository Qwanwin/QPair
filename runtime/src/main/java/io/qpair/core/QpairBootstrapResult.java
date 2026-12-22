package io.qpair.core;

import java.util.Map;

/** Verified bootstrap configuration and encrypted payloads returned by the native gate. */
public final class QpairBootstrapResult {
  public final QpairState state;
  public final Map<String, byte[]> payloads;

  public QpairBootstrapResult(QpairState state, Map<String, byte[]> payloads) {
    if (state == null || payloads == null) {
      throw new IllegalArgumentException("incomplete bootstrap result");
    }
    this.state = state;
    this.payloads = payloads;
  }
}
