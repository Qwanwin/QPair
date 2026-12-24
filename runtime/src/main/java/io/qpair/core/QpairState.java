//
// Created by Qwanwin
//

package io.qpair.core;

import java.io.ByteArrayInputStream;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.io.DataInputStream;
import java.util.ArrayList;
import java.util.List;


public final class QpairState {
  public final int version;
  public final String appId;
  public final String buildId;
  public final String packageName;
  public final String originalApplication;
  public final String originalLauncher;
  public final String originalAppComponentFactory;
  public final String certSha256;
  public final String buildHash;
  public final String requiredInstaller;
  public final boolean strict;
  public final boolean manualActivation;
  public final String methodVmMode;
  public final List<String> vmEntries;
  public final List<String> providerSpecs;
  public final String serverOrigin;
  public final String serverEdge;
  public final String publishableKey;
  public final String verifyKey;

  private QpairState(DataInputStream in) throws Exception {
    version = in.readInt();
    appId = in.readUTF();
    buildId = version >= 4 ? in.readUTF() : "";
    packageName = in.readUTF();
    originalApplication = in.readUTF();
    originalLauncher = in.readUTF();
    originalAppComponentFactory = in.readUTF();
    certSha256 = in.readUTF().trim().toLowerCase();
    buildHash = in.readUTF().trim().toLowerCase();
    requiredInstaller = in.readUTF().trim();
    strict = in.readBoolean();
    methodVmMode = in.readUTF();
    manualActivation = version >= 5 && in.readBoolean();
    vmEntries = readList(in);
    providerSpecs = readList(in);
    serverOrigin = version >= 6 ? in.readUTF() : "";
    serverEdge = version >= 6 ? in.readUTF() : "";
    publishableKey = version >= 6 ? in.readUTF() : "";
    verifyKey = version >= 6 ? in.readUTF() : "";
    if (in.available() != 0) throw new IllegalStateException("qpair state has trailing data");
    if (appId.trim().isEmpty()) throw new IllegalStateException("qpair state missing app id");
  }

  private static List<String> readList(DataInputStream in) throws Exception {
    int count = in.readInt();
    if (count < 0 || count > 4096) throw new IllegalStateException("qpair state list invalid");
    List<String> out = new ArrayList<>(count);
    for (int i = 0; i < count; i++) {
      String value = in.readUTF();
      if (value.isEmpty()) throw new IllegalStateException("qpair state entry empty");
      out.add(value);
    }
    return out;
  }


  public static QpairState verified(byte[] stateBytes, byte[] pubKeyBytes, byte[] signature)
      throws Exception {
    if (stateBytes == null || pubKeyBytes == null || signature == null) {
      throw new IllegalStateException("qpair state incomplete");
    }
    if (!QpairRunner.verifyKey(pubKeyBytes)) {
      throw new IllegalStateException("qpair state key mismatch (tampered native library?)");
    }
    PublicKey pub = KeyFactory.getInstance("EC")
        .generatePublic(new X509EncodedKeySpec(pubKeyBytes));
    Signature verifier = Signature.getInstance("SHA256withECDSA");
    verifier.initVerify(pub);
    verifier.update(stateBytes);
    if (!verifier.verify(signature)) {
      throw new IllegalStateException("qpair vm signature invalid (tampered vm?)");
    }
    QpairState state;
    try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(stateBytes))) {
      state = new QpairState(in);
    }
    if (state.version != 3 && state.version != 4 && state.version != 5 && state.version != 6) {
      throw new IllegalStateException("unsupported qpair state version " + state.version);
    }
    if (state.version >= 4 && state.buildId.isEmpty()) {
      throw new IllegalStateException("qpair state missing build registration id");
    }
    if (state.vmEntries.isEmpty()) {
      throw new IllegalStateException("qpair state has no vm");
    }
    return state;
  }
}
