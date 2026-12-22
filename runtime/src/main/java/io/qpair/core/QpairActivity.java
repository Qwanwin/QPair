package io.qpair.core;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.util.Log;

/**
 * PairIP-style startup gate. The packer renames the original
 * MAIN/LAUNCHER activity to this class (keeping its intent-filter and
 * exported flag) and records the original class in the signed vm.
 * When the vm loaded in {@link Qpair}, this forwards the
 * launch intent to the real activity; otherwise it routes to the license
 * activity instead of crashing with ClassNotFound.
 */
public class QpairActivity extends Activity {
  @Override
  protected void onCreate(Bundle savedInstanceState) {
    super.onCreate(savedInstanceState);
    if (Qpair.vmReady && Qpair.state != null
        && !Qpair.state.originalLauncher.isEmpty()) {
      Intent target = new Intent(getIntent());
      target.setClassName(getPackageName(), Qpair.state.originalLauncher);
      target.addFlags(Intent.FLAG_ACTIVITY_FORWARD_RESULT);
      Log.i("QpairRunner", "startup -> " + Qpair.state.originalLauncher);
      startActivity(target);
    } else {
      Intent license = new Intent(this, QpairGateActivity2.class);
      if (Qpair.failureMessage != null) {
        license.putExtra(QpairGateActivity2.EXTRA_ERROR,
            Qpair.failureMessage);
      }
      if (getIntent() != null && (getApplicationInfo().flags&android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE)!=0&&getIntent().hasExtra(QpairGateActivity2.EXTRA_TEST_LICENSE)) license.putExtra(QpairGateActivity2.EXTRA_TEST_LICENSE, getIntent().getStringExtra(QpairGateActivity2.EXTRA_TEST_LICENSE)); startActivity(license);
    }
    finish();
  }
}
