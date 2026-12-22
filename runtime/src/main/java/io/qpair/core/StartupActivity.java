package io.qpair.core;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.util.Log;

/**
 * PairIP-style startup gate. The packer renames the original
 * MAIN/LAUNCHER activity to this class (keeping its intent-filter and
 * exported flag) and records the original class in the signed vm.
 * When the vm loaded in {@link KeyImportApplication}, this forwards the
 * launch intent to the real activity; otherwise it routes to the license
 * activity instead of crashing with ClassNotFound.
 */
public class StartupActivity extends Activity {
  @Override
  protected void onCreate(Bundle savedInstanceState) {
    super.onCreate(savedInstanceState);
    if (KeyImportApplication.vmReady && KeyImportApplication.state != null
        && !KeyImportApplication.state.originalLauncher.isEmpty()) {
      Intent target = new Intent(getIntent());
      target.setClassName(getPackageName(), KeyImportApplication.state.originalLauncher);
      target.addFlags(Intent.FLAG_ACTIVITY_FORWARD_RESULT);
      Log.i("VMRunner", "startup -> " + KeyImportApplication.state.originalLauncher);
      startActivity(target);
    } else {
      Intent license = new Intent(this, LicenseActivity.class);
      if (KeyImportApplication.failureMessage != null) {
        license.putExtra(LicenseActivity.EXTRA_ERROR,
            KeyImportApplication.failureMessage);
      }
      if (getIntent() != null && (getApplicationInfo().flags&android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE)!=0&&getIntent().hasExtra(LicenseActivity.EXTRA_TEST_LICENSE)) license.putExtra(LicenseActivity.EXTRA_TEST_LICENSE, getIntent().getStringExtra(LicenseActivity.EXTRA_TEST_LICENSE)); startActivity(license);
    }
    finish();
  }
}
