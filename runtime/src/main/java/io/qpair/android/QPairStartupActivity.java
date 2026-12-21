package io.qpair.android;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.util.Log;

/**
 * PairIP-style startup gate. The packer renames the original
 * MAIN/LAUNCHER activity to this class (keeping its intent-filter and
 * exported flag) and records the original class in the signed config.
 * When the payload loaded in {@link QPairApplication}, this forwards the
 * launch intent to the real activity; otherwise it routes to the license
 * activity instead of crashing with ClassNotFound.
 */
public class QPairStartupActivity extends Activity {
  @Override
  protected void onCreate(Bundle savedInstanceState) {
    super.onCreate(savedInstanceState);
    if (QPairApplication.payloadReady && QPairApplication.config != null
        && !QPairApplication.config.originalLauncher.isEmpty()) {
      Intent target = new Intent(getIntent());
      target.setClassName(getPackageName(), QPairApplication.config.originalLauncher);
      target.addFlags(Intent.FLAG_ACTIVITY_FORWARD_RESULT);
      Log.i("QPair", "startup -> " + QPairApplication.config.originalLauncher);
      startActivity(target);
    } else {
      Intent license = new Intent(this, QPairLicenseActivity.class);
      if (QPairApplication.failureMessage != null) {
        license.putExtra(QPairLicenseActivity.EXTRA_ERROR,
            QPairApplication.failureMessage);
      }
      if (getIntent() != null && (getApplicationInfo().flags&android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE)!=0&&getIntent().hasExtra(QPairLicenseActivity.EXTRA_TEST_LICENSE)) license.putExtra(QPairLicenseActivity.EXTRA_TEST_LICENSE, getIntent().getStringExtra(QPairLicenseActivity.EXTRA_TEST_LICENSE)); startActivity(license);
    }
    finish();
  }
}
