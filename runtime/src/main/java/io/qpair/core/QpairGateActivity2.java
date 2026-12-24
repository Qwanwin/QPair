//
// Created by Qwanwin
//

package io.qpair.core;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.os.Bundle;
import android.text.InputType;
import android.view.Gravity;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;


public final class QpairGateActivity2 extends Activity {
  public static final String EXTRA_ERROR = "io.qpair.ERROR";

  public static final String EXTRA_TEST_LICENSE = "qpair_license";

  @Override protected void onCreate(Bundle saved) {
    super.onCreate(saved); getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE);
    if ((getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0
        && getIntent() != null && getIntent().hasExtra(EXTRA_TEST_LICENSE)) {
      String testLicense=(getApplicationInfo().flags&android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE)!=0?getIntent().getStringExtra(EXTRA_TEST_LICENSE):null;
      if (testLicense != null && !testLicense.trim().isEmpty()) {
        VMStore.saveLicense(this, testLicense.trim());
        activateAndLaunch();
        return;
      }
    }
    String error = getIntent() == null ? null : getIntent().getStringExtra(EXTRA_ERROR);
    LinearLayout root = new LinearLayout(this);
    root.setOrientation(LinearLayout.VERTICAL);
    root.setGravity(Gravity.CENTER);
    int pad = (int) (24 * getResources().getDisplayMetrics().density);
    root.setPadding(pad, pad, pad, pad);
    TextView title = new TextView(this);
    title.setText("App activation");
    title.setTextSize(22f);
    root.addView(title);
    TextView message = new TextView(this);
    message.setText(friendlyMessage(error));
    root.addView(message);
    if (Qpair.state != null && Qpair.state.manualActivation) {
      EditText input = new EditText(this);
      input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
      input.setSaveEnabled(false);
      input.setHint("License key");
      root.addView(input);
      Button activate = new Button(this);
      activate.setText("Activate");
      activate.setOnClickListener(v -> {
        String license = input.getText().toString().trim();
        if (license.isEmpty()) {
          input.setError("License key required");
          return;
        }
        VMStore.saveLicense(this, license);
        activateAndLaunch();
      });
      root.addView(activate);
    }
    Button retry = new Button(this);
    retry.setText("Retry");
    retry.setOnClickListener(v -> activateAndLaunch());
    root.addView(retry);
    setContentView(root);
  }

  private static String friendlyMessage(String error) {
    if (error == null || error.isEmpty()) {
      return "This app could not activate automatically. Check your connection and retry.";
    }
    if (error.startsWith("SETUP:")) {
      return "This app is not configured for activation yet. Contact the app provider.";
    }
    if (error.startsWith("NETWORK:")) {
      return "Activation is temporarily unavailable. Check your connection and retry.";
    }
    if (error.startsWith("INTEGRITY:") || error.startsWith("integrity")) {
      return "This app could not pass its security checks. Reinstall it from the app provider.";
    }
    return "This app could not activate on this device. Contact the app provider.";
  }

  private final java.util.concurrent.atomic.AtomicBoolean activating =
      new java.util.concurrent.atomic.AtomicBoolean();

  private void activateAndLaunch() {


    if (!activating.compareAndSet(false, true)) return;
    new Thread(() -> {
      boolean ok = Qpair.retryUnlock(this);
      runOnUiThread(() -> {
        if (ok) {
          Intent launch = new Intent(this, QpairActivity.class);
          launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK);
          startActivity(launch);
        } else {
          Intent retry = new Intent(this, QpairGateActivity2.class);
          retry.putExtra(EXTRA_ERROR, Qpair.failureMessage);
          startActivity(retry);
        }
        finish();
      });
    }).start();
  }
}
