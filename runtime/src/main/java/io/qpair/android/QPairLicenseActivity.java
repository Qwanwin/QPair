package io.qpair.android;

import android.app.Activity;
import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.os.Bundle;
import android.text.InputType;
import android.view.Gravity;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

/**
 * License gate shown when the payload cannot be unlocked yet (no license,
 * rejected license, network failure, integrity failure). Entering a license
 * stores it KeyStore-encrypted and restarts the process, so the full
 * PairIP-style stub flow runs again from {@code attachBaseContext}.
 */
public final class QPairLicenseActivity extends Activity {
  public static final String EXTRA_ERROR = "io.qpair.ERROR";
  /** Test hook: only honored when the app is debuggable (emulator VM test). */
  public static final String EXTRA_TEST_LICENSE = "qpair_license";

  @Override protected void onCreate(Bundle saved) {
    super.onCreate(saved); getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE);
    if ((getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0
        && getIntent() != null && getIntent().hasExtra(EXTRA_TEST_LICENSE)) {
      String testLicense=(getApplicationInfo().flags&android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE)!=0?getIntent().getStringExtra(EXTRA_TEST_LICENSE):null;
      if (testLicense != null && !testLicense.trim().isEmpty()) {
        QPairStore.saveLicense(this, testLicense.trim());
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
    title.setText("License required");
    title.setTextSize(22f);
    root.addView(title);
    TextView message = new TextView(this);
    message.setText(error == null || error.isEmpty()
        ? "Enter your license key to activate this app on this device."
        : error);
    root.addView(message);
    EditText input=new EditText(this); input.setInputType(android.text.InputType.TYPE_CLASS_TEXT|android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD); input.setSaveEnabled(false);
    input.setHint("License key");
    input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
    root.addView(input);
    Button activate = new Button(this);
    activate.setText("Activate");
    activate.setOnClickListener(v -> {
      String license = input.getText().toString().trim();
      if (license.isEmpty()) {
        input.setError("License key required");
        return;
      }
      QPairStore.saveLicense(this, license);
      activateAndLaunch();
    });
    root.addView(activate);
    Button retry = new Button(this);
    retry.setText("Retry");
    retry.setOnClickListener(v -> activateAndLaunch());
    root.addView(retry);
    setContentView(root);
  }

  private void activateAndLaunch() { new Thread(() -> { boolean ok = QPairApplication.retryUnlock(this); runOnUiThread(() -> { if (ok) { Intent launch = new Intent(this, QPairStartupActivity.class); launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK); startActivity(launch); } else { Intent license = new Intent(this, QPairLicenseActivity.class); license.putExtra(EXTRA_ERROR, QPairApplication.failureMessage); startActivity(license); } finish(); }); }).start(); } private void restartApp() {
    Intent launch = new Intent(this, QPairStartupActivity.class);
    launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK);
    PendingIntent pending = PendingIntent.getActivity(this, 0x5150, launch,
        PendingIntent.FLAG_CANCEL_CURRENT | PendingIntent.FLAG_IMMUTABLE);
    AlarmManager alarms = (AlarmManager) getSystemService(Context.ALARM_SERVICE);
    if (alarms != null) alarms.set(AlarmManager.RTC, System.currentTimeMillis() + 300, pending);
    finishAffinity();
    System.exit(0);
  }
}
