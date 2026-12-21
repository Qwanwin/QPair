package io.qpair.android;

import android.app.Activity;
import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

/**
 * PairIP-style license activity, inserted into the packed manifest
 * ({@code exported=false}). The license is stored AES-GCM encrypted via
 * AndroidKeyStore and verified by the native layer on the next process
 * start; it is never baked into the APK/APKS, so a leaked APK alone
 * cannot activate.
 *
 * <p>For automated VM/emulator tests only, a debuggable build also accepts
 * {@code --es qpair_license <key>} on the launch intent. Release builds
 * ignore that extra (checked against FLAG_DEBUGGABLE).
 *
 * <p>No lambdas here: the stub is compiled with javac -bootclasspath
 * android.jar, whose stubs lack LambdaMetafactory.
 */
public final class QPairLicenseActivity extends Activity {

  @Override
  protected void onCreate(Bundle savedInstanceState) {
    super.onCreate(savedInstanceState);
    String error = getIntent() == null ? null : getIntent().getStringExtra("qpair_error");
    boolean debuggable = (getApplicationInfo().flags & android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0;
    if (debuggable && getIntent() != null) {
      String testLicense = getIntent().getStringExtra("qpair_license");
      if (testLicense != null && !testLicense.trim().isEmpty()) {
        QPairStore.put(this, "license", testLicense.trim());
        restartApp();
        return;
      }
    }
    int pad = (int) (24 * getResources().getDisplayMetrics().density);
    LinearLayout root = new LinearLayout(this);
    root.setOrientation(LinearLayout.VERTICAL);
    root.setGravity(Gravity.CENTER);
    root.setPadding(pad, pad, pad, pad);
    TextView title = new TextView(this);
    title.setText("License required");
    title.setTextSize(22);
    title.setGravity(Gravity.CENTER);
    root.addView(title);
    TextView message = new TextView(this);
    message.setGravity(Gravity.CENTER);
    message.setText(error == null || error.isEmpty()
        ? "This app is protected by QPair. Enter your license key to activate it on this device."
        : error);
    root.addView(message);
    final EditText input = new EditText(this);
    input.setHint("License key");
    input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
    input.setSingleLine(true);
    root.addView(input);
    Button activate = new Button(this);
    activate.setText("Activate");
    activate.setOnClickListener(new View.OnClickListener() {
      public void onClick(View v) {
        String license = input.getText().toString().trim();
        if (license.isEmpty()) {
          input.setError("Enter a license key");
          return;
        }
        QPairStore.put(QPairLicenseActivity.this, "license", license);
        restartApp();
      }
    });
    root.addView(activate);
    Button retry = new Button(this);
    retry.setText("Retry");
    retry.setOnClickListener(new View.OnClickListener() {
      public void onClick(View v) { restartApp(); }
    });
    root.addView(retry);
    setContentView(root);
  }

  private void restartApp() {
    Intent launch = new Intent(this, QPairStartupActivity.class);
    launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK);
    PendingIntent pending = PendingIntent.getActivity(this, 0x5150, launch,
        PendingIntent.FLAG_CANCEL_CURRENT | PendingIntent.FLAG_IMMUTABLE);
    AlarmManager alarms = (AlarmManager) getSystemService(Context.ALARM_SERVICE);
    if (alarms != null) {
      alarms.set(AlarmManager.RTC, System.currentTimeMillis() + 300, pending);
    } else {
      startActivity(launch);
    }
    finishAffinity();
    System.exit(0);
  }
}
