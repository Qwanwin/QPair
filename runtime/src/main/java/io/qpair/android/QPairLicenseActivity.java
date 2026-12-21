package io.qpair.android;

import android.app.Activity;
import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.text.InputType;
import android.view.Gravity; import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

/**
 * PairIP-style license activity, inserted into the manifest by the packer
 * ({@code exported=false}). The license is entered by the user, stored
 * encrypted via AndroidKeyStore, and verified by the Supabase RPC through
 * the native layer on the next process start. It is never baked into the
 * APK/APKS, so a leaked APK alone cannot activate.
 *
 * <p>For automated VM/emulator tests only, a debuggable build also accepts
 * {@code --es qpair_license <key>} as an intent extra. Release builds
 * ignore it.
 */
public class QPairLicenseActivity extends Activity {
  static final String EXTRA_ERROR = "qpair_error";

  @Override
  protected void onCreate(Bundle savedInstanceState) {
    super.onCreate(savedInstanceState);

    if (QPairApplication.isDebuggable(this)) {
      String extra = getIntent().getStringExtra("qpair_license");
      if (extra != null && !extra.trim().isEmpty()) {
        QPairStore.saveLicense(this, extra.trim());
        restartApp();
        return;
      }
    }

    int pad = (int) (24 * getResources().getDisplayMetrics().density);
    LinearLayout root = new LinearLayout(this);
    root.setOrientation(LinearLayout.VERTICAL);
    root.setGravity(Gravity.CENTER_VERTICAL);
    root.setPadding(pad, pad, pad, pad);

    TextView title = new TextView(this);
    title.setText("License activation");
    title.setTextSize(22);
    root.addView(title);

    TextView message = new TextView(this);
    String error = getIntent().getStringExtra(EXTRA_ERROR);
    message.setText(error == null || error.startsWith("LICENSE:")
        ? "Enter your license key to activate this app on this device."
        : "Activation check failed:\n" + error
            + "\n\nCheck your connection, or enter a different license key.");
    message.setPadding(0, pad / 2, 0, pad / 2);
    root.addView(message);

    EditText input = new EditText(this);
    input.setHint("License key");
    input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
    input.setSingleLine(true);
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
      restartApp();
    });
    root.addView(activate);

    Button retry = new Button(this);
    retry.setText("Retry");
    retry.setOnClickListener(v -> restartApp());
    root.addView(retry);

    setContentView(root);
  }

  /** Restart the process so the payload loads from attachBaseContext. */
  private void restartApp() {
    Intent launch = new Intent(this, QPairStartupActivity.class);
    launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK);
    PendingIntent pending = PendingIntent.getActivity(
        this, 0, launch,
        PendingIntent.FLAG_CANCEL_CURRENT | PendingIntent.FLAG_IMMUTABLE);
    AlarmManager alarm = (AlarmManager) getSystemService(Context.ALARM_SERVICE);
    if (alarm != null) {
      alarm.set(AlarmManager.RTC, System.currentTimeMillis() + 150, pending);
    }
    finish();
    Runtime.getRuntime().exit(0);
  }
}
