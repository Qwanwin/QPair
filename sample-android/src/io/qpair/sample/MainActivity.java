package io.qpair.sample;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.view.Gravity;
import android.widget.TextView;

public class MainActivity extends Activity {
  @Override
  protected void onCreate(Bundle savedInstanceState) {
    super.onCreate(savedInstanceState);
    TextView view = new TextView(this);
    view.setText("QPAIR_SAMPLE_OK");
    view.setTextSize(24);
    view.setGravity(Gravity.CENTER);
    setContentView(view);
    Log.i("QPairSample", "QPAIR_SAMPLE_OK app=" + getApplication().getClass().getName());
  }
}
