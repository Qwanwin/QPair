//
// Created by Qwanwin
//

package io.qpair.sample;

import android.app.Application;
import android.util.Log;

public class SampleApplication extends Application {
  @Override
  public void onCreate() {
    super.onCreate();
    Log.i("QPairSample", "QPAIR_SAMPLE_APP_OK");
  }
}
