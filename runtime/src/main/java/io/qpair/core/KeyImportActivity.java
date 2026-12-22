package io.qpair.core;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;

public final class KeyImportActivity extends Activity {
    @Override protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Intent next = new Intent(this, LicenseActivity.class);
        if (getIntent() != null && getIntent().getExtras() != null) {
            next.putExtras(getIntent().getExtras());
        }
        startActivity(next);
        finish();
    }
}
