//
// Created by Qwanwin
//

package io.qpair.sample;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.util.Log;

public class SampleProvider extends ContentProvider {
  @Override public boolean onCreate() {
    Log.i("QPairSample", "QPAIR_SAMPLE_PROVIDER_OK");
    return true;
  }

  @Override
  public Cursor query(Uri uri, String[] projection, String selection,
                      String[] selectionArgs, String sortOrder) {
    return new MatrixCursor(projection == null ? new String[0] : projection);
  }

  @Override public String getType(Uri uri) { return null; }
  @Override public Uri insert(Uri uri, ContentValues values) { return null; }
  @Override public int delete(Uri uri, String selection, String[] args) { return 0; }
  @Override
  public int update(Uri uri, ContentValues values, String selection, String[] args) {
    return 0;
  }
}
