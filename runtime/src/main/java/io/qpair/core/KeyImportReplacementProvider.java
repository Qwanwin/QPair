package io.qpair.core;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.pm.ProviderInfo;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.Bundle;
import android.util.Log;

/**
 * Content providers are instantiated before {@code Application.onCreate},
 * so an encrypted provider class would crash the process before the
 * license activity could ever show. The packer renames every provider to
 * this proxy and records {@code authority|originalClass} in the signed
 * state. Once the vm is loaded the proxy creates and delegates to
 * the real provider; before activation it answers with empty results.
 */
public class KeyImportReplacementProvider extends ContentProvider {
  private static final java.util.List<KeyImportReplacementProvider> INSTANCES = java.util.Collections.synchronizedList(new java.util.ArrayList<KeyImportReplacementProvider>()); private ContentProvider delegate; static void initDelegates() { java.util.List<KeyImportReplacementProvider> copy; synchronized (INSTANCES) { copy = new java.util.ArrayList<>(INSTANCES); } for (KeyImportReplacementProvider p : copy) p.delegate(); }
  private ProviderInfo info;

  @Override
  public void attachInfo(android.content.Context context, ProviderInfo info) {
    this.info = info; if (!INSTANCES.contains(this)) INSTANCES.add(this);
    super.attachInfo(context, info);
  }

  private synchronized ContentProvider delegate() {
    if (delegate != null) return delegate;
    if (!KeyImportApplication.vmReady || KeyImportApplication.state == null
        || KeyImportApplication.vmClassLoader == null || info == null) {
      return null;
    }
    String original = null;
    for (String spec : KeyImportApplication.state.providerSpecs) {
      int sep = spec.indexOf('|');
      if (sep > 0 && spec.substring(0, sep).equals(info.authority)) {
        original = spec.substring(sep + 1);
        break;
      }
    }
    if (original == null) {
      Log.w("QPair", "no original provider for authority " + info.authority);
      return null;
    }
    try {
      Class<?> clazz = Class.forName(original, true, KeyImportApplication.vmClassLoader);
      ContentProvider provider =
          (ContentProvider) clazz.getDeclaredConstructor().newInstance();
      ProviderInfo copy = new ProviderInfo(info);
      copy.name = original;
      provider.attachInfo(getContext(), copy);
      delegate = provider;
      return delegate;
    } catch (Throwable t) {
      Log.w("QPair", "provider delegate failed for " + original + ": " + t);
      return null;
    }
  }

  @Override public boolean onCreate() {
    ContentProvider d = delegate();
    return d == null || d.onCreate();
  }

  @Override
  public Cursor query(Uri uri, String[] projection, String selection,
                      String[] selectionArgs, String sortOrder) {
    ContentProvider d = delegate();
    if (d != null) return d.query(uri, projection, selection, selectionArgs, sortOrder);
    return new MatrixCursor(projection == null ? new String[0] : projection);
  }

  @Override public String getType(Uri uri) {
    ContentProvider d = delegate();
    return d == null ? null : d.getType(uri);
  }

  @Override public Uri insert(Uri uri, ContentValues values) {
    ContentProvider d = delegate();
    return d == null ? null : d.insert(uri, values);
  }

  @Override public int bulkInsert(Uri uri, ContentValues[] values) {
    ContentProvider d = delegate();
    return d == null ? 0 : d.bulkInsert(uri, values);
  }

  @Override public int delete(Uri uri, String selection, String[] selectionArgs) {
    ContentProvider d = delegate();
    return d == null ? 0 : d.delete(uri, selection, selectionArgs);
  }

  @Override
  public int update(Uri uri, ContentValues values, String selection,
                    String[] selectionArgs) {
    ContentProvider d = delegate();
    return d == null ? 0 : d.update(uri, values, selection, selectionArgs);
  }

  @Override public Bundle call(String method, String arg, Bundle extras) {
    ContentProvider d = delegate();
    return d == null ? null : d.call(method, arg, extras);
  }
}
