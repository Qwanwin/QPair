//
// Created by Qwanwin
//

package io.qpair.core;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.pm.ProviderInfo;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.content.ContentProviderOperation;
import android.content.ContentProviderResult;
import android.content.OperationApplicationException;
import android.content.res.AssetFileDescriptor;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.ParcelFileDescriptor;
import android.util.Log;
import java.io.FileNotFoundException;
import java.util.ArrayList;


public class QpairProvider extends ContentProvider {
  private static final java.util.List<QpairProvider> INSTANCES = java.util.Collections.synchronizedList(new java.util.ArrayList<QpairProvider>()); private ContentProvider delegate; static void initDelegates() { java.util.List<QpairProvider> copy; synchronized (INSTANCES) { copy = new java.util.ArrayList<>(INSTANCES); } for (QpairProvider p : copy) p.delegate(); }
  private ProviderInfo info;

  @Override
  public void attachInfo(android.content.Context context, ProviderInfo info) {
    this.info = info; if (!INSTANCES.contains(this)) INSTANCES.add(this);
    super.attachInfo(context, info);
  }

  private synchronized ContentProvider delegate() {
    if (delegate != null) return delegate;
    if (!Qpair.vmReady || Qpair.state == null
        || Qpair.vmClassLoader == null || info == null) {
      return null;
    }
    String original = null;
    String[] mine = info.authority == null ? new String[0] : info.authority.split(";");
    for (String spec : Qpair.state.providerSpecs) {
      int sep = spec.indexOf('|');
      if (sep <= 0) continue;
      for (String one : mine) {
        if (spec.substring(0, sep).equals(one.trim())) {
          original = spec.substring(sep + 1);
          break;
        }
      }
      if (original != null) break;
    }
    if (original == null) {
      Log.w("QPair", "no original provider for authority " + info.authority);
      return null;
    }
    try {
      Class<?> clazz = Class.forName(original, true, Qpair.vmClassLoader);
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

    return delegate() != null;
  }

  @Override public ParcelFileDescriptor openFile(Uri uri, String mode)
      throws FileNotFoundException {
    ContentProvider d = delegate();
    if (d == null) throw new FileNotFoundException("provider not ready: " + uri);
    return d.openFile(uri, mode);
  }

  @Override public ParcelFileDescriptor openFile(Uri uri, String mode,
      CancellationSignal signal) throws FileNotFoundException {
    ContentProvider d = delegate();
    if (d == null) throw new FileNotFoundException("provider not ready: " + uri);
    return d.openFile(uri, mode, signal);
  }

  @Override public AssetFileDescriptor openAssetFile(Uri uri, String mode)
      throws FileNotFoundException {
    ContentProvider d = delegate();
    if (d == null) throw new FileNotFoundException("provider not ready: " + uri);
    return d.openAssetFile(uri, mode);
  }

  @Override public AssetFileDescriptor openTypedAssetFile(Uri uri,
      String mimeTypeFilter, Bundle opts) throws FileNotFoundException {
    ContentProvider d = delegate();
    if (d == null) throw new FileNotFoundException("provider not ready: " + uri);
    return d.openTypedAssetFile(uri, mimeTypeFilter, opts);
  }

  @Override public AssetFileDescriptor openTypedAssetFile(Uri uri,
      String mimeTypeFilter, Bundle opts, CancellationSignal signal)
      throws FileNotFoundException {
    ContentProvider d = delegate();
    if (d == null) throw new FileNotFoundException("provider not ready: " + uri);
    return d.openTypedAssetFile(uri, mimeTypeFilter, opts, signal);
  }

  @Override public String[] getStreamTypes(Uri uri, String mimeTypeFilter) {
    ContentProvider d = delegate();
    return d == null ? null : d.getStreamTypes(uri, mimeTypeFilter);
  }

  @Override public ContentProviderResult[] applyBatch(String authority,
      ArrayList<ContentProviderOperation> operations)
      throws OperationApplicationException {
    ContentProvider d = delegate();
    if (d == null) throw new OperationApplicationException("provider not ready");
    return d.applyBatch(authority, operations);
  }

  @Override public void shutdown() {
    ContentProvider d = delegate();
    if (d != null) d.shutdown();
    super.shutdown();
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

  public static class P0 extends QpairProvider {}
  public static class P1 extends QpairProvider {}
  public static class P2 extends QpairProvider {}
  public static class P3 extends QpairProvider {}
  public static class P4 extends QpairProvider {}
  public static class P5 extends QpairProvider {}
  public static class P6 extends QpairProvider {}
  public static class P7 extends QpairProvider {}
  public static class P8 extends QpairProvider {}
  public static class P9 extends QpairProvider {}
  public static class P10 extends QpairProvider {}
  public static class P11 extends QpairProvider {}
  public static class P12 extends QpairProvider {}
  public static class P13 extends QpairProvider {}
  public static class P14 extends QpairProvider {}
  public static class P15 extends QpairProvider {}
  public static class P16 extends QpairProvider {}
  public static class P17 extends QpairProvider {}
  public static class P18 extends QpairProvider {}
  public static class P19 extends QpairProvider {}
  public static class P20 extends QpairProvider {}
  public static class P21 extends QpairProvider {}
  public static class P22 extends QpairProvider {}
  public static class P23 extends QpairProvider {}
  public static class P24 extends QpairProvider {}
  public static class P25 extends QpairProvider {}
  public static class P26 extends QpairProvider {}
  public static class P27 extends QpairProvider {}
  public static class P28 extends QpairProvider {}
  public static class P29 extends QpairProvider {}
  public static class P30 extends QpairProvider {}
  public static class P31 extends QpairProvider {}
  public static class P32 extends QpairProvider {}
  public static class P33 extends QpairProvider {}
  public static class P34 extends QpairProvider {}
  public static class P35 extends QpairProvider {}
  public static class P36 extends QpairProvider {}
  public static class P37 extends QpairProvider {}
  public static class P38 extends QpairProvider {}
  public static class P39 extends QpairProvider {}
  public static class P40 extends QpairProvider {}
  public static class P41 extends QpairProvider {}
  public static class P42 extends QpairProvider {}
  public static class P43 extends QpairProvider {}
  public static class P44 extends QpairProvider {}
  public static class P45 extends QpairProvider {}
  public static class P46 extends QpairProvider {}
  public static class P47 extends QpairProvider {}
  public static class P48 extends QpairProvider {}
  public static class P49 extends QpairProvider {}
  public static class P50 extends QpairProvider {}
  public static class P51 extends QpairProvider {}
  public static class P52 extends QpairProvider {}
  public static class P53 extends QpairProvider {}
  public static class P54 extends QpairProvider {}
  public static class P55 extends QpairProvider {}
  public static class P56 extends QpairProvider {}
  public static class P57 extends QpairProvider {}
  public static class P58 extends QpairProvider {}
  public static class P59 extends QpairProvider {}
  public static class P60 extends QpairProvider {}
  public static class P61 extends QpairProvider {}
  public static class P62 extends QpairProvider {}
  public static class P63 extends QpairProvider {}
}
