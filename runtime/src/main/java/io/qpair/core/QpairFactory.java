//
// Created by Qwanwin
//

package io.qpair.core;

import android.app.Activity;
import android.app.AppComponentFactory;
import android.app.Application;
import android.app.Service;
import android.content.BroadcastReceiver;
import android.content.ContentProvider;
import android.content.Intent;
import android.content.pm.ApplicationInfo;

public final class QpairFactory extends AppComponentFactory {
    private AppComponentFactory delegate;
    private boolean delegateTried;

    private AppComponentFactory delegate() {
        if (delegateTried) return delegate;
        QpairState state = Qpair.state;
        if (state == null || Qpair.vmClassLoader == null) return null;
        delegateTried = true;
        String name = state.originalAppComponentFactory;
        if (name == null || name.isEmpty() || name.equals(getClass().getName())) return null;
        try {
            Class<?> type = Class.forName(name, false, Qpair.vmClassLoader);
            Object value = type.getDeclaredConstructor().newInstance();
            if (value instanceof AppComponentFactory) delegate = (AppComponentFactory) value;
        } catch (Throwable ignored) {
            delegate = null;
        }
        return delegate;
    }

    @Override public Application instantiateApplication(ClassLoader cl, String className) throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        return super.instantiateApplication(cl, className);
    }
    @Override public Activity instantiateActivity(ClassLoader cl, String className, Intent intent) throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        AppComponentFactory d = delegate();
        return d == null ? super.instantiateActivity(cl, className, intent) : d.instantiateActivity(cl, className, intent);
    }
    @Override public Service instantiateService(ClassLoader cl, String className, Intent intent) throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        AppComponentFactory d = delegate();
        return d == null ? super.instantiateService(cl, className, intent) : d.instantiateService(cl, className, intent);
    }
    @Override public BroadcastReceiver instantiateReceiver(ClassLoader cl, String className, Intent intent) throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        AppComponentFactory d = delegate();
        return d == null ? super.instantiateReceiver(cl, className, intent) : d.instantiateReceiver(cl, className, intent);
    }
    @Override public ContentProvider instantiateProvider(ClassLoader cl, String className) throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        AppComponentFactory d = delegate();
        return d == null ? super.instantiateProvider(cl, className) : d.instantiateProvider(cl, className);
    }
    @Override public ClassLoader instantiateClassLoader(ClassLoader cl, ApplicationInfo info) {
        return super.instantiateClassLoader(cl, info);
    }
}
