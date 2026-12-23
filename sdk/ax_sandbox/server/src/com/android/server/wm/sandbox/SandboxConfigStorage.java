package com.android.server.wm.sandbox;

import android.content.ContentResolver;
import android.provider.Settings;
import android.text.TextUtils;
import android.util.Slog;

import org.json.JSONException;
import org.json.JSONObject;

import java.util.Objects;
import java.util.function.Consumer;

public final class SandboxConfigStorage {
    private static final String TAG = "AxSandbox.Storage";
    public static final String SETTING_SANDBOX_CONFIG = "sandbox_config";

    private static final Object sFileLock = new Object();

    // Last value this process wrote, so observers can tell their own writes from external ones.
    private static String sLastWritten;

    private SandboxConfigStorage() {
    }

    public static JSONObject readConfig(ContentResolver resolver) {
        synchronized (sFileLock) {
            return parse(Settings.Secure.getString(resolver, SETTING_SANDBOX_CONFIG));
        }
    }

    /**
     * Returns the stored config if something other than this process wrote it last, or null.
     * The in-memory state is the source of truth, so reloading our own (possibly older) writes
     * would drop changes whose save has not run yet.
     */
    public static JSONObject readExternalConfig(ContentResolver resolver) {
        synchronized (sFileLock) {
            String str = Settings.Secure.getString(resolver, SETTING_SANDBOX_CONFIG);
            if (sLastWritten != null && Objects.equals(str, sLastWritten)) {
                return null;
            }
            return parse(str);
        }
    }

    public static void updateConfig(ContentResolver resolver, Consumer<JSONObject> updater) {
        synchronized (sFileLock) {
            JSONObject config = parse(Settings.Secure.getString(resolver, SETTING_SANDBOX_CONFIG));
            try {
                updater.accept(config);
                String str = config.toString();
                if (Settings.Secure.putString(resolver, SETTING_SANDBOX_CONFIG, str)) {
                    sLastWritten = str;
                }
            } catch (Exception e) {
                Slog.e(TAG, "Failed to update sandbox_config JSON", e);
            }
        }
    }

    private static JSONObject parse(String str) {
        if (TextUtils.isEmpty(str)) {
            return new JSONObject();
        }
        try {
            return new JSONObject(str);
        } catch (JSONException e) {
            Slog.e(TAG, "Failed to parse sandbox_config JSON", e);
            return new JSONObject();
        }
    }
}
