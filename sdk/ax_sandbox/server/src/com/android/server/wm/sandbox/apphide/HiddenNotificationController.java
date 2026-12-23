package com.android.server.wm.sandbox.apphide;

import android.app.Notification;
import android.app.Person;
import android.content.Context;
import android.os.Bundle;
import android.os.Environment;
import android.os.Handler;
import android.os.RemoteCallbackList;
import android.os.RemoteException;
import android.os.UserHandle;
import android.os.UserManager;
import android.text.TextUtils;
import android.util.AtomicFile;
import android.util.Slog;
import android.util.SparseBooleanArray;

import com.android.internal.app.HiddenNotificationInfo;
import com.android.internal.app.IHiddenNotificationListener;
import com.android.internal.os.BackgroundThread;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BiFunction;

/**
 * Inbox for notifications of hidden apps. Entries are kept in each user's credential encrypted
 * system directory, so they survive a reboot but can't be read before the user unlocks.
 * Restored entries have no icon or content intent, since those don't outlive the process.
 */
public class HiddenNotificationController {
    private static final String TAG = "AxSandbox.Notif";
    private static final String FILE_NAME = "sandbox_hidden_notifications.json";
    private static final int MAX_PER_USER = 200;
    private static final long SAVE_DELAY_MS = 1000;

    private final Context mContext;
    private final Handler mBgHandler = BackgroundThread.getHandler();
    private final RemoteCallbackList<IHiddenNotificationListener> mListeners = new RemoteCallbackList<>();
    // Guards itself, mLoadedUsers and mPendingSaves.
    private final Map<String, HiddenNotificationInfo> mHiddenNotifications = new HashMap<>();
    private final SparseBooleanArray mLoadedUsers = new SparseBooleanArray();
    private final Set<Integer> mPendingSaves = new HashSet<>();

    private BiFunction<String, Integer, Boolean> mIsPackageHidden;

    public HiddenNotificationController(Context context) {
        mContext = context;
    }

    public void setPackageHiddenChecker(BiFunction<String, Integer, Boolean> checker) {
        mIsPackageHidden = checker;
    }

    public void registerListener(IHiddenNotificationListener listener) {
        if (listener != null) {
            mListeners.register(listener);
        }
    }

    public void unregisterListener(IHiddenNotificationListener listener) {
        if (listener != null) {
            mListeners.unregister(listener);
        }
    }

    public List<HiddenNotificationInfo> getHiddenNotifications() {
        UserManager um = mContext.getSystemService(UserManager.class);
        synchronized (mHiddenNotifications) {
            for (UserHandle user : um.getUserHandles(true /* excludeDying */)) {
                ensureLoadedLocked(user.getIdentifier());
            }
            List<HiddenNotificationInfo> result = new ArrayList<>(mHiddenNotifications.values());
            result.sort((a, b) -> Long.compare(b.postTime, a.postTime));
            return result;
        }
    }

    /**
     * Builds the inbox entry for a notification, or returns null for notifications the inbox
     * skips: group summaries only repeat their children.
     */
    public static HiddenNotificationInfo buildInfo(String key, String packageName,
            Notification notification, int userId) {
        if ((notification.flags & Notification.FLAG_GROUP_SUMMARY) != 0) {
            return null;
        }
        Bundle extras = notification.extras;
        CharSequence conversationTitle = extras.getCharSequence(Notification.EXTRA_CONVERSATION_TITLE);
        CharSequence title = firstNonEmpty(
                extras.getCharSequence(Notification.EXTRA_TITLE_BIG),
                extras.getCharSequence(Notification.EXTRA_TITLE),
                conversationTitle);

        // Messaging apps often leave EXTRA_TEXT empty and put the conversation in the messages.
        CharSequence text = null;
        List<Notification.MessagingStyle.Message> messages = Collections.emptyList();
        try {
            messages = Notification.MessagingStyle.Message.getMessagesFromBundleArray(
                    extras.getParcelableArray(Notification.EXTRA_MESSAGES, Bundle.class));
        } catch (RuntimeException e) {
            Slog.w(TAG, "Unreadable messages in notification from " + packageName, e);
        }
        if (!messages.isEmpty()) {
            Notification.MessagingStyle.Message last = messages.get(messages.size() - 1);
            Person sender = last.getSenderPerson();
            CharSequence senderName = sender != null ? sender.getName() : null;
            text = last.getText();
            if (!TextUtils.isEmpty(senderName) && !TextUtils.isEmpty(conversationTitle)) {
                text = TextUtils.concat(senderName, ": ", text);
            }
        }
        if (TextUtils.isEmpty(text)) {
            text = firstNonEmpty(
                    extras.getCharSequence(Notification.EXTRA_BIG_TEXT),
                    extras.getCharSequence(Notification.EXTRA_TEXT),
                    extras.getCharSequence(Notification.EXTRA_SUB_TEXT),
                    extras.getCharSequence(Notification.EXTRA_SUMMARY_TEXT));
        }
        return new HiddenNotificationInfo(key, packageName, notification.getSmallIcon(), title,
                text, notification.contentIntent, System.currentTimeMillis(), userId);
    }

    private static CharSequence firstNonEmpty(CharSequence... values) {
        for (CharSequence value : values) {
            if (!TextUtils.isEmpty(value)) return value;
        }
        return null;
    }

    public void onHiddenNotificationPosted(HiddenNotificationInfo info) {
        if (info == null) return;

        if (mIsPackageHidden != null && !mIsPackageHidden.apply(info.packageName, info.userId)) {
            Slog.w(TAG, "Rejecting notification from non-hidden package: " + info.packageName);
            return;
        }

        List<String> evicted;
        synchronized (mHiddenNotifications) {
            ensureLoadedLocked(info.userId);
            mHiddenNotifications.put(info.key, info);
            evicted = trimLocked(info.userId);
        }
        scheduleSave(info.userId);

        broadcast(listener -> listener.onHiddenNotificationPosted(info));
        for (String key : evicted) {
            broadcast(listener -> listener.onHiddenNotificationRemoved(key));
        }
    }

    public void onHiddenNotificationRemoved(String key) {
        if (key == null) return;

        HiddenNotificationInfo removed;
        synchronized (mHiddenNotifications) {
            removed = mHiddenNotifications.remove(key);
        }
        if (removed == null) return;
        scheduleSave(removed.userId);
        broadcast(listener -> listener.onHiddenNotificationRemoved(key));
    }

    public void clearNotificationsForPackage(String packageName, int userId) {
        if (packageName == null) return;

        final boolean allUsers = userId == UserHandle.USER_ALL;
        List<String> keysToRemove = new ArrayList<>();
        synchronized (mHiddenNotifications) {
            if (!allUsers) ensureLoadedLocked(userId);
            for (Map.Entry<String, HiddenNotificationInfo> entry : mHiddenNotifications.entrySet()) {
                HiddenNotificationInfo info = entry.getValue();
                if (packageName.equals(info.packageName) && (allUsers || info.userId == userId)) {
                    keysToRemove.add(entry.getKey());
                }
            }
        }

        for (String key : keysToRemove) {
            onHiddenNotificationRemoved(key);
        }
    }

    private interface ListenerCall {
        void call(IHiddenNotificationListener listener) throws RemoteException;
    }

    private void broadcast(ListenerCall call) {
        // RemoteCallbackList allows one broadcast at a time; NMS posts from many binder threads.
        synchronized (mListeners) {
            int count = mListeners.beginBroadcast();
            try {
                for (int i = 0; i < count; i++) {
                    try {
                        call.call(mListeners.getBroadcastItem(i));
                    } catch (RemoteException e) {
                        Slog.w(TAG, "Failed to notify hidden notification listener", e);
                    }
                }
            } finally {
                mListeners.finishBroadcast();
            }
        }
    }

    /** Drops the oldest entries of a user over the cap and returns their keys. */
    private List<String> trimLocked(int userId) {
        List<HiddenNotificationInfo> forUser = new ArrayList<>();
        for (HiddenNotificationInfo info : mHiddenNotifications.values()) {
            if (info.userId == userId) forUser.add(info);
        }
        List<String> evicted = new ArrayList<>();
        if (forUser.size() <= MAX_PER_USER) return evicted;
        forUser.sort((a, b) -> Long.compare(a.postTime, b.postTime));
        for (int i = 0; i < forUser.size() - MAX_PER_USER; i++) {
            String key = forUser.get(i).key;
            mHiddenNotifications.remove(key);
            evicted.add(key);
        }
        return evicted;
    }

    private File getFile(int userId) {
        return new File(Environment.getDataSystemCeDirectory(userId), FILE_NAME);
    }

    private boolean isUserUnlocked(int userId) {
        UserManager um = mContext.getSystemService(UserManager.class);
        return um != null && um.isUserUnlockingOrUnlocked(userId);
    }

    /** Reads the saved inbox of a user once their storage is unlocked. */
    private void ensureLoadedLocked(int userId) {
        if (mLoadedUsers.get(userId) || !isUserUnlocked(userId)) return;
        mLoadedUsers.put(userId, true);
        // Saves entries posted before the unlock along with the restored ones.
        scheduleSave(userId);
        AtomicFile file = new AtomicFile(getFile(userId));
        if (!file.exists()) return;
        try {
            JSONArray entries = new JSONArray(new String(file.readFully(), StandardCharsets.UTF_8));
            for (int i = 0; i < entries.length(); i++) {
                JSONObject entry = entries.getJSONObject(i);
                String key = entry.getString("key");
                // Entries posted since boot are newer than the saved copy.
                if (mHiddenNotifications.containsKey(key)) continue;
                mHiddenNotifications.put(key, new HiddenNotificationInfo(key,
                        entry.getString("package"), null, entry.optString("title", null),
                        entry.optString("text", null), null, entry.getLong("postTime"), userId));
            }
        } catch (IOException | JSONException e) {
            Slog.w(TAG, "Failed to read hidden notifications of user " + userId, e);
        }
    }

    private void scheduleSave(int userId) {
        synchronized (mHiddenNotifications) {
            if (!mPendingSaves.add(userId)) return;
        }
        mBgHandler.postDelayed(() -> save(userId), SAVE_DELAY_MS);
    }

    private void save(int userId) {
        JSONArray entries = new JSONArray();
        synchronized (mHiddenNotifications) {
            mPendingSaves.remove(userId);
            // Before the user unlocks there's nothing to merge with; the next change saves.
            if (!mLoadedUsers.get(userId)) return;
            try {
                for (HiddenNotificationInfo info : mHiddenNotifications.values()) {
                    if (info.userId != userId) continue;
                    JSONObject entry = new JSONObject();
                    entry.put("key", info.key);
                    entry.put("package", info.packageName);
                    if (info.title != null) entry.put("title", info.title.toString());
                    if (info.text != null) entry.put("text", info.text.toString());
                    entry.put("postTime", info.postTime);
                    entries.put(entry);
                }
            } catch (JSONException e) {
                Slog.w(TAG, "Failed to serialize hidden notifications", e);
                return;
            }
        }
        AtomicFile file = new AtomicFile(getFile(userId));
        FileOutputStream out = null;
        try {
            out = file.startWrite();
            out.write(entries.toString().getBytes(StandardCharsets.UTF_8));
            file.finishWrite(out);
        } catch (IOException e) {
            if (out != null) file.failWrite(out);
            Slog.w(TAG, "Failed to save hidden notifications of user " + userId, e);
        }
    }
}
