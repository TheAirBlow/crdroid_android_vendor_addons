package com.android.server.wm;

import android.app.ActivityManager;
import android.app.ActivityManagerInternal;
import android.app.Notification;
import android.content.BroadcastReceiver;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.content.pm.PackageManagerInternal;
import android.net.Uri;
import android.os.Binder;
import android.os.Process;
import android.os.UserHandle;
import android.os.UserManager;

import com.android.internal.app.HiddenNotificationInfo;
import com.android.internal.app.IAppLockStateListener;
import com.android.internal.app.IAppSessionListener;
import com.android.internal.app.IHiddenNotificationListener;
import com.android.server.LocalServices;
import com.android.server.SystemService;
import com.android.server.pm.pkg.AndroidPackage;
import com.android.server.wm.ActivityRecord;
import com.android.server.wm.ActivityTaskManagerService;
import com.android.server.wm.Task;
import com.android.server.wm.sandbox.apphide.AppHideRepository;
import com.android.server.wm.sandbox.apphide.AppHideService;
import com.android.server.wm.sandbox.apphide.HiddenNotificationController;
import com.android.server.wm.sandbox.applock.AppLockRepository;
import com.android.server.wm.sandbox.isolation.SandboxIsolationRepository;
import com.android.server.wm.sandbox.isolation.SandboxIsolationService;
import com.android.server.wm.sandbox.spoof.SettingsSpoofRepository;
import com.android.server.wm.sandbox.spoof.SettingsSpoofService;

import java.util.List;
import java.util.Set;

public final class AxSandboxService extends SystemService {

    public static final String SANDBOX_PACKAGE = AppLockService.SANDBOX_PACKAGE;
    public static final String APPLOCKER_PACKAGE = AppLockService.APPLOCKER_PACKAGE;
    public static final Set<String> BLACKLISTED_PACKAGES = AppLockService.BLACKLISTED_PACKAGES;

    private final ActivityTaskManagerService mAtms;
    private final Context mContext;

    private final AppLockRepository mAppLockRepository;
    private final AppHideRepository mAppHideRepository;
    private final SandboxIsolationRepository mIsolationRepository;
    private final SettingsSpoofRepository mSpoofRepository;

    private final AppLockService mAppLockService;
    private final AppHideService mAppHideService;
    private final SandboxIsolationService mIsolationService;
    private final SettingsSpoofService mSpoofService;

    private final BroadcastReceiver mPackageRemovedReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            if (intent == null || !Intent.ACTION_PACKAGE_FULLY_REMOVED.equals(intent.getAction())) {
                return;
            }
            Uri data = intent.getData();
            if (data == null) return;
            String packageName = data.getSchemeSpecificPart();
            if (packageName == null) return;

            boolean removedForAll = intent.getBooleanExtra(Intent.EXTRA_REMOVED_FOR_ALL_USERS, false);
            if (removedForAll) {
                UserManager um = mContext.getSystemService(UserManager.class);
                for (UserHandle user : um.getUserHandles(false /* excludeDying */)) {
                    cleanupPackage(packageName, user.getIdentifier());
                }
            } else {
                cleanupPackage(packageName, getSendingUserId());
            }
        }
    };

    private void cleanupPackage(String packageName, int userId) {
        mAppLockService.cleanupPackage(packageName, userId);
        mAppHideService.setPackageHidden(packageName, false, userId);
        mAppHideService.setNotificationShownWhileHidden(packageName, false, userId);
        mAppHideService.setPackageHiddenFromLauncher(packageName, false, userId);
        mIsolationService.removeSandboxedPackage(packageName, userId);
        mIsolationService.setRestrictedGids(packageName, null, userId);
        mIsolationService.setSandboxDataIsolationEnabled(packageName, false, userId);
        mAppHideService.clearNotificationsForPackage(packageName, userId);
    }

    private static volatile AxSandboxService sInstance;

    public static AxSandboxService get() {
        return sInstance;
    }

    public static AxSandboxService getInstance() {
        return sInstance;
    }

    public AxSandboxService(Context context, ActivityTaskManagerService atms) {
        super(context);
        mContext = context;
        mAtms = atms;
        sInstance = this;

        mAppLockRepository = new AppLockRepository(mContext);
        mAppHideRepository = new AppHideRepository(mContext);
        mIsolationRepository = new SandboxIsolationRepository(mContext);
        mSpoofRepository = new SettingsSpoofRepository(mContext);

        HiddenNotificationController notifController = new HiddenNotificationController(mContext);
        mAppHideService = new AppHideService(mContext, mAppHideRepository, notifController);
        mAppLockService = new AppLockService(mContext, mAtms, mAppLockRepository);
        mIsolationService = new SandboxIsolationService(mIsolationRepository);
        mSpoofService = new SettingsSpoofService(mSpoofRepository);
    }

    @Override
    public void onStart() {
        sInstance = this;
    }

    @Override
    public void onBootPhase(int phase) {
        if (phase == PHASE_ACTIVITY_MANAGER_READY) {
            systemReadyInternal();
        }
    }

    public void systemReadyInternal() {
        mAppLockRepository.init();
        mAppHideRepository.init();
        mIsolationRepository.init();
        mSpoofRepository.init();

        try {
            IntentFilter filter = new IntentFilter(Intent.ACTION_PACKAGE_FULLY_REMOVED);
            filter.addDataScheme("package");
            mContext.registerReceiverAsUser(mPackageRemovedReceiver, UserHandle.ALL, filter, null, mAtms.mH);
        } catch (Exception ignored) {
        }
    }

    /**
     * Throws unless the binder caller may manage or read sandbox state: the system and root
     * uids, or a platform-signed package such as SystemUI, Launcher3 and Sandbox.
     */
    public void enforceCallerAllowed(String what) {
        final int callingUid = Binder.getCallingUid();
        if (isPlatformCaller(callingUid)) return;
        throw new SecurityException("uid " + callingUid + " may not call " + what);
    }

    private boolean isPlatformCaller(int uid) {
        final int appId = UserHandle.getAppId(uid);
        if (appId == Process.SYSTEM_UID || appId == Process.ROOT_UID) return true;
        final long token = Binder.clearCallingIdentity();
        try {
            return mContext.getPackageManager().checkSignatures(uid, Process.SYSTEM_UID)
                    == PackageManager.SIGNATURE_MATCH;
        } finally {
            Binder.restoreCallingIdentity(token);
        }
    }

    /**
     * Whether a caller is part of the system image (system, root, shell, or a system or
     * updated system app such as Play services). Hidden apps stay visible to these callers,
     * since hiding is meant for user-installed apps and breaking the platform's own services
     * breaks the hidden app too.
     */
    public static boolean isSystemImageCaller(int uid) {
        if (uid < 0) return false;
        final int appId = UserHandle.getAppId(uid);
        if (appId < Process.FIRST_APPLICATION_UID) return true;
        final PackageManagerInternal pmi = LocalServices.getService(PackageManagerInternal.class);
        if (pmi == null) return false;
        final AndroidPackage pkg = pmi.getPackage(uid);
        return pkg != null && pmi.isSystemPackage(pkg.getPackageName());
    }

    public boolean isAppLocked(String packageName, int userId) {
        return mAppLockService.isAppLocked(packageName, userId);
    }

    public boolean isAppLocked(ActivityRecord r) {
        return mAppLockService.isAppLocked(r);
    }

    public boolean isAppLocked(String packageName, int uid, ComponentName component) {
        return mAppLockService.isAppLocked(packageName, uid, component);
    }

    public int getAppLockState(String packageName, int userId) {
        return mAppLockService.getAppLockState(packageName, userId);
    }

    public boolean hasAppLock(String packageName, int userId) {
        return mAppLockService.hasAppLock(packageName, userId);
    }

    public boolean isNotificationLocked(String packageName, int userId) {
        return mAppLockService.isNotificationLocked(packageName, userId);
    }

    public void setNotificationLocked(String packageName, boolean locked, int userId) {
        mAppLockService.setNotificationLocked(packageName, locked, userId);
    }

    public List<String> getNotificationLockedPackages(int userId) {
        return mAppLockService.getNotificationLockedPackages(userId);
    }

    public void addLockedApp(String packageName, int userId) {
        mAppLockService.addLockedApp(packageName, userId);
    }

    public void removeLockedApp(String packageName, int userId) {
        mAppLockService.removeLockedApp(packageName, userId);
    }

    public List<String> getLockedPackages(int userId) {
        return mAppLockService.getLockedPackages(userId);
    }

    public List<String> getLockablePackages(int userId) {
        return mAppLockService.getLockablePackages(userId);
    }

    public boolean isPackageLockable(String packageName, int userId) {
        return mAppLockService.isPackageLockable(packageName, userId);
    }

    public void unlockApp(String packageName, int userId) {
        mAppLockService.unlockApp(packageName, userId);
    }

    public void promptUnlock(String packageName, int userId) {
        mAppLockService.promptUnlock(packageName, userId);
    }

    public boolean checkLockApp(ActivityRecord prev, ActivityRecord next) {
        return mAppLockService.checkLockApp(prev, next);
    }

    public boolean checkUnlockApp(ActivityRecord r, int resultCode, Intent resultData) {
        return mAppLockService.checkUnlockApp(r, resultCode, resultData);
    }

    public void lockTopApp(Task task, String reason) {
        mAppLockService.lockTopApp(task, reason);
    }

    public void onAppFocusChanged(ActivityRecord newFocus, Task newTask) {
        mAppLockService.onAppFocusChanged(newFocus, newTask);
    }

    public void onWindowingModeChanged(Task task, int prevWindowingMode) {
        mAppLockService.onWindowingModeChanged(task, prevWindowingMode);
    }

    public void onAppDied(String packageName, int userId) {
        mAppLockService.onAppDied(packageName, userId);
    }

    public boolean isTopAppLocked(ActivityManager.RecentTaskInfo rti, int topUserId) {
        return mAppLockService.isTopAppLocked(rti, topUserId);
    }

    public void getRecentTasksCheck(int callingUid, int userId) {
        mAppLockService.getRecentTasksCheck(callingUid, userId);
    }

    public void clearUnlockedApp() {
        mAppLockService.clearUnlockedApp();
    }

    public void clearUnlockedApp(ActivityRecord r) {
        mAppLockService.clearUnlockedApp(r);
    }

    public void removeTask(Task task, String reason) {
        mAppLockService.removeTask(task, reason);
    }

    public void setKeyguardDoneLocked(boolean done) {
        mAppLockService.setKeyguardDone(done);
    }

    public boolean isSandboxActivity(ComponentName componentName) {
        return mAppLockService.isSandboxActivity(componentName);
    }

    public boolean isAppLockerActivity(ComponentName componentName) {
        return mAppLockService.isAppLockerActivity(componentName);
    }

    public void registerAppLockStateListener(IAppLockStateListener listener) {
        mAppLockService.registerAppLockStateListener(listener);
    }

    public void unregisterAppLockStateListener(IAppLockStateListener listener) {
        mAppLockService.unregisterAppLockStateListener(listener);
    }

    public void registerAppSessionListener(IAppSessionListener listener) {
        mAppLockService.registerAppSessionListener(listener);
    }

    public void unregisterAppSessionListener(IAppSessionListener listener) {
        mAppLockService.unregisterAppSessionListener(listener);
    }

    public boolean isPackageHidden(String packageName, int userId) {
        return mAppHideService.isPackageHidden(packageName, userId);
    }

    public void setPackageHidden(String packageName, boolean hidden, int userId) {
        mAppHideService.setPackageHidden(packageName, hidden, userId);
    }

    public boolean isPackageHiddenFromLauncher(String packageName, int userId) {
        return mAppHideService.isPackageHiddenFromLauncher(packageName, userId);
    }

    public void setPackageHiddenFromLauncher(String packageName, boolean hidden, int userId) {
        mAppHideService.setPackageHiddenFromLauncher(packageName, hidden, userId);
    }

    public List<String> getHiddenPackages(int userId) {
        return mAppHideService.getHiddenPackages(userId);
    }

    public List<String> getHiddenFromLauncherPackages(int userId) {
        return mAppHideService.getHiddenFromLauncherPackages(userId);
    }

    public boolean isNotificationShownWhileHidden(String packageName, int userId) {
        return mAppHideService.isNotificationShownWhileHidden(packageName, userId);
    }

    public void setNotificationShownWhileHidden(String packageName, boolean shown, int userId) {
        mAppHideService.setNotificationShownWhileHidden(packageName, shown, userId);
    }

    public boolean shouldRedirectNotifications(String packageName, int userId) {
        return mAppHideService.shouldRedirectNotifications(packageName, userId);
    }

    /** Removes a package's inbox entries when it cancels all its notifications. */
    public void clearHiddenNotificationsForPackage(String packageName, int userId) {
        mAppHideService.clearNotificationsForPackage(packageName, userId);
    }

    /** Builds the inbox entry for a redirected notification, or null to drop it. */
    public static HiddenNotificationInfo buildHiddenNotificationInfo(String key,
            String packageName, Notification notification, int userId) {
        return HiddenNotificationController.buildInfo(key, packageName, notification, userId);
    }

    /** Packages that always see hidden apps, whatever the allowlist says. */
    private static final Set<String> BUILT_IN_VISIBILITY_ALLOWLIST = Set.of(
            "android",
            "com.android.systemui",
            SANDBOX_PACKAGE,
            AppLockService.APPLOCKER_PACKAGE
    );

    /**
     * Whether a package sees hidden apps everywhere. Other system apps can still open a hidden
     * app by name, e.g. Settings showing its app info, but don't see it in lists.
     */
    public boolean isVisibilityAllowlisted(String packageName) {
        return BUILT_IN_VISIBILITY_ALLOWLIST.contains(packageName)
                || mAppHideService.isVisibilityAllowlisted(packageName);
    }

    public List<String> getVisibilityAllowlist() {
        return mAppHideService.getVisibilityAllowlist();
    }

    /** Replaces the user-editable allowlist; null restores the defaults. */
    public void setVisibilityAllowlist(List<String> packageNames) {
        mAppHideService.setVisibilityAllowlist(packageNames);
    }

    public List<String> getDefaultVisibilityAllowlist() {
        return AppHideRepository.DEFAULT_VISIBILITY_ALLOWLIST;
    }

    /**
     * Whether a binder caller sees hidden apps in lists such as usage stats. Apps sharing the
     * system uid, like Settings, are told apart by their process.
     */
    public boolean isFullVisibilityCaller(int uid, int pid) {
        if (uid < 0) return false;
        final int appId = UserHandle.getAppId(uid);
        if (appId == Process.ROOT_UID) return true;
        if (appId == Process.SYSTEM_UID) {
            if (pid == Process.myPid()) return true;
            final ActivityManagerInternal ami =
                    LocalServices.getService(ActivityManagerInternal.class);
            final String processPackage = ami != null ? ami.getPackageNameByPid(pid) : null;
            return processPackage == null || isVisibilityAllowlisted(processPackage);
        }
        if (appId < Process.FIRST_APPLICATION_UID) return true;
        final long token = Binder.clearCallingIdentity();
        try {
            final String[] packages = mContext.getPackageManager().getPackagesForUid(uid);
            if (packages == null) return false;
            for (String pkg : packages) {
                if (isVisibilityAllowlisted(pkg)) return true;
            }
            return false;
        } finally {
            Binder.restoreCallingIdentity(token);
        }
    }

    /** Whether a hidden package should be left out of lists shown to this binder caller. */
    public boolean isHiddenFromCallerLists(String packageName, int userId, int uid, int pid) {
        return isPackageHidden(packageName, userId) && !isFullVisibilityCaller(uid, pid);
    }

    public void registerHiddenNotificationListener(IHiddenNotificationListener listener) {
        mAppHideService.registerHiddenNotificationListener(listener);
    }

    public void unregisterHiddenNotificationListener(IHiddenNotificationListener listener) {
        mAppHideService.unregisterHiddenNotificationListener(listener);
    }

    public List<HiddenNotificationInfo> getHiddenNotifications() {
        return mAppHideService.getHiddenNotifications();
    }

    public void onHiddenNotificationPosted(HiddenNotificationInfo info) {
        mAppHideService.onHiddenNotificationPosted(info);
    }

    public void onHiddenNotificationRemoved(String key) {
        mAppHideService.onHiddenNotificationRemoved(key);
    }

    public boolean isPackageSandboxed(String packageName, int userId) {
        return mIsolationService.isPackageSandboxed(packageName, userId);
    }

    public void addSandboxedPackage(String packageName, int userId) {
        mIsolationService.addSandboxedPackage(packageName, userId);
    }

    public void removeSandboxedPackage(String packageName, int userId) {
        mIsolationService.removeSandboxedPackage(packageName, userId);
    }

    public List<String> getSandboxedPackages(int userId) {
        return mIsolationService.getSandboxedPackages(userId);
    }

    public void setRestrictedGids(String packageName, int[] gids, int userId) {
        mIsolationService.setRestrictedGids(packageName, gids, userId);
    }

    public int[] getRestrictedGids(String packageName, int userId) {
        return mIsolationService.getRestrictedGids(packageName, userId);
    }

    public boolean isSandboxDataIsolationEnabled(String packageName, int userId) {
        return mIsolationService.isSandboxDataIsolationEnabled(packageName, userId);
    }

    public void setSandboxDataIsolationEnabled(String packageName, boolean enabled, int userId) {
        mIsolationService.setSandboxDataIsolationEnabled(packageName, enabled, userId);
    }

    public boolean isSpoofSettingEnabled(String packageName, String settingKey, int userId) {
        return mSpoofService.isSpoofSettingEnabled(packageName, settingKey, userId);
    }

    public void setSpoofSettingEnabled(String packageName, String settingKey, boolean enabled, int userId) {
        mSpoofService.setSpoofSettingEnabled(packageName, settingKey, enabled, userId);
    }

    public List<String> getEnabledSpoofSettings(String packageName, int userId) {
        return mSpoofService.getEnabledSpoofSettings(packageName, userId);
    }

    public String getSpoofedSetting(String callingPackage, String settingName, int userId) {
        return mSpoofService.getSpoofedSetting(callingPackage, settingName, userId);
    }
}
