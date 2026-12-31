package org.mercuryworkshop.whisper;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;

public class WhisperVpnService extends VpnService {
    public static final String ACTION_START = "org.mercuryworkshop.whisper.START";
    public static final String ACTION_STOP = "org.mercuryworkshop.whisper.STOP";
    public static final String EXTRA_MTU = "mtu";
    public static final String EXTRA_DNS = "dns";

    private static final String CHANNEL_ID = "whisper_vpn";
    private static final int NOTIFICATION_ID = 1;

    static {
        System.loadLibrary("whisper");
    }

    public static native void nativeOnTunReady(int fd);
    public static native void nativeOnVpnDenied();
    public static native void nativeOnVpnError(String message);
    public static native void nativeOnVpnRevoked();

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent == null || ACTION_STOP.equals(intent.getAction())) {
            stopForeground(true);
            stopSelf();
            return START_NOT_STICKY;
        }

        int mtu = intent.getIntExtra(EXTRA_MTU, 1500);
        String dns = intent.getStringExtra(EXTRA_DNS);
        if (dns == null || dns.isEmpty()) {
            dns = "1.1.1.1";
        }

        startForegroundNotification();

        try {
            Builder builder = new Builder()
                .setSession("Whisper")
                .setMtu(mtu)
                .addAddress("10.0.10.2", 24)
                .addRoute("0.0.0.0", 0)
                .addDnsServer(dns);
            try {
                // Exclude Whisper's own sockets so Wisp connections and reconnects bypass the TUN.
                builder.addDisallowedApplication(getPackageName());
            } catch (PackageManager.NameNotFoundException ignored) {
            }

            ParcelFileDescriptor pfd = builder.establish();
            if (pfd == null) {
                nativeOnVpnError("Could not establish Android VPN interface");
                stopForeground(true);
                stopSelf();
                return START_NOT_STICKY;
            }

            // Transfer ownership of the TUN file descriptor to Rust.
            int fd = pfd.detachFd();
            nativeOnTunReady(fd);
        } catch (Throwable err) {
            nativeOnVpnError("Android VPN error: " + err.getMessage());
            stopForeground(true);
            stopSelf();
        }
        return START_NOT_STICKY;
    }

    @Override
    public void onRevoke() {
        nativeOnVpnRevoked();
        stopForeground(true);
        stopSelf();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        nativeOnVpnRevoked();
        super.onDestroy();
    }

    private void startForegroundNotification() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(
                CHANNEL_ID,
                "Whisper VPN",
                NotificationManager.IMPORTANCE_LOW
            );
            NotificationManager manager = getSystemService(NotificationManager.class);
            if (manager != null) {
                manager.createNotificationChannel(channel);
            }
        }

        Intent openApp = new Intent(this, WhisperActivity.class);
        int piFlags = PendingIntent.FLAG_UPDATE_CURRENT;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            piFlags |= PendingIntent.FLAG_IMMUTABLE;
        }
        PendingIntent contentIntent = PendingIntent.getActivity(this, 0, openApp, piFlags);

        Notification.Builder builder = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
            ? new Notification.Builder(this, CHANNEL_ID)
            : new Notification.Builder(this);
        Notification notification = builder
            .setContentTitle("Whisper")
            .setContentText("Wisp VPN tunnel active")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(contentIntent)
            .setOngoing(true)
            .build();

        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            );
        } else {
            startForeground(NOTIFICATION_ID, notification);
        }
    }
}
