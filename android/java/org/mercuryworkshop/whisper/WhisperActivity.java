package org.mercuryworkshop.whisper;

import android.app.NativeActivity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;

public class WhisperActivity extends NativeActivity {
    private static final int REQ_VPN_PERMISSION = 1001;

    private int pendingMtu = 1500;
    private String pendingDns = "1.1.1.1";

    public void requestVpnStart(final int mtu, final String dns) {
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                pendingMtu = mtu;
                pendingDns = dns;
                Intent prepare = VpnService.prepare(WhisperActivity.this);
                if (prepare != null) {
                    startActivityForResult(prepare, REQ_VPN_PERMISSION);
                } else {
                    startVpnService(mtu, dns);
                }
            }
        });
    }

    public void requestVpnStop() {
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                Intent intent = new Intent(WhisperActivity.this, WhisperVpnService.class);
                intent.setAction(WhisperVpnService.ACTION_STOP);
                startService(intent);
            }
        });
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_VPN_PERMISSION) {
            if (resultCode == RESULT_OK) {
                startVpnService(pendingMtu, pendingDns);
            } else {
                WhisperVpnService.nativeOnVpnDenied();
            }
        }
    }

    private void startVpnService(int mtu, String dns) {
        Intent intent = new Intent(this, WhisperVpnService.class);
        intent.setAction(WhisperVpnService.ACTION_START);
        intent.putExtra(WhisperVpnService.EXTRA_MTU, mtu);
        intent.putExtra(WhisperVpnService.EXTRA_DNS, dns);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent);
        } else {
            startService(intent);
        }
    }
}
