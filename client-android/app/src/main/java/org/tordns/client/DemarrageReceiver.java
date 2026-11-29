package org.tordns.client;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.VpnService;
import android.os.Build;

/**
 * Rétablit la protection DNS au démarrage de l'appareil si elle était active
 * avant l'extinction.
 */
public class DemarrageReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        if (!Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction())) {
            return;
        }
        SharedPreferences p = context.getSharedPreferences(TorVpnService.PREFS, Context.MODE_PRIVATE);
        if (!p.getBoolean(TorVpnService.PREF_ACTIF, false)) {
            return;
        }
        if (VpnService.prepare(context) != null) {
            // L'autorisation VPN a été révoquée entre-temps.
            p.edit().putBoolean(TorVpnService.PREF_ACTIF, false).apply();
            return;
        }
        Intent service = new Intent(context, TorVpnService.class)
                .setAction(TorVpnService.ACTION_START);
        if (Build.VERSION.SDK_INT >= 26) {
            context.startForegroundService(service);
        } else {
            context.startService(service);
        }
    }
}
