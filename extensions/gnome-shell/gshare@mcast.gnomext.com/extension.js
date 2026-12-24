/* GShare Quick Share — GNOME Quick Settings companion extension.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Talks exclusively to the user daemon `org.gshare.Daemon` over Session D-Bus;
 * zero Bluetooth or networking logic runs inside gnome-shell.
 * Companion application: https://github.com/ihpled/gshare
 */
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import GObject from 'gi://GObject';
import Shell from 'gi://Shell';

import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';
import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';
import {QuickMenuToggle, SystemIndicator} from 'resource:///org/gnome/shell/ui/quickSettings.js';

const DBUS_NAME = 'org.gshare.Daemon';
const DBUS_PATH = '/org/gshare/Daemon';
const REPO_URL = 'https://github.com/ihpled/gshare';

const GSHARE_IFACE_XML = `
<node>
  <interface name="org.gshare.Daemon">
    <method name="GetStatus">
      <arg type="s" direction="out" name="visibility"/>
      <arg type="s" direction="out" name="device_name"/>
      <arg type="s" direction="out" name="download_dir"/>
      <arg type="q" direction="out" name="listen_port"/>
      <arg type="s" direction="out" name="endpoint_id"/>
      <arg type="b" direction="out" name="ble_active"/>
      <arg type="b" direction="out" name="ble_scanning"/>
    </method>
    <method name="SetVisibility">
      <arg type="s" direction="in" name="mode"/>
    </method>
    <signal name="StatusChanged"/>
  </interface>
</node>
`;

const GShareProxy = Gio.DBusProxy.makeProxyWrapper(GSHARE_IFACE_XML);

const TRANSLATIONS = {
    en: {
        off: 'Off',
        off_sub: 'Off',
        v10m: 'Visible 10 min',
        v10m_sub: '10 min',
        always: 'Always visible',
        always_sub: 'Always',
        lan_only_sub: 'LAN only',
        service_stopped: 'Service stopped',
        not_installed: 'App not installed',
        open_app: 'Open GShare',
        install_app: 'Get GShare (GitHub)…',
        header_sub: 'GShare (mouse-safe)',
    },
    it: {
        off: 'Spento',
        off_sub: 'Spento',
        v10m: 'Visibile 10 min',
        v10m_sub: '10 min',
        always: 'Sempre visibile',
        always_sub: 'Sempre',
        lan_only_sub: 'Solo LAN',
        service_stopped: 'Servizio fermo',
        not_installed: 'App non installata',
        open_app: 'Apri GShare',
        install_app: 'Scarica GShare (GitHub)…',
        header_sub: 'GShare (mouse-safe)',
    },
    de: {
        off: 'Aus',
        off_sub: 'Aus',
        v10m: '10 Min. sichtbar',
        v10m_sub: '10 Min.',
        always: 'Immer sichtbar',
        always_sub: 'Immer',
        lan_only_sub: 'Nur LAN',
        service_stopped: 'Dienst gestoppt',
        not_installed: 'App nicht installiert',
        open_app: 'GShare öffnen',
        install_app: 'GShare herunterladen (GitHub)…',
        header_sub: 'GShare (maussicher)',
    },
    fr: {
        off: 'Désactivé',
        off_sub: 'Désactivé',
        v10m: 'Visible 10 min',
        v10m_sub: '10 min',
        always: 'Toujours visible',
        always_sub: 'Toujours',
        lan_only_sub: 'LAN uniquement',
        service_stopped: 'Service arrêté',
        not_installed: 'Application non installée',
        open_app: 'Ouvrir GShare',
        install_app: 'Télécharger GShare (GitHub)…',
        header_sub: 'GShare (sans gêner la souris)',
    },
    es: {
        off: 'Desactivado',
        off_sub: 'Desactivado',
        v10m: 'Visible 10 min',
        v10m_sub: '10 min',
        always: 'Siempre visible',
        always_sub: 'Siempre',
        lan_only_sub: 'Solo LAN',
        service_stopped: 'Servicio detenido',
        not_installed: 'App no instalada',
        open_app: 'Abrir GShare',
        install_app: 'Obtener GShare (GitHub)…',
        header_sub: 'GShare (seguro para ratones)',
    },
};

function _detectStrings() {
    for (const raw of GLib.get_language_names()) {
        if (!raw)
            continue;
        const primary = raw.split(/[_.\-@]/)[0].toLowerCase();
        if (primary === 'c' || primary === 'posix')
            return TRANSLATIONS.en;
        if (Object.prototype.hasOwnProperty.call(TRANSLATIONS, primary))
            return TRANSLATIONS[primary];
    }
    return TRANSLATIONS.en;
}

function _isGShareInstalled() {
    if (Shell.AppSystem.get_default().lookup_app('org.gshare.App.desktop'))
        return true;
    if (GLib.find_program_in_path('gshare'))
        return true;
    const localBin = GLib.build_filenamev([GLib.get_home_dir(), '.local', 'bin', 'gshare']);
    return GLib.file_test(localBin, GLib.FileTest.IS_EXECUTABLE);
}

const GShareQuickToggle = GObject.registerClass(
class GShareQuickToggle extends QuickMenuToggle {
    _init(gicon, onStateChanged) {
        const str = _detectStrings();

        super._init({
            title: 'Quick Share',
            subtitle: str.service_stopped,
            gicon,
            toggleMode: true,
        });

        this._str = str;
        this._options = [
            {id: 'off', label: str.off, subtitle: str.off_sub},
            {id: 'everyone_10m', label: str.v10m, subtitle: str.v10m_sub},
            {id: 'everyone', label: str.always, subtitle: str.always_sub},
        ];

        this._onStateChanged = onStateChanged;
        this._destroyed = false;
        this._cancellable = new Gio.Cancellable();
        this._daemonRunning = false;
        this._currentVisibility = 'off';
        this._proxy = null;
        this._statusSignalId = 0;
        this._modeItems = new Map();

        this.menu.setHeader(gicon, 'Quick Share', str.header_sub);

        for (const opt of this._options) {
            const item = new PopupMenu.PopupMenuItem(opt.label);
            item.connect('activate', () => this._setVisibility(opt.id));
            this.menu.addMenuItem(item);
            this._modeItems.set(opt.id, item);
        }

        this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());

        this._openAppItem = new PopupMenu.PopupMenuItem(str.open_app);
        this._openAppItem.connect('activate', () => this._launchAppOrWebsite());
        this.menu.addMenuItem(this._openAppItem);

        this._clickedId = this.connect('clicked', () => {
            if (!this._daemonRunning) {
                if (_isGShareInstalled())
                    this._startDaemon();
                else
                    this._openWebsite();
                return;
            }
            const isActive = this._currentVisibility === 'everyone_10m' || this._currentVisibility === 'everyone';
            const next = isActive ? 'off' : 'everyone_10m';
            this._setVisibility(next);
        });

        this._watchId = Gio.bus_watch_name(
            Gio.BusType.SESSION,
            DBUS_NAME,
            Gio.BusNameWatcherFlags.NONE,
            () => this._onDaemonAppeared(),
            () => this._onDaemonVanished()
        );

        this._applyUi('off', false, false);
    }

    _onDaemonAppeared() {
        if (this._destroyed)
            return;
        this._daemonRunning = true;
        this._detachProxy();
        try {
            this._proxy = new GShareProxy(
                Gio.DBus.session,
                DBUS_NAME,
                DBUS_PATH,
                (proxy, err) => {
                    if (this._destroyed || err || !this._proxy || proxy !== this._proxy)
                        return;
                    this._statusSignalId = this._proxy.connectSignal('StatusChanged', () => {
                        this._refreshStatus();
                    });
                    this._refreshStatus();
                },
                this._cancellable
            );
        } catch (e) {
            console.error(`[GShare] D-Bus proxy error: ${e}`);
        }
    }

    _onDaemonVanished() {
        if (this._destroyed)
            return;
        this._daemonRunning = false;
        this._detachProxy();
        this._applyUi('off', false, false);
    }

    _detachProxy() {
        if (this._proxy && this._statusSignalId) {
            this._proxy.disconnectSignal(this._statusSignalId);
            this._statusSignalId = 0;
        }
        this._proxy = null;
    }

    _refreshStatus() {
        if (this._destroyed || !this._proxy)
            return;
        this._proxy.GetStatusRemote((result, err) => {
            if (this._destroyed)
                return;
            if (err || !result) {
                this._applyUi('off', false, false);
                return;
            }
            const [visibility, _name, _dir, _port, _eid, bleActive] = result;
            this._applyUi(visibility, Boolean(bleActive), true);
        });
    }

    _setVisibility(mode) {
        if (this._destroyed)
            return;
        if (!this._proxy) {
            this._startDaemon();
            return;
        }
        this._proxy.SetVisibilityRemote(mode, (_res, err) => {
            if (this._destroyed)
                return;
            if (err)
                console.error(`[GShare] SetVisibility(${mode}) failed: ${err}`);
            else
                this._refreshStatus();
        });
    }

    _applyUi(visibility, _bleActive, running) {
        this._currentVisibility = visibility;
        const installed = running || _isGShareInstalled();
        const active = running && (visibility === 'everyone_10m' || visibility === 'everyone');
        this.checked = active;

        if (!running) {
            this.subtitle = installed ? this._str.service_stopped : this._str.not_installed;
        } else {
            const found = this._options.find(o => o.id === visibility);
            this.subtitle = found
                ? found.subtitle
                : (visibility === 'lan_only' ? this._str.lan_only_sub : visibility);
        }

        if (this._openAppItem)
            this._openAppItem.label.text = installed ? this._str.open_app : this._str.install_app;

        for (const [id, item] of this._modeItems.entries()) {
            const ornament = running && id === visibility
                ? PopupMenu.Ornament.CHECK
                : PopupMenu.Ornament.NONE;
            item.setOrnament(ornament);
            item.setSensitive(running);
        }

        if (this._onStateChanged)
            this._onStateChanged(active);
    }

    _startDaemon() {
        try {
            Gio.Subprocess.new(
                ['systemctl', '--user', 'start', 'gshared.service'],
                Gio.SubprocessFlags.NONE
            );
        } catch (e) {
            console.error(`[GShare] failed to start gshared.service: ${e}`);
        }
    }

    _openWebsite() {
        try {
            Gio.AppInfo.launch_default_for_uri(REPO_URL, null);
        } catch (e) {
            console.error(`[GShare] failed to open ${REPO_URL}: ${e}`);
        }
    }

    _launchAppOrWebsite() {
        const app = Shell.AppSystem.get_default().lookup_app('org.gshare.App.desktop');
        if (app) {
            app.activate();
            return;
        }
        const localBin = GLib.build_filenamev([GLib.get_home_dir(), '.local', 'bin', 'gshare']);
        const bin = GLib.find_program_in_path('gshare') ||
            (GLib.file_test(localBin, GLib.FileTest.IS_EXECUTABLE) ? localBin : null);
        if (bin) {
            try {
                Gio.Subprocess.new([bin], Gio.SubprocessFlags.NONE);
                return;
            } catch (e) {
                console.error(`[GShare] failed to launch gshare: ${e}`);
            }
        }
        this._openWebsite();
    }

    destroy() {
        this._destroyed = true;
        if (this._cancellable) {
            this._cancellable.cancel();
            this._cancellable = null;
        }
        if (this._watchId) {
            Gio.bus_unwatch_name(this._watchId);
            this._watchId = 0;
        }
        if (this._clickedId) {
            this.disconnect(this._clickedId);
            this._clickedId = 0;
        }
        this._detachProxy();
        for (const item of this._modeItems.values())
            item.destroy();
        this._modeItems.clear();
        if (this._openAppItem) {
            this._openAppItem.destroy();
            this._openAppItem = null;
        }
        this._onStateChanged = null;
        super.destroy();
    }
});

const GShareIndicator = GObject.registerClass(
class GShareIndicator extends SystemIndicator {
    _init(gicon) {
        super._init();

        this._indicator = this._addIndicator();
        this._indicator.gicon = gicon;
        this._indicator.visible = false;

        this._toggle = new GShareQuickToggle(gicon, active => {
            this._indicator.visible = active;
        });
        this.quickSettingsItems.push(this._toggle);
    }

    destroy() {
        this.quickSettingsItems.forEach(item => item.destroy());
        this.quickSettingsItems = [];
        this._indicator = null;
        this._toggle = null;
        super.destroy();
    }
});

export default class GShareExtension extends Extension {
    enable() {
        const iconPath = GLib.build_filenamev([this.path, 'icons', 'gshare-symbolic.svg']);
        const gicon = Gio.icon_new_for_string(iconPath);
        this._indicator = new GShareIndicator(gicon);
        Main.panel.statusArea.quickSettings.addExternalIndicator(this._indicator);
    }

    disable() {
        if (this._indicator) {
            this._indicator.destroy();
            this._indicator = null;
        }
    }
}
