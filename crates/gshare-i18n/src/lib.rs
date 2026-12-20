//! Lightweight, compile-time-checked internationalization (i18n) for GShare.
//!
//! Supported locales:
//! - English (`en`, default fallback)
//! - Italian (`it`)
//! - German (`de`)
//! - French (`fr`)
//! - Spanish (`es`)
//!
//! Language detection follows standard POSIX/GNU gettext precedence:
//! `LANGUAGE` (colon-separated preference list) → `LC_ALL` → `LC_MESSAGES` → `LANG` → `en`.

use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    En,
    It,
    De,
    Fr,
    Es,
}

static DETECTED_LANG: OnceLock<Lang> = OnceLock::new();

/// Returns the detected system UI language (cached for the lifetime of the process).
pub fn current_lang() -> Lang {
    *DETECTED_LANG.get_or_init(detect_lang_from_env)
}

/// Parses a single POSIX locale tag (e.g. `it_IT.UTF-8`, `de-AT`, `fr`, `es_MX`)
/// into a supported [`Lang`], returning `None` for unsupported or `C`/`POSIX` locales.
pub fn parse_locale_tag(tag: &str) -> Option<Lang> {
    let clean = tag.trim();
    if clean.is_empty() {
        return None;
    }
    let primary = clean
        .split(['_', '-', '.', '@'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    match primary.as_str() {
        "en" => Some(Lang::En),
        "it" => Some(Lang::It),
        "de" => Some(Lang::De),
        "fr" => Some(Lang::Fr),
        "es" => Some(Lang::Es),
        _ => None,
    }
}

/// Detects the preferred supported language from the given `(LANGUAGE, LC_ALL, LC_MESSAGES, LANG)`
/// environment values.
pub fn detect_lang_from_values(
    language: Option<&str>,
    lc_all: Option<&str>,
    lc_messages: Option<&str>,
    lang: Option<&str>,
) -> Lang {
    if let Some(list) = language {
        for entry in list.split(':') {
            let trimmed = entry.trim();
            if trimmed.eq_ignore_ascii_case("c") || trimmed.eq_ignore_ascii_case("posix") {
                return Lang::En;
            }
            if let Some(l) = parse_locale_tag(trimmed) {
                return l;
            }
        }
    }

    for candidate in [lc_all, lc_messages, lang].into_iter().flatten() {
        let trimmed = candidate.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.eq_ignore_ascii_case("c")
            || trimmed.to_ascii_lowercase().starts_with("c.")
            || trimmed.eq_ignore_ascii_case("posix")
        {
            return Lang::En;
        }
        if let Some(l) = parse_locale_tag(trimmed) {
            return l;
        }
    }

    Lang::En
}

fn detect_lang_from_env() -> Lang {
    let language = std::env::var("LANGUAGE").ok();
    let lc_all = std::env::var("LC_ALL").ok();
    let lc_messages = std::env::var("LC_MESSAGES").ok();
    let lang = std::env::var("LANG").ok();
    detect_lang_from_values(
        language.as_deref(),
        lc_all.as_deref(),
        lc_messages.as_deref(),
        lang.as_deref(),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Msg {
    // Header & visibility
    AppSubtitle,
    VisOff,
    Vis10m,
    VisAlways,
    VisTooltip,
    Settings,
    RadioLanOnly,
    ServiceDisconnected,
    DaemonNotRunning,
    StartService,

    // Incoming requests
    IncomingTitle,
    IncomingDesc,
    Reject,
    AcceptAlways,
    AcceptAlwaysTooltip,
    Accept,

    // Send files
    FilesTitle,
    FilesDesc,
    ChooseFiles,
    Clear,
    NoFilesSelected,
    NoFilesSubtitle,
    Remove,
    SelectFilesDialogTitle,

    // Text / clipboard
    TextTitle,
    TextDesc,
    TextPlaceholder,
    PasteClipboard,
    ClearText,
    ClipboardEmpty,
    TextBadge,

    // Nearby devices
    PeersTitle,
    PeersDesc,
    ScanBluetooth,
    StopScan,
    ScanBluetoothTooltip,
    NoPeersTitle,
    NoPeersSubtitle,
    Send,
    SendText,
    ShortText,
    ShortFiles,

    // Transfers & statuses
    TransfersTitle,
    NoTransfers,
    StatusConnecting,
    StatusAwaitingApproval,
    StatusTransferring,
    StatusCompleted,
    StatusRejected,
    StatusCancelled,
    StatusFailed,
    MediumBleToHotspot,
    MediumHotspot,
    Cancel,
    CopyText,
    OpenDownloadFolder,

    // Settings dialog
    SettingsTitle,
    General,
    DeviceName,
    DownloadFolder,
    Change,
    SelectDownloadFolderTitle,
    TrustedDevices,
    TrustedDevicesDesc,
    AddDeviceNamePlaceholder,
    NoTrustedDevices,
    NoTrustedDevicesDesc,
    AutoAcceptActive,
    RemoveTrustedTooltip,

    // Toasts / daemon notifications
    DaemonStarted,
    TrustedAddedNotice,
    OpenFolder,
    ConnectionError,
    FallbackFile,
}

/// Returns the localized static string for [`current_lang`].
pub fn tr(msg: Msg) -> &'static str {
    tr_lang(current_lang(), msg)
}

/// Returns the localized static string for an explicit [`Lang`].
pub fn tr_lang(lang: Lang, msg: Msg) -> &'static str {
    use Lang::*;
    use Msg::*;

    match (lang, msg) {
        // Header & visibility
        (En, AppSubtitle) => "Quick Share for GNOME",
        (It, AppSubtitle) => "Quick Share per GNOME",
        (De, AppSubtitle) => "Quick Share für GNOME",
        (Fr, AppSubtitle) => "Quick Share pour GNOME",
        (Es, AppSubtitle) => "Quick Share para GNOME",

        (En, VisOff) => "Off",
        (It, VisOff) => "Spento",
        (De, VisOff) => "Aus",
        (Fr, VisOff) => "Désactivé",
        (Es, VisOff) => "Desactivado",

        (En, Vis10m) => "Visible 10 min",
        (It, Vis10m) => "Visibile 10 min",
        (De, Vis10m) => "10 Min. sichtbar",
        (Fr, Vis10m) => "Visible 10 min",
        (Es, Vis10m) => "Visible 10 min",

        (En, VisAlways) => "Always visible",
        (It, VisAlways) => "Sempre visibile",
        (De, VisAlways) => "Immer sichtbar",
        (Fr, VisAlways) => "Toujours visible",
        (Es, VisAlways) => "Siempre visible",

        (En, VisTooltip) => "Receiving visibility",
        (It, VisTooltip) => "Visibilità ricezione",
        (De, VisTooltip) => "Empfangssichtbarkeit",
        (Fr, VisTooltip) => "Visibilité de réception",
        (Es, VisTooltip) => "Visibilidad de recepción",

        (En, Settings) => "Settings",
        (It, Settings) => "Impostazioni",
        (De, Settings) => "Einstellungen",
        (Fr, Settings) => "Paramètres",
        (Es, Settings) => "Configuración",

        (En, RadioLanOnly) => "LAN only",
        (It, RadioLanOnly) => "Solo LAN",
        (De, RadioLanOnly) => "Nur LAN",
        (Fr, RadioLanOnly) => "LAN uniquement",
        (Es, RadioLanOnly) => "Solo LAN",

        (En, ServiceDisconnected) => "Service disconnected",
        (It, ServiceDisconnected) => "Servizio disconnesso",
        (De, ServiceDisconnected) => "Dienst getrennt",
        (Fr, ServiceDisconnected) => "Service déconnecté",
        (Es, ServiceDisconnected) => "Servicio desconectado",

        (En, DaemonNotRunning) => "The gshared service is not running",
        (It, DaemonNotRunning) => "Il servizio gshared non è in esecuzione",
        (De, DaemonNotRunning) => "Der Dienst gshared läuft nicht",
        (Fr, DaemonNotRunning) => "Le service gshared n'est pas en cours d'exécution",
        (Es, DaemonNotRunning) => "El servicio gshared no está en ejecución",

        (En, StartService) => "Start service",
        (It, StartService) => "Avvia servizio",
        (De, StartService) => "Dienst starten",
        (Fr, StartService) => "Démarrer le service",
        (Es, StartService) => "Iniciar servicio",

        // Incoming requests
        (En, IncomingTitle) => "Incoming requests",
        (It, IncomingTitle) => "Richieste in arrivo",
        (De, IncomingTitle) => "Eingehende Anfragen",
        (Fr, IncomingTitle) => "Demandes entrantes",
        (Es, IncomingTitle) => "Solicitudes entrantes",

        (En, IncomingDesc) => "Check the 4-digit PIN on your phone before accepting",
        (It, IncomingDesc) => "Verifica il PIN a 4 cifre sul telefono prima di accettare",
        (De, IncomingDesc) => "Prüfe die 4-stellige PIN auf dem Telefon vor dem Annehmen",
        (Fr, IncomingDesc) => "Vérifiez le code PIN à 4 chiffres sur votre téléphone avant d'accepter",
        (Es, IncomingDesc) => "Comprueba el PIN de 4 dígitos en tu teléfono antes de aceptar",

        (En, Reject) => "Reject",
        (It, Reject) => "Rifiuta",
        (De, Reject) => "Ablehnen",
        (Fr, Reject) => "Refuser",
        (Es, Reject) => "Rechazar",

        (En, AcceptAlways) => "Always accept",
        (It, AcceptAlways) => "Accetta sempre",
        (De, AcceptAlways) => "Immer annehmen",
        (Fr, AcceptAlways) => "Toujours accepter",
        (Es, AcceptAlways) => "Aceptar siempre",

        (En, AcceptAlwaysTooltip) => "Accept and add this device to trusted devices",
        (It, AcceptAlwaysTooltip) => "Accetta e aggiungi questo dispositivo ai fidati",
        (De, AcceptAlwaysTooltip) => "Annehmen und dieses Gerät zu vertrauenswürdigen Geräten hinzufügen",
        (Fr, AcceptAlwaysTooltip) => "Accepter et ajouter cet appareil aux appareils de confiance",
        (Es, AcceptAlwaysTooltip) => "Aceptar y añadir este dispositivo a dispositivos de confianza",

        (En, Accept) => "Accept",
        (It, Accept) => "Accetta",
        (De, Accept) => "Annehmen",
        (Fr, Accept) => "Accepter",
        (Es, Accept) => "Aceptar",

        // Send files
        (En, FilesTitle) => "Files to send",
        (It, FilesTitle) => "File da inviare",
        (De, FilesTitle) => "Zu sendende Dateien",
        (Fr, FilesTitle) => "Fichiers à envoyer",
        (Es, FilesTitle) => "Archivos para enviar",

        (En, FilesDesc) => "Drag files here or select them, then pick a nearby device",
        (It, FilesDesc) => "Trascina qui i file oppure selezionali, poi scegli un dispositivo vicino",
        (De, FilesDesc) => "Dateien hierher ziehen oder auswählen, dann ein Gerät in der Nähe wählen",
        (Fr, FilesDesc) => "Glissez des fichiers ici ou sélectionnez-les, puis choisissez un appareil proche",
        (Es, FilesDesc) => "Arrastra archivos aquí o selecciónalos y elige un dispositivo cercano",

        (En, ChooseFiles) => "Choose files…",
        (It, ChooseFiles) => "Scegli file…",
        (De, ChooseFiles) => "Dateien wählen…",
        (Fr, ChooseFiles) => "Choisir des fichiers…",
        (Es, ChooseFiles) => "Elegir archivos…",

        (En, Clear) => "Clear",
        (It, Clear) => "Svuota",
        (De, Clear) => "Leeren",
        (Fr, Clear) => "Effacer",
        (Es, Clear) => "Vaciar",

        (En, NoFilesSelected) => "No files selected",
        (It, NoFilesSelected) => "Nessun file selezionato",
        (De, NoFilesSelected) => "Keine Dateien ausgewählt",
        (Fr, NoFilesSelected) => "Aucun fichier sélectionné",
        (Es, NoFilesSelected) => "Ningún archivo seleccionado",

        (En, NoFilesSubtitle) => "Drag files into the window or click “Choose files…”",
        (It, NoFilesSubtitle) => "Trascina file nella finestra o premi «Scegli file…»",
        (De, NoFilesSubtitle) => "Dateien in das Fenster ziehen oder „Dateien wählen…“ klicken",
        (Fr, NoFilesSubtitle) => "Glissez des fichiers dans la fenêtre ou cliquez sur « Choisir des fichiers… »",
        (Es, NoFilesSubtitle) => "Arrastra archivos a la ventana o pulsa «Elegir archivos…»",

        (En, Remove) => "Remove",
        (It, Remove) => "Rimuovi",
        (De, Remove) => "Entfernen",
        (Fr, Remove) => "Supprimer",
        (Es, Remove) => "Quitar",

        (En, SelectFilesDialogTitle) => "Select files to send",
        (It, SelectFilesDialogTitle) => "Seleziona file da inviare",
        (De, SelectFilesDialogTitle) => "Dateien zum Senden auswählen",
        (Fr, SelectFilesDialogTitle) => "Sélectionner des fichiers à envoyer",
        (Es, SelectFilesDialogTitle) => "Seleccionar archivos para enviar",

        // Text / clipboard
        (En, TextTitle) => "Text or clipboard",
        (It, TextTitle) => "Testo o appunti",
        (De, TextTitle) => "Text oder Zwischenablage",
        (Fr, TextTitle) => "Texte ou presse-papiers",
        (Es, TextTitle) => "Texto o portapapeles",

        (En, TextDesc) => "Send a link (opens immediately on Android) or copied text",
        (It, TextDesc) => "Invia un link (aperto subito su Android) o testo copiato negli appunti",
        (De, TextDesc) => "Einen Link (öffnet direkt auf Android) oder kopierten Text senden",
        (Fr, TextDesc) => "Envoyez un lien (ouvert aussitôt sur Android) ou du texte copié",
        (Es, TextDesc) => "Envía un enlace (se abre al instante en Android) o texto copiado",

        (En, TextPlaceholder) => "Type or paste text or URL…",
        (It, TextPlaceholder) => "Scrivi o incolla testo o URL…",
        (De, TextPlaceholder) => "Text oder URL eingeben oder einfügen…",
        (Fr, TextPlaceholder) => "Saisissez ou collez un texte ou une URL…",
        (Es, TextPlaceholder) => "Escribe o pega texto o una URL…",

        (En, PasteClipboard) => "Paste from clipboard",
        (It, PasteClipboard) => "Incolla dagli appunti",
        (De, PasteClipboard) => "Aus Zwischenablage einfügen",
        (Fr, PasteClipboard) => "Coller depuis le presse-papiers",
        (Es, PasteClipboard) => "Pegar desde el portapapeles",

        (En, ClearText) => "Clear text",
        (It, ClearText) => "Svuota testo",
        (De, ClearText) => "Text löschen",
        (Fr, ClearText) => "Effacer le texte",
        (Es, ClearText) => "Borrar texto",

        (En, ClipboardEmpty) => "No text in clipboard",
        (It, ClipboardEmpty) => "Nessun testo negli appunti",
        (De, ClipboardEmpty) => "Kein Text in der Zwischenablage",
        (Fr, ClipboardEmpty) => "Aucun texte dans le presse-papiers",
        (Es, ClipboardEmpty) => "No hay texto en el portapapeles",

        (En, TextBadge) => "Text",
        (It, TextBadge) => "Testo",
        (De, TextBadge) => "Text",
        (Fr, TextBadge) => "Texte",
        (Es, TextBadge) => "Texto",

        // Nearby devices
        (En, PeersTitle) => "Nearby devices",
        (It, PeersTitle) => "Dispositivi vicini",
        (De, PeersTitle) => "Geräte in der Nähe",
        (Fr, PeersTitle) => "Appareils à proximité",
        (Es, PeersTitle) => "Dispositivos cercanos",

        (En, PeersDesc) => "Automatic Wi-Fi LAN · On-demand Bluetooth (mouse-safe)",
        (It, PeersDesc) => "Wi-Fi LAN automatico · Bluetooth solo su richiesta (mouse-safe)",
        (De, PeersDesc) => "Automatisches WLAN-LAN · Bluetooth auf Abruf (maussicher)",
        (Fr, PeersDesc) => "Wi-Fi LAN automatique · Bluetooth à la demande (sans gêner la souris)",
        (Es, PeersDesc) => "Wi-Fi LAN automático · Bluetooth bajo demanda (seguro para ratones)",

        (En, ScanBluetooth) => "Scan Bluetooth",
        (It, ScanBluetooth) => "Cerca Bluetooth",
        (De, ScanBluetooth) => "Bluetooth suchen",
        (Fr, ScanBluetooth) => "Rechercher Bluetooth",
        (Es, ScanBluetooth) => "Buscar Bluetooth",

        (En, StopScan) => "Stop scan",
        (It, StopScan) => "Ferma scansione",
        (De, StopScan) => "Suche stoppen",
        (Fr, StopScan) => "Arrêter la recherche",
        (Es, StopScan) => "Detener búsqueda",

        (En, ScanBluetoothTooltip) => "Start a 15-second BLE scan to find devices on different networks",
        (It, ScanBluetoothTooltip) => "Avvia una scansione BLE di 15 secondi per trovare dispositivi su reti diverse",
        (De, ScanBluetoothTooltip) => "Startet einen 15-sekündigen BLE-Scan für Geräte in anderen Netzwerken",
        (Fr, ScanBluetoothTooltip) => "Lance une recherche BLE de 15 secondes pour trouver des appareils sur d'autres réseaux",
        (Es, ScanBluetoothTooltip) => "Inicia una búsqueda BLE de 15 segundos para encontrar dispositivos en otras redes",

        (En, NoPeersTitle) => "No devices found",
        (It, NoPeersTitle) => "Nessun dispositivo rilevato",
        (De, NoPeersTitle) => "Keine Geräte gefunden",
        (Fr, NoPeersTitle) => "Aucun appareil détecté",
        (Es, NoPeersTitle) => "No se encontraron dispositivos",

        (En, NoPeersSubtitle) => "Open Quick Share (Receive tab) on Android on the same Wi-Fi, or click “Scan Bluetooth”",
        (It, NoPeersSubtitle) => "Apri Quick Share (tab Ricevi) su Android sullo stesso Wi-Fi, oppure premi «Cerca Bluetooth»",
        (De, NoPeersSubtitle) => "Öffne Quick Share (Tab „Empfangen“) auf Android im selben WLAN oder klicke „Bluetooth suchen“",
        (Fr, NoPeersSubtitle) => "Ouvrez Quick Share (onglet Recevoir) sur Android sur le même Wi-Fi, ou cliquez sur « Rechercher Bluetooth »",
        (Es, NoPeersSubtitle) => "Abre Quick Share (pestaña Recibir) en Android en el mismo Wi-Fi o pulsa «Buscar Bluetooth»",

        (En, Send) => "Send",
        (It, Send) => "Invia",
        (De, Send) => "Senden",
        (Fr, Send) => "Envoyer",
        (Es, Send) => "Enviar",

        (En, SendText) => "Send text",
        (It, SendText) => "Invia testo",
        (De, SendText) => "Text senden",
        (Fr, SendText) => "Envoyer le texte",
        (Es, SendText) => "Enviar texto",

        (En, ShortText) => "Text",
        (It, ShortText) => "Testo",
        (De, ShortText) => "Text",
        (Fr, ShortText) => "Texte",
        (Es, ShortText) => "Texto",

        (En, ShortFiles) => "Files",
        (It, ShortFiles) => "File",
        (De, ShortFiles) => "Dateien",
        (Fr, ShortFiles) => "Fichiers",
        (Es, ShortFiles) => "Archivos",

        // Transfers & statuses
        (En, TransfersTitle) => "Transfers",
        (It, TransfersTitle) => "Trasferimenti",
        (De, TransfersTitle) => "Übertragungen",
        (Fr, TransfersTitle) => "Transferts",
        (Es, TransfersTitle) => "Transferencias",

        (En, NoTransfers) => "No recent transfers",
        (It, NoTransfers) => "Nessun trasferimento recente",
        (De, NoTransfers) => "Keine kürzlichen Übertragungen",
        (Fr, NoTransfers) => "Aucun transfert récent",
        (Es, NoTransfers) => "No hay transferencias recientes",

        (En, StatusConnecting) => "Connecting…",
        (It, StatusConnecting) => "Connessione…",
        (De, StatusConnecting) => "Verbinde…",
        (Fr, StatusConnecting) => "Connexion…",
        (Es, StatusConnecting) => "Conectando…",

        (En, StatusAwaitingApproval) => "Waiting for approval",
        (It, StatusAwaitingApproval) => "In attesa di conferma",
        (De, StatusAwaitingApproval) => "Warte auf Bestätigung",
        (Fr, StatusAwaitingApproval) => "En attente de confirmation",
        (Es, StatusAwaitingApproval) => "Esperando confirmación",

        (En, StatusTransferring) => "Transferring",
        (It, StatusTransferring) => "Trasferimento in corso",
        (De, StatusTransferring) => "Übertragung läuft",
        (Fr, StatusTransferring) => "Transfert en cours",
        (Es, StatusTransferring) => "Transfiriendo",

        (En, StatusCompleted) => "Completed",
        (It, StatusCompleted) => "Completato",
        (De, StatusCompleted) => "Abgeschlossen",
        (Fr, StatusCompleted) => "Terminé",
        (Es, StatusCompleted) => "Completado",

        (En, StatusRejected) => "Rejected",
        (It, StatusRejected) => "Rifiutato",
        (De, StatusRejected) => "Abgelehnt",
        (Fr, StatusRejected) => "Refusé",
        (Es, StatusRejected) => "Rechazado",

        (En, StatusCancelled) => "Cancelled",
        (It, StatusCancelled) => "Annullato",
        (De, StatusCancelled) => "Abgebrochen",
        (Fr, StatusCancelled) => "Annulé",
        (Es, StatusCancelled) => "Cancelado",

        (En, StatusFailed) => "Failed",
        (It, StatusFailed) => "Errore",
        (De, StatusFailed) => "Fehlgeschlagen",
        (Fr, StatusFailed) => "Échec",
        (Es, StatusFailed) => "Error",

        (En, MediumBleToHotspot) => "BLE → Wi-Fi Hotspot",
        (It, MediumBleToHotspot) => "BLE → Hotspot Wi-Fi",
        (De, MediumBleToHotspot) => "BLE → WLAN-Hotspot",
        (Fr, MediumBleToHotspot) => "BLE → Point d'accès Wi-Fi",
        (Es, MediumBleToHotspot) => "BLE → Zona Wi-Fi",

        (En, MediumHotspot) => "Wi-Fi Hotspot",
        (It, MediumHotspot) => "Hotspot Wi-Fi",
        (De, MediumHotspot) => "WLAN-Hotspot",
        (Fr, MediumHotspot) => "Point d'accès Wi-Fi",
        (Es, MediumHotspot) => "Zona Wi-Fi",

        (En, Cancel) => "Cancel",
        (It, Cancel) => "Annulla",
        (De, Cancel) => "Abbrechen",
        (Fr, Cancel) => "Annuler",
        (Es, Cancel) => "Cancelar",

        (En, CopyText) => "Copy text",
        (It, CopyText) => "Copia testo",
        (De, CopyText) => "Text kopieren",
        (Fr, CopyText) => "Copier le texte",
        (Es, CopyText) => "Copiar texto",

        (En, OpenDownloadFolder) => "Open download folder",
        (It, OpenDownloadFolder) => "Apri cartella download",
        (De, OpenDownloadFolder) => "Download-Ordner öffnen",
        (Fr, OpenDownloadFolder) => "Ouvrir le dossier de téléchargement",
        (Es, OpenDownloadFolder) => "Abrir carpeta de descargas",

        // Settings dialog
        (En, SettingsTitle) => "GShare Settings",
        (It, SettingsTitle) => "Impostazioni GShare",
        (De, SettingsTitle) => "GShare-Einstellungen",
        (Fr, SettingsTitle) => "Paramètres de GShare",
        (Es, SettingsTitle) => "Configuración de GShare",

        (En, General) => "General",
        (It, General) => "Generali",
        (De, General) => "Allgemein",
        (Fr, General) => "Général",
        (Es, General) => "General",

        (En, DeviceName) => "Device name",
        (It, DeviceName) => "Nome dispositivo",
        (De, DeviceName) => "Gerätename",
        (Fr, DeviceName) => "Nom de l'appareil",
        (Es, DeviceName) => "Nombre del dispositivo",

        (En, DownloadFolder) => "Download folder",
        (It, DownloadFolder) => "Cartella download",
        (De, DownloadFolder) => "Download-Ordner",
        (Fr, DownloadFolder) => "Dossier de téléchargement",
        (Es, DownloadFolder) => "Carpeta de descargas",

        (En, Change) => "Change…",
        (It, Change) => "Cambia…",
        (De, Change) => "Ändern…",
        (Fr, Change) => "Modifier…",
        (Es, Change) => "Cambiar…",

        (En, SelectDownloadFolderTitle) => "Select download folder",
        (It, SelectDownloadFolderTitle) => "Seleziona cartella download",
        (De, SelectDownloadFolderTitle) => "Download-Ordner auswählen",
        (Fr, SelectDownloadFolderTitle) => "Sélectionner le dossier de téléchargement",
        (Es, SelectDownloadFolderTitle) => "Seleccionar carpeta de descargas",

        (En, TrustedDevices) => "Trusted devices",
        (It, TrustedDevices) => "Dispositivi fidati",
        (De, TrustedDevices) => "Vertrauenswürdige Geräte",
        (Fr, TrustedDevices) => "Appareils de confiance",
        (Es, TrustedDevices) => "Dispositivos de confianza",

        (En, TrustedDevicesDesc) => "Transfers from these devices are accepted automatically",
        (It, TrustedDevicesDesc) => "I trasferimenti da questi dispositivi vengono accettati automaticamente",
        (De, TrustedDevicesDesc) => "Übertragungen von diesen Geräten werden automatisch angenommen",
        (Fr, TrustedDevicesDesc) => "Les transferts depuis ces appareils sont acceptés automatiquement",
        (Es, TrustedDevicesDesc) => "Las transferencias de estos dispositivos se aceptan automáticamente",

        (En, AddDeviceNamePlaceholder) => "Add device name…",
        (It, AddDeviceNamePlaceholder) => "Aggiungi nome dispositivo…",
        (De, AddDeviceNamePlaceholder) => "Gerätenamen hinzufügen…",
        (Fr, AddDeviceNamePlaceholder) => "Ajouter un nom d'appareil…",
        (Es, AddDeviceNamePlaceholder) => "Añadir nombre de dispositivo…",

        (En, NoTrustedDevices) => "No trusted devices",
        (It, NoTrustedDevices) => "Nessun dispositivo fidato",
        (De, NoTrustedDevices) => "Keine vertrauenswürdigen Geräte",
        (Fr, NoTrustedDevices) => "Aucun appareil de confiance",
        (Es, NoTrustedDevices) => "No hay dispositivos de confianza",

        (En, NoTrustedDevicesDesc) => "Click “Always accept” on a request or add your phone's name here",
        (It, NoTrustedDevicesDesc) => "Premi «Accetta sempre» su una richiesta o aggiungi qui il nome del telefono",
        (De, NoTrustedDevicesDesc) => "Klicke bei einer Anfrage auf „Immer annehmen“ oder füge hier den Namen des Telefons hinzu",
        (Fr, NoTrustedDevicesDesc) => "Cliquez sur « Toujours accepter » lors d'une demande ou ajoutez le nom du téléphone ici",
        (Es, NoTrustedDevicesDesc) => "Pulsa «Aceptar siempre» en una solicitud o añade aquí el nombre del teléfono",

        (En, AutoAcceptActive) => "Automatic acceptance enabled",
        (It, AutoAcceptActive) => "Accettazione automatica attiva",
        (De, AutoAcceptActive) => "Automatische Annahme aktiv",
        (Fr, AutoAcceptActive) => "Acceptation automatique active",
        (Es, AutoAcceptActive) => "Aceptación automática activa",

        (En, RemoveTrustedTooltip) => "Remove from trusted devices",
        (It, RemoveTrustedTooltip) => "Rimuovi dai fidati",
        (De, RemoveTrustedTooltip) => "Aus vertrauenswürdigen Geräten entfernen",
        (Fr, RemoveTrustedTooltip) => "Retirer des appareils de confiance",
        (Es, RemoveTrustedTooltip) => "Quitar de dispositivos de confianza",

        // Toasts / daemon notifications
        (En, DaemonStarted) => "gshared service started",
        (It, DaemonStarted) => "Servizio gshared avviato",
        (De, DaemonStarted) => "Dienst gshared gestartet",
        (Fr, DaemonStarted) => "Service gshared démarré",
        (Es, DaemonStarted) => "Servicio gshared iniciado",

        (En, TrustedAddedNotice) => "Device added to trusted devices",
        (It, TrustedAddedNotice) => "Dispositivo aggiunto ai fidati",
        (De, TrustedAddedNotice) => "Gerät zu vertrauenswürdigen Geräten hinzugefügt",
        (Fr, TrustedAddedNotice) => "Appareil ajouté aux appareils de confiance",
        (Es, TrustedAddedNotice) => "Dispositivo añadido a dispositivos de confianza",

        (En, OpenFolder) => "Open folder",
        (It, OpenFolder) => "Apri cartella",
        (De, OpenFolder) => "Ordner öffnen",
        (Fr, OpenFolder) => "Ouvrir le dossier",
        (Es, OpenFolder) => "Abrir carpeta",

        (En, ConnectionError) => "Connection error",
        (It, ConnectionError) => "Errore di connessione",
        (De, ConnectionError) => "Verbindungsfehler",
        (Fr, ConnectionError) => "Erreur de connexion",
        (Es, ConnectionError) => "Error de conexión",

        (En, FallbackFile) => "File",
        (It, FallbackFile) => "File",
        (De, FallbackFile) => "Datei",
        (Fr, FallbackFile) => "Fichier",
        (Es, FallbackFile) => "Archivo",
    }
}

// ============================================================================
// Formatted / parameterized strings
// ============================================================================

pub fn fmt_header_subtitle(device_name: &str, port: u16, radio: &str) -> String {
    match current_lang() {
        Lang::En => format!("{device_name} · port {port} · {radio}"),
        Lang::It => format!("{device_name} · porta {port} · {radio}"),
        Lang::De => format!("{device_name} · Port {port} · {radio}"),
        Lang::Fr => format!("{device_name} · port {port} · {radio}"),
        Lang::Es => format!("{device_name} · puerto {port} · {radio}"),
    }
}

pub fn fmt_files_ready(count: usize) -> String {
    match (current_lang(), count) {
        (Lang::En, 1) => "1 file ready to send — pick a device".to_string(),
        (Lang::En, n) => format!("{n} files ready to send — pick a device"),
        (Lang::It, 1) => "1 file pronto per l'invio — scegli un dispositivo".to_string(),
        (Lang::It, n) => format!("{n} file pronti per l'invio — scegli un dispositivo"),
        (Lang::De, 1) => "1 Datei zum Senden bereit — Gerät auswählen".to_string(),
        (Lang::De, n) => format!("{n} Dateien zum Senden bereit — Gerät auswählen"),
        (Lang::Fr, 1) => "1 fichier prêt à l'envoi — choisissez un appareil".to_string(),
        (Lang::Fr, n) => format!("{n} fichiers prêts à l'envoi — choisissez un appareil"),
        (Lang::Es, 1) => "1 archivo listo para enviar — elige un dispositivo".to_string(),
        (Lang::Es, n) => format!("{n} archivos listos para enviar — elige un dispositivo"),
    }
}

pub fn fmt_from_peer(peer: &str) -> String {
    match current_lang() {
        Lang::En => format!("From {peer}"),
        Lang::It => format!("Da {peer}"),
        Lang::De => format!("Von {peer}"),
        Lang::Fr => format!("De {peer}"),
        Lang::Es => format!("De {peer}"),
    }
}

pub fn fmt_notif_incoming_from(peer: &str) -> String {
    match current_lang() {
        Lang::En => format!("Quick Share from {peer}"),
        Lang::It => format!("Quick Share da {peer}"),
        Lang::De => format!("Quick Share von {peer}"),
        Lang::Fr => format!("Quick Share de {peer}"),
        Lang::Es => format!("Quick Share de {peer}"),
    }
}

pub fn fmt_notif_text_from(peer: &str) -> String {
    match current_lang() {
        Lang::En => format!("Text received from {peer}"),
        Lang::It => format!("Testo ricevuto da {peer}"),
        Lang::De => format!("Text erhalten von {peer}"),
        Lang::Fr => format!("Texte reçu de {peer}"),
        Lang::Es => format!("Texto recibido de {peer}"),
    }
}

pub fn fmt_notif_received_from(peer: &str) -> String {
    match current_lang() {
        Lang::En => format!("Received from {peer}"),
        Lang::It => format!("Ricevuto da {peer}"),
        Lang::De => format!("Erhalten von {peer}"),
        Lang::Fr => format!("Reçu de {peer}"),
        Lang::Es => format!("Recibido de {peer}"),
    }
}

pub fn fmt_notif_sent_to(peer: &str) -> String {
    match current_lang() {
        Lang::En => format!("Sent to {peer}"),
        Lang::It => format!("Inviato a {peer}"),
        Lang::De => format!("Gesendet an {peer}"),
        Lang::Fr => format!("Envoyé à {peer}"),
        Lang::Es => format!("Enviado a {peer}"),
    }
}

pub fn fmt_notif_failed(peer: &str) -> String {
    match current_lang() {
        Lang::En => format!("Transfer failed ({peer})"),
        Lang::It => format!("Trasferimento fallito ({peer})"),
        Lang::De => format!("Übertragung fehlgeschlagen ({peer})"),
        Lang::Fr => format!("Échec du transfert ({peer})"),
        Lang::Es => format!("Transferencia fallida ({peer})"),
    }
}

pub fn fmt_files_and_more(first: &str, rest: usize) -> String {
    match (current_lang(), rest) {
        (Lang::En, 1) => format!("{first} and 1 more file"),
        (Lang::En, n) => format!("{first} and {n} more files"),
        (Lang::It, 1) => format!("{first} e 1 altro file"),
        (Lang::It, n) => format!("{first} e altri {n} file"),
        (Lang::De, 1) => format!("{first} und 1 weitere Datei"),
        (Lang::De, n) => format!("{first} und {n} weitere Dateien"),
        (Lang::Fr, 1) => format!("{first} et 1 autre fichier"),
        (Lang::Fr, n) => format!("{first} et {n} autres fichiers"),
        (Lang::Es, 1) => format!("{first} y 1 archivo más"),
        (Lang::Es, n) => format!("{first} y {n} archivos más"),
    }
}

pub fn fmt_trusted_added(name: &str) -> String {
    match current_lang() {
        Lang::En => format!("“{name}” added to trusted devices"),
        Lang::It => format!("«{name}» aggiunto ai dispositivi fidati"),
        Lang::De => format!("„{name}“ zu vertrauenswürdigen Geräten hinzugefügt"),
        Lang::Fr => format!("« {name} » ajouté aux appareils de confiance"),
        Lang::Es => format!("«{name}» añadido a dispositivos de confianza"),
    }
}

pub fn fmt_trusted_exists(name: &str) -> String {
    match current_lang() {
        Lang::En => format!("“{name}” is already in trusted devices"),
        Lang::It => format!("«{name}» è già tra i dispositivi fidati"),
        Lang::De => format!("„{name}“ ist bereits in den vertrauenswürdigen Geräten"),
        Lang::Fr => format!("« {name} » est déjà dans les appareils de confiance"),
        Lang::Es => format!("«{name}» ya está en dispositivos de confianza"),
    }
}

pub fn fmt_trusted_removed(name: &str) -> String {
    match current_lang() {
        Lang::En => format!("“{name}” removed from trusted devices"),
        Lang::It => format!("«{name}» rimosso dai dispositivi fidati"),
        Lang::De => format!("„{name}“ aus vertrauenswürdigen Geräten entfernt"),
        Lang::Fr => format!("« {name} » retiré des appareils de confiance"),
        Lang::Es => format!("«{name}» quitado de dispositivos de confianza"),
    }
}

pub fn fmt_err_dbus(err: &str) -> String {
    match current_lang() {
        Lang::En => format!("D-Bus connection error: {err}"),
        Lang::It => format!("Errore connessione D-Bus: {err}"),
        Lang::De => format!("D-Bus-Verbindungsfehler: {err}"),
        Lang::Fr => format!("Erreur de connexion D-Bus : {err}"),
        Lang::Es => format!("Error de conexión D-Bus: {err}"),
    }
}

pub fn fmt_err_start_daemon(err: &str) -> String {
    match current_lang() {
        Lang::En => format!("Could not start gshared: {err}"),
        Lang::It => format!("Impossibile avviare gshared: {err}"),
        Lang::De => format!("gshared konnte nicht gestartet werden: {err}"),
        Lang::Fr => format!("Impossible de démarrer gshared : {err}"),
        Lang::Es => format!("No se pudo iniciar gshared: {err}"),
    }
}

pub fn fmt_err_visibility(err: &str) -> String {
    match current_lang() {
        Lang::En => format!("Visibility error: {err}"),
        Lang::It => format!("Errore visibilità: {err}"),
        Lang::De => format!("Sichtbarkeitsfehler: {err}"),
        Lang::Fr => format!("Erreur de visibilité : {err}"),
        Lang::Es => format!("Error de visibilidad: {err}"),
    }
}

pub fn fmt_err_device_name(err: &str) -> String {
    match current_lang() {
        Lang::En => format!("Device name error: {err}"),
        Lang::It => format!("Errore nome dispositivo: {err}"),
        Lang::De => format!("Gerätenamenfehler: {err}"),
        Lang::Fr => format!("Erreur de nom d'appareil : {err}"),
        Lang::Es => format!("Error de nombre del dispositivo: {err}"),
    }
}

pub fn fmt_err_download_dir(err: &str) -> String {
    match current_lang() {
        Lang::En => format!("Download folder error: {err}"),
        Lang::It => format!("Errore cartella download: {err}"),
        Lang::De => format!("Download-Ordner-Fehler: {err}"),
        Lang::Fr => format!("Erreur du dossier de téléchargement : {err}"),
        Lang::Es => format!("Error de carpeta de descargas: {err}"),
    }
}

pub fn fmt_err_ble_scan(err: &str) -> String {
    match current_lang() {
        Lang::En => format!("Bluetooth scan error: {err}"),
        Lang::It => format!("Errore scansione Bluetooth: {err}"),
        Lang::De => format!("Bluetooth-Scanfehler: {err}"),
        Lang::Fr => format!("Erreur de recherche Bluetooth : {err}"),
        Lang::Es => format!("Error de búsqueda Bluetooth: {err}"),
    }
}

pub fn fmt_err_stop_scan(err: &str) -> String {
    match current_lang() {
        Lang::En => format!("Failed to stop scan: {err}"),
        Lang::It => format!("Errore arresto scansione: {err}"),
        Lang::De => format!("Fehler beim Stoppen der Suche: {err}"),
        Lang::Fr => format!("Erreur d'arrêt de la recherche : {err}"),
        Lang::Es => format!("Error al detener la búsqueda: {err}"),
    }
}

pub fn fmt_err_send_files(err: &str) -> String {
    match current_lang() {
        Lang::En => format!("Send failed: {err}"),
        Lang::It => format!("Invio fallito: {err}"),
        Lang::De => format!("Senden fehlgeschlagen: {err}"),
        Lang::Fr => format!("Échec de l'envoi : {err}"),
        Lang::Es => format!("Error al enviar: {err}"),
    }
}

pub fn fmt_err_send_text(err: &str) -> String {
    match current_lang() {
        Lang::En => format!("Text send failed: {err}"),
        Lang::It => format!("Invio testo fallito: {err}"),
        Lang::De => format!("Textversand fehlgeschlagen: {err}"),
        Lang::Fr => format!("Échec de l'envoi du texte : {err}"),
        Lang::Es => format!("Error al enviar texto: {err}"),
    }
}

pub fn fmt_err_accept(err: &str) -> String {
    match current_lang() {
        Lang::En => format!("Accept error: {err}"),
        Lang::It => format!("Errore accettazione: {err}"),
        Lang::De => format!("Fehler beim Annehmen: {err}"),
        Lang::Fr => format!("Erreur d'acceptation : {err}"),
        Lang::Es => format!("Error al aceptar: {err}"),
    }
}

pub fn fmt_err_reject(err: &str) -> String {
    match current_lang() {
        Lang::En => format!("Reject error: {err}"),
        Lang::It => format!("Errore rifiuto: {err}"),
        Lang::De => format!("Fehler beim Ablehnen: {err}"),
        Lang::Fr => format!("Erreur de refus : {err}"),
        Lang::Es => format!("Error al rechazar: {err}"),
    }
}

pub fn fmt_err_cancel(err: &str) -> String {
    match current_lang() {
        Lang::En => format!("Cancel error: {err}"),
        Lang::It => format!("Errore annullamento: {err}"),
        Lang::De => format!("Fehler beim Abbrechen: {err}"),
        Lang::Fr => format!("Erreur d'annulation : {err}"),
        Lang::Es => format!("Error al cancelar: {err}"),
    }
}

pub fn fmt_err_trusted(err: &str) -> String {
    match current_lang() {
        Lang::En => format!("Trusted devices error: {err}"),
        Lang::It => format!("Errore dispositivi fidati: {err}"),
        Lang::De => format!("Fehler bei vertrauenswürdigen Geräten: {err}"),
        Lang::Fr => format!("Erreur des appareils de confiance : {err}"),
        Lang::Es => format!("Error de dispositivos de confianza: {err}"),
    }
}

pub fn fmt_err_remove_trusted(err: &str) -> String {
    match current_lang() {
        Lang::En => format!("Device removal error: {err}"),
        Lang::It => format!("Errore rimozione dispositivo: {err}"),
        Lang::De => format!("Fehler beim Entfernen des Geräts: {err}"),
        Lang::Fr => format!("Erreur de suppression de l'appareil : {err}"),
        Lang::Es => format!("Error al quitar el dispositivo: {err}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_supported_locales_and_precedence() {
        assert_eq!(
            detect_lang_from_values(Some("de_DE:en_US"), None, None, Some("it_IT.UTF-8")),
            Lang::De
        );
        assert_eq!(
            detect_lang_from_values(Some("ja_JP:fr_FR"), None, None, Some("en_US.UTF-8")),
            Lang::Fr
        );
        assert_eq!(
            detect_lang_from_values(None, Some("es_ES.UTF-8"), None, Some("it_IT.UTF-8")),
            Lang::Es
        );
        assert_eq!(
            detect_lang_from_values(None, None, Some("it_IT.UTF-8"), Some("en_US.UTF-8")),
            Lang::It
        );
        assert_eq!(
            detect_lang_from_values(None, Some("C.UTF-8"), None, Some("it_IT.UTF-8")),
            Lang::En
        );
        assert_eq!(
            detect_lang_from_values(None, None, None, Some("ja_JP.UTF-8")),
            Lang::En
        );
    }

    #[test]
    fn all_five_languages_have_non_empty_core_strings() {
        let langs = [Lang::En, Lang::It, Lang::De, Lang::Fr, Lang::Es];
        let sample = [
            Msg::AppSubtitle,
            Msg::VisOff,
            Msg::Vis10m,
            Msg::VisAlways,
            Msg::Accept,
            Msg::AcceptAlways,
            Msg::Reject,
            Msg::OpenFolder,
            Msg::CopyText,
            Msg::TrustedDevices,
        ];
        for lang in langs {
            for msg in sample {
                assert!(!tr_lang(lang, msg).is_empty(), "{lang:?} {msg:?}");
            }
        }
    }
}
