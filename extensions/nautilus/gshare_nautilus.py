# GShare Nautilus Extension — aggiunge «Invia con Quick Share» al menu contestuale
# di Nautilus (GNOME Files) per uno o più file locali.
# Compatibile con Nautilus 4.1+ (GNOME 48–51) e con Nautilus Context Menu Organizer.

import locale
import os
import shutil
import subprocess
from typing import Iterable, List, Optional

import gi

gi.require_version("GObject", "2.0")
gi.require_version("Nautilus", "4.1")

from gi.repository import GObject, Nautilus  # type: ignore  # noqa: E402

TRANSLATIONS = {
    "en": {
        "label_single": "Send with Quick Share",
        "label_multi": "Send {count} files with Quick Share",
        "tip": "Open GShare with the selected files ready to send via Quick Share",
        "err_title": "GShare not found",
        "err_body": "Run scripts/install-user.sh to install gshare into ~/.local/bin.",
    },
    "it": {
        "label_single": "Invia con Quick Share",
        "label_multi": "Invia {count} file con Quick Share",
        "tip": "Apri GShare con i file selezionati pronti per l'invio via Quick Share",
        "err_title": "GShare non trovato",
        "err_body": "Esegui scripts/install-user.sh per installare gshare in ~/.local/bin.",
    },
    "de": {
        "label_single": "Mit Quick Share senden",
        "label_multi": "{count} Dateien mit Quick Share senden",
        "tip": "GShare mit den ausgewählten Dateien zum Senden via Quick Share öffnen",
        "err_title": "GShare nicht gefunden",
        "err_body": "Führe scripts/install-user.sh aus, um gshare in ~/.local/bin zu installieren.",
    },
    "fr": {
        "label_single": "Envoyer avec Quick Share",
        "label_multi": "Envoyer {count} fichiers avec Quick Share",
        "tip": "Ouvrir GShare avec les fichiers sélectionnés prêts à être envoyés via Quick Share",
        "err_title": "GShare introuvable",
        "err_body": "Exécutez scripts/install-user.sh pour installer gshare dans ~/.local/bin.",
    },
    "es": {
        "label_single": "Enviar con Quick Share",
        "label_multi": "Enviar {count} archivos con Quick Share",
        "tip": "Abrir GShare con los archivos seleccionados listos para enviar por Quick Share",
        "err_title": "GShare no encontrado",
        "err_body": "Ejecuta scripts/install-user.sh para instalar gshare en ~/.local/bin.",
    },
}


def _match_lang(tag: str) -> Optional[str]:
    clean = tag.strip()
    if not clean:
        return None
    primary = clean.split("_")[0].split("-")[0].split(".")[0].split("@")[0].lower()
    if primary in ("c", "posix"):
        return "en"
    if primary in TRANSLATIONS:
        return primary
    return None


def _detect_lang() -> str:
    language = os.environ.get("LANGUAGE", "")
    if language:
        for entry in language.split(":"):
            matched = _match_lang(entry)
            if matched:
                return matched
    for env_var in ("LC_ALL", "LC_MESSAGES", "LANG"):
        val = os.environ.get(env_var, "")
        if val:
            matched = _match_lang(val)
            if matched:
                return matched
    loc = locale.getlocale()[0] or ""
    return _match_lang(loc) or "en"


def _tr(key: str, **kwargs) -> str:
    table = TRANSLATIONS.get(_detect_lang(), TRANSLATIONS["en"])
    return table[key].format(**kwargs)


def resolve_gshare_binary() -> Optional[str]:
    """Finds the `gshare` GUI binary in ~/.local/bin, PATH, or local Cargo target."""
    local_bin = os.path.expanduser("~/.local/bin/gshare")
    if os.path.isfile(local_bin) and os.access(local_bin, os.X_OK):
        return local_bin
    found = shutil.which("gshare")
    if found:
        return found
    repo_root = os.path.abspath(os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", ".."))
    for profile in ("release", "debug"):
        candidate = os.path.join(repo_root, "target", profile, "gshare")
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def collect_sendable_paths(files: Iterable) -> List[str]:
    """Pure helper: returns local regular file paths, or [] if empty or any item is invalid."""
    paths: List[str] = []
    for f in files:
        if f.is_directory():
            return []
        if f.get_uri_scheme() != "file":
            return []
        location = f.get_location()
        if location is None:
            return []
        path = location.get_path()
        if not path or not os.path.isfile(path):
            return []
        paths.append(path)
    return paths


class GShareMenuProvider(GObject.GObject, Nautilus.MenuProvider):
    def get_file_items(self, files: List[Nautilus.FileInfo]) -> List[Nautilus.MenuItem]:
        paths = collect_sendable_paths(files)
        if not paths:
            return []

        label = (
            _tr("label_single")
            if len(paths) == 1
            else _tr("label_multi", count=len(paths))
        )
        item = Nautilus.MenuItem(
            name="GShareMenuProvider::SendFiles",
            label=label,
            tip=_tr("tip"),
            icon="org.gshare.App",
        )
        item.connect("activate", self._on_activate, paths)
        return [item]

    def get_background_items(self, _current_folder: Nautilus.FileInfo) -> List[Nautilus.MenuItem]:
        return []

    def _on_activate(self, _menu_item: Nautilus.MenuItem, paths: List[str]) -> None:
        binary = resolve_gshare_binary()
        if not binary:
            self._notify_missing()
            return
        try:
            subprocess.Popen(
                [binary, *paths],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        except FileNotFoundError:
            self._notify_missing()

    @staticmethod
    def _notify_missing() -> None:
        try:
            subprocess.Popen(
                ["notify-send", "-u", "critical", _tr("err_title"), _tr("err_body")],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except Exception:
            pass
