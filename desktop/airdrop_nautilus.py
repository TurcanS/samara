"""Nautilus 4 menu provider. Pass local paths as argv, including directories."""

import subprocess

from gi.repository import GObject, Nautilus


class AirDropMenu(GObject.GObject, Nautilus.MenuProvider):
    def get_file_items(self, files):
        paths = [item.get_location().get_path() for item in files]
        if not paths or not all(paths):
            return []
        action = Nautilus.MenuItem(name="AirDrop::send", label="Send with AirDrop…",
                                   tip="Choose a nearby device", icon="folder-remote")
        action.connect("activate", lambda _: subprocess.Popen(["airdrop-tray", "--send", *paths]))
        return [action]
