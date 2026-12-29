# PyInstaller spec: builds ShieldClean.exe (GUI, windowed) and
# ShieldCleanCLI.exe (console) into dist/ShieldClean/ (onedir).
# Onedir (not onefile) on purpose: faster start, engines/tools sit next
# to the exe, and AV false-positive risk is lower than self-extracting.
# Build:  pyinstaller packaging/shieldclean.spec --noconfirm
import os, sys
from pathlib import Path

ROOT = Path(SPECPATH).resolve().parent
VERSION = "0.9.0"
ICON = str(ROOT / "packaging" / "shieldclean.ico") if sys.platform == "win32" else None

datas = [
    (str(ROOT / "rules"), "rules"),          # seed hashes + bundled YARA rules
    (str(ROOT / "README.md"), "."),
    (str(ROOT / "install-engines.ps1"), "."),
    (str(ROOT / "THIRD-PARTY-NOTICES.md"), "."),
]
hidden = ["wesp_av.gui", "wesp_av.service_win", "wesp_av.updates",
          "wesp_av.canary", "wesp_av.downloads"]  # lazy imports

def version_info(name, description):
    if sys.platform != "win32":
        return None
    from PyInstaller.utils.win32.versioninfo import (
        FixedFileInfo, StringFileInfo, StringStruct, StringTable,
        VarFileInfo, VarStruct, VSVersionInfo)
    v = tuple(int(x) for x in VERSION.split(".")) + (0,)
    return VSVersionInfo(
        ffi=FixedFileInfo(filevers=v, prodvers=v),
        kids=[
            StringFileInfo([StringTable("040904B0", [
                StringStruct("CompanyName", "ShieldClean"),
                StringStruct("FileDescription", description),
                StringStruct("FileVersion", VERSION),
                StringStruct("InternalName", name),
                StringStruct("OriginalFilename", name + ".exe"),
                StringStruct("ProductName", "ShieldClean"),
                StringStruct("ProductVersion", VERSION),
            ])]),
            VarFileInfo([VarStruct("Translation", [0x0409, 0x04B0])]),
        ])

def make(entry, name, console, description):
    a = Analysis(
        [str(ROOT / "packaging" / entry)],
        pathex=[str(ROOT / "src")],
        binaries=[], datas=datas, hiddenimports=hidden,
        hookspath=[], runtime_hooks=[], excludes=[],
        noarchive=False,
    )
    pyz = PYZ(a.pure)
    exe = EXE(
        pyz, a.scripts, [], exclude_binaries=True,
        name=name, debug=False, strip=False, upx=False,
        console=console, icon=ICON, version=version_info(name, description),
    )
    return a, exe

gui_a, gui_exe = make("entry_gui.py", "ShieldClean", False,
                      "ShieldClean antivirus + cleanup (GUI)")
cli_a, cli_exe = make("entry_cli.py", "ShieldCleanCLI", True,
                      "ShieldClean antivirus + cleanup (CLI)")

coll = COLLECT(
    gui_exe, gui_a.binaries, gui_a.datas,
    cli_exe, cli_a.binaries, cli_a.datas,
    strip=False, upx=False, name="ShieldClean",
)
