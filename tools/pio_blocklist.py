# PlatformIO extra script: builds data/blocklist.bin as part of the filesystem build, so
# `pio run -t uploadfs` (or `-t buildfs`) works from a fresh checkout without a manual step.
# An existing data/blocklist.bin is kept; delete it to rebuild the list.
# Sources come from `custom_blocklist_sources` in platformio.ini (URLs or local files,
# whitespace separated); without it tools/build_blocklist.py uses its default lists.
import os
import subprocess
import sys

Import("env")  # noqa: F821  (provided by PlatformIO/SCons)
from SCons.Script import COMMAND_LINE_TARGETS  # noqa: E402

if {"buildfs", "uploadfs", "uploadfsota"} & set(COMMAND_LINE_TARGETS):
    root = env.subst("$PROJECT_DIR")  # noqa: F821
    out = os.path.join(root, "data", "blocklist.bin")
    if os.path.isfile(out) and os.path.getsize(out) > 0:
        with open(out, "rb") as f:
            magic = f.read(4)
        if magic != b"ADBL":
            sys.stderr.write("blocklist: data/blocklist.bin is in the old 5-byte format, the firmware no "
                             "longer reads it. Delete it to rebuild it in the v2 format.\n")
            env.Exit(1)  # noqa: F821
        print("blocklist: using existing data/blocklist.bin (delete it to rebuild)")
    else:
        os.makedirs(os.path.dirname(out), exist_ok=True)
        sources = env.GetProjectOption("custom_blocklist_sources", "").split()  # noqa: F821
        cmd = [sys.executable, os.path.join(root, "tools", "build_blocklist.py"), out] + sources
        print("blocklist: building data/blocklist.bin ...")
        if subprocess.call(cmd) != 0:
            sys.stderr.write("blocklist: build failed, aborting (no empty filesystem image)\n")
            env.Exit(1)  # noqa: F821
