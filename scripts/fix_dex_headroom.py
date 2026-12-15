#!/usr/bin/env python3
"""Move patch-target classes out of a DEX whose method-id pool is full.

DEX method/type indices are 16-bit. A DEX at >=65535 method ids cannot take the
extra invoke-static references injected by patch_jars.py, and smali dies with
"Exception occurred while writing code_item". This script relocates the classes
that patch_jars.py edits into a fresh DEX inside the same jar, giving them a
clean constant pool. Everything else stays in place.
"""

import argparse
import os
import re
import shutil
import struct
import subprocess
import tempfile
import zipfile

TARGETS = (
    "Landroid/app/Instrumentation;",
    "Landroid/app/ApplicationPackageManager;",
    "Landroid/security/KeyStore2;",
    "Landroid/security/KeyStoreSecurityLevel;",
    "Landroid/security/keystore2/AndroidKeyStoreSpi;",
)

BAKSMALI = "com.android.tools.smali.baksmali.Main"
SMALI = "com.android.tools.smali.smali.Main"
LIMIT = 65000  # headroom for the hook references patch_jars.py adds


def run(cp, main, args):
    cmd = ["java", "-cp", cp, main] + args
    print("+", " ".join(cmd))
    r = subprocess.run(cmd, capture_output=True, text=True)
    out = (r.stderr or "") + (r.stdout or "")
    if r.returncode != 0 or "Exception" in out or "Error occurred" in out:
        print(out)
        raise RuntimeError("tool failed: " + " ".join(cmd))
    return r.stdout


def descriptors(data):
    if len(data) < 112 or data[:4] != b"dex\n":
        return set()
    string_size, string_off = struct.unpack_from("<II", data, 56)
    type_size, type_off = struct.unpack_from("<II", data, 64)
    class_size, class_off = struct.unpack_from("<II", data, 96)

    def uleb(pos):
        val = shift = 0
        while True:
            b = data[pos]
            pos += 1
            val |= (b & 0x7F) << shift
            if not b & 0x80:
                return val, pos
            shift += 7

    def string(idx):
        off = struct.unpack_from("<I", data, string_off + idx * 4)[0]
        _, pos = uleb(off)
        end = data.find(b"\x00", pos)
        return data[pos:end].decode("utf-8", "replace") if end >= 0 else ""

    out = set()
    for i in range(class_size):
        type_idx = struct.unpack_from("<I", data, class_off + i * 32)[0]
        if type_idx < type_size:
            sidx = struct.unpack_from("<I", data, type_off + type_idx * 4)[0]
            if sidx < string_size:
                out.add(string(sidx))
    return out


def dex_names(names):
    return sorted(
        (n for n in names if re.fullmatch(r"classes\d*\.dex", n)),
        key=lambda s: (0 if s == "classes.dex" else int(s[7:-4])),
    )


def fresh_name(names):
    i = len(names) + 1
    while f"classes{i}.dex" in names:
        i += 1
    return f"classes{i}.dex"


def relocate(jar_in, jar_out, cp, api):
    with zipfile.ZipFile(jar_in) as z:
        all_names = z.namelist()
        dexes = dex_names(all_names)
        blobs = {n: z.read(n) for n in dexes}
        others = {n: z.read(n) for n in all_names if n not in blobs}

    replacements = {}
    additions = {}
    with tempfile.TemporaryDirectory(prefix="dex_headroom_") as tmp:
        for name in dexes:
            data = blobs[name]
            count = struct.unpack_from("<I", data, 0x58)[0]
            if count < LIMIT:
                continue
            hits = [t for t in TARGETS if t in descriptors(data)]
            if not hits:
                continue
            print(f"[split] {name}: {count} method ids, moving {len(hits)} target classes")

            src_dex = os.path.join(tmp, name + ".src")
            src_dir = os.path.join(tmp, name + "_smali")
            dst_dir = os.path.join(tmp, name + "_targets")
            with open(src_dex, "wb") as f:
                f.write(data)

            run(cp, BAKSMALI, ["d", "-l", "-a", api, "-o", src_dir, src_dex])
            os.makedirs(dst_dir, exist_ok=True)
            for desc in hits:
                rel = desc[1:-1].replace("/", os.sep) + ".smali"
                a, b = os.path.join(src_dir, rel), os.path.join(dst_dir, rel)
                if os.path.isfile(a):
                    os.makedirs(os.path.dirname(b), exist_ok=True)
                    os.replace(a, b)
                else:
                    print(f"[warn] {rel} not found in {name}")

            out_old = os.path.join(tmp, "rebuilt_" + name)
            out_new = os.path.join(tmp, "targets_" + name)
            run(cp, SMALI, ["a", "-a", api, "-o", out_old, src_dir])
            run(cp, SMALI, ["a", "-a", api, "-o", out_new, dst_dir])
            replacements[name] = out_old

            newdex = fresh_name(dexes + list(additions))
            additions[newdex] = out_new
            dexes.append(newdex)
            print(f"[split] targets -> {newdex}")

        if not replacements:
            print("[ok] no saturated target DEX; jar unchanged")
            shutil.copyfile(jar_in, jar_out)
            return

        os.makedirs(os.path.dirname(os.path.abspath(jar_out)), exist_ok=True)
        with zipfile.ZipFile(jar_out, "w") as zout:
            for name, path in additions.items():
                zi = zipfile.ZipInfo(name, date_time=(2009, 1, 1, 0, 0, 0))
                zi.compress_type = zipfile.ZIP_STORED
                zout.writestr(zi, open(path, "rb").read())
            for name, blob in others.items():
                zi = zipfile.ZipInfo(name, date_time=(2009, 1, 1, 0, 0, 0))
                zi.compress_type = zipfile.ZIP_STORED
                zout.writestr(zi, blob)
            for name, path in replacements.items():
                zi = zipfile.ZipInfo(name, date_time=(2009, 1, 1, 0, 0, 0))
                zi.compress_type = zipfile.ZIP_STORED
                zout.writestr(zi, open(path, "rb").read())
    print(f"[ok] wrote {jar_out} ({os.path.getsize(jar_out)} bytes)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--jar-in", required=True)
    ap.add_argument("--jar-out", required=True)
    ap.add_argument("--smali-cp", required=True)
    ap.add_argument("--api", default="36")
    args = ap.parse_args()
    relocate(args.jar_in, args.jar_out, args.smali_cp, args.api)


if __name__ == "__main__":
    main()
