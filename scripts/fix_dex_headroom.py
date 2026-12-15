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
LIMIT = 65500  # DEX hard limit is 65536; keep ~36 slots for hook refs


def run(cp, main, args):
    cmd = ["java", "-cp", cp, main] + args
    print("+", " ".join(cmd))
    r = subprocess.run(cmd, capture_output=True, text=True)
    out = (r.stderr or "") + (r.stdout or "")
    if r.returncode != 0 or "Exception" in out or "Error occurred" in out:
        print(out)
        raise RuntimeError("tool failed: " + " ".join(cmd))
    return r.stdout


def method_ids(data):
    if len(data) < 112 or data[:4] != b"dex\n":
        return 0
    return struct.unpack_from("<I", data, 0x58)[0]


def descriptors(data):
    """Set of class descriptors defined in a DEX."""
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


def next_dex_name(existing):
    """First free classesN.dex name, starting after the current count."""
    i = len(existing) + 1
    while f"classes{i}.dex" in existing:
        i += 1
    return f"classes{i}.dex", i


def relocate(jar_in, jar_out, cp, api):
    with zipfile.ZipFile(jar_in) as z:
        infos = z.infolist()
        original_names = [i.filename for i in infos]
        dexes = dex_names(original_names)
        blobs = {n: z.read(n) for n in dexes}
        others = {i.filename: (i, z.read(i.filename))
                  for i in infos if i.filename not in blobs}

    replacements = {}   # original dex name -> rebuilt dex path
    additions = {}      # new dex name -> new dex path
    used_names = list(dexes)

    with tempfile.TemporaryDirectory(prefix="dex_headroom_") as tmp:
        # Iterate a snapshot: dexes grows below, but the new dexes have no blob.
        for name in dexes[:]:
            data = blobs[name]
            count = method_ids(data)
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
                a = os.path.join(src_dir, rel)
                b = os.path.join(dst_dir, rel)
                if not os.path.isfile(a):
                    raise RuntimeError(f"target smali missing: {rel} in {name}")
                os.makedirs(os.path.dirname(b), exist_ok=True)
                os.replace(a, b)
                print(f"[split]   moved {rel}")

            out_old = os.path.join(tmp, "rebuilt_" + name)
            out_new = os.path.join(tmp, "targets_" + name)
            run(cp, SMALI, ["a", "-a", api, "-o", out_old, src_dir])
            run(cp, SMALI, ["a", "-a", api, "-o", out_new, dst_dir])

            old_count = method_ids(open(out_old, "rb").read())
            new_count = method_ids(open(out_new, "rb").read())
            print(f"[split]   {name}: {count} -> {old_count}, new dex: {new_count}")
            if old_count >= LIMIT:
                raise RuntimeError(f"{name} still saturated ({old_count}); cannot patch safely")

            replacements[name] = out_old
            newdex, _ = next_dex_name(used_names)
            used_names.append(newdex)
            additions[newdex] = out_new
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
            for name, (info, blob) in others.items():
                zi = zipfile.ZipInfo(name, date_time=(2009, 1, 1, 0, 0, 0))
                zi.compress_type = info.compress_type
                zout.writestr(zi, blob)
            for name, blob in blobs.items():
                if name in replacements:
                    continue
                zi = zipfile.ZipInfo(name, date_time=(2009, 1, 1, 0, 0, 0))
                zi.compress_type = zipfile.ZIP_STORED
                zout.writestr(zi, blob)
            for name, path in replacements.items():
                zi = zipfile.ZipInfo(name, date_time=(2009, 1, 1, 0, 0, 0))
                zi.compress_type = zipfile.ZIP_STORED
                zout.writestr(zi, open(path, "rb").read())

    print(f"[ok] wrote {jar_out} ({os.path.getsize(jar_out)} bytes)")
    with zipfile.ZipFile(jar_out) as check:
        bad = check.testzip()
        if bad is not None:
            raise RuntimeError(f"corrupt output entry: {bad}")
    print("[ok] output jar verified")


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
