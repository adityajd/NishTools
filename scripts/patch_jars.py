#!/usr/bin/env python3
"""
Surgically patches Android (SDK 33-37) framework.jar and services.jar with:
  1. Instrumentation.newApplication -> PropImitationHooks.setProps(Context)
  2. ApplicationPackageManager.hasSystemFeature -> PropImitationHooks.overrideSystemFeature(name)
  3. KeyStore2 / KeyStoreSecurityLevel / AndroidKeyStoreSpi -> KeyboxImitationHooks
  4. ActivityManagerService.onTransact -> PifSystemService.handleTransact
  5. ComputerEngine, PermissionManagerService, BroadcastHelper, BroadcastProcessQueue,
     BroadcastController, UsageStatsService$BinderService, AccessibilityManagerService,
     ActivityStarter -> HmaSystemService
Plus appends extra framework and services DEX payloads uncompressed (ZIP_STORED).
"""

import argparse
import os
import re
import shutil
import struct
import subprocess
import tempfile
import zipfile


def run_tool(cp, main_class, args):
    cmd = ["java", "-cp", cp, main_class] + args
    print("+", " ".join(cmd))
    res = subprocess.run(cmd, capture_output=True, text=True)
    combined = (res.stderr or "") + (res.stdout or "")
    if res.returncode != 0 or any(
        k in combined
        for k in ("Exception", "missing ", "mismatched ", "Invalid register", "Error occurred")
    ):
        if res.stdout:
            print(res.stdout)
        if res.stderr:
            print(res.stderr)
        raise RuntimeError(f"Command failed ({res.returncode}): {' '.join(cmd)}\n{combined[-2000:]}")
    if res.stderr:
        print(res.stderr.strip())
    return res.stdout


def dex_class_descriptors(dex_bytes):
    """Return the set of class descriptors defined inside a single DEX file."""
    if len(dex_bytes) < 112 or dex_bytes[:4] != b"dex\n":
        return set()
    string_ids_size, string_ids_off = struct.unpack_from("<II", dex_bytes, 56)
    type_ids_size, type_ids_off = struct.unpack_from("<II", dex_bytes, 64)
    class_defs_size, class_defs_off = struct.unpack_from("<II", dex_bytes, 96)

    def read_uleb128(pos):
        val = 0
        shift = 0
        while True:
            b = dex_bytes[pos]
            pos += 1
            val |= (b & 0x7F) << shift
            if (b & 0x80) == 0:
                return val, pos
            shift += 7

    def get_string(str_idx):
        str_off = struct.unpack_from("<I", dex_bytes, string_ids_off + str_idx * 4)[0]
        _, p = read_uleb128(str_off)
        end = dex_bytes.find(b"\x00", p)
        if end < 0:
            return ""
        return dex_bytes[p:end].decode("utf-8", errors="replace")

    out = set()
    for i in range(class_defs_size):
        type_idx = struct.unpack_from("<I", dex_bytes, class_defs_off + i * 32)[0]
        if type_idx < type_ids_size:
            desc_str_idx = struct.unpack_from("<I", dex_bytes, type_ids_off + type_idx * 4)[0]
            if desc_str_idx < string_ids_size:
                out.add(get_string(desc_str_idx))
    return out


def find_dex_map(jar_path, required_classes):
    """Locate which classesN.dex inside a JAR defines each required DEX descriptor."""
    mapping = {}
    with zipfile.ZipFile(jar_path, "r") as z:
        dex_names = sorted(
            [n for n in z.namelist() if re.fullmatch(r"classes\d*\.dex", n)],
            key=lambda s: (0 if s == "classes.dex" else int(s[7:-4])),
        )
        for dex_name in dex_names:
            descs = dex_class_descriptors(z.read(dex_name))
            for cls in required_classes:
                if cls in descs and cls not in mapping:
                    mapping[cls] = dex_name
        next_dex = f"classes{len(dex_names) + 1}.dex"
    missing = [c for c in required_classes if c not in mapping]
    if missing:
        raise RuntimeError(f"Could not locate classes in {jar_path}: {missing}")
    return mapping, next_dex


def patch_instrumentation(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/internal/pif/PropImitationHooks;->setProps" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    # 1. static newApplication(Class, Context)
    pat1 = re.compile(
        r"(\.method public static (?:whitelist )?newApplication\(Ljava/lang/Class;Landroid/content/Context;\)Landroid/app/Application;.*?\.locals \d+[^\n]*\n(?:[ \t]*\.(?:param|annotation|end annotation|line|local|prologue)[^\n]*\n)*)",
        re.DOTALL,
    )
    m1 = pat1.search(text)
    if not m1:
        raise RuntimeError("Could not locate static Instrumentation.newApplication(Class, Context)")
    # Find the exact insert point right before "invoke-virtual {p0}, Ljava/lang/Class;->newInstance()"
    method1_start = m1.start()
    method1_end = text.find(".end method", method1_start)
    block1 = text[method1_start:method1_end]
    target1 = "    invoke-virtual {p0}, Ljava/lang/Class;->newInstance()Ljava/lang/Object;"
    if target1 not in block1:
        raise RuntimeError("Unexpected body in static Instrumentation.newApplication")
    hook1 = "    invoke-static {p1}, Lcom/android/internal/pif/PropImitationHooks;->setProps(Landroid/content/Context;)V\n\n"
    block1 = block1.replace(target1, hook1 + target1, 1)
    text = text[:method1_start] + block1 + text[method1_end:]

    # 2. virtual newApplication(ClassLoader, String, Context)
    m2 = re.search(
        r"\.method public (?:whitelist )?newApplication\(Ljava/lang/ClassLoader;Ljava/lang/String;Landroid/content/Context;\)Landroid/app/Application;",
        text,
    )
    if not m2:
        raise RuntimeError("Could not locate Instrumentation.newApplication(ClassLoader, String, Context)")
    idx2 = m2.start()
    method2_end = text.find(".end method", idx2)
    block2 = text[idx2:method2_end]
    target2 = "    invoke-virtual {p3}, Landroid/content/Context;->getPackageName()Ljava/lang/String;"
    if target2 not in block2:
        raise RuntimeError("Unexpected body in Instrumentation.newApplication(ClassLoader, ...)")
    hook2 = "    invoke-static {p3}, Lcom/android/internal/pif/PropImitationHooks;->setProps(Landroid/content/Context;)V\n\n"
    block2 = block2.replace(target2, hook2 + target2, 1)
    text = text[:idx2] + block2 + text[method2_end:]

    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


def _bump_locals(block, min_locals):
    m = re.search(r"(\.locals )(\d+)", block)
    if not m:
        raise RuntimeError("Could not find .locals directive in method block")
    cur = int(m.group(2))
    if cur >= min_locals:
        return block
    return block[:m.start(2)] + str(min_locals) + block[m.end(2):]


def patch_keystore2(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/internal/pif/KeyboxImitationHooks;->onDeleteKey" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    # 1. getKeyEntry: wrap handleRemoteExceptionWithRetry in try/catch for broken-TEE cache fallback
    m = re.search(
        r"\.method public (?:blacklist )?getKeyEntry\(Landroid/system/keystore2/KeyDescriptor;\)Landroid/system/keystore2/KeyEntryResponse;",
        text,
    )
    if not m:
        raise RuntimeError("Could not locate KeyStore2.getKeyEntry")
    idx = m.start()
    end = text.find(".end method", idx)
    block = _bump_locals(text[idx:end], 2)

    call_m = re.search(
        r"    invoke-virtual \{p0, (v\d+)\}, Landroid/security/KeyStore2;->handleRemoteExceptionWithRetry"
        r"\(Landroid/security/KeyStore2\$CheckedRemoteRequest;\)Ljava/lang/Object;\s+"
        r"move-result-object ([vp]\d+)\s+"
        r"check-cast \2, Landroid/system/keystore2/KeyEntryResponse;\s+"
        r"return-object \2",
        block,
    )
    if not call_m:
        raise RuntimeError("Unexpected body in KeyStore2.getKeyEntry")
    req_reg = call_m.group(1)
    replacement = (
        f"    :try_start_pif_get\n"
        f"    invoke-virtual {{p0, {req_reg}}}, Landroid/security/KeyStore2;->handleRemoteExceptionWithRetry"
        f"(Landroid/security/KeyStore2$CheckedRemoteRequest;)Ljava/lang/Object;\n\n"
        f"    move-result-object v0\n\n"
        f"    check-cast v0, Landroid/system/keystore2/KeyEntryResponse;\n"
        f"    :try_end_pif_get\n"
        f"    .catch Ljava/lang/Throwable; {{:try_start_pif_get .. :try_end_pif_get}} :catch_pif_get\n\n"
        f"    const/4 v1, 0x0\n\n"
        f"    goto :goto_pif_after_get\n\n"
        f"    :catch_pif_get\n"
        f"    move-exception v1\n\n"
        f"    const/4 v0, 0x0\n\n"
        f"    :goto_pif_after_get\n"
        f"    invoke-static {{p1, v0, v1}}, Lcom/android/internal/pif/KeyboxImitationHooks;->onGetKeyEntry"
        f"(Landroid/system/keystore2/KeyDescriptor;Landroid/system/keystore2/KeyEntryResponse;Ljava/lang/Throwable;)"
        f"Landroid/system/keystore2/KeyEntryResponse;\n\n"
        f"    move-result-object v0\n\n"
        f"    return-object v0"
    )
    block = block[:call_m.start()] + replacement + block[call_m.end():]
    text = text[:idx] + block + text[end:]

    # 2. deleteKey & delete: evict broken-TEE cache and swallow KEY_NOT_FOUND for synthetic entries
    for meth_pat, label_sfx in [
        (r"\.method public (?:blacklist )?deleteKey\(Landroid/system/keystore2/KeyDescriptor;\)V", "delkey"),
        (r"\.method (?:blacklist )?delete\(Landroid/system/keystore2/KeyDescriptor;\)V", "del"),
    ]:
        dm = re.search(meth_pat, text)
        if not dm:
            continue
        d_idx = dm.start()
        d_end = text.find(".end method", d_idx)
        d_block = _bump_locals(text[d_idx:d_end], 2)
        d_call = re.search(
            r"    invoke-virtual \{p0, (v\d+)\}, Landroid/security/KeyStore2;->handleRemoteExceptionWithRetry"
            r"\(Landroid/security/KeyStore2\$CheckedRemoteRequest;\)Ljava/lang/Object;\s+"
            r"(?:\.line \d+\s+)?"
            r"return-void",
            d_block,
        )
        if not d_call:
            raise RuntimeError(f"Unexpected body in KeyStore2.{label_sfx}")
        req_reg = d_call.group(1)
        d_rep = (
            f"    invoke-static {{p1}}, Lcom/android/internal/pif/KeyboxImitationHooks;->onDeleteKey"
            f"(Landroid/system/keystore2/KeyDescriptor;)Z\n\n"
            f"    move-result v1\n\n"
            f"    :try_start_pif_{label_sfx}\n"
            f"    invoke-virtual {{p0, {req_reg}}}, Landroid/security/KeyStore2;->handleRemoteExceptionWithRetry"
            f"(Landroid/security/KeyStore2$CheckedRemoteRequest;)Ljava/lang/Object;\n"
            f"    :try_end_pif_{label_sfx}\n"
            f"    .catch Landroid/security/KeyStoreException; {{:try_start_pif_{label_sfx} .. :try_end_pif_{label_sfx}}} :catch_pif_{label_sfx}\n\n"
            f"    return-void\n\n"
            f"    :catch_pif_{label_sfx}\n"
            f"    move-exception v0\n\n"
            f"    invoke-static {{v1, v0}}, Lcom/android/internal/pif/KeyboxImitationHooks;->shouldSwallowDeleteError"
            f"(ZLandroid/security/KeyStoreException;)Z\n\n"
            f"    move-result v1\n\n"
            f"    if-nez v1, :cond_pif_{label_sfx}_ok\n\n"
            f"    throw v0\n\n"
            f"    :cond_pif_{label_sfx}_ok\n"
            f"    return-void"
        )
        d_block = d_block[:d_call.start()] + d_rep + d_block[d_call.end():]
        text = text[:d_idx] + d_block + text[d_end:]

    # 3. lambda$getSecurityLevel: record requested security level (TEE=1 / StrongBox=2) per binder
    gm = re.search(
        r"\.method static synthetic (?:blacklist )?lambda\$getSecurityLevel\$\d+\(ILandroid/system/keystore2/IKeystoreService;\)Landroid/security/KeyStoreSecurityLevel;",
        text,
    )
    if gm:
        g_idx = gm.start()
        g_end = text.find(".end method", g_idx)
        g_block = _bump_locals(text[g_idx:g_end], 2)
        g_call = re.search(
            r"(invoke-interface \{p1, p0\}, Landroid/system/keystore2/IKeystoreService;->getSecurityLevel"
            r"\(I\)Landroid/system/keystore2/IKeystoreSecurityLevel;\s+)move-result-object p0"
            r"(.*?invoke-direct \{v0, )p0\}",
            g_block,
            re.DOTALL,
        )
        if g_call:
            # keep p0 as the int security level; hold the binder object in v1
            new = (
                g_call.group(1) + "move-result-object v1\n\n"
                "    invoke-static {p0, v1}, Lcom/android/internal/pif/KeyboxImitationHooks;->onGetSecurityLevel"
                "(ILandroid/system/keystore2/IKeystoreSecurityLevel;)V"
                + g_call.group(2) + "v1}"
            )
            g_block = g_block[:g_call.start()] + new + g_block[g_call.end():]
            text = text[:g_idx] + g_block + text[g_end:]
            print("  [patched] KeyStore2.lambda$getSecurityLevel (onGetSecurityLevel)")
        else:
            print("  [warn] KeyStore2.lambda$getSecurityLevel body did not match")
    else:
        print("  [warn] KeyStore2.lambda$getSecurityLevel not found")

    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


def patch_keystore_security_level(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/internal/pif/KeyboxImitationHooks;->afterGenerateKey" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    # 1. generateKey: pre-check (challenge limit + optional forceSoftwareTee) + try/catch hardware + broken-TEE fallback
    m_sig = re.search(
        r"\.method public (?:blacklist )?generateKey\(Landroid/system/keystore2/KeyDescriptor;Landroid/system/keystore2/KeyDescriptor;Ljava/util/Collection;I\[B\)Landroid/system/keystore2/KeyMetadata;",
        text,
    )
    if not m_sig:
        raise RuntimeError("Could not locate KeyStoreSecurityLevel.generateKey")
    idx = m_sig.start()
    end = text.find(".end method", idx)
    block = _bump_locals(text[idx:end], 7)

    m = re.search(
        r"    invoke-direct \{p0, (v\d+)\}, Landroid/security/KeyStoreSecurityLevel;->(retryBusyException|handleExceptions)"
        r"\(Landroid/security/CheckedRemoteRequest;\)Ljava/lang/Object;\s+"
        r"move-result-object (v\d+|p\d+)\s+"
        r"check-cast \3, Landroid/system/keystore2/KeyMetadata;\s+"
        r"return-object \3",
        block,
    )
    if not m:
        raise RuntimeError("Unexpected body in KeyStoreSecurityLevel.generateKey")
    lambda_reg = m.group(1)
    helper_name = m.group(2)
    replacement = (
        f"    iget-object v1, p0, Landroid/security/KeyStoreSecurityLevel;->mSecurityLevel:Landroid/system/keystore2/IKeystoreSecurityLevel;\n\n"
        f"    invoke-static {{v1, p1, p3}}, Lcom/android/internal/pif/KeyboxImitationHooks;->beforeGenerateKey"
        f"(Landroid/system/keystore2/IKeystoreSecurityLevel;Landroid/system/keystore2/KeyDescriptor;Ljava/util/Collection;)"
        f"Landroid/system/keystore2/KeyMetadata;\n\n"
        f"    move-result-object v3\n\n"
        f"    if-eqz v3, :cond_pif_hw_gen\n\n"
        f"    return-object v3\n\n"
        f"    :cond_pif_hw_gen\n"
        f"    :try_start_pif_gen\n"
        f"    invoke-direct {{p0, {lambda_reg}}}, Landroid/security/KeyStoreSecurityLevel;->{helper_name}"
        f"(Landroid/security/CheckedRemoteRequest;)Ljava/lang/Object;\n\n"
        f"    move-result-object v3\n\n"
        f"    check-cast v3, Landroid/system/keystore2/KeyMetadata;\n"
        f"    :try_end_pif_gen\n"
        f"    .catch Ljava/lang/Throwable; {{:try_start_pif_gen .. :try_end_pif_gen}} :catch_pif_gen\n\n"
        f"    const/4 v5, 0x0\n\n"
        f"    goto :goto_pif_after_gen\n\n"
        f"    :catch_pif_gen\n"
        f"    move-exception v5\n\n"
        f"    const/4 v3, 0x0\n\n"
        f"    :goto_pif_after_gen\n"
        f"    invoke-static {{v1, p1, p3, v3, v5}}, Lcom/android/internal/pif/KeyboxImitationHooks;->afterGenerateKey"
        f"(Landroid/system/keystore2/IKeystoreSecurityLevel;Landroid/system/keystore2/KeyDescriptor;Ljava/util/Collection;"
        f"Landroid/system/keystore2/KeyMetadata;Ljava/lang/Throwable;)Landroid/system/keystore2/KeyMetadata;\n\n"
        f"    move-result-object v3\n\n"
        f"    return-object v3"
    )
    block = block[:m.start()] + replacement + block[m.end():]
    text = text[:idx] + block + text[end:]

    # 2. createOperation: serve local software signing operation for broken-TEE cached keys
    m_op = re.search(
        r"\.method public (?:blacklist )?createOperation\(Landroid/system/keystore2/KeyDescriptor;Ljava/util/Collection;\)Landroid/security/KeyStoreOperation;",
        text,
    )
    if not m_op:
        raise RuntimeError("Could not locate KeyStoreSecurityLevel.createOperation")
    op_idx = m_op.start()
    op_end = text.find(".end method", op_idx)
    op_block = text[op_idx:op_end]
    op_anchor = "    invoke-static {}, Landroid/os/StrictMode;->noteDiskWrite()V"
    if op_anchor not in op_block:
        raise RuntimeError("Unexpected body in KeyStoreSecurityLevel.createOperation")
    op_hook = (
        op_anchor + "\n\n"
        "    invoke-static {p1, p2}, Lcom/android/internal/pif/KeyboxImitationHooks;->onCreateOperation"
        "(Landroid/system/keystore2/KeyDescriptor;Ljava/util/Collection;)Landroid/security/KeyStoreOperation;\n\n"
        "    move-result-object v0\n\n"
        "    if-eqz v0, :cond_pif_hw_op\n\n"
        "    return-object v0\n\n"
        "    :cond_pif_hw_op"
    )
    op_block = op_block.replace(op_anchor, op_hook, 1)
    text = text[:op_idx] + op_block + text[op_end:]

    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


def patch_android_keystore_spi(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/internal/pif/KeyboxImitationHooks;->onEngineGetCertificateChain" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    m = re.search(
        r"\.method public (?:whitelist |test-api )*engineGetCertificateChain\(Ljava/lang/String;\)\[Ljava/security/cert/Certificate;",
        text,
    )
    if not m:
        raise RuntimeError("Could not locate AndroidKeyStoreSpi.engineGetCertificateChain")
    idx = m.start()
    end = text.find(".end method", idx)
    block = text[idx:end]
    target = "    invoke-direct {p0, p1}, Landroid/security/keystore2/AndroidKeyStoreSpi;->getKeyMetadata(Ljava/lang/String;)Landroid/system/keystore2/KeyEntryResponse;"
    if target not in block:
        raise RuntimeError("Unexpected body in AndroidKeyStoreSpi.engineGetCertificateChain")
    hook = "    invoke-static {}, Lcom/android/internal/pif/KeyboxImitationHooks;->onEngineGetCertificateChain()V\n\n"
    block = block.replace(target, hook + target, 1)
    text = text[:idx] + block + text[end:]

    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


def find_first_instruction_pos(block):
    pos = 0
    in_annotation = False
    for line in block.splitlines(keepends=True):
        stripped = line.strip()
        if pos == 0:
            pos += len(line)
            continue
        if in_annotation:
            pos += len(line)
            if stripped == ".end annotation":
                in_annotation = False
            continue
        if stripped.startswith(".annotation"):
            in_annotation = True
            pos += len(line)
            continue
        if not stripped or stripped.startswith(".") or stripped.startswith("#"):
            pos += len(line)
            continue
        return pos
    raise RuntimeError("No instruction found in method block")


def patch_application_package_manager(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/internal/pif/PropImitationHooks;->overrideSystemFeature" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    m = re.search(
        r"\.method public (?:whitelist |test-api |blacklist )*hasSystemFeature\(Ljava/lang/String;I\)Z",
        text,
    )
    if not m:
        raise RuntimeError("Could not locate ApplicationPackageManager.hasSystemFeature(String, int)")
    idx = m.start()
    end = text.find(".end method", idx)
    block = text[idx:end]
    locals_m = re.search(r"\.locals (\d+)", block)
    if not locals_m or int(locals_m.group(1)) < 2:
        raise RuntimeError("hasSystemFeature needs at least 2 locals for the PIF hook")
    insert_pos = find_first_instruction_pos(block)

    hook = (
        "    invoke-static {p1}, Lcom/android/internal/pif/PropImitationHooks;->overrideSystemFeature"
        "(Ljava/lang/String;)Ljava/lang/Boolean;\n\n"
        "    move-result-object v0\n\n"
        "    if-eqz v0, :cond_pif_feat\n\n"
        "    invoke-virtual {v0}, Ljava/lang/Boolean;->booleanValue()Z\n\n"
        "    move-result v1\n\n"
        "    return v1\n\n"
        "    :cond_pif_feat\n"
    )
    block = block[:insert_pos] + hook + block[insert_pos:]
    text = text[:idx] + block + text[end:]

    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


def patch_activity_manager_service(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/server/pif/PifSystemService;->handleTransact" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    sig = ".method public onTransact(ILandroid/os/Parcel;Landroid/os/Parcel;I)Z"
    idx = text.find(sig)
    if idx < 0:
        raise RuntimeError("Could not locate ActivityManagerService.onTransact")
    end = text.find(".end method", idx)
    block = text[idx:end]
    insert_pos = find_first_instruction_pos(block)

    hook = (
        "    const v0, 0x50494601\n\n"
        "    if-ne p1, v0, :cond_pif_skip\n\n"
        "    move-object/from16 v0, p0\n\n"
        "    iget-object v1, v0, Lcom/android/server/am/ActivityManagerService;->mContext:Landroid/content/Context;\n\n"
        "    move-object/from16 v2, p2\n\n"
        "    move-object/from16 v3, p3\n\n"
        "    invoke-static {v0, v1, v2, v3}, Lcom/android/server/pif/PifSystemService;->handleTransact"
        "(Ljava/lang/Object;Landroid/content/Context;Landroid/os/Parcel;Landroid/os/Parcel;)Z\n\n"
        "    move-result v0\n\n"
        "    if-eqz v0, :cond_pif_skip\n\n"
        "    const/4 v0, 0x1\n\n"
        "    return v0\n\n"
        "    :cond_pif_skip\n"
    )
    block = block[:insert_pos] + hook + block[insert_pos:]
    text = text[:idx] + block + text[end:]

    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


def _patch_method(text, method_sig, patch_fn):
    idx = text.find(method_sig)
    if idx < 0:
        raise RuntimeError(f"Could not locate {method_sig}")
    end = text.find(".end method", idx)
    if end < 0:
        raise RuntimeError(f"Could not locate .end method for {method_sig}")
    patched_block = patch_fn(text[idx:end])
    return text[:idx] + patched_block + text[end:]


def _wrap_method(text, name, params, ret, nlocals, body):
    """Rename `name` to `name$pifOrig` and add a method with the old name that
    runs `body`. `{orig}` in body invokes the original with the same arguments.
    Independent of access flags and of the ROM's register allocation."""
    proto = f"({''.join(params)}){ret}"
    m = re.search(r"^\.method ([^\n]*?)" + re.escape(name + proto) + r"[ \t]*$", text, re.MULTILINE)
    if not m:
        raise RuntimeError(f"Could not locate {name}{proto}")
    flags = m.group(1)
    cls = re.search(r"^\.class [^\n]*?(L[^\s;]+;)", text, re.MULTILINE).group(1)
    last = sum(2 if p in ("J", "D") else 1 for p in params)  # p0 is `this`
    kind = "direct" if "private" in flags.split() else "virtual"
    orig = f"invoke-{kind}/range {{p0 .. p{last}}}, {cls}->{name}$pifOrig{proto}"
    renamed = f".method {flags}{name}$pifOrig{proto}"
    wrapper = (
        f".method {flags.replace('declared-synchronized ', '')}{name}{proto}\n"
        f"    .locals {nlocals}\n\n"
        + body.replace("{orig}", orig).strip("\n")
        + "\n.end method\n\n"
    )
    return text[: m.start()] + wrapper + renamed + text[m.end():]


def _wrap_file(smali_path, specs):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()
    if "$pifOrig(" in text:
        print(f"  [skip] already patched: {smali_path}")
        return
    for spec in specs:
        text = _wrap_method(text, *spec)
    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


_HMA = "Lcom/android/server/pif/HmaSystemService;"
_UID = """
    invoke-static {}, Landroid/os/Binder;->getCallingUid()I
    move-result v1
"""


def _filter_list(list_reg, item_cls, info_field, pkg_field, hide_call):
    """Smali loop removing hidden entries. Uses v1 (uid), v3-v5."""
    get_info = ""
    if info_field:
        get_info = f"""
    iget-object v4, v4, {item_cls}->{info_field}
    if-eqz v4, :pif_next
"""
    pkg_owner = info_field.split(":")[1] if info_field else item_cls
    return f"""
    invoke-interface {{{list_reg}}}, Ljava/util/List;->size()I
    move-result v3

    :pif_loop
    add-int/lit8 v3, v3, -0x1
    if-ltz v3, :pif_done
    invoke-interface {{{list_reg}, v3}}, Ljava/util/List;->get(I)Ljava/lang/Object;
    move-result-object v4
    check-cast v4, {item_cls}
{get_info}
    iget-object v4, v4, {pkg_owner}->{pkg_field}:Ljava/lang/String;
{hide_call}
    move-result v5
    if-eqz v5, :pif_next
    invoke-interface {{{list_reg}, v3}}, Ljava/util/List;->remove(I)Ljava/lang/Object;

    :pif_next
    goto :pif_loop
"""


def patch_computer_engine_hma(smali_path):
    hide = f"    invoke-static {{p0, v1, v4}}, {_HMA}->shouldHidePackage(Ljava/lang/Object;ILjava/lang/String;)Z"
    list_t, str_t = "Ljava/util/List;", "Ljava/lang/String;"
    state = "Lcom/android/server/pm/pkg/PackageStateInternal;"
    src = "Lcom/android/server/pm/InstallSource;"
    this = "Lcom/android/server/pm/ComputerEngine;"

    should_filter = f"""
    {{orig}}
    move-result v0
    if-nez v0, :pif_ret
    if-eqz p1, :pif_ret

    move v1, p2
    invoke-static {{v1}}, Landroid/os/Process;->isIsolated(I)Z
    move-result v0
    if-eqz v0, :pif_uid
    invoke-virtual {{p0, v1}}, {this}->getIsolatedOwner(I)I
    move-result v1

    :pif_uid
    invoke-interface {{p1}}, Lcom/android/server/pm/pkg/PackageState;->getPackageName()Ljava/lang/String;
    move-result-object v2
    invoke-virtual {{p0, v2, v1}}, {this}->isCallerSameApp(Ljava/lang/String;I)Z
    move-result v0
    if-eqz v0, :pif_check
    const/4 v0, 0x0
    return v0

    :pif_check
    invoke-static {{p0, v1, v2}}, {_HMA}->shouldHidePackage(Ljava/lang/Object;ILjava/lang/String;)Z
    move-result v0

    :pif_ret
    return v0
"""
    check_uid = f"""
    invoke-static {{}}, Landroid/os/Binder;->getCallingUid()I
    move-result v0
    invoke-static {{p0, v0, p2}}, {_HMA}->shouldHideUid(Ljava/lang/Object;II)Z
    move-result v0
    if-eqz v0, :pif_orig
    const/4 v0, -0x1
    return v0

    :pif_orig
    {{orig}}
    move-result v0
    return v0
"""
    holding = f"""
    {{orig}}
    move-result-object v0
{_UID}
    invoke-virtual {{v0}}, Landroid/content/pm/ParceledListSlice;->getList()Ljava/util/List;
    move-result-object v2
""" + _filter_list("v2", "Landroid/content/pm/PackageInfo;", None, "packageName", hide) + """
    :pif_done
    return-object v0
"""
    install_source = f"""
    {{orig}}
    move-result-object v0
    if-eqz v0, :pif_ret
    invoke-static {{p0, p2, p1, v0}}, {_HMA}->spoofInstallSource(Ljava/lang/Object;ILjava/lang/String;{src}){src}
    move-result-object v0

    :pif_ret
    return-object v0
"""
    # uid is p4 in both resolution filters; instant-app resolution is left alone
    service = """
    {orig}
    move-result-object v0
    if-nez p2, :pif_done
    move v1, p4
""" + _filter_list("v0", "Landroid/content/pm/ResolveInfo;", "serviceInfo:Landroid/content/pm/ServiceInfo;", "packageName", hide) + """
    :pif_done
    return-object v0
"""
    activity = """
    {orig}
    move-result-object v0
    if-nez p2, :pif_done
    move v1, p4
""" + _filter_list(
        "v0", "Landroid/content/pm/ResolveInfo;", "activityInfo:Landroid/content/pm/ActivityInfo;", "packageName",
        f"    invoke-static {{p0, v1, v4, p5}}, {_HMA}->shouldHideResolution(Ljava/lang/Object;ILjava/lang/String;Z)Z",
    ) + """
    :pif_done
    return-object v0
"""
    _wrap_file(smali_path, [
        ("shouldFilterApplication", [state, "I", "Landroid/content/ComponentName;", "I", "I", "Z", "Z"], "Z", 3, should_filter),
        ("checkUidPermission", [str_t, "I"], "I", 1, check_uid),
        ("getPackagesHoldingPermissions", ["[Ljava/lang/String;", "J", "I"], "Landroid/content/pm/ParceledListSlice;", 6, holding),
        ("getInstallSource", [str_t, "I", "I"], src, 1, install_source),
        ("applyPostServiceResolutionFilter", [list_t, str_t, "I", "I"], list_t, 6, service),
        ("applyPostResolutionFilter", [list_t, str_t, "Z", "I", "Z", "I", "Landroid/content/Intent;"], list_t, 6, activity),
    ])


def patch_permission_manager_service_hma(smali_path):
    body = f"""
    if-eqz p2, :pif_orig
    invoke-static {{}}, Landroid/os/Binder;->getCallingUid()I
    move-result v0
    const/4 v1, 0x0
    invoke-static {{v1, v0, p1}}, {_HMA}->shouldHideUid(Ljava/lang/Object;II)Z
    move-result v0
    if-eqz v0, :pif_orig
    const/4 v0, -0x1
    return v0

    :pif_orig
    {{orig}}
    move-result v0
    return v0
"""
    _wrap_file(smali_path, [("checkUidPermission", ["I", "Ljava/lang/String;", "I"], "I", 2, body)])


def patch_broadcast_helper_hma(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/server/pif/HmaSystemService;->onPackageBroadcast" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    proto = (
        "sendPackageBroadcastAndNotify("
        "Ljava/lang/String;Ljava/lang/String;Landroid/os/Bundle;ILjava/lang/String;"
        "Landroid/content/IIntentReceiver;[I[ILandroid/util/SparseArray;Landroid/os/Bundle;)V"
    )
    m = re.search(r"^\.method [^\n]*?(?<![\w$])" + re.escape(proto), text, re.MULTILINE)
    if not m:
        raise RuntimeError("Could not locate sendPackageBroadcastAndNotify")

    def hook(block):
        pos = find_first_instruction_pos(block)
        inject = (
            "    invoke-static/range {p1 .. p3}, Lcom/android/server/pif/HmaSystemService;->onPackageBroadcast"
            "(Ljava/lang/String;Ljava/lang/String;Landroid/os/Bundle;)V\n\n"
        )
        return block[:pos] + inject + block[pos:]

    text = _patch_method(text, m.group(0), hook)
    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


def patch_usage_stats_hma(smali_path):
    slice_t = "Landroid/content/pm/ParceledListSlice;"
    events = "Landroid/app/usage/UsageEvents;"
    str_t = "Ljava/lang/String;"

    stats = f"""
    {{orig}}
    move-result-object v0
    if-eqz v0, :pif_ret
{_UID}
    invoke-virtual {{v0}}, {slice_t}->getList()Ljava/util/List;
    move-result-object v2
    invoke-static {{v1, p6, v2}}, {_HMA}->filterUsageStats(ILjava/lang/String;Ljava/util/List;)Ljava/util/List;
    move-result-object v2
    new-instance v0, {slice_t}
    invoke-direct {{v0, v2}}, {slice_t}-><init>(Ljava/util/List;)V

    :pif_ret
    return-object v0
"""

    def filter_events(pkg_reg):
        return f"""
    {{orig}}
    move-result-object v0
    if-eqz v0, :pif_ret
{_UID}
    invoke-static {{v1, {pkg_reg}, v0}}, {_HMA}->filterUsageEvents(ILjava/lang/String;{events}){events}
    move-result-object v0

    :pif_ret
    return-object v0
"""

    _wrap_file(smali_path, [
        ("queryUsageStats", ["I", "J", "J", str_t, "I"], slice_t, 3, stats),
        ("queryEventsHelper", ["I", "J", "J", str_t, "[I", "Landroid/util/ArraySet;"], events, 2, filter_events("p6")),
        ("queryEventsForPackage", ["J", "J", str_t], events, 2, filter_events("p5")),
        ("queryEventsForPackageForUser", ["J", "J", "I", str_t, str_t], events, 2, filter_events("p7")),
    ])


def patch_broadcast_process_queue_hma(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/server/pif/HmaSystemService;->sanitizeBroadcast" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    def hook(block):
        insert_pos = find_first_instruction_pos(block)
        inject = "    invoke-static {p1}, Lcom/android/server/pif/HmaSystemService;->sanitizeBroadcast(Ljava/lang/Object;)V\n\n"
        return block[:insert_pos] + inject + block[insert_pos:]

    text = _patch_method(
        text,
        ".method public enqueueOrReplaceBroadcast(Lcom/android/server/am/BroadcastRecord;ILcom/android/server/am/BroadcastProcessQueue$BroadcastConsumer;)Lcom/android/server/am/BroadcastRecord;",
        hook,
    )
    # Some ROMs renamed enqueueOutgoingBroadcast(BroadcastRecord) to the plural
    # form taking a BroadcastRecordConsumer. Hook each record before it is
    # handed to the consumer instead of hooking the method entry.
    old_sig = ".method public enqueueOutgoingBroadcast(Lcom/android/server/am/BroadcastRecord;)V"
    new_sig = (".method public enqueueOutgoingBroadcasts("
               "Lcom/android/server/am/BroadcastProcessQueue$BroadcastRecordConsumer;)V")
    if old_sig in text:
        text = _patch_method(text, old_sig, hook)
    elif new_sig in text:
        def hook_outgoing(block):
            m = re.search(
                r"    invoke-interface \{(?:p1|v\d+), (v\d+)\}, "
                r"Lcom/android/server/am/BroadcastProcessQueue\$BroadcastRecordConsumer;->accept"
                r"\(Lcom/android/server/am/BroadcastRecord;\)V",
                block,
            )
            if not m:
                raise RuntimeError("Could not locate BroadcastRecordConsumer.accept anchor")
            inject = (
                f"\n    invoke-static {{{m.group(1)}}}, "
                "Lcom/android/server/pif/HmaSystemService;->sanitizeBroadcast"
                "(Ljava/lang/Object;)V\n\n"
            )
            return block[:m.start()] + inject + block[m.start():]

        text = _patch_method(text, new_sig, hook_outgoing)
    else:
        print(f"  [warn] no enqueueOutgoingBroadcast(s) method in {smali_path}")
    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path}")


def patch_broadcast_controller_hma(smali_path):
    with open(smali_path, "r", encoding="utf-8") as f:
        text = f.read()

    if "Lcom/android/server/pif/HmaSystemService;->sanitizeBroadcast" in text:
        print(f"  [skip] already patched: {smali_path}")
        return

    # Register allocation and the queue class name differ between ROMs, so
    # match any call that hands a BroadcastRecord to enqueueBroadcastLocked.
    pattern = re.compile(
        r"^[ \t]*invoke-(?:virtual|interface)(?:/range)? "
        r"\{[^}\n]*?([vp]\d+)\}, "
        r"Lcom/android/server/am/BroadcastQueue\w*;->enqueueBroadcastLocked"
        r"\(Lcom/android/server/am/BroadcastRecord;\)V",
        re.MULTILINE,
    )

    def inject(m):
        reg = m.group(1)  # last register = the BroadcastRecord argument
        return (
            f"    invoke-static/range {{{reg} .. {reg}}}, "
            "Lcom/android/server/pif/HmaSystemService;->sanitizeBroadcast(Ljava/lang/Object;)V\n\n"
            + m.group(0)
        )

    text, count = pattern.subn(inject, text)
    if not count:
        candidates = "\n".join(
            line.strip() for line in text.splitlines()
            if "invoke-" in line and ("enqueue" in line or "BroadcastQueue" in line)
        )
        raise RuntimeError(
            "Could not locate enqueueBroadcastLocked anchor in BroadcastController. "
            "Candidate calls:\n" + (candidates or "(none)")
        )
    with open(smali_path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"  [patched] {smali_path} ({count} call site(s))")


def patch_accessibility_manager_hma(smali_path):
    slice_t = "Landroid/content/pm/ParceledListSlice;"

    def body(method, sig):
        return f"""
    {{orig}}
    move-result-object v0
    if-eqz v0, :pif_ret
{_UID}
    invoke-static {{v1, v0}}, {_HMA}->{method}{sig}
    move-result-object v0

    :pif_ret
    return-object v0
"""

    _wrap_file(smali_path, [
        ("getEnabledAccessibilityServiceList", ["I", "I"], "Ljava/util/List;", 2,
         body("filterAccessibilityServices", "(ILjava/util/List;)Ljava/util/List;")),
        ("getInstalledAccessibilityServiceList", ["I"], slice_t, 2,
         body("filterAccessibilitySlice", f"(I{slice_t}){slice_t}")),
    ])


def patch_activity_starter_hma(smali_path):
    req = "Lcom/android/server/wm/ActivityStarter$Request;"
    body = f"""
    iget v0, p1, {req}->callingUid:I
    iget-object v1, p1, {req}->callingPackage:Ljava/lang/String;
    const/4 v2, 0x0
    iget-object v3, p1, {req}->intent:Landroid/content/Intent;
    invoke-static {{v0, v1, v2, v3}}, {_HMA}->shouldHideActivityLaunch(ILjava/lang/String;Landroid/content/ComponentName;Landroid/content/Intent;)Z
    move-result v0
    if-eqz v0, :pif_orig
    const/16 v0, -0x5b
    return v0

    :pif_orig
    {{orig}}
    move-result v0
    return v0
"""
    _wrap_file(smali_path, [("executeRequest", [req], "I", 4, body)])


def rebuild_jar(input_jar, output_jar, replaced_dex_map, added_dex_map):
    os.makedirs(os.path.dirname(os.path.abspath(output_jar)), exist_ok=True)
    tmp_out = output_jar + ".tmp"
    with zipfile.ZipFile(input_jar, "r") as zin, zipfile.ZipFile(tmp_out, "w") as zout:
        for info in zin.infolist():
            if info.filename in replaced_dex_map:
                data_path = replaced_dex_map[info.filename]
                with open(data_path, "rb") as f:
                    data = f.read()
                new_info = zipfile.ZipInfo(info.filename, date_time=(2009, 1, 1, 0, 0, 0))
                new_info.compress_type = zipfile.ZIP_STORED
                zout.writestr(new_info, data)
            elif info.filename in added_dex_map:
                continue
            else:
                data = zin.read(info.filename)
                new_info = zipfile.ZipInfo(info.filename, date_time=info.date_time)
                new_info.compress_type = info.compress_type
                zout.writestr(new_info, data)

        for name, path in added_dex_map.items():
            with open(path, "rb") as f:
                data = f.read()
            new_info = zipfile.ZipInfo(name, date_time=(2009, 1, 1, 0, 0, 0))
            new_info.compress_type = zipfile.ZIP_STORED
            zout.writestr(new_info, data)

    shutil.move(tmp_out, output_jar)
    print(f"[ok] wrote {output_jar} ({os.path.getsize(output_jar)} bytes)")


def assemble_dex(smali_cp, api, smali_dir, out_dex, keep_classes, overflow_dir):
    """Assemble smali_dir. If the hooks push the DEX past the 64K reference
    limit, move unpatched classes to overflow_dir and try again."""
    keep = {c[1:-1] for c in keep_classes}
    movable = None
    while True:
        try:
            run_tool(smali_cp, "com.android.tools.smali.smali.Main", ["a", "-a", api, "-o", out_dex, smali_dir])
            return
        except RuntimeError as e:
            if not re.search(r"out of range|65536|IndexOverflow", str(e)):
                raise
            if movable is None:
                movable = []
                for root, _, files in os.walk(smali_dir):
                    for name in files:
                        rel = os.path.relpath(os.path.join(root, name), smali_dir)
                        outer = rel[: -len(".smali")].replace(os.sep, "/").split("$")[0]
                        if not any(outer == k.split("$")[0] for k in keep):
                            movable.append(rel)
                # android/widget first: large, self-contained classes
                movable.sort(key=lambda r: (not r.startswith("android" + os.sep + "widget"), r))
            if not movable:
                raise
            batch, movable = movable[:100], movable[100:]
            print(f"  [split] DEX reference limit hit, moving {len(batch)} classes to an extra DEX")
            for rel in batch:
                dst = os.path.join(overflow_dir, rel)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.move(os.path.join(smali_dir, rel), dst)


def patch_jar_set(smali_cp, api, jar_in, class_patchers, extra_dex, jar_out):
    baksmali_cls = "com.android.tools.smali.baksmali.Main"

    cls_to_dex, next_dex = find_dex_map(jar_in, list(class_patchers.keys()))
    dex_to_targets = {}
    for cls, dex_name in cls_to_dex.items():
        dex_to_targets.setdefault(dex_name, []).append((cls, class_patchers[cls]))
    print(f"[scan] {os.path.basename(jar_in)} class mapping: {cls_to_dex} (extra -> {next_dex})")

    with tempfile.TemporaryDirectory(prefix="pif_patch_", ignore_cleanup_errors=True) as work:
        replaced_map = {}
        with zipfile.ZipFile(jar_in, "r") as z:
            for dex_name in dex_to_targets:
                z.extract(dex_name, work)

        overflow_dir = os.path.join(work, "overflow")
        for dex_name, items in dex_to_targets.items():
            smali_dir = os.path.join(work, dex_name.replace(".", "_"))
            run_tool(smali_cp, baksmali_cls, ["d", "-l", "-a", api, "-o", smali_dir, os.path.join(work, dex_name)])
            for cls_desc, patch_fn in items:
                rel_smali = cls_desc[1:-1].replace("/", os.sep) + ".smali"
                patch_fn(os.path.join(smali_dir, rel_smali))
            out_dex = os.path.join(work, "patched_" + dex_name)
            assemble_dex(smali_cp, api, smali_dir, out_dex, list(class_patchers), overflow_dir)
            replaced_map[dex_name] = out_dex

        added = {next_dex: extra_dex}
        if os.path.isdir(overflow_dir):
            overflow_name = f"classes{int(next_dex[7:-4]) + 1}.dex"
            overflow_dex = os.path.join(work, overflow_name)
            run_tool(smali_cp, "com.android.tools.smali.smali.Main", ["a", "-a", api, "-o", overflow_dex, overflow_dir])
            added[overflow_name] = overflow_dex
        rebuild_jar(jar_in, jar_out, replaced_map, added)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--smali-cp", required=True)
    parser.add_argument("--framework-in", required=True)
    parser.add_argument("--services-in", required=True)
    parser.add_argument("--framework-extra-dex", required=True)
    parser.add_argument("--services-extra-dex", required=True)
    parser.add_argument("--framework-out", required=True)
    parser.add_argument("--services-out", required=True)
    parser.add_argument("--api", default="36")
    args = parser.parse_args()

    print("[1/2] Patching framework.jar...")
    patch_jar_set(
        args.smali_cp,
        args.api,
        args.framework_in,
        {
            "Landroid/app/Instrumentation;": patch_instrumentation,
            "Landroid/app/ApplicationPackageManager;": patch_application_package_manager,
            "Landroid/security/KeyStore2;": patch_keystore2,
            "Landroid/security/KeyStoreSecurityLevel;": patch_keystore_security_level,
            "Landroid/security/keystore2/AndroidKeyStoreSpi;": patch_android_keystore_spi,
        },
        args.framework_extra_dex,
        args.framework_out,
    )

    print("[2/2] Patching services.jar...")
    patch_jar_set(
        args.smali_cp,
        args.api,
        args.services_in,
        {
            "Lcom/android/server/am/ActivityManagerService;": patch_activity_manager_service,
            "Lcom/android/server/am/BroadcastProcessQueue;": patch_broadcast_process_queue_hma,
            "Lcom/android/server/am/BroadcastController;": patch_broadcast_controller_hma,
            "Lcom/android/server/accessibility/AccessibilityManagerService;": patch_accessibility_manager_hma,
            "Lcom/android/server/pm/ComputerEngine;": patch_computer_engine_hma,
            "Lcom/android/server/pm/permission/PermissionManagerService;": patch_permission_manager_service_hma,
            "Lcom/android/server/pm/BroadcastHelper;": patch_broadcast_helper_hma,
            "Lcom/android/server/usage/UsageStatsService$BinderService;": patch_usage_stats_hma,
            "Lcom/android/server/wm/ActivityStarter;": patch_activity_starter_hma,
        },
        args.services_extra_dex,
        args.services_out,
    )


if __name__ == "__main__":
    main()
