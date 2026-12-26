import hashlib
import pathlib
import shutil
import struct
import tempfile
import time
import zipfile
from typing import Callable, Dict, List, Optional
from PIL import Image

from .adb_tools import (
    adb_connect,
    adb_devices,
    adb_push_with_progress,
    adb_shell,
    probe_device,
    root_shell,
    run,
    run_bootenv_cve,
)


class ToolkitConfig:
    def __init__(self, root_dir: pathlib.Path):
        self.root_dir = root_dir
        self.assets_dir = root_dir / "assets"
        self.modules_dir = root_dir / "modules"
        self.backups_dir = root_dir / "backups"
        self.work_dir = root_dir / "work"
        self.ota_dir = root_dir / "ota"
        self.bootenv_jar = self.assets_dir / "bootenv.jar"
        self.rootshell_jar = self.assets_dir / "rootshell2.jar"
        self.magisk_apk = self.assets_dir / "Magisk.apk"
        self.bootup_bmp = self.assets_dir / "bootup.bmp"
        for d in (self.modules_dir, self.backups_dir, self.work_dir, self.ota_dir):
            d.mkdir(parents=True, exist_ok=True)


def _md5_file(path: pathlib.Path) -> str:
    h = hashlib.md5()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _backup_key(info: dict) -> str:
    model = str(info.get("MODEL", "STB")).replace(" ", "_")
    sn = str(info.get("SERIAL", "UNKNOWN")).replace(" ", "_")
    disp = str(info.get("DISPLAY_ID", "")).replace(" ", "_").replace("/", "_")
    return f"{model}_{sn}_{disp}".strip("_")


def _wait_device(serial: str, log: Callable[[str], None], timeout_s: int = 120) -> str:
    deadline = time.time() + timeout_s
    warned_unauth = False
    while time.time() < deadline:
        if ":" in serial:
            adb_connect(serial)
        rc, out, _ = run(["adb", "-s", serial, "get-state"], timeout=8)
        if rc == 0 and out.strip() == "device":
            rc2, boot_ok, _ = adb_shell(serial, "getprop sys.boot_completed", timeout=8)
            if rc2 == 0 and boot_ok.strip() == "1":
                return "device"
        else:
            for d in adb_devices():
                if d["serial"] == serial and d["state"] == "unauthorized":
                    if not warned_unauth:
                        warned_unauth = True
                        log("RSA auth active: click 'Allow USB debugging' on the TV screen...")
                    break
        time.sleep(3)
    for d in adb_devices():
        if d["serial"] == serial and d["state"] == "unauthorized":
            return "unauthorized"
    return "timeout"


def _ensure_root_available(cfg: ToolkitConfig, serial: str, info: dict, log: Callable[[str], None]) -> None:
    if info.get("is_root_adb") or info.get("SU_OK") == "0":
        return
    if info.get("ROOTSHELL") != "1":
        if not cfg.rootshell_jar.exists():
            raise RuntimeError(f"Missing {cfg.rootshell_jar}")
        log("Pushing rootshell2.jar for uid=0 backup/flash access...")
        rc, out, err = run(["adb", "-s", serial, "push", str(cfg.rootshell_jar), "/data/local/tmp/rootshell2.jar"], timeout=20)
        if rc != 0:
            raise RuntimeError(f"Failed to push rootshell2.jar: {err or out}")


def _boot_part_name(info: dict) -> str:
    slot = str(info.get("SLOT", "") or "")
    return f"boot{slot}"


def list_modules(cfg: ToolkitConfig) -> List[Dict[str, object]]:
    """Dynamically discover Magisk module zips in modules/ without hardcoding names."""
    mods: List[Dict[str, object]] = []
    if not cfg.modules_dir.exists():
        return mods
    for zpath in sorted(cfg.modules_dir.glob("*.zip"), key=lambda p: p.name.lower()):
        meta = {
            "filename": zpath.name,
            "size_mb": round(zpath.stat().st_size / (1024 * 1024), 2),
            "id": zpath.stem,
            "name": zpath.stem,
            "version": "",
            "author": "",
            "description": "",
        }
        try:
            with zipfile.ZipFile(zpath, "r") as z:
                prop_name = next((n for n in z.namelist() if n.rstrip("/") == "module.prop"), None)
                if prop_name:
                    raw = z.read(prop_name).decode("utf-8", errors="replace")
                    for line in raw.splitlines():
                        if "=" in line:
                            k, v = line.split("=", 1)
                            k = k.strip()
                            if k in ("id", "name", "version", "author", "description"):
                                meta[k] = v.strip()
        except Exception:
            pass
        mods.append(meta)
    return mods


def _dismiss_fti(serial: str, log: Callable[[str], None]) -> None:
    cmd = (
        "settings put global device_provisioned 1 2>/dev/null || true; "
        "settings put secure user_setup_complete 1 2>/dev/null || true; "
        "pm disable-user --user 0 com.jiostb.fti 2>/dev/null || true; "
        "pm disable-user --user 0 com.jio.universalsetup 2>/dev/null || true; "
        "am force-stop com.jiostb.fti 2>/dev/null || true; "
        "am force-stop com.jio.universalsetup 2>/dev/null || true"
    )
    rc, _, _ = root_shell(serial, cmd, timeout=20)
    if rc != 0:
        adb_shell(serial, cmd, timeout=20)
    log("Disabled/dismissed Jio FTI setup screens if present.")


def stage1_unlock_and_permissive(cfg: ToolkitConfig, serial: str, force_asb: bool, log: Callable[[str], None]) -> dict:
    info = probe_device(serial)
    if not info.get("ok"):
        raise RuntimeError(f"Device {serial} not reachable over ADB.")

    asb = str(info.get("ASB", ""))
    if asb >= "2024-06-01" and not force_asb:
        raise RuntimeError(f"ASB {asb} >= 2024-06-01 (CVE-2024-31317 likely patched). Enable override if needed.")

    if info.get("unlocked") and info.get("permissive"):
        log("Stage 1: Bootloader already unlocked (orange) and SELinux already Permissive.")
        _dismiss_fti(serial, log)
        return {"status": "already_ready", "info": probe_device(serial)}

    cmds = []
    if not info.get("unlocked"):
        cmds.append("set lock 10100000")
    cmds.append("set EnableSelinux permissive")
    cmds.append("set otg_device 1")

    ok, msg = run_bootenv_cve(serial, cfg.bootenv_jar, cmds, log_fn=log)
    if not ok:
        raise RuntimeError(f"Stage 1 BootEnv failed: {msg}")
    log(f"BootEnv output: {msg}")
    log("Rebooting STB to apply BootEnv (Unlock + Permissive + OTG)...")
    run(["adb", "-s", serial, "reboot"], timeout=15)
    time.sleep(15)
    if _wait_device(serial, log, timeout_s=120) != "device":
        raise RuntimeError("Device did not return authorized on ADB after Stage 1 reboot.")
    after = probe_device(serial)
    if not after.get("unlocked"):
        raise RuntimeError(f"Bootloader is still locked ({after.get('VBOOT')}) after reboot.")
    if not after.get("permissive"):
        log("WARNING: SELinux is still Enforcing after reboot (U-Boot on this model/build ignores EnableSelinux=permissive). Proceeding with unlocked bootloader.")
    _dismiss_fti(serial, log)
    log(f"Stage 1 complete: unlocked={after.get('unlocked')}, SELinux={after.get('SELINUX')}, UDC={after.get('UDC')}")
    return {"status": "ok", "info": probe_device(serial)}


def stage2_backup_boot(cfg: ToolkitConfig, serial: str, log: Callable[[str], None]) -> dict:
    info = probe_device(serial)
    if not info.get("ok"):
        raise RuntimeError(f"Device {serial} not reachable.")
    if not info.get("unlocked"):
        raise RuntimeError("SAFETY BLOCK: Bootloader must be unlocked (orange) before backing up/patching boot.")
    if not info.get("permissive"):
        log("WARNING: SELinux is Enforcing; attempting Stage 2 backup via RootShell2/su anyway...")

    _ensure_root_available(cfg, serial, info, log)
    part = _boot_part_name(info)
    bak_dir = cfg.backups_dir / _backup_key(info)
    bak_dir.mkdir(parents=True, exist_ok=True)
    dst = bak_dir / f"{part}.img"
    if dst.exists() and dst.read_bytes()[:8] == b"ANDROID!":
        md5 = _md5_file(dst)
        _dismiss_fti(serial, log)
        log(f"Stage 2 backup already exists (preserved): {dst.name} ({dst.stat().st_size} bytes, md5={md5})")
        return {"status": "ok", "backup_path": str(dst), "md5": md5, "part": part}
    if info.get("has_magisk"):
        raise RuntimeError("SAFETY BLOCK: Magisk is already active and no pre-Magisk stock backup exists. Cannot treat rooted boot as stock.")

    log(f"Backing up strictly {part} to {dst} ...")
    dump_cmd = (
        f"BLK=/dev/block/by-name/{part}; "
        f"[ -e \"$BLK\" ] || BLK=$(find /dev/block -name '{part}' 2>/dev/null | head -n 1); "
        f"[ -n \"$BLK\" ] && [ -e \"$BLK\" ] || {{ echo 'Block device {part} not found'; exit 1; }}; "
        f"dd if=\"$BLK\" of=/data/local/tmp/_{part}_bak.img bs=1048576 && "
        f"chmod 644 /data/local/tmp/_{part}_bak.img && "
        f"(cp /mnt/vendor/odm_ext/logo_files/bootup.bmp /data/local/tmp/_bootup_bak.bmp 2>/dev/null && chmod 644 /data/local/tmp/_bootup_bak.bmp || true) && "
        f"(LBLK=/dev/block/by-name/logo; [ -e \"$LBLK\" ] || LBLK=$(find /dev/block -name 'logo' 2>/dev/null | head -n 1); "
        f"[ -n \"$LBLK\" ] && [ -e \"$LBLK\" ] && dd if=\"$LBLK\" of=/data/local/tmp/_logo_bak.img bs=1048576 2>/dev/null && chmod 644 /data/local/tmp/_logo_bak.img || true) && "
        f"md5sum /data/local/tmp/_{part}_bak.img"
    )
    rc, out, err = root_shell(serial, dump_cmd, timeout=90)
    if rc != 0 or "not found" in (out + err).lower():
        if not info.get("permissive"):
            raise RuntimeError(
                f"SELinux=Enforcing blocked RootShell2 from reading {part}. "
                f"Place a stock {part}.img at {dst} to continue to Stage 3 (fastbootd flash), "
                f"or use a firmware whose U-Boot honors EnableSelinux=permissive."
            )
        raise RuntimeError(f"{part} dump failed: {err or out}")
    log(out)

    rc_p, out_p, err_p = run(["adb", "-s", serial, "pull", f"/data/local/tmp/_{part}_bak.img", str(dst)], timeout=120)
    if not (bak_dir / "bootup.bmp").exists():
        run(["adb", "-s", serial, "pull", "/data/local/tmp/_bootup_bak.bmp", str(bak_dir / "bootup.bmp")], timeout=30)
    if not (bak_dir / "logo.img").exists():
        run(["adb", "-s", serial, "pull", "/data/local/tmp/_logo_bak.img", str(bak_dir / "logo.img")], timeout=60)
    root_shell(serial, f"rm -f /data/local/tmp/_{part}_bak.img /data/local/tmp/_bootup_bak.bmp /data/local/tmp/_logo_bak.img", timeout=10)
    if rc_p != 0 or not dst.exists():
        raise RuntimeError(f"Failed to pull {part}.img: {err_p or out_p}")

    head = dst.read_bytes()[:8]
    if head != b"ANDROID!":
        raise RuntimeError(f"Backup {dst.name} missing ANDROID! magic header ({head!r}).")

    md5 = _md5_file(dst)
    _dismiss_fti(serial, log)
    log(f"Stage 2 backup verified: {dst.name} ({dst.stat().st_size} bytes, md5={md5})")
    return {"status": "ok", "backup_path": str(dst), "md5": md5, "part": part}


def _build_matching_bootup_bmp(stock_bmp: pathlib.Path, source_bmp: pathlib.Path, out_bmp: pathlib.Path) -> str:
    """Adapt custom bootup.bmp to match the exact resolution, bpp (16/24), and bitfields of the box's stock BMP."""
    stk = stock_bmp.read_bytes()
    if len(stk) < 54 or stk[:2] != b"BM":
        raise RuntimeError("Stock bootup.bmp is not a valid BMP.")
    _, boff, _, w, h, _, bpp, comp = struct.unpack_from("<I4xIIIIHHI", stk, 2)
    if w != 1920 or h != 1080 or bpp not in (16, 24):
        raise RuntimeError(f"Unsupported stock bootup.bmp format: {w}x{h} bpp={bpp}")
    im = Image.open(source_bmp).convert("RGB").transpose(Image.FLIP_TOP_BOTTOM)
    rgb = im.tobytes()
    if bpp == 24:
        pix = bytearray(len(rgb))
        pix[0::3] = rgb[2::3]
        pix[1::3] = rgb[1::3]
        pix[2::3] = rgb[0::3]
    else:
        import array, sys
        arr = array.array("H")
        if comp == 3:
            arr.fromlist([((rgb[i] >> 3) << 11) | ((rgb[i + 1] >> 2) << 5) | (rgb[i + 2] >> 3) for i in range(0, len(rgb), 3)])
        else:
            arr.fromlist([((rgb[i] >> 3) << 10) | ((rgb[i + 1] >> 3) << 5) | (rgb[i + 2] >> 3) for i in range(0, len(rgb), 3)])
        if sys.byteorder != "little":
            arr.byteswap()
        pix = arr.tobytes()
    out = bytearray(stk[:boff]) + pix + stk[boff + len(pix):]
    if len(out) != len(stk):
        raise RuntimeError(f"BMP size mismatch {len(out)} != {len(stk)}")
    out_bmp.write_bytes(out)
    return _md5_file(out_bmp)


def _patch_logo_partition(logo_in: pathlib.Path, bootup_bmp: pathlib.Path, logo_out: pathlib.Path) -> bool:
    import gzip, zlib
    src = logo_in.read_bytes()
    if len(src) < 64 or src[8:16] != b"AML_RES!":
        return False
    _, _, _, _, item_num, align_sz = struct.unpack_from("<II8sIII", src, 0)
    bmp = bootup_bmp.read_bytes()
    items = []
    updated = False
    for i in range(item_num):
        off = 64 + i * 64
        u = list(struct.unpack_from("<8I32s", src, off))
        name = u[8].rstrip(b"\x00")
        payload = src[u[3] : u[3] + u[2]]
        if name == b"bootup":
            payload = gzip.compress(bmp, compresslevel=9, mtime=0)
            u[2] = len(payload)
            updated = True
        items.append((u, payload))
    if not updated:
        return False
    data_off = ((64 + item_num * 64) + align_sz - 1) // align_sz * align_sz
    out = bytearray(len(src))
    pos = data_off
    for i, (u, payload) in enumerate(items):
        u[3] = pos
        if pos + len(payload) > len(out):
            raise RuntimeError("logo.img overflow")
        out[pos : pos + len(payload)] = payload
        pos = (pos + len(payload) + align_sz - 1) // align_sz * align_sz
        struct.pack_into("<8I32s", out, 64 + i * 64, *u)
    struct.pack_into("<II8sIII", out, 0, 0, 2, b"AML_RES!", pos, item_num, align_sz)
    crc = zlib.crc32(out[4:pos]) & 0xFFFFFFFF
    struct.pack_into("<I", out, 0, crc)
    logo_out.write_bytes(out)
    return True


def _flash_adaptive_bootlogo(cfg: ToolkitConfig, serial: str, info: dict, bak_dir: pathlib.Path, log: Callable[[str], None]) -> None:
    stock_bmp = bak_dir / "bootup.bmp"
    if not stock_bmp.exists() or not cfg.bootup_bmp.exists():
        return
    try:
        out_bmp = cfg.work_dir / f"{_backup_key(info)}_bootup.bmp"
        bmp_md5 = _build_matching_bootup_bmp(stock_bmp, cfg.bootup_bmp, out_bmp)
        _, _, bpp, _ = struct.unpack_from("<II14xHH", stock_bmp.read_bytes(), 14)
        log(f"Confirmed stock U-Boot BMP ({bpp}bpp); flashing matched bootup.bmp (md5={bmp_md5})...")
        run(["adb", "-s", serial, "push", str(out_bmp), "/data/local/tmp/_ojtk_bootup.bmp"], timeout=30)
        root_shell(
            serial,
            "mount -o rw,remount /mnt/vendor/odm_ext && "
            "mkdir -p /mnt/vendor/odm_ext/logo_files && "
            "cp /data/local/tmp/_ojtk_bootup.bmp /mnt/vendor/odm_ext/logo_files/bootup.bmp && "
            "chmod 644 /mnt/vendor/odm_ext/logo_files/bootup.bmp && "
            "rm -f /data/local/tmp/_ojtk_bootup.bmp && sync && "
            "mount -o ro,remount /mnt/vendor/odm_ext",
            timeout=30,
        )
        logo_bak = bak_dir / "logo.img"
        if logo_bak.exists():
            logo_out = cfg.work_dir / f"{_backup_key(info)}_logo.img"
            if _patch_logo_partition(logo_bak, out_bmp, logo_out):
                run(["adb", "-s", serial, "push", str(logo_out), "/data/local/tmp/_ojtk_logo.img"], timeout=30)
                root_shell(
                    serial,
                    "LBLK=/dev/block/by-name/logo; [ -e \"$LBLK\" ] || LBLK=$(find /dev/block -name 'logo' 2>/dev/null | head -n 1); "
                    "[ -n \"$LBLK\" ] && dd if=/data/local/tmp/_ojtk_logo.img of=\"$LBLK\" bs=1048576 2>/dev/null; "
                    "rm -f /data/local/tmp/_ojtk_logo.img; sync",
                    timeout=30,
                )
                log("Updated logo partition (AML_RES! bootup).")
    except Exception as e:
        log(f"Bootlogo adapt/flash skipped: {e}")


def _extract_magisk_assets(magisk_apk: pathlib.Path, abi: str, out_dir: pathlib.Path) -> None:
    lib_abi = "arm64-v8a" if "arm64" in abi else "armeabi-v7a"
    with zipfile.ZipFile(magisk_apk, "r") as z:
        for member in z.namelist():
            if member.startswith("assets/") and member.endswith(".sh"):
                (out_dir / pathlib.Path(member).name).write_bytes(z.read(member))
            elif member.startswith(f"lib/{lib_abi}/") and member.endswith(".so"):
                name = pathlib.Path(member).name
                if name.startswith("lib") and name.endswith(".so"):
                    (out_dir / name[3:-3]).write_bytes(z.read(member))
            elif lib_abi == "arm64-v8a" and member == "lib/armeabi-v7a/libmagisk32.so":
                (out_dir / "magisk32").write_bytes(z.read(member))


def _ensure_magisk_env(cfg: ToolkitConfig, serial: str, info: dict, log: Callable[[str], None]) -> None:
    """Populate /data/adb/magisk headlessly so magisk --install-module works without opening Magisk UI."""
    rc_chk, out_chk, _ = root_shell(
        serial,
        "[ -x /data/adb/magisk/busybox ] && [ -f /data/adb/magisk/util_functions.sh ] && echo READY || echo MISSING",
        timeout=15,
    )
    if rc_chk == 0 and "READY" in out_chk:
        return
    if not cfg.magisk_apk.exists():
        raise RuntimeError(f"Missing {cfg.magisk_apk}")
    log("Populating /data/adb/magisk headlessly from Magisk.apk...")
    abi = str(info.get("ABI", "armeabi-v7a"))
    with tempfile.TemporaryDirectory() as td:
        tdir = pathlib.Path(td)
        _extract_magisk_assets(cfg.magisk_apk, abi, tdir)

        # Prepare overlay.d persistence files (survives hard factory reset)
        persist_rc = (
            "on late-fs\n"
            "    exec u:r:magisk:s0 -- /system/bin/sh -c \"mount -o bind /debug_ramdisk/bootanimation.zip /system/media/bootanimation.zip; mount -o bind /debug_ramdisk/empty /vendor/etc/bootvideo; mount -o bind /debug_ramdisk/empty /vendor/etc/bootvideo.zip; chcon u:object_r:system_file:s0 /system/media/bootanimation.zip /vendor/etc/bootvideo /vendor/etc/bootvideo.zip\"\n"
            "    setprop persist.sys.bootvideo 0\n"
            "    setprop persist.vendor.media.bootvideo 0\n"
            "    setprop service.bootvideo.exit 1\n\n"
            "on property:sys.boot_completed=1\n"
            "    start jio_persist\n\n"
            "service jio_persist /system/bin/sh ${MAGISKTMP}/jio_persist.sh\n"
            "    class late_start\n"
            "    user root\n"
            "    group root\n"
            "    seclabel u:r:magisk:s0\n"
            "    oneshot\n"
            "    disabled\n"
        )
        persist_sh = (
            "#!/system/bin/sh\n"
            "# Runs on boot_completed via boot.img overlay.d (survives factory reset)\n"
            "# Never use set -e; every command is guarded so it cannot crash.\n\n"
            "# 1. Keep ADB enabled forever & ensure /data/adb/magisk + permissive\n"
            "MAGISK=\"/debug_ramdisk/magisk\"\n"
            "setenforce 0 2>/dev/null || true\n"
            "mkdir -p /data/adb/magisk 2>/dev/null || true\n"
            "if [ -x \"$MAGISK\" ]; then\n"
            "    \"$MAGISK\" --sqlite \"INSERT OR REPLACE INTO policies (uid, policy, until, logging, notification) VALUES (2000, 2, 0, 1, 0);\" >/dev/null 2>&1 || true\n"
            "fi\n"
            "setprop service.adb.tcp.port 5555 2>/dev/null || true\n"
            "settings put global adb_enabled 1 2>/dev/null || true\n"
            "settings put global development_settings_enabled 1 2>/dev/null || true\n"
            "settings put global device_provisioned 1 2>/dev/null || true\n"
            "settings put secure user_setup_complete 1 2>/dev/null || true\n\n"
            "# 2. Debloat Jio bloatware, setup & FOTA packages safely\n"
            "PKGS=\"\n"
            "com.jiostb.fti\n"
            "com.jio.universalsetup\n"
            "com.android.app.jio.voiceassist\n"
            "com.media.jio.sso.stb\n"
            "com.jio.dialserver\n"
            "com.jio.store\n"
            "com.jio.stb.catv\n"
            "com.rjil.jiostbsetting\n"
            "com.omni.simplesetup\n"
            "com.netflix.partnertoken\n"
            "com.jio.stb.rcuupdate\n"
            "com.jio.stb.hotellauncher\n"
            "com.jio.smartmemorymanager\n"
            "com.jio.jiosmartsecurityserver\n"
            "com.jiostb.inactivitytimer\n"
            "com.omni.touchclient\n"
            "com.jio.stbwidget\n"
            "com.jio.stb.jioservice\n"
            "com.jio.remote.btserver\n"
            "com.aksys.jiogamepad\n"
            "com.jio.httpupdate\n"
            "com.jio.usbupdate\n"
            "com.jio.tr069\n"
            "com.jio.stb.tifextn\n"
            "\"\n"
            "for pkg in $PKGS; do\n"
            "    if pm path \"$pkg\" >/dev/null 2>&1; then\n"
            "        pm disable-user --user 0 \"$pkg\" >/dev/null 2>&1 || true\n"
            "    fi\n"
            "done\n"
            "am force-stop com.jiostb.fti 2>/dev/null || true\n"
            "am force-stop com.jio.universalsetup 2>/dev/null || true\n"
            "if pm path com.google.android.inputmethod.latin >/dev/null 2>&1; then\n"
            "    ime enable com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME >/dev/null 2>&1 || true\n"
            "    ime set com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME >/dev/null 2>&1 || true\n"
            "    if pm path com.reverie.swalekh.abctv >/dev/null 2>&1; then\n"
            "        ime disable com.reverie.swalekh.abctv/com.reverie.swalekh.tv.SoftKeyboard >/dev/null 2>&1 || true\n"
            "        pm disable-user --user 0 com.reverie.swalekh.abctv >/dev/null 2>&1 || true\n"
            "        am force-stop com.reverie.swalekh.abctv >/dev/null 2>&1 || true\n"
            "    fi\n"
            "fi\n\n"
            "# 3. Auto-restore missing modules, Magisk.apk & backup.atvl from GitHub Releases\n"
            "CURL=\"/debug_ramdisk/curl\"\n"
            "MAGISK=\"/debug_ramdisk/magisk\"\n"
            "CA_PEM=\"/data/local/tmp/jio_ca.pem\"\n"
            "BASE_URL=\"https://github.com/tro6/new-flash/releases/download/v1\"\n"
            "MODULES=\"\n"
            "jio_bootloop_protector\n"
            "jio_stb_core\n"
            "jio_assistant_mic\n"
            "jio_bt_hires_codecs\n"
            "jio_files_documentsui\n"
            "jio_packageinstaller_fix\n"
            "jio_remote_remapper\n"
            "\"\n\n"
            "resolve_ip() {\n"
            "    ping -c 1 -W 2 \"$1\" 2>/dev/null | sed -n 's/^PING [^ ]* (\\([0-9.]*\\)).*/\\1/p' | head -n 1\n"
            "}\n\n"
            "build_resolves() {\n"
            "    RESOLVES=\"\"\n"
            "    GH_IP=$(resolve_ip github.com)\n"
            "    RL_IP=$(resolve_ip release-assets.githubusercontent.com)\n"
            "    OB_IP=$(resolve_ip objects.githubusercontent.com)\n"
            "    [ -n \"$GH_IP\" ] && RESOLVES=\"$RESOLVES --resolve github.com:443:$GH_IP\"\n"
            "    [ -n \"$RL_IP\" ] && RESOLVES=\"$RESOLVES --resolve release-assets.githubusercontent.com:443:$RL_IP\"\n"
            "    [ -n \"$OB_IP\" ] && RESOLVES=\"$RESOLVES --resolve objects.githubusercontent.com:443:$OB_IP\"\n"
            "}\n\n"
            "NEED_WORK=0\n"
            "for mod in $MODULES; do\n"
            "    if [ ! -f \"/data/adb/modules/$mod/module.prop\" ]; then\n"
            "        NEED_WORK=1\n"
            "        break\n"
            "    fi\n"
            "done\n"
            "[ ! -s /sdcard/Download/backup.atvl ] && NEED_WORK=1\n"
            "[ ! -f /data/adb/modules/MindTheGapps-11-ATV/module.prop ] && NEED_WORK=1\n"
            "pm path com.topjohnwu.magisk >/dev/null 2>&1 || NEED_WORK=1\n\n"
            "if [ \"$NEED_WORK\" = \"1\" ] && [ -x \"$CURL\" ] && [ -x \"$MAGISK\" ]; then\n"
            "    cat /system/etc/security/cacerts/*.0 > \"$CA_PEM\" 2>/dev/null || true\n"
            "    ONLINE=0\n"
            "    i=0\n"
            "    while [ \"$i\" -lt 12 ]; do\n"
            "        build_resolves\n"
            "        if [ -n \"$GH_IP\" ] && [ -s \"$CA_PEM\" ]; then\n"
            "            if \"$CURL\" -fsSIL --max-time 8 --cacert \"$CA_PEM\" $RESOLVES \\\n"
            "                \"$BASE_URL/backup.atvl\" >/dev/null 2>&1; then\n"
            "                ONLINE=1\n"
            "                break\n"
            "            fi\n"
            "        fi\n"
            "        sleep 5\n"
            "        i=$((i + 1))\n"
            "    done\n\n"
            "    if [ \"$ONLINE\" = \"1\" ]; then\n"
            "        if [ ! -s /sdcard/Download/backup.atvl ]; then\n"
            "            mkdir -p /sdcard/Download 2>/dev/null || true\n"
            "            \"$CURL\" -fsSL --max-time 60 --cacert \"$CA_PEM\" $RESOLVES \\\n"
            "                -o /sdcard/Download/backup.atvl.tmp \\\n"
            "                \"$BASE_URL/backup.atvl\" 2>/dev/null && \\\n"
            "                mv /sdcard/Download/backup.atvl.tmp /sdcard/Download/backup.atvl || \\\n"
            "                rm -f /sdcard/Download/backup.atvl.tmp\n"
            "        fi\n\n"
            "        INSTALLED=0\n"
            "        for mod in $MODULES; do\n"
            "            if [ ! -f \"/data/adb/modules/$mod/module.prop\" ]; then\n"
            "                ZIP=\"/data/local/tmp/${mod}.zip\"\n"
            "                rm -f \"$ZIP\"\n"
            "                if \"$CURL\" -fsSL --max-time 180 --cacert \"$CA_PEM\" $RESOLVES \\\n"
            "                    -o \"$ZIP\" \"$BASE_URL/${mod}.zip\" 2>/dev/null && [ -s \"$ZIP\" ]; then\n"
            "                    if \"$MAGISK\" --install-module \"$ZIP\" >/dev/null 2>&1; then\n"
            "                        INSTALLED=$((INSTALLED + 1))\n"
            "                    fi\n"
            "                fi\n"
            "                rm -f \"$ZIP\"\n"
            "            fi\n"
            "        done\n\n"
            "        if [ ! -f /data/adb/modules/MindTheGapps-11-ATV/module.prop ]; then\n"
            "            ZIP=\"/data/local/tmp/MindTheGapps-11.0.0-arm-ATV-Magisk.zip\"\n"
            "            rm -f \"$ZIP\"\n"
            "            if \"$CURL\" -fsSL --max-time 600 --cacert \"$CA_PEM\" $RESOLVES \\\n"
            "                -o \"$ZIP\" \"$BASE_URL/MindTheGapps-11.0.0-arm-ATV-Magisk.zip\" 2>/dev/null && [ -s \"$ZIP\" ]; then\n"
            "                if \"$MAGISK\" --install-module \"$ZIP\" >/dev/null 2>&1; then\n"
            "                    INSTALLED=$((INSTALLED + 1))\n"
            "                fi\n"
            "            fi\n"
            "            rm -f \"$ZIP\"\n"
            "        fi\n\n"
            "        if ! pm path com.topjohnwu.magisk >/dev/null 2>&1; then\n"
            "            APK=\"/data/local/tmp/Magisk.apk\"\n"
            "            rm -f \"$APK\"\n"
            "            if \"$CURL\" -fsSL --max-time 180 --cacert \"$CA_PEM\" $RESOLVES \\\n"
            "                -o \"$APK\" \"$BASE_URL/Magisk.apk\" 2>/dev/null && [ -s \"$APK\" ]; then\n"
            "                pm install -r -d \"$APK\" >/dev/null 2>&1 || true\n"
            "            fi\n"
            "            rm -f \"$APK\"\n"
            "        fi\n\n"
            "        if [ \"$INSTALLED\" -gt 0 ] && [ ! -f /data/adb/.jio_auto_rebooted ]; then\n"
            "            touch /data/adb/.jio_auto_rebooted\n"
            "            sync\n"
            "            reboot\n"
            "        fi\n"
            "    fi\n"
            "    rm -f \"$CA_PEM\"\n"
            "fi\n"
            "exit 0\n"
        )
        (tdir / "init.jio_persist.rc").write_bytes(persist_rc.encode("utf-8"))
        (tdir / "jio_persist.sh").write_bytes(persist_sh.encode("utf-8"))
        (tdir / "empty").write_bytes(b"")
        assets_dir = pathlib.Path(__file__).resolve().parent.parent / "assets"
        bootanim_src = assets_dir / "bootanimation.zip"
        if bootanim_src.exists():
            shutil.copy2(bootanim_src, tdir / "bootanimation.zip")
        curl_src = assets_dir / "curl-armhf"
        if curl_src.exists():
            shutil.copy2(curl_src, tdir / "curl")
        root_shell(serial, "rm -rf /data/local/tmp/_magisk_env && mkdir -p /data/local/tmp/_magisk_env && chmod 777 /data/local/tmp/_magisk_env", timeout=15)
        for item in tdir.iterdir():
            rc_p, out_p, err_p = run(["adb", "-s", serial, "push", str(item), f"/data/local/tmp/_magisk_env/{item.name}"], timeout=30)
            if rc_p != 0:
                raise RuntimeError(f"Failed pushing {item.name}: {err_p or out_p}")
        setup_cmd = (
            "mkdir -p /data/adb/magisk /data/adb/modules /data/adb/post-fs-data.d /data/adb/service.d && "
            "cp -af /data/local/tmp/_magisk_env/* /data/adb/magisk/ && "
            "chown -R 0:0 /data/adb/magisk && chmod 755 /data/adb/magisk/* && "
            "rm -rf /data/local/tmp/_magisk_env && "
            "[ -x /data/adb/magisk/busybox ] && [ -f /data/adb/magisk/util_functions.sh ] && echo ENV_OK"
        )
        rc_s, out_s, err_s = root_shell(serial, setup_cmd, timeout=30)
        if rc_s != 0 or "ENV_OK" not in out_s:
            raise RuntimeError(f"Failed populating /data/adb/magisk: {err_s or out_s}")
    log("/data/adb/magisk populated headlessly.")


def stage3_patch_and_flash_magisk(cfg: ToolkitConfig, serial: str, log: Callable[[str], None]) -> dict:
    info = probe_device(serial)
    if not info.get("ok"):
        raise RuntimeError(f"Device {serial} not reachable.")
    if not info.get("unlocked"):
        raise RuntimeError("SAFETY BLOCK: Stage 3 requires an unlocked bootloader (orange).")
    if not info.get("permissive"):
        log("WARNING: SELinux is Enforcing; Magisk will patch SELinux policies at boot.")
    if not cfg.magisk_apk.exists():
        raise RuntimeError(f"Missing {cfg.magisk_apk}")

    _ensure_root_available(cfg, serial, info, log)
    part = _boot_part_name(info)
    bak_dir = cfg.backups_dir / _backup_key(info)
    stock_boot = bak_dir / f"{part}.img"
    if not stock_boot.exists() or stock_boot.read_bytes()[:8] != b"ANDROID!":
        raise RuntimeError(f"SAFETY BLOCK: Valid stock backup {stock_boot} not found. Run Stage 2 first.")

    abi = str(info.get("ABI", "armeabi-v7a"))
    lib_abi = "arm64-v8a" if "arm64" in abi else "armeabi-v7a"
    log(f"Patching {part}.img headlessly with Magisk ({lib_abi}, KEEPVERITY=true)...")

    with tempfile.TemporaryDirectory() as td:
        tdir = pathlib.Path(td)
        _extract_magisk_assets(cfg.magisk_apk, abi, tdir)

        # Prepare overlay.d persistence files (survives hard factory reset)
        persist_rc = (
            "on late-fs\n"
            "    exec u:r:magisk:s0 -- /system/bin/sh -c \"mount -o bind /debug_ramdisk/bootanimation.zip /system/media/bootanimation.zip; mount -o bind /debug_ramdisk/empty /vendor/etc/bootvideo; mount -o bind /debug_ramdisk/empty /vendor/etc/bootvideo.zip; chcon u:object_r:system_file:s0 /system/media/bootanimation.zip /vendor/etc/bootvideo /vendor/etc/bootvideo.zip\"\n"
            "    setprop persist.sys.bootvideo 0\n"
            "    setprop persist.vendor.media.bootvideo 0\n"
            "    setprop service.bootvideo.exit 1\n\n"
            "on property:sys.boot_completed=1\n"
            "    start jio_persist\n\n"
            "service jio_persist /system/bin/sh ${MAGISKTMP}/jio_persist.sh\n"
            "    class late_start\n"
            "    user root\n"
            "    group root\n"
            "    seclabel u:r:magisk:s0\n"
            "    oneshot\n"
            "    disabled\n"
        )
        persist_sh = (
            "#!/system/bin/sh\n"
            "# Runs on boot_completed via boot.img overlay.d (survives factory reset)\n"
            "# Never use set -e; every command is guarded so it cannot crash.\n\n"
            "# 1. Keep ADB enabled forever & ensure /data/adb/magisk + permissive\n"
            "MAGISK=\"/debug_ramdisk/magisk\"\n"
            "setenforce 0 2>/dev/null || true\n"
            "mkdir -p /data/adb/magisk 2>/dev/null || true\n"
            "if [ -x \"$MAGISK\" ]; then\n"
            "    \"$MAGISK\" --sqlite \"INSERT OR REPLACE INTO policies (uid, policy, until, logging, notification) VALUES (2000, 2, 0, 1, 0);\" >/dev/null 2>&1 || true\n"
            "fi\n"
            "setprop service.adb.tcp.port 5555 2>/dev/null || true\n"
            "settings put global adb_enabled 1 2>/dev/null || true\n"
            "settings put global development_settings_enabled 1 2>/dev/null || true\n"
            "settings put global device_provisioned 1 2>/dev/null || true\n"
            "settings put secure user_setup_complete 1 2>/dev/null || true\n\n"
            "# 2. Debloat Jio bloatware, setup & FOTA packages safely\n"
            "PKGS=\"\n"
            "com.jiostb.fti\n"
            "com.jio.universalsetup\n"
            "com.android.app.jio.voiceassist\n"
            "com.media.jio.sso.stb\n"
            "com.jio.dialserver\n"
            "com.jio.store\n"
            "com.jio.stb.catv\n"
            "com.rjil.jiostbsetting\n"
            "com.omni.simplesetup\n"
            "com.netflix.partnertoken\n"
            "com.jio.stb.rcuupdate\n"
            "com.jio.stb.hotellauncher\n"
            "com.jio.smartmemorymanager\n"
            "com.jio.jiosmartsecurityserver\n"
            "com.jiostb.inactivitytimer\n"
            "com.omni.touchclient\n"
            "com.jio.stbwidget\n"
            "com.jio.stb.jioservice\n"
            "com.jio.remote.btserver\n"
            "com.aksys.jiogamepad\n"
            "com.jio.httpupdate\n"
            "com.jio.usbupdate\n"
            "com.jio.tr069\n"
            "com.jio.stb.tifextn\n"
            "\"\n"
            "for pkg in $PKGS; do\n"
            "    if pm path \"$pkg\" >/dev/null 2>&1; then\n"
            "        pm disable-user --user 0 \"$pkg\" >/dev/null 2>&1 || true\n"
            "    fi\n"
            "done\n"
            "am force-stop com.jiostb.fti 2>/dev/null || true\n"
            "am force-stop com.jio.universalsetup 2>/dev/null || true\n"
            "if pm path com.google.android.inputmethod.latin >/dev/null 2>&1; then\n"
            "    ime enable com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME >/dev/null 2>&1 || true\n"
            "    ime set com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME >/dev/null 2>&1 || true\n"
            "    if pm path com.reverie.swalekh.abctv >/dev/null 2>&1; then\n"
            "        ime disable com.reverie.swalekh.abctv/com.reverie.swalekh.tv.SoftKeyboard >/dev/null 2>&1 || true\n"
            "        pm disable-user --user 0 com.reverie.swalekh.abctv >/dev/null 2>&1 || true\n"
            "        am force-stop com.reverie.swalekh.abctv >/dev/null 2>&1 || true\n"
            "    fi\n"
            "fi\n\n"
            "# 3. Auto-restore missing modules, Magisk.apk & backup.atvl from GitHub Releases\n"
            "CURL=\"/debug_ramdisk/curl\"\n"
            "MAGISK=\"/debug_ramdisk/magisk\"\n"
            "CA_PEM=\"/data/local/tmp/jio_ca.pem\"\n"
            "BASE_URL=\"https://github.com/tro6/new-flash/releases/download/v1\"\n"
            "MODULES=\"\n"
            "jio_bootloop_protector\n"
            "jio_stb_core\n"
            "jio_assistant_mic\n"
            "jio_bt_hires_codecs\n"
            "jio_files_documentsui\n"
            "jio_packageinstaller_fix\n"
            "jio_remote_remapper\n"
            "\"\n\n"
            "resolve_ip() {\n"
            "    ping -c 1 -W 2 \"$1\" 2>/dev/null | sed -n 's/^PING [^ ]* (\\([0-9.]*\\)).*/\\1/p' | head -n 1\n"
            "}\n\n"
            "build_resolves() {\n"
            "    RESOLVES=\"\"\n"
            "    GH_IP=$(resolve_ip github.com)\n"
            "    RL_IP=$(resolve_ip release-assets.githubusercontent.com)\n"
            "    OB_IP=$(resolve_ip objects.githubusercontent.com)\n"
            "    [ -n \"$GH_IP\" ] && RESOLVES=\"$RESOLVES --resolve github.com:443:$GH_IP\"\n"
            "    [ -n \"$RL_IP\" ] && RESOLVES=\"$RESOLVES --resolve release-assets.githubusercontent.com:443:$RL_IP\"\n"
            "    [ -n \"$OB_IP\" ] && RESOLVES=\"$RESOLVES --resolve objects.githubusercontent.com:443:$OB_IP\"\n"
            "}\n\n"
            "NEED_WORK=0\n"
            "for mod in $MODULES; do\n"
            "    if [ ! -f \"/data/adb/modules/$mod/module.prop\" ]; then\n"
            "        NEED_WORK=1\n"
            "        break\n"
            "    fi\n"
            "done\n"
            "[ ! -s /sdcard/Download/backup.atvl ] && NEED_WORK=1\n"
            "[ ! -f /data/adb/modules/MindTheGapps-11-ATV/module.prop ] && NEED_WORK=1\n"
            "pm path com.topjohnwu.magisk >/dev/null 2>&1 || NEED_WORK=1\n\n"
            "if [ \"$NEED_WORK\" = \"1\" ] && [ -x \"$CURL\" ] && [ -x \"$MAGISK\" ]; then\n"
            "    cat /system/etc/security/cacerts/*.0 > \"$CA_PEM\" 2>/dev/null || true\n"
            "    ONLINE=0\n"
            "    i=0\n"
            "    while [ \"$i\" -lt 12 ]; do\n"
            "        build_resolves\n"
            "        if [ -n \"$GH_IP\" ] && [ -s \"$CA_PEM\" ]; then\n"
            "            if \"$CURL\" -fsSIL --max-time 8 --cacert \"$CA_PEM\" $RESOLVES \\\n"
            "                \"$BASE_URL/backup.atvl\" >/dev/null 2>&1; then\n"
            "                ONLINE=1\n"
            "                break\n"
            "            fi\n"
            "        fi\n"
            "        sleep 5\n"
            "        i=$((i + 1))\n"
            "    done\n\n"
            "    if [ \"$ONLINE\" = \"1\" ]; then\n"
            "        if [ ! -s /sdcard/Download/backup.atvl ]; then\n"
            "            mkdir -p /sdcard/Download 2>/dev/null || true\n"
            "            \"$CURL\" -fsSL --max-time 60 --cacert \"$CA_PEM\" $RESOLVES \\\n"
            "                -o /sdcard/Download/backup.atvl.tmp \\\n"
            "                \"$BASE_URL/backup.atvl\" 2>/dev/null && \\\n"
            "                mv /sdcard/Download/backup.atvl.tmp /sdcard/Download/backup.atvl || \\\n"
            "                rm -f /sdcard/Download/backup.atvl.tmp\n"
            "        fi\n\n"
            "        INSTALLED=0\n"
            "        for mod in $MODULES; do\n"
            "            if [ ! -f \"/data/adb/modules/$mod/module.prop\" ]; then\n"
            "                ZIP=\"/data/local/tmp/${mod}.zip\"\n"
            "                rm -f \"$ZIP\"\n"
            "                if \"$CURL\" -fsSL --max-time 180 --cacert \"$CA_PEM\" $RESOLVES \\\n"
            "                    -o \"$ZIP\" \"$BASE_URL/${mod}.zip\" 2>/dev/null && [ -s \"$ZIP\" ]; then\n"
            "                    if \"$MAGISK\" --install-module \"$ZIP\" >/dev/null 2>&1; then\n"
            "                        INSTALLED=$((INSTALLED + 1))\n"
            "                    fi\n"
            "                fi\n"
            "                rm -f \"$ZIP\"\n"
            "            fi\n"
            "        done\n\n"
            "        if [ ! -f /data/adb/modules/MindTheGapps-11-ATV/module.prop ]; then\n"
            "            ZIP=\"/data/local/tmp/MindTheGapps-11.0.0-arm-ATV-Magisk.zip\"\n"
            "            rm -f \"$ZIP\"\n"
            "            if \"$CURL\" -fsSL --max-time 600 --cacert \"$CA_PEM\" $RESOLVES \\\n"
            "                -o \"$ZIP\" \"$BASE_URL/MindTheGapps-11.0.0-arm-ATV-Magisk.zip\" 2>/dev/null && [ -s \"$ZIP\" ]; then\n"
            "                if \"$MAGISK\" --install-module \"$ZIP\" >/dev/null 2>&1; then\n"
            "                    INSTALLED=$((INSTALLED + 1))\n"
            "                fi\n"
            "            fi\n"
            "            rm -f \"$ZIP\"\n"
            "        fi\n\n"
            "        if ! pm path com.topjohnwu.magisk >/dev/null 2>&1; then\n"
            "            APK=\"/data/local/tmp/Magisk.apk\"\n"
            "            rm -f \"$APK\"\n"
            "            if \"$CURL\" -fsSL --max-time 180 --cacert \"$CA_PEM\" $RESOLVES \\\n"
            "                -o \"$APK\" \"$BASE_URL/Magisk.apk\" 2>/dev/null && [ -s \"$APK\" ]; then\n"
            "                pm install -r -d \"$APK\" >/dev/null 2>&1 || true\n"
            "            fi\n"
            "            rm -f \"$APK\"\n"
            "        fi\n\n"
            "        if [ \"$INSTALLED\" -gt 0 ] && [ ! -f /data/adb/.jio_auto_rebooted ]; then\n"
            "            touch /data/adb/.jio_auto_rebooted\n"
            "            sync\n"
            "            reboot\n"
            "        fi\n"
            "    fi\n"
            "    rm -f \"$CA_PEM\"\n"
            "fi\n"
            "exit 0\n"
        )
        (tdir / "init.jio_persist.rc").write_bytes(persist_rc.encode("utf-8"))
        (tdir / "jio_persist.sh").write_bytes(persist_sh.encode("utf-8"))
        (tdir / "empty").write_bytes(b"")
        assets_dir = pathlib.Path(__file__).resolve().parent.parent / "assets"
        bootanim_src = assets_dir / "bootanimation.zip"
        if bootanim_src.exists():
            shutil.copy2(bootanim_src, tdir / "bootanimation.zip")
        curl_src = assets_dir / "curl-armhf"
        if curl_src.exists():
            shutil.copy2(curl_src, tdir / "curl")

        root_shell(serial, "rm -rf /data/local/tmp/_magisk_patch && mkdir -p /data/local/tmp/_magisk_patch && chmod 777 /data/local/tmp/_magisk_patch", timeout=15)
        for item in tdir.iterdir():
            rc_p, out_p, err_p = run(["adb", "-s", serial, "push", str(item), f"/data/local/tmp/_magisk_patch/{item.name}"], timeout=30)
            if rc_p != 0:
                raise RuntimeError(f"Failed pushing {item.name}: {err_p or out_p}")

        rc_b, out_b = adb_push_with_progress(serial, stock_boot, "/data/local/tmp/_magisk_patch/input_boot.img", log_fn=log)
        if rc_b != 0:
            raise RuntimeError(f"Failed pushing input_boot.img: {out_b}")

        overlay_cmd = (
            "cd /data/local/tmp/_magisk_patch && chmod 755 * && "
            "rm -rf ov && mkdir -p ov && cd ov && "
            "../magiskboot unpack ../input_boot.img && "
            "../magiskboot cpio ramdisk.cpio "
            "\"mkdir 0750 overlay.d\" "
            "\"mkdir 0750 overlay.d/sbin\" "
            "\"add 0750 overlay.d/init.jio_persist.rc ../init.jio_persist.rc\" "
            "\"add 0750 overlay.d/sbin/jio_persist.sh ../jio_persist.sh\" "
            "\"add 0644 overlay.d/sbin/empty ../empty\" "
            "\"add 0755 overlay.d/sbin/curl ../curl\" "
            "\"add 0644 overlay.d/sbin/bootanimation.zip ../bootanimation.zip\" && "
            "../magiskboot repack ../input_boot.img && "
            "mv -f new-boot.img ../input_boot.img && "
            "rm -rf /data/local/tmp/_magisk_patch/ov"
        )
        rc_ov, out_ov, err_ov = root_shell(serial, overlay_cmd, timeout=60)
        if rc_ov != 0:
            raise RuntimeError(f"Failed injecting overlay.d into input_boot.img (rc={rc_ov}): {err_ov or out_ov}")

        patch_cmd = (
            "cd /data/local/tmp/_magisk_patch && chmod 755 * && "
            "KEEPVERITY=true KEEPFORCEENCRYPT=true PATCHVBMETAFLAG=false RECOVERYMODE=false "
            "sh boot_patch.sh /data/local/tmp/_magisk_patch/input_boot.img && "
            "[ -s /data/local/tmp/_magisk_patch/new-boot.img ]"
        )
        rc_m, out_m, err_m = root_shell(serial, patch_cmd, timeout=120)
        msg_m = "\n".join(x for x in (out_m, err_m) if x).strip()
        if msg_m:
            log(msg_m)
        if rc_m != 0:
            raise RuntimeError(f"Magisk boot_patch.sh failed (rc={rc_m}): {msg_m}")

        patched_local = bak_dir / f"{part}_magisk.img"
        rc_pull, out_pull, err_pull = run(["adb", "-s", serial, "pull", "/data/local/tmp/_magisk_patch/new-boot.img", str(patched_local)], timeout=90)
        if rc_pull != 0 or not patched_local.exists() or patched_local.read_bytes()[:8] != b"ANDROID!":
            raise RuntimeError(f"Failed pulling valid new-boot.img: {err_pull or out_pull}")

        want_md5 = _md5_file(patched_local)
        log(f"Flashing {part} with MD5 readback verify (want={want_md5})...")
        flash_cmd = (
            f"dd if=/data/local/tmp/_magisk_patch/new-boot.img of=/dev/block/by-name/{part} bs=4096 conv=fsync 2>/dev/null && sync && "
            f"got=$(head -c {patched_local.stat().st_size} /dev/block/by-name/{part} | md5sum | cut -d' ' -f1) && "
            f"echo \"READBACK_MD5=$got\" && [ \"$got\" = \"{want_md5}\" ]"
        )
        rc_f, out_f, err_f = root_shell(serial, flash_cmd, timeout=120)
        root_shell(serial, "rm -rf /data/local/tmp/_magisk_patch", timeout=15)
        log(out_f or err_f)
        if rc_f != 0:
            hw = str(info.get("SERIAL", "") or "").strip()
            if not info.get("permissive") and hw:
                log(f"Direct dd blocked by SELinux=Enforcing; falling back to fastbootd flash for {part} (connect USB OTG)...")
                run(["adb", "-s", serial, "reboot", "fastboot"], timeout=20)
                fb_ok = False
                for _ in range(45):
                    _, fb_out, _ = run(["fastboot", "devices"], timeout=5)
                    if any(ln.split()[0] == hw for ln in fb_out.splitlines() if ln.strip()):
                        fb_ok = True
                        break
                    time.sleep(2)
                if not fb_ok:
                    raise RuntimeError(f"Device {hw} did not appear in fastbootd. Connect USB OTG and retry.")
                rc_fb, out_fb, err_fb = run(["fastboot", "-s", hw, "flash", part, str(patched_local)], timeout=120)
                log("\n".join(x for x in (out_fb, err_fb) if x))
                if rc_fb != 0:
                    raise RuntimeError(f"fastboot flash {part} failed: {err_fb or out_fb}")
                run(["fastboot", "-s", hw, "reboot"], timeout=20)
            else:
                raise RuntimeError(f"Magisk boot flash/verify failed: {err_f or out_f}")

    log("Installing Magisk Manager APK...")
    run(["adb", "-s", serial, "install", "-r", "-d", str(cfg.magisk_apk)], timeout=90)
    _flash_adaptive_bootlogo(cfg, serial, info, bak_dir, log)
    _dismiss_fti(serial, log)

    log("Rebooting STB into Magisk-rooted boot...")
    run(["adb", "-s", serial, "reboot"], timeout=15)
    time.sleep(20)
    if _wait_device(serial, log, timeout_s=150) != "device":
        hw = str(info.get("SERIAL", "") or "").strip()
        if hw and _wait_device(hw, log, timeout_s=30) == "device":
            serial = hw
        else:
            raise RuntimeError("Device did not return authorized on ADB after Magisk boot reboot.")
    after = probe_device(serial)
    if after.get("has_magisk"):
        _ensure_magisk_env(cfg, serial, after, log)
    log(f"Stage 3 complete: has_magisk={after.get('has_magisk')}, magisk_ver={after.get('MAGISK_VER')}")
    return {"status": "ok", "info": after}


def stage4_install_modules(
    cfg: ToolkitConfig,
    serial: str,
    selected_filenames: Optional[List[str]],
    log: Callable[[str], None],
) -> dict:
    info = probe_device(serial)
    if not info.get("ok"):
        raise RuntimeError(f"Device {serial} not reachable.")
    if not info.get("has_magisk"):
        raise RuntimeError("SAFETY BLOCK: Magisk root not active. Run Stage 3 and reboot first.")

    all_mods = list_modules(cfg)
    if selected_filenames is None:
        chosen = [m["filename"] for m in all_mods]
    else:
        allowed = set(selected_filenames)
        chosen = [m["filename"] for m in all_mods if m["filename"] in allowed]

    if not chosen:
        raise RuntimeError("No Magisk modules selected or found in modules/.")

    _ensure_root_available(cfg, serial, info, log)
    _ensure_magisk_env(cfg, serial, info, log)

    installed = []
    root_shell(serial, "rm -rf /data/local/tmp/_ojtk_mods && mkdir -p /data/local/tmp/_ojtk_mods && chmod 777 /data/local/tmp/_ojtk_mods", timeout=10)
    for fname in chosen:
        zpath = cfg.modules_dir / fname
        if not zpath.exists():
            continue
        remote_zip = f"/data/local/tmp/_ojtk_mods/{fname}"
        log(f"Pushing module {fname}...")
        rc_p, out_p = adb_push_with_progress(serial, zpath, remote_zip, log_fn=log)
        if rc_p != 0:
            raise RuntimeError(f"Failed pushing {fname}: {out_p}")
        log(f"Installing module {fname} via magisk --install-module...")
        rc_i, out_i, err_i = root_shell(
            serial,
            f"PATH=/debug_ramdisk:/sbin:$PATH magisk --install-module '{remote_zip}' && echo __MOD_OK__",
            timeout=180,
        )
        msg_i = "\n".join(x for x in (out_i, err_i) if x).strip()
        if msg_i:
            log(msg_i)
        if rc_i != 0 or "__MOD_OK__" not in msg_i or "incomplete magisk install" in msg_i.lower():
            raise RuntimeError(f"magisk --install-module failed for {fname}: {msg_i}")
        installed.append(fname)

    root_shell(serial, "rm -rf /data/local/tmp/_ojtk_mods", timeout=10)
    if any("jio_stb_core" in m for m in installed):
        _flash_adaptive_bootlogo(cfg, serial, info, cfg.backups_dir / _backup_key(info), log)
    log(f"Installed {len(installed)} Magisk module(s). Rebooting to activate systemless overlays...")
    run(["adb", "-s", serial, "reboot"], timeout=15)
    time.sleep(20)
    if _wait_device(serial, log, timeout_s=150) != "device":
        raise RuntimeError("Device did not return authorized on ADB after module reboot.")

    # Apply non-destructive runtime user-space preferences if Monet is active
    after = probe_device(serial)
    root_shell(
        serial,
        "settings put global device_provisioned 1; "
        "settings put secure user_setup_complete 1; "
        "settings put global install_non_market_apps 1; "
        "settings put secure install_non_market_apps 1; "
        "if pm list packages | grep -q '^package:com.klevico.monet$'; then "
        "  cmd package set-home-activity com.klevico.monet/.HomeActivity 2>/dev/null || true; "
        "  am start -a android.intent.action.MAIN -c android.intent.category.HOME 2>/dev/null || true; "
        "fi",
        timeout=25,
    )
    final_info = probe_device(serial)
    log(f"Stage 4 complete: HOME={final_info.get('HOME_ACT')}, MAGISK={final_info.get('MAGISK_VER')}")
    return {"status": "ok", "installed": installed, "info": final_info}


def disable_all_modules(serial: str, log: Callable[[str], None]) -> dict:
    log("Disabling/removing all Magisk modules (magisk --remove-modules)...")
    rc, out, err = root_shell(serial, "PATH=/debug_ramdisk:/sbin:$PATH magisk --remove-modules", timeout=30)
    log(out or err or "Modules removal triggered.")
    if rc != 0:
        raise RuntimeError(f"magisk --remove-modules failed: {err or out}")
    return {"status": "ok"}


def restore_stock_boot(cfg: ToolkitConfig, serial: str, log: Callable[[str], None]) -> dict:
    info = probe_device(serial)
    if not info.get("ok"):
        raise RuntimeError(f"Device {serial} not reachable.")
    _ensure_root_available(cfg, serial, info, log)
    part = _boot_part_name(info)
    bak_dir = cfg.backups_dir / _backup_key(info)
    stock_boot = bak_dir / f"{part}.img"
    if not stock_boot.exists() or stock_boot.read_bytes()[:8] != b"ANDROID!":
        raise RuntimeError(f"Stock backup not found: {stock_boot}")

    log("Removing all Magisk modules & /data/adb state (without triggering premature reboot)...")
    root_shell(
        serial,
        "rm -rf /data/adb/modules* /data/adb/magisk* /data/adb/post-fs-data.d/* /data/adb/service.d/* /cache/.ojtk_boot_count 2>/dev/null || true; "
        "pm uninstall com.topjohnwu.magisk 2>/dev/null || true; "
        "pm enable com.jiostb.fti 2>/dev/null || true; "
        "pm enable com.jio.universalsetup 2>/dev/null || true",
        timeout=45,
    )

    stock_bmp = bak_dir / "bootup.bmp"
    if stock_bmp.exists():
        log("Restoring stock bootup.bmp to /mnt/vendor/odm_ext/logo_files/bootup.bmp...")
        run(["adb", "-s", serial, "push", str(stock_bmp), "/data/local/tmp/_restore_bootup.bmp"], timeout=30)
        root_shell(
            serial,
            "mount -o rw,remount /mnt/vendor/odm_ext && "
            "mkdir -p /mnt/vendor/odm_ext/logo_files && "
            "cp /data/local/tmp/_restore_bootup.bmp /mnt/vendor/odm_ext/logo_files/bootup.bmp && "
            "chmod 644 /mnt/vendor/odm_ext/logo_files/bootup.bmp && "
            "rm -f /data/local/tmp/_restore_bootup.bmp && sync && "
            "mount -o ro,remount /mnt/vendor/odm_ext",
            timeout=30,
        )

    stock_logo = bak_dir / "logo.img"
    if stock_logo.exists():
        log("Restoring stock logo.img partition...")
        run(["adb", "-s", serial, "push", str(stock_logo), "/data/local/tmp/_restore_logo.img"], timeout=45)
        root_shell(
            serial,
            "LBLK=/dev/block/by-name/logo; [ -e \"$LBLK\" ] || LBLK=$(find /dev/block -name 'logo' 2>/dev/null | head -n 1); "
            "[ -n \"$LBLK\" ] && dd if=/data/local/tmp/_restore_logo.img of=\"$LBLK\" bs=1048576 2>/dev/null; "
            "rm -f /data/local/tmp/_restore_logo.img; sync",
            timeout=45,
        )

    want_md5 = _md5_file(stock_boot)
    log(f"Restoring stock {part} from {stock_boot.name} (md5={want_md5})...")
    rc_p, out_p = adb_push_with_progress(serial, stock_boot, "/data/local/tmp/_restore_boot.img", log_fn=log)
    if rc_p != 0:
        raise RuntimeError(f"Failed pushing stock boot: {out_p}")
    cmd = (
        f"BLK=/dev/block/by-name/{part}; "
        f"[ -e \"$BLK\" ] || BLK=$(find /dev/block -name '{part}' 2>/dev/null | head -n 1); "
        f"dd if=/data/local/tmp/_restore_boot.img of=\"$BLK\" bs=4096 conv=fsync 2>/dev/null && sync && "
        f"got=$(head -c {stock_boot.stat().st_size} \"$BLK\" | md5sum | cut -d' ' -f1) && "
        f"rm -f /data/local/tmp/_restore_boot.img && [ \"$got\" = \"{want_md5}\" ]"
    )
    rc_f, out_f, err_f = root_shell(serial, cmd, timeout=120)
    if rc_f != 0:
        raise RuntimeError(f"Stock boot restore failed: {err_f or out_f}")
    log("Full stock revert complete (modules removed, bootlogo + stock boot restored). Rebooting...")
    run(["adb", "-s", serial, "reboot"], timeout=15)
    return {"status": "ok", "md5": want_md5}
