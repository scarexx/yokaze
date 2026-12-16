"""Capture synthetic GPUI scenes on Windows. Run from a trusted yokaze workspace."""
import argparse
import ctypes as c
from ctypes import wintypes as t
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid

SCENES = {
    "welcome": (1, 0, "welcome", "01"),
    "setup": (1, 0, "idle", "02"),
    "connecting": (1, 0, "connecting", "03"),
    "home": (1, 0, "connected", "04"),
    "recovery": (1, 0, "alert", "05"),
    "servers": (1, 0, "modal", "06"),
    "apps": (2, 0, "qa", "07"),
    "sites": (2, 1, "qa", "08"),
    "groups": (2, 2, "qa", "09"),
    "activity": (5, 0, "qa", "10"),
    "trace": (4, 0, "qa", "11"),
    "settings": (6, 0, "qa", "12"),
    "profiles": (3, 0, "qa", "13"),
    "network": (6, 1, "qa", "14"),
    "diagnostics": (7, 0, "qa", "15"),
    "direct": (1, 0, "direct", "27"),
    "error": (1, 0, "import_error", "31"),
}


def seed(directory):
    folder = directory / "yokaze"
    profile = folder / "101"
    profile.mkdir(parents=True)
    names = ["🇳🇱 Амстердам", "🇩🇪 Франкфурт", "🇫🇮 Хельсинки", "🇯🇵 Токио"]
    nodes = [{"name": n, "type": "vless", "server": "127.0.0.1",
              "port": 8100 + i, "uuid": str(uuid.uuid4())} for i, n in enumerate(names)]
    data = {"proxies": nodes, "proxy-groups": [{"type": "select", "name": "VPN", "proxies": names}],
            "rules": ["DOMAIN-SUFFIX,example.test,VPN", "MATCH,DIRECT"]}
    routes = {n: "AUTO" for n in ("chatgpt", "discord", "instagram", "youtube")}
    routes.update(steam="DIRECT", telegram="DIRECT")
    plan = dict(profile=101, dns=True, tun=True, uplink=0, auto=False, guard=None, game=None,
                service=None, choices={"VPN": names[0]}, service_routes=routes, custom_services=[],
                app_rules=[dict(app="steam.exe", target="DIRECT"), dict(app="discord.exe", target="AUTO")],
                full_mode=False, full_server=names[0], welcome_done=True)
    for path, obj in ((profile / "profile.yaml", data), (folder / "draft.json", plan)):
        path.write_text(json.dumps(obj, ensure_ascii=False), encoding="utf-8")


def capture(exe, name, lang, compact, out):
    from PIL import Image
    page, sub, scene, number = SCENES[name]
    u, g = c.windll.user32, c.windll.gdi32
    u.GetDC.restype = g.CreateCompatibleDC.restype = c.c_void_p
    g.CreateCompatibleBitmap.restype = g.SelectObject.restype = c.c_void_p
    width, height = (720, 580) if compact else (1100, 720)
    with tempfile.TemporaryDirectory(prefix="yk-observer-") as tmp:
        if name not in ("welcome", "error"):
            seed(Path(tmp))
        args = [exe, "--pipe", r"\\.\pipe\yokaze-qa-" + uuid.uuid4().hex,
                "--scene", scene, "--page", str(page), "--sub", str(sub), "--lang", lang]
        p = subprocess.Popen(args, env=dict(os.environ, LOCALAPPDATA=tmp, APPDATA=tmp),
                             creationflags=subprocess.CREATE_NO_WINDOW)
        try:
            windows = []

            @c.WINFUNCTYPE(t.BOOL, t.HWND, t.LPARAM)
            def collect(hwnd, _):
                pid = t.DWORD()
                u.GetWindowThreadProcessId(t.HWND(hwnd), c.byref(pid))
                if pid.value == p.pid and u.IsWindowVisible(t.HWND(hwnd)) and u.GetWindowTextLengthW(t.HWND(hwnd)):
                    windows.append(hwnd)
                return True

            for _ in range(120):
                u.EnumWindows(collect, 0)
                if windows or p.poll() is not None:
                    break
                time.sleep(.1)
            if not windows:
                raise RuntimeError("No visible window for observer PID")
            h = t.HWND(windows[0])
            dpi = u.GetDpiForWindow(h)
            w, b = [round(v * dpi / 96) for v in (width, height)]
            for _ in range(3):
                outer, rect = t.RECT(), t.RECT()
                if not u.GetClientRect(h, c.byref(rect)) or not u.GetWindowRect(h, c.byref(outer)):
                    raise RuntimeError("No observer bounds")
                if (rect.right, rect.bottom) == (w, b):
                    break
                u.SetWindowPos(h, 0, 0, 0, outer.right-outer.left+w-rect.right,
                               outer.bottom-outer.top+b-rect.bottom, 0x16)
                time.sleep(.2)
            time.sleep(.95)
            if not u.GetClientRect(h, c.byref(rect)) or (rect.right, rect.bottom) != (w, b):
                raise RuntimeError("Requested client size unavailable")
            dc = c.c_void_p(u.GetDC(h))
            mem = c.c_void_p(g.CreateCompatibleDC(dc))
            bitmap = c.c_void_p(g.CreateCompatibleBitmap(dc, w, b))
            old = c.c_void_p(g.SelectObject(mem, bitmap))
            try:
                buf = c.create_string_buffer(w*b*4)
                if not u.PrintWindow(h, mem, 3) or g.GetBitmapBits(bitmap, len(buf), buf) != len(buf):
                    raise RuntimeError("Cannot capture observer client")
                frame = Image.frombytes("RGB", (w, b), buf.raw, "raw", "BGRX")
                if frame.convert("L").getextrema()[1] < 80:
                    raise RuntimeError("Blank frame")
                filename = f"{name}-{lang}-{width}.png"
                frame.save(out / filename)
                return dict(scene=name, file=filename, lang=lang, dpi=dpi, pixels=[w, b],
                            reference=("eng" if lang == "en" else "sm") + str(int(number))
                            if compact else (number if lang == "ru" else None))
            finally:
                g.SelectObject(mem, old)
                g.DeleteObject(bitmap)
                g.DeleteDC(mem)
                u.ReleaseDC(h, dc)
        finally:
            if p.poll() is None:
                p.terminate()
            p.wait(timeout=10)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenes", nargs="+", choices=list(SCENES))
    parser.add_argument("--lang", choices=["ru", "en"], default="ru")
    parser.add_argument("--compact", action="store_true")
    parser.add_argument("--release", action="store_true")
    args = parser.parse_args()
    if sys.platform != "win32":
        sys.exit("Windows desktop required")
    root = Path.cwd()
    src = (root / "crates/gui/src/main.rs").read_text(encoding="utf-8")
    if "args.pipe != DEFAULT_PIPE" not in src or "preview_scene" not in src:
        sys.exit("Check this branch's observer contract before capture")
    exe = root / os.environ.get("CARGO_TARGET_DIR","target") / ("release" if args.release else "debug") / "yokaze.exe"
    if not exe.is_file():
        sys.exit("Build the requested GUI first")
    c.windll.user32.SetProcessDpiAwarenessContext(c.c_void_p(-4))
    parent = root / "artifacts"
    parent.mkdir(exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix="yk-review-", dir=parent))
    print(out, flush=True)
    info = dict(binary=str(exe), sha256=hashlib.sha256(exe.read_bytes()).hexdigest(), frames=[])
    info["expected"] = list(dict.fromkeys(args.scenes))
    for name in info["expected"]:
        row = capture(exe, name, args.lang, args.compact, out)
        print(row, flush=True)
        info["frames"].append(row)
    (out / "capture.json").write_text(json.dumps(info, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
