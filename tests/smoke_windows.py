"""Exercise the Windows binaries with a real local pipe and a controlled HTTP origin."""

import argparse
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import queue
import socket
import subprocess
from tempfile import TemporaryDirectory
import threading
import time
from uuid import uuid4


PROCESS_OPTIONS = dict(
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
)


def ready_line(process):
    lines = queue.Queue(maxsize=1)
    threading.Thread(target=lambda: lines.put(process.stdout.readline().strip()), daemon=True).start()
    return lines.get(timeout=15)


def stop(process):
    if process.poll() is None:
        process.terminate()
    process.wait(timeout=10)


def run_status(cli, name):
    report = subprocess.run([cli, "--pipe", name, "status"], **PROCESS_OPTIONS, check=True, timeout=10)
    return json.loads(report.stdout)


def wait_for_window(process):
    user32 = ctypes.windll.user32
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.IsWindowVisible.argtypes = [wintypes.HWND]
    user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
    callback = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    windows = []

    @callback
    def collect(handle, _):
        owner = wintypes.DWORD()
        user32.GetWindowThreadProcessId(handle, ctypes.byref(owner))
        if owner.value == process.pid and user32.IsWindowVisible(handle) and user32.GetWindowTextLengthW(handle):
            windows.append(handle)
        return True

    for _ in range(120):
        user32.EnumWindows(collect, 0)
        if windows:
            return windows[0]
        if process.poll() is not None:
            raise RuntimeError(process.communicate())
        time.sleep(0.1)
    raise RuntimeError("yokaze window did not appear")


def screenshot(gui, args, image_path, keyboard=False):
    from PIL import Image

    user32 = ctypes.windll.user32
    user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
    user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]

    # Capture only the test window. No foreground stealing or unrelated desktop pixels.
    def capture(hwnd):
        gdi = ctypes.windll.gdi32
        rect = wintypes.RECT()
        assert user32.GetClientRect(hwnd, ctypes.byref(rect))
        w, h = rect.right, rect.bottom
        dc = user32.GetDC(hwnd)
        mem = gdi.CreateCompatibleDC(dc)
        bitmap = gdi.CreateCompatibleBitmap(dc, w, h)
        previous = gdi.SelectObject(mem, bitmap)
        try:
            if not user32.PrintWindow(hwnd, mem, 3):  # PW_CLIENTONLY | PW_RENDERFULLCONTENT
                raise RuntimeError("Cannot capture GPUI client area")
            buf = ctypes.create_string_buffer(w * h * 4)
            assert gdi.GetBitmapBits(bitmap, len(buf), buf) == len(buf)
            image = Image.frombytes("RGB", (w, h), buf.raw, "raw", "BGRX")
            assert image.getbbox(), "GPUI returned an empty frame"
            return image
        finally:
            gdi.SelectObject(mem, previous)
            gdi.DeleteObject(bitmap)
            gdi.DeleteDC(mem)
            user32.ReleaseDC(hwnd, dc)

    def key(handle, value):
        state = (user32.MapVirtualKeyW(value, 0) << 16) | 1
        if not user32.PostMessageW(handle, 0x0100, value, state):
            raise RuntimeError("yokaze keyboard input could not be posted")
        user32.PostMessageW(handle, 0x0101, value, state | (3 << 30))

    with subprocess.Popen([gui, *args], **PROCESS_OPTIONS) as process:
        try:
            handle = wait_for_window(process)
            time.sleep(1.15)
            if process.poll() is not None:
                raise RuntimeError(process.communicate())
            if keyboard:
                from PIL import ImageChops

                initial = capture(handle)
                key(handle, 0x09)
                key(handle, 0x09)
                time.sleep(0.25)
                focused = capture(handle)
                # Only compare the left sidebar below the 36px custom titlebar. The ribbon in the main view animates.
                w, h = initial.size
                sidebar = (0, 36, int(w * 0.25), h)
                change = ImageChops.difference(initial, focused).crop(sidebar).getbbox()
                assert change and change[2] <= int(w * 0.25), change
                focused.save(image_path.with_name("keyboard-focus-en.png"))
                key(handle, 0x0D)
                time.sleep(0.55)
                activated = capture(handle)
                change = ImageChops.difference(focused, activated).getbbox()
                assert change and change[3] > 150, change
            image = capture(handle)
            image.save(image_path)
            print(f"Captured {image_path} at {image.width} x {image.height}, {user32.GetDpiForWindow(handle)} DPI")
            user32.PostMessageW(handle, 0x10, 0, 0)
            assert process.wait(timeout=10) == 0
        finally:
            stop(process)


def check_ipc(bin_dir, output):
    name = f"nexus-vpn-check-{os.getpid()}"
    cli = bin_dir / "yokaze-cli.exe"
    gui = bin_dir / "yokaze.exe"
    with subprocess.Popen([bin_dir / "yokaze-service.exe", "--foreground", "--pipe", name], **PROCESS_OPTIONS) as service:
        try:
            assert ready_line(service) == "IPC_READY"
            snapshot = run_status(cli, name)
            assert snapshot["service_mode"] == "foreground" and snapshot["network"] == "unavailable"
            with subprocess.Popen([cli, "--pipe", name, "watch"], **PROCESS_OPTIONS) as watch:
                try:
                    assert json.loads(ready_line(watch)) == snapshot
                finally:
                    stop(watch)
            if output:
                screenshot(gui, ["--pipe", name], output / "overview-ru.png")
                assert service.poll() is None and run_status(cli, name) == snapshot
                screenshot(gui, ["--pipe", name, "--lang", "en"], output / "proxies-en.png", keyboard=True)
            print("Local IPC status and subscription verified")
        finally:
            stop(service)
    if output:
        screenshot(gui, ["--pipe", name], output / "overview-offline-ru.png")


def check_cdn_lab(bin_dir):
    lab = bin_dir / "yokaze-cdn-lab.exe"
    with subprocess.Popen([lab, "serve", "--tail-delay-ms", "220"], **PROCESS_OPTIONS) as origin:
        try:
            url = ready_line(origin)
            assert url.startswith("http://127.0.0.1:")
            for label, timeout, expected_code, successes, timeouts in (
                ("baseline", "3000", 0, 9, 0),
                ("delayed-tail", "120", 2, 0, 9),
            ):
                probe = subprocess.run([lab, "probe", "--origin", url, "--label", label, "--timeout-ms", timeout], **PROCESS_OPTIONS, timeout=20)
                summary = json.loads(probe.stdout.splitlines()[-1])
                assert probe.returncode == expected_code, probe.stderr
                assert (summary["successes"], summary["timeouts"], summary["total"]) == (successes, timeouts, 9), summary
                print(label, summary)
        finally:
            stop(origin)


def check_redirect_listener(bin_dir):
    name = f"nexus-vpn-redirect-check-{os.getpid()}"
    with TemporaryDirectory(prefix="nexus-redirect-") as directory, socket.create_server(("127.0.0.1", 0)) as upstream:
        profile = Path(directory) / "profile.yaml"
        profile.write_text(json.dumps({"proxies": [{
            "name": "local", "type": "vless", "server": "127.0.0.1",
            "port": upstream.getsockname()[1], "uuid": str(uuid4()),
        }]}), encoding="utf-8")
        args = [
            bin_dir / "yokaze-service.exe", "--foreground", "--pipe", name, "--redirect-profile", profile,
            "--redirect-node", "local", "--redirect-listen", "127.0.0.1:0",
        ]
        with subprocess.Popen(args, **PROCESS_OPTIONS) as service:
            try:
                assert ready_line(service) == "IPC_READY"
                marker, address = ready_line(service).split(" ", 1)
                assert marker == "REDIRECT_READY"
                host, port = address.rsplit(":", 1)
                assert host == "127.0.0.1"
                with socket.create_connection((host, int(port)), timeout=3) as client:
                    try:
                        assert client.recv(1) == b""
                    except ConnectionResetError:
                        pass
                upstream.settimeout(0.25)
                try:
                    connection, _ = upstream.accept()
                except TimeoutError:
                    pass
                else:
                    connection.close()
                    raise AssertionError("a socket without WFP records reached the upstream")
                assert run_status(bin_dir / "yokaze-cli.exe", name)["network"] == "unavailable"
                print("Service redirect listener rejected an ordinary socket without dialing upstream")
            finally:
                stop(service)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=Path("target/debug"))
    parser.add_argument("--screenshots", type=Path, help="Capture GUI in an interactive Windows session; requires Pillow")
    parser.add_argument("--experimental-wfp-redirect", action="store_true", help="Exercise a service built with experimental-wfp-redirect")
    arguments = parser.parse_args()
    if arguments.screenshots:
        arguments.screenshots.mkdir(parents=True, exist_ok=True)
    check_ipc(arguments.bin_dir.resolve(), arguments.screenshots)
    if arguments.experimental_wfp_redirect:
        check_redirect_listener(arguments.bin_dir.resolve())
    check_cdn_lab(arguments.bin_dir.resolve())
