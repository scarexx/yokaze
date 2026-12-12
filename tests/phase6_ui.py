"""Native GPUI capture without installation, WinINet, WFP or changes to network state."""
from pathlib import Path
import os
import sys
import tempfile
from smoke_windows import screenshot

if __name__ == "__main__":
    folder = Path(sys.argv[1])
    folder.mkdir(exist_ok=True, parents=True)
    gui = Path(sys.argv[2]).resolve() / "yokaze.exe"
    with tempfile.TemporaryDirectory() as root:
        os.environ["LOCALAPPDATA"] = root
        for n, label in enumerate(["overview", "proxies", "profiles", "routing", "connections", "settings", "diagnostics"], 1):
            if sys.argv[3:] and str(n) not in sys.argv[3:]:
                continue
            screenshot(gui, ["--pipe", "yokaze-ui-offline", "--page", str(n)], folder / f"{n}-{label}.png")
