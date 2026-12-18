"""Local comparison of trusted yokaze PNG captures. 0 clean, 1 inspect, 2 incomplete."""
import argparse
import html
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
from PIL import Image, ImageChops, ImageStat

SCREENS = Path(__file__).resolve().parents[1] / ".agents/skills/yokaze-screens"
SCENES = runpy.run_path(str(SCREENS / "scripts/capture.py"))["SCENES"]


def words(path, lang):
    result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-File",
                             str(Path(__file__).with_name("ocr.ps1")), "-ImagePath",
                             str(path.resolve()), "-Language", lang], text=True, encoding="utf-8",
                            capture_output=True, timeout=30, check=True)
    return json.loads(result.stdout)


def text_changes(old, new, size):
    """Match repeated labels by nearest position. Missing words are hypotheses."""
    remaining = list(new)
    alerts = []
    pending = []
    for a in old:
        if a in remaining:
            remaining.remove(a)
        else:
            pending.append(a)
    for a in pending:
        text = a["text"].casefold()
        if len(text) < 4 or not text.isalpha():
            continue
        def distance(b):
            return max(abs(a["x"]-b["x"]), abs(a["y"]-b["y"]))
        hit = min((b for b in remaining if b["text"].casefold() == text), key=distance, default=None)
        if hit is None:
            alerts.append(f'Нет слова «{text}» около {a["x"]},{a["y"]}. Проверьте обрезку или изменение текста.')
            continue
        remaining.remove(hit)
        if distance(hit) >= 4:
            alerts.append(f'Сдвиг «{text}» на {hit["x"]-a["x"]}, {hit["y"]-a["y"]} px')
    for b in new:
        if len(b["text"]) >= 3 and min(b["x"], b["y"], size[0]-b["x"]-b["w"],
                                      size[1]-b["y"]-b["h"]) <= 2:
            alerts.append(f'У края окна «{b["text"]}»')
    return alerts


def compare(a, b, lang, use_ocr=True):
    with Image.open(a) as old, Image.open(b) as new:
        if old.size != new.size:
            raise ValueError(f"Size mismatch: {old.size}, {new.size}")
        width, height = old.size
        diff = ImageChops.difference(old.convert("RGB"), new.convert("RGB"))
    magnitude = ImageChops.lighter(ImageChops.lighter(diff.getchannel(0), diff.getchannel(1)),
                                   diff.getchannel(2))
    threshold = 2 if ImageStat.Stat(magnitude).mean[0] > 3 else 12
    mask = magnitude.point(lambda n: 255 if n > threshold else 0)
    count = mask.histogram()[255]
    alerts = []
    regions = []
    ocr = "нет различий выше порога"
    if count:
        x, y, r, bottom = mask.getbbox()
        if x < 2 or y < 2 or r >= width-1 or bottom >= height-1:
            alerts.append("Изменения затрагивают край окна. Проверьте выход за границы.")
        # Summarize changed 32-pixel tiles as adjacent runs per row.
        for top in range(0, height, 32):
            for left in range(0, width, 32):
                box = [left, top, min(width, left+32), min(height, top+32)]
                if not mask.crop(box).getbbox():
                    continue
                if regions and regions[-1][1] == top and regions[-1][2] == left:
                    regions[-1][2] = box[2]
                else:
                    regions.append(box)
        ocr = "отключено"
        if use_ocr:
            try:
                first, last = words(a, lang), words(b, lang)
                if not first or not last:
                    raise ValueError("empty OCR result")
                alerts.extend(text_changes(first, last, (width, height)))
                ocr = "Windows OCR"
            except (subprocess.SubprocessError, OSError, ValueError, UnicodeError):
                ocr = "недоступно, проверьте текст вручную"
    return dict(pixels=count, width=width, height=height, regions=regions, alerts=alerts, ocr=ocr)


def frame_key(row):
    name, lang, size = row["scene"], row["lang"], row["pixels"]
    if name not in SCENES or lang not in ("ru", "en") or row["dpi"] <= 0:
        raise ValueError("Unknown scene, language or DPI")
    if not re.fullmatch(r"[a-z]+-(ru|en)-(720|1100)\.png", row["file"]):
        raise ValueError("Invalid frame name")
    if not row["file"].startswith(name + "-" + lang + "-"):
        raise ValueError("Frame name and capture metadata disagree")
    logical = (720, 580) if row["file"].endswith("-720.png") else (1100, 720)
    expected = [round(n * row["dpi"] / 96) for n in logical]
    if list(size) != expected:
        raise ValueError(f"Expected {expected} for {row['file']} at {row['dpi']} DPI")
    return name, lang, tuple(size), row["dpi"]


def reference(row):
    name, lang, size, dpi = frame_key(row)
    number = SCENES[name][3]
    if dpi == 96 and size == (1100, 720) and lang == "ru":
        return SCREENS / "assets" / (number + ".png")
    if dpi == 96 and size == (720, 580):
        return SCREENS / "assets" / (("sm" if lang == "ru" else "eng") + str(int(number)) + ".png")
    raise ValueError("No matching reference size, DPI or language")


def report(folder, frames, before=None, use_ocr=True):
    if not frames:
        raise ValueError("Empty frame list")
    results = {}
    sections = []
    code = 0
    for row in frames:
        key = frame_key(row)
        name = row["file"]
        if name in results:
            raise ValueError("Duplicate capture")
        actual = folder / name
        try:
            expected = before / name if before else reference(row)
            if not expected.exists():
                raise ValueError("Нет соответствующего эталона")
            result = compare(expected, actual, row["lang"], use_ocr)
            if (result["width"], result["height"]) != key[2]:
                raise ValueError("PNG and capture dimensions disagree")
        except (ValueError, OSError) as exc:
            code = 2
            results[name] = {"error": str(exc)}
            sections.append(f"<h2>{name}</h2><p>{html.escape(str(exc))}</p>")
            continue
        results[name] = result
        w, h = key[2]
        changed = result["pixels"]
        code = max(code, int(changed > 0))
        boxes = "".join(f'<i style="left:{100*x/w}%;top:{100*y/h}%;width:{100*(r-x)/w}%;height:{100*(b-y)/h}%"></i>'
                        for x, y, r, b in result["regions"])
        items = "".join("<li>"+html.escape(t)+"</li>" for t in result["alerts"])
        sections.append(f'<h2>{name} · {changed} px · {result["ocr"]}</h2><ul>{items}</ul>'
                        f'<section><a href="{expected.resolve().as_uri()}"><img src="{expected.resolve().as_uri()}"></a>'
                        f'<a href="{name}"><img src="{name}">{boxes}</a></section>')
    stem = "changes" if before else "baseline"
    (folder / (stem + ".json")).write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    page = folder / (stem + ".html")
    page.write_text("""<!doctype html><html lang="ru"><meta charset="utf-8"><title>yokaze · Проверка</title>
<style>body{font:16px Segoe UI;background:#101116;color:#efeff7;margin:3vw}section{display:grid;
grid-template-columns:1fr 1fr;gap:12px}a{position:relative;align-self:start}img{width:100%;display:block}
i{background:#ffb74b40;position:absolute;pointer-events:none}h2{font-size:17px;margin-top:36px}
input:not(:checked)~section i{display:none}</style><h1>yokaze · Визуальная проверка</h1>
<p>Слева образец, справа текущий кадр. Подсветка показывает зоны различий. Подсказки OCR требуют проверки.</p>
<input id="show" type="checkbox" checked><label for="show"> Подсветить различия</label>""" +
                    "".join(sections) + "</html>", encoding="utf-8")
    print("Inspect" if code else "No differences above threshold", page)
    return code


def verified_frames(data, task=False):
    frames = data["frames"]
    if task:
        expected = [f"{data['topic']}-{suffix}.png" for suffix in ("ru-1100","ru-720","en-720")]
        actual = [r["file"] for r in frames]
    else:
        expected = data["expected"]
        actual = [r["scene"] for r in frames]
    if not expected or actual != expected:
        raise ValueError("Incomplete series. Repeat capture.")
    return frames


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--no-ocr", action="store_true")
    args = parser.parse_args()
    try:
        meta = args.folder / "capture.json"
        if not meta.exists():
            meta = args.folder / "run.json"
        frames = verified_frames(json.loads(meta.read_text(encoding="utf-8")), meta.name == "run.json")
        sys.exit(report(args.folder, frames,
                        use_ocr=not args.no_ocr))
    except (OSError, KeyError, TypeError, ValueError) as error:
        print(error, file=sys.stderr)
        sys.exit(2)
