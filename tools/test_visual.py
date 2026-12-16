import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from PIL import Image
import visual


class ScreenTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.a, self.b = [Path(temp.name) / n for n in ("a.png", "b.png")]
        Image.new("RGB", (256, 200), "#202020").save(self.a)

    def test_exact_and_spacing(self):
        self.assertEqual(visual.compare(self.a, self.a, "ru")["pixels"], 0)
        box = Image.new("RGB", (256, 200), "#202020")
        box.paste("white", (32, 24, 42, 44))
        box.save(self.b)
        self.assertEqual(visual.compare(self.a, self.b, "ru", False)["pixels"], 200)

    def test_edge(self):
        frame = Image.new("RGB", (256, 200), "#202020")
        frame.paste("white", (254, 44, 256, 52))
        frame.save(self.b)
        with patch.object(visual, "words", side_effect=OSError):
            result = visual.compare(self.a, self.b, "ru")
        self.assertTrue(result["alerts"])
        self.assertIn("вручную", result["ocr"])

    def test_palette_drift(self):
        Image.new("RGB", (256, 200), "#2a2a2a").save(self.b)
        self.assertEqual(visual.compare(self.a, self.b, "ru", False)["pixels"], 51200)

    def test_duplicate_and_shift(self):
        a = dict(text="Настройки", x=44, y=12, w=72, h=20)
        b = dict(a, y=90)
        alerts = visual.text_changes([a, b], [b], (256, 200))
        self.assertEqual(len(alerts), 1)
        self.assertIn("44,12", alerts[0])
        self.assertIn("Сдвиг", visual.text_changes([a], [dict(a, x=52)], (256, 200))[0])

    def test_incomplete_or_wrong_size(self):
        row = dict(scene="home", lang="ru", pixels=[1100, 720], dpi=96, file="home-ru-720.png")
        with self.assertRaises(ValueError):
            visual.frame_key(row)
        with self.assertRaises(ValueError):
            visual.verified_frames(dict(expected=["home", "servers"], frames=[row]))
        with self.assertRaises(ValueError):
            visual.verified_frames(dict(topic="home", frames=[row]), task=True)
        self.assertEqual(visual.frame_key(dict(row, dpi=144, pixels=[1080, 870]))[-1], 144)


if __name__ == "__main__":
    unittest.main()
