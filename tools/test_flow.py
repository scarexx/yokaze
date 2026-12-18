from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import flow


class FlowTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        home = Path(temp.name)
        repo = home / "repo"
        repo.mkdir()
        self.addCleanup(os.chdir, Path.cwd())
        os.chdir(repo)
        self.enterContext(redirect_stdout(io.StringIO()))
        self.enterContext(patch.object(flow, "WORKTREES", home / "worktrees"))
        self.enterContext(patch.dict(os.environ, {"GIT_CONFIG_COUNT": "0", "GIT_CONFIG_GLOBAL": os.devnull,
                                                 "GIT_CONFIG_NOSYSTEM": "1"}))
        flow.git("init", "--quiet", "-b", flow.BASE)
        flow.git("config", "user.email", "test@example.invalid")
        flow.git("config", "user.name", "Yokaze test")
        self.commit(repo, "initial")
        self.branch = "codex/ui-card"
        self.task = flow.create("ui", "card")
        self.commit(self.task, "change")
        self.info = flow.request(self.branch, "builder")

    def commit(self, path, text):
        (path / "file.md").write_text(text + "\n", encoding="utf-8", newline="\n")
        flow.git("-C", str(path), "add", "file.md")
        flow.git("-C", str(path), "commit", "-qm", text)

    def decision(self, reviewer="peer", result="approve"):
        flow.decide(self.branch, self.info["base"], self.info["head"], reviewer, result,
                    "Checked the change and a negative scenario in a disposable repository.")

    def test_self_review_and_denial(self):
        with self.assertRaises(ValueError):
            self.decision("BUILDER")
        self.decision(result="changes")
        self.decision("other-peer")
        with self.assertRaises(ValueError):
            flow.integrate(self.branch)
        self.assertEqual(flow.resolve(flow.BASE), self.info["base"])

    def test_wrong_branch_and_dirty(self):
        self.decision()
        with self.assertRaises(ValueError):
            flow.check("main")
        (self.task / "extra.rs").write_text("dirty", encoding="utf-8", newline="\n")
        with self.assertRaises(ValueError):
            flow.integrate(self.branch)

    def test_stale_after_task_change(self):
        self.decision()
        self.commit(self.task, "late")
        with self.assertRaises(ValueError):
            flow.check(self.branch)
        with self.assertRaises(ValueError):
            self.decision()

    def test_stale_after_base_change(self):
        self.decision()
        self.commit(Path.cwd(), "base moved")
        with self.assertRaises(ValueError):
            flow.check(self.branch)

    def test_failed_validation_does_not_merge(self):
        self.decision()
        with patch.object(flow, "validate", side_effect=ValueError("test failed")):
            with self.assertRaises(ValueError):
                flow.integrate(self.branch)
        self.assertEqual(flow.resolve(flow.BASE), self.info["base"])

    def test_approved_fast_forward(self):
        self.decision()
        flow.integrate(self.branch)
        self.assertEqual(flow.resolve(flow.BASE), self.info["head"])
        with self.assertRaises(ValueError):
            flow.create("ui", "card")
        with self.assertRaises(ValueError):
            flow.create("ui", "../outside")

    def test_unicode_path_triggers_cargo(self):
        self.decision()
        with patch.object(flow, "clean", return_value=self.task), patch.object(flow, "git", return_value=self.info["head"]), \
                patch.object(subprocess, "check_output", return_value="crates/host/src/новый.rs\0".encode()), \
                patch.object(subprocess, "run") as run:
            flow.validate(self.info)
        self.assertEqual([call.args[0][1] for call in run.call_args_list], ["fmt", "build", "test"])

    def test_push_guard(self):
        hook = Path(".git/hooks/pre-push")
        shutil.copyfile(Path(__file__).with_name("protect-main.sh"), hook)
        hook.chmod(0o755)
        for ref, expected in (("refs/heads/topic", 0), ("refs/heads/main", 1), ("refs/tags/main", 0)):
            payload = "local sha refs/heads/ui old\n(delete) zero " + ref + " old\n"
            Path("refs.txt").write_text(payload, encoding="utf-8", newline="\n")
            result = subprocess.run(["git", "hook", "run", "--to-stdin=refs.txt", "pre-push"],
                                    capture_output=True)
            self.assertEqual(result.returncode, expected, result.stderr)


if __name__ == "__main__":
    unittest.main()
