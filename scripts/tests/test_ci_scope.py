import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SELECTOR = Path(__file__).resolve().parents[1] / "ci-scope.sh"


class CIScopeTests(unittest.TestCase):
    def test_branch_changes_select_actual_inputs_and_missing_history_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def git(*arguments):
                return subprocess.check_output(
                    ["git", "-c", "user.name=CI test", "-c", "user.email=ci@example.invalid", *arguments],
                    cwd=root, text=True, stderr=subprocess.DEVNULL,
                ).strip()

            def commit():
                git("add", "--all")
                return git("commit", "-qm", "test change") or git("rev-parse", "HEAD")

            git("init", "-q", "--initial-branch=main")
            (root / "README.md").write_text("Documentation\n")
            (root / "Dockerfile").write_text("FROM scratch\n")
            commit()
            git("checkout", "-qb", "feature")
            (root / "README.md").write_text("Changed documentation\n")
            commit()
            git("checkout", "-q", "main")
            (root / "Dockerfile").write_text("FROM scratch\nLABEL upstream=changed\n")
            base = commit()
            git("checkout", "-q", "feature")

            def select(base_sha):
                output = root / "scope.out"
                output.unlink(missing_ok=True)
                result = subprocess.run(
                    ["bash", str(SELECTOR)], cwd=root, capture_output=True, text=True,
                    env=os.environ | {"GITHUB_EVENT_NAME": "pull_request", "BASE_SHA": base_sha,
                                      "GITHUB_OUTPUT": str(output)}, check=False,
                )
                flags = dict(line.split("=", 1) for line in output.read_text().splitlines()) if output.exists() else {}
                return result, flags

            result, flags = select(base)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(flags["docs"], "true")
            self.assertEqual(flags["rust"], "false")
            self.assertEqual(flags["image"], "false")
            for name in (".github/workflows/ci.yml", "scripts/image_artifact.py"):
                (root / name).parent.mkdir(parents=True)
                (root / name).write_text("changed\n")
                commit()
                self.assertEqual(select(base)[1]["publish"], "true")
                git("reset", "-q", "--hard", "HEAD~1")
            self.assertEqual(flags["integration"], "false")
            # Changing a container test or the program it runs reruns the
            # container tests.
            for name in (
                "scripts/test_actions_cancel.sh",
                "crates/gitea-mcp/examples/actions_cancel_smoke.rs",
            ):
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_text("changed\n")
                commit()
                self.assertEqual(select(base)[1]["integration"], "true", name)
                git("reset", "-q", "--hard", "HEAD~1")
            (root / "Dockerfile").write_text("FROM scratch\nLABEL candidate=changed\n")
            commit()
            result, flags = select(base)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(flags["image"], "true")
            self.assertEqual(flags["rust"], "false")
            result, flags = select("0" * 40)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(flags, {})
