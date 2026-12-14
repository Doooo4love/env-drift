import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from env_drift.cli import (  # noqa: E402
    format_report,
    looks_like_real_secret,
    main,
    parse_env_text,
    scan,
    scan_source_text,
)


def categories(report):
    return [f["category"] for f in report["findings"]]


def keys_for(report, category):
    return [f["key"] for f in report["findings"]
            if f["category"] == category]


class ProjectCase(unittest.TestCase):
    def make_project(self, files):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for name, content in files.items():
            path = os.path.join(tmp.name, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(content)
        return tmp.name


class TestParser(unittest.TestCase):
    def test_basic_and_export_and_comments(self):
        entries, dupes = parse_env_text(
            "# a comment\n\nFOO=bar\nexport BAZ=qux\n")
        self.assertEqual(entries["FOO"]["value"], "bar")
        self.assertEqual(entries["BAZ"]["value"], "qux")
        self.assertEqual(dupes, [])

    def test_quotes(self):
        entries, _ = parse_env_text(
            "A='single quoted'\nB=\"double quoted\"\nC='x' # note\n")
        self.assertEqual(entries["A"]["value"], "single quoted")
        self.assertEqual(entries["B"]["value"], "double quoted")
        self.assertEqual(entries["C"]["value"], "x")

    def test_empty_values(self):
        entries, _ = parse_env_text("A=\nB\nC=  \n")
        self.assertEqual(entries["A"]["value"], "")
        self.assertEqual(entries["B"]["value"], "")
        self.assertEqual(entries["C"]["value"], "")

    def test_inline_comment_and_hash_in_value(self):
        entries, _ = parse_env_text("A=bar # a note\nB=pa#ss\n")
        self.assertEqual(entries["A"]["value"], "bar")
        self.assertEqual(entries["B"]["value"], "pa#ss")

    def test_duplicates_last_wins_and_reported(self):
        entries, dupes = parse_env_text("A=1\nB=2\nA=3\n")
        self.assertEqual(entries["A"]["value"], "3")
        self.assertEqual(entries["A"]["line"], 3)
        self.assertEqual(dupes, [{"key": "A", "lines": [1, 3]}])

    def test_value_with_equals_sign(self):
        entries, _ = parse_env_text("URL=postgres://h/db?x=1&y=2\n")
        self.assertEqual(entries["URL"]["value"],
                         "postgres://h/db?x=1&y=2")


class TestCodeScanning(unittest.TestCase):
    def test_python_patterns(self):
        found = scan_source_text(
            'a = os.environ["A_KEY"]\n'
            'b = os.environ.get("B_KEY")\n'
            "c = os.getenv('C_KEY')\n")
        self.assertEqual(sorted(found), ["A_KEY", "B_KEY", "C_KEY"])

    def test_js_patterns(self):
        found = scan_source_text(
            "const a = process.env.API_URL;\n"
            'const b = process.env["DB_HOST"];\n')
        self.assertEqual(sorted(found), ["API_URL", "DB_HOST"])

    def test_ruby_go_php_java_patterns(self):
        found = scan_source_text(
            'a = ENV["RAILS_KEY"]\n'
            'b := os.Getenv("GO_KEY")\n'
            '$c = getenv("PHP_KEY");\n'
            '$d = $_ENV["PHP_TWO"];\n'
            'String e = System.getenv("JAVA_KEY");\n')
        self.assertEqual(sorted(found), ["GO_KEY", "JAVA_KEY",
                                         "PHP_KEY", "PHP_TWO",
                                         "RAILS_KEY"])

    def test_shell_patterns_and_false_positives(self):
        found = scan_source_text(
            "echo $DEPLOY_TOKEN ${REGION:-us-east-1} $i $? $$ $1\n",
            is_shell=True)
        self.assertEqual(sorted(found), ["DEPLOY_TOKEN", "REGION"])

    def test_shell_syntax_ignored_in_python(self):
        found = scan_source_text('x = "$NOT_A_VAR ${ALSO_NOT}"\n')
        self.assertEqual(found, {})

    def test_suppression_comment(self):
        found = scan_source_text(
            'a = os.environ["KEPT"]\n'
            'b = os.environ["SKIPPED"]  # env-drift: ignore\n')
        self.assertEqual(sorted(found), ["KEPT"])


class TestSecretDetection(unittest.TestCase):
    def test_placeholders_not_flagged(self):
        for value in ("changeme", "your-api-key", "your_api_key",
                      "xxx", "xxxxxxxx", "<your-key-here>",
                      "replace-me", "sk-your-key-here", "example",
                      "postgres://app:changeme@localhost:5432/app",
                      "redis://localhost:6379/0", "true", "3000",
                      "development", ""):
            self.assertFalse(
                looks_like_real_secret("API_KEY", value), value)

    def test_known_prefix_flagged(self):
        # Deliberately short of any real token format.
        self.assertTrue(looks_like_real_secret("API_KEY",
                                               "sk-1234567890ab"))
        self.assertTrue(looks_like_real_secret("TOKEN",
                                               "ghp_1234567890"))

    def test_long_random_string_flagged(self):
        self.assertTrue(looks_like_real_secret(
            "API_KEY", "kX7f9Qm2Zp4vN8sR1tY6wB3cD5eF0aH"))

    def test_normal_example_values_not_flagged(self):
        for key, value in (("SMTP_HOST", "smtp.example.com"),
                           ("LOG_LEVEL", "debug"),
                           ("SESSION_COOKIE_NAME", "app_session"),
                           ("CACHE_TTL_SECONDS", "3600")):
            self.assertFalse(looks_like_real_secret(key, value),
                             (key, value))


class TestScanCategories(ProjectCase):
    def test_undocumented(self):
        root = self.make_project({
            ".env.example": "KNOWN=x\n",
            "app.py": 'import os\na = os.environ["KNOWN"]\n'
                      'b = os.environ["NEW_SECRET"]\n',
        })
        report = scan(root)
        self.assertEqual(keys_for(report, "undocumented"),
                         ["NEW_SECRET"])
        finding = report["findings"][0]
        self.assertEqual(finding["locations"], ["app.py:3"])
        self.assertEqual(finding["severity"], "error")

    def test_missing_local_only_when_env_exists(self):
        files = {".env.example": "A=1\nB=2\n",
                 "app.py": 'import os\nos.environ["A"]\nos.environ["B"]\n'}
        report = scan(self.make_project(files))
        self.assertEqual(keys_for(report, "missing_local"), [])

        files[".env"] = "A=real\n"
        report = scan(self.make_project(files))
        self.assertEqual(keys_for(report, "missing_local"), ["B"])

    def test_empty_value_in_env(self):
        root = self.make_project({
            ".env": "A=\nB=filled\n",
            ".env.example": "A=x\nB=y\n",
            "app.py": 'import os\nos.environ["A"]\nos.environ["B"]\n',
        })
        report = scan(root)
        self.assertEqual(keys_for(report, "empty"), ["A"])

    def test_stale_and_orphan_are_warnings(self):
        root = self.make_project({
            ".env": "USED=1\nORPHANED=2\nSTALE_DOC=3\n",
            ".env.example": "USED=x\nSTALE_DOC=y\n",
            "app.py": 'import os\nos.environ["USED"]\n',
        })
        report = scan(root)
        self.assertEqual(keys_for(report, "stale"), ["STALE_DOC"])
        self.assertEqual(keys_for(report, "orphan"), ["ORPHANED"])
        self.assertEqual(report["summary"]["errors"], 0)
        self.assertEqual(report["summary"]["warnings"], 2)

    def test_duplicate_keys_in_both_files(self):
        root = self.make_project({
            ".env": "A=1\nA=2\n",
            ".env.example": "A=x\nA=y\n",
            "app.py": 'import os\nos.environ["A"]\n',
        })
        report = scan(root)
        self.assertEqual(keys_for(report, "duplicate"), ["A", "A"])

    def test_secret_in_example_masked(self):
        secret = "kX7f9Qm2Zp4vN8sR1tY6wB3cD5eF0aH"
        root = self.make_project({
            ".env": "API_KEY=local\n",
            ".env.example": "API_KEY=%s\n" % secret,
            "app.py": 'import os\nos.environ["API_KEY"]\n',
        })
        report = scan(root)
        self.assertEqual(keys_for(report, "secret_in_example"),
                         ["API_KEY"])
        self.assertNotIn(secret, format_report(report))
        self.assertNotIn(secret, json.dumps(report))

    def test_env_values_never_printed(self):
        root = self.make_project({
            ".env": "DB_PASSWORD=hunter2-is-not-printed\nEMPTY=\n",
            ".env.example": "DB_PASSWORD=changeme\nEMPTY=x\n",
            "app.py": 'import os\nos.environ["DB_PASSWORD"]\n'
                      'os.environ["EMPTY"]\n',
        })
        report = scan(root)
        self.assertNotIn("hunter2", format_report(report))
        self.assertNotIn("hunter2", json.dumps(report))

    def test_system_vars_ignored_by_default(self):
        root = self.make_project({
            ".env.example": "APP_KEY=x\n",
            "app.py": 'import os\nos.environ["APP_KEY"]\n'
                      'os.environ["HOME"]\nos.environ["PATH"]\n',
        })
        self.assertEqual(keys_for(scan(root), "undocumented"), [])
        report = scan(root, include_system=True)
        self.assertEqual(keys_for(report, "undocumented"),
                         ["HOME", "PATH"])

    def test_example_file_fallback_names(self):
        for name in (".env.sample", ".env.template"):
            root = self.make_project({
                name: "A=x\n",
                "app.py": 'import os\nos.environ["A"]\n',
            })
            report = scan(root)
            self.assertEqual(report["example_file"], name)
            self.assertEqual(report["findings"], [])

    def test_skips_vendor_dirs_and_recurses(self):
        root = self.make_project({
            ".env.example": "A=x\n",
            "src/deep/app.py": 'import os\nos.environ["A"]\n',
            "node_modules/pkg/index.js": "process.env.NOPE\n",
            ".git/hooks/x.py": 'import os\nos.environ["ALSO_NOPE"]\n',
        })
        report = scan(root)
        self.assertEqual(report["files_scanned"], 1)
        self.assertEqual(report["findings"], [])

    def test_clean_project(self):
        root = self.make_project({
            ".env": "A=real\n",
            ".env.example": "A=changeme\n",
            "app.py": 'import os\nos.environ["A"]\n',
        })
        report = scan(root)
        self.assertEqual(report["summary"],
                         {"errors": 0, "warnings": 0, "total": 0,
                          "by_category": {}})
        self.assertIn("No drift found", format_report(report))


class TestCli(ProjectCase):
    def run_main(self, argv):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(argv)
        return code, out.getvalue()

    def test_exit_zero_when_clean(self):
        root = self.make_project({
            ".env": "A=real\n", ".env.example": "A=x\n",
            "app.py": 'import os\nos.environ["A"]\n',
        })
        code, output = self.run_main([root])
        self.assertEqual(code, 0)
        self.assertIn("Summary: 0 errors, 0 warnings", output)

    def test_exit_one_on_errors(self):
        root = self.make_project({
            ".env.example": "A=x\n",
            "app.py": 'import os\nos.environ["UNDOCUMENTED"]\n',
        })
        code, _ = self.run_main([root])
        self.assertEqual(code, 1)

    def test_warnings_pass_unless_strict(self):
        root = self.make_project({
            ".env": "A=1\nSTALE=2\n", ".env.example": "A=x\nSTALE=y\n",
            "app.py": 'import os\nos.environ["A"]\n',
        })
        self.assertEqual(self.run_main([root])[0], 0)
        self.assertEqual(self.run_main(["--strict", root])[0], 1)

    def test_json_output(self):
        root = self.make_project({
            ".env.example": "A=x\n",
            "app.py": 'import os\nos.environ["UNDOCUMENTED"]\n',
        })
        code, output = self.run_main(["--json", root])
        self.assertEqual(code, 1)
        data = json.loads(output)
        self.assertEqual(data["summary"]["errors"], 1)
        self.assertEqual(data["findings"][0]["category"],
                         "undocumented")
        self.assertEqual(data["findings"][0]["key"], "UNDOCUMENTED")

    def test_usage_error_exit_two(self):
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                main(["/definitely/not/a/real/path"])
        self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
