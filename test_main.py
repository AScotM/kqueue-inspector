"""Portable regression tests. No FreeBSD host or live network required."""

import contextlib
import csv
import hashlib
import io
import json
import os
import pathlib
import tempfile
import types
import unittest
from unittest import mock

import main as app


class InspectorTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name)
        self.log = self.root / "sample.jsonl"
        self.event = {
            "kind": "timer",
            "source": "timer:1",
            "data": 1,
            "elapsed_ms": 5,
            "sequence": 1,
            "session": "A",
        }
        self.log.write_text(json.dumps(self.event) + "\n", encoding="utf-8")

    def cli(self, *args, status=0):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = app.main(list(map(str, args)))
        self.assertEqual(code, status, err.getvalue())
        return out.getvalue(), err.getvalue()

    def test_journal_aliases(self):
        original = self.log.read_bytes()
        link, hard = self.root / "link", self.root / "hard"
        link.symlink_to(self.log)
        os.link(self.log, hard)
        for dest in (link, hard, self.log):
            for command in ("export", "analyze", "profile"):
                self.cli(command, self.log, "--output", dest, status=2)
                self.assertEqual(self.log.read_bytes(), original)

    def test_atomic_export(self):
        output = self.root / "report.csv"
        output.write_text("before")
        with self.log.open("ab") as stream:
            stream.write(b'{"kind":[],"fflags":null}\n')
        _, err = self.cli("export", self.log, "--strict", "--output", output, status=2)
        self.assertIn("line 2", err)
        self.assertEqual(output.read_text(), "before")
        _, err = self.cli("export", self.log, "--output", output)
        self.assertIn("skipped 1", err)
        with output.open(newline="") as stream:
            self.assertEqual(next(iter(csv.DictReader(stream)))["source"], "timer:1")

    def test_bad_records(self):
        for key, value in (
            ("fflags", None),
            ("source", []),
            ("details", 3),
            ("kind", {}),
            ("elapsed_ms", float("nan")),
            ("data", True),
        ):
            with self.assertRaises((TypeError, ValueError)):
                app.validate_record(dict(self.event, **{key: value}))
        self.log.write_bytes(b'\xff\n{"kind": "bad"}\n')
        out, err = self.cli("analyze", self.log)
        self.assertEqual(json.loads(out)["total"], 0)
        self.assertIn("skipped 2", err)

    def test_offline_commands(self):
        records = [
            self.event,
            dict(self.event, session="B", source="other"),
            {"record_type": "heartbeat"},
            {"record_type": "summary"},
        ]
        self.log.write_text("".join(json.dumps(r) + "\n" for r in records))
        out, _ = self.cli("analyze", self.log, "--strict")
        self.assertEqual(json.loads(out)["total"], 2)
        out, _ = self.cli("profile", self.log)
        report = json.loads(out)
        self.assertEqual(report["correlations"]["total_pairs"], 0)
        self.assertEqual(report["sequence_integrity"]["duplicates"], 0)
        out, _ = self.cli("replay", self.log, "--speed", 0)
        self.assertEqual(len(out.splitlines()), 2)

    def test_datagram(self):
        record = app.validate_record({"record_type": "datagram", "source": "local", "bytes": 12})
        self.assertEqual(record["kind"], "datagram")
        self.assertEqual(record["data"], 12)

    def test_hash_limits_and_links(self):
        file = self.root / "data"
        file.write_bytes(b"x" * 4096)
        link = self.root / "link"
        link.symlink_to("data")
        for path in (file, link):
            self.assertNotIn("sha256", app.inspect_path(path, 16))
        self.assertNotIn("sha256", app.inspect_path(link, 8192))
        self.assertEqual(
            app.inspect_path(file, 4096)["sha256"], hashlib.sha256(file.read_bytes()).hexdigest()
        )

    def test_snapshot_completeness(self):
        before = app.snapshot_directory(self.root)
        (self.root / "added").write_text("data")
        after = app.snapshot_directory(self.root)
        self.assertEqual(app.compare_snapshots(before, after)["added"], ["added"])
        limited = app.snapshot_directory(self.root, max_entries=1)
        for invalid in (limited, {"entries": {}, "errors": ["failed"]}, {}, []):
            with self.assertRaises(app.ForensicsError):
                app.compare_snapshots(after, invalid)

    def test_no_access_time_noise(self):
        a = {"entries": {"f": {"atime_ns": 1, "size": 4}}}
        b = {"entries": {"f": {"atime_ns": 2, "size": 4}}}
        self.assertEqual(app.compare_snapshots(a, b)["changed"], {})

    def test_procstat_visibility(self):
        with mock.patch.object(app.shutil, "which", return_value=None):
            self.assertIsNone(app.inspect_kqueue_descriptors(25)["count"])
        with (
            mock.patch.object(app.shutil, "which", return_value="procstat"),
            mock.patch.object(app, "safe_command") as run,
        ):
            run.return_value = {"code": 1, "stderr": "denied"}
            self.assertIsNone(app.inspect_kqueue_descriptors(25)["count"])
            run.return_value = {
                "code": 0,
                "stdout": "PID COMM FD T\n25 python 4 k\n25 test 5 v /tmp/kqueue",
            }
            self.assertEqual(app.inspect_kqueue_descriptors(25)["count"], 1)

    def test_invalid_cli_options(self):
        self.cli("profile", self.log, "--bucket-seconds", "nan", status=2)
        self.cli("analyze", self.log, "--start-ms", 2, "--end-ms", 1, status=2)
        self.cli("sysctl", "example.name=1", status=2)

    def test_malformed_reports(self):
        bad = self.root / "bad.json"
        bad.write_text("[]")
        for name in ("diff", "compare", "sysctl-diff"):
            self.cli(name, bad, bad, status=2)

    def test_session_timing(self):
        a = dict(self.event, monotonic_ns=1000000)
        b = dict(a, session="B", monotonic_ns=2000000)
        report = app.summarize_records([a, b])
        self.assertEqual(report["interarrival_ms"]["count"], 0)

    def test_selftest_skips(self):
        with mock.patch.object(
            app, "KqueueEngine", side_effect=app.UnsupportedFeature("unsupported")
        ):
            out, _ = self.cli("selftest")
        report = json.loads(out)
        self.assertEqual((report["passed"], report["skipped"], report["failed"]), (2, 2, 0))

    def test_selftest_rejects_empty_polls(self):
        with (
            mock.patch.object(app, "KqueueEngine") as engine,
            mock.patch.object(app, "add_vnode"),
            mock.patch.object(app, "add_timer"),
        ):
            engine.return_value.__enter__.return_value.poll.return_value = []
            out, _ = self.cli("selftest", status=2)
        self.assertEqual(json.loads(out)["failed"], 2)

    def engine(self):
        for name in ("kqueue", "kevent"):
            patch = mock.patch.object(app.select, name, create=True)
            patch.start()
            self.addCleanup(patch.stop)
        engine = app.KqueueEngine(app.ConsoleSink(quiet=True), capacity=2)
        self.addCleanup(engine.close)
        return engine

    def test_kernel_poll_limit(self):
        engine = self.engine()
        engine.kq.control.return_value = [
            types.SimpleNamespace(ident=i, filter=-99, flags=0, fflags=0, data=i) for i in range(5)
        ]
        result = engine.run(limit=1, duration=0.1)
        self.assertEqual(result["events"], 1)
        self.assertEqual(engine.kq.control.call_args.args[1], 1)
        engine.poll()
        self.assertEqual(engine.summary()["sample_count"], 2)
        self.assertEqual(engine.summary()["events"], 6)

    def test_descriptor_closed_once(self):
        engine = self.engine()
        fd = os.open(self.log, os.O_RDONLY)
        registration = app.Registration("file", "vnode", fd, -4, 1, 0, owned_fd=True)
        engine.register(registration)
        engine.unregister(registration)
        with self.assertRaises(OSError):
            os.fstat(fd)
        self.assertNotIn(fd, engine.owned_fds)
        engine.close()
        engine.close()

    def test_filter_specific_notes(self):
        with (
            mock.patch.object(app.select, "KQ_NOTE_DELETE", 1, create=True),
            mock.patch.object(app.select, "KQ_NOTE_TRACK", 1, create=True),
        ):
            self.assertEqual(app.note_labels("vnode", 1), ["delete"])
            self.assertEqual(app.note_labels("proc", 1), ["track"])


if __name__ == "__main__":
    unittest.main()
