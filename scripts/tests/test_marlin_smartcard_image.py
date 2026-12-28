"""The probe for a published marlin image with tunaOS's smart-card login (#3123); no network."""
import io
import json
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import marlin_smartcard_image as probe

PAM = b"auth requisite pam_sss.so require_cert_auth allow_missing_name\nauth required pam_env.so\n"
DB = "usr/lib/sysimage/lib/pacman/local/"
LINK = "etc/systemd/system/sockets.target.wants/pcscd.socket"


def layer(entries):
    """A tar stream of (name, kind, payload) entries: file, dir, link or a whiteout."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for name, kind, payload in entries:
            info = tarfile.TarInfo(name)
            if kind == "dir":
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            elif kind == "link":
                info.type, info.linkname = tarfile.SYMTYPE, payload
                tar.addfile(info)
            else:
                info.size = len(payload)
                tar.addfile(info, io.BytesIO(payload))
    buffer.seek(0)
    return tarfile.open(fileobj=buffer)


GOOD = [("etc/pam.d/gdm-smartcard", "file", PAM), (LINK, "link", "/usr/lib/systemd/system/pcscd.socket")] + [
    (f"{DB}{name}-1.0-1", "dir", b"") for name in probe.PACKAGES]


def rootfs(*layers):
    result = probe.Rootfs()
    for entries in layers:
        result.apply(layer(entries))
    return result


def verdict(fs, commit="8f4a898", status="ahead"):
    return probe.judge(fs, commit, "label", status)


class Judgement(unittest.TestCase):
    def test_complete_image_passes_and_records_the_file(self):
        checks, reasons = verdict(rootfs(GOOD))
        self.assertEqual(reasons, [])
        self.assertEqual(checks["pam_service"]["path"], "/etc/pam.d/gdm-smartcard")
        self.assertEqual(checks["pam_service"]["text"].encode(), PAM)
        self.assertEqual(len(checks["pam_service"]["sha256"]), 64)
        self.assertTrue(all(checks["packages"].values()))

    def test_each_missing_piece_is_named(self):
        cases = {
            "gdm-smartcard is missing": [e for e in GOOD if "pam.d" not in e[0]],
            "no pam_sss.so line with require_cert_auth": [("etc/pam.d/gdm-smartcard", "file", b"auth required pam_unix.so\n")]
            + GOOD[1:],
            "no pam_sss.so line with require_cert_auth ": [("etc/pam.d/gdm-smartcard", "file", b"#auth requisite pam_sss.so "
                                                           b"require_cert_auth\nauth required pam_sss.so\n")] + GOOD[1:],
            "package sssd is not installed": [e for e in GOOD if "sssd" not in e[0]],
            "package ccid is not installed": [e for e in GOOD if "ccid" not in e[0]],
            "pcscd.socket is not enabled": [e for e in GOOD if e[0] != LINK],
        }
        for reason, entries in cases.items():
            with self.subTest(reason):
                _, reasons = verdict(rootfs(entries))
                self.assertEqual(len(reasons), 1, reasons)
                self.assertIn(reason.strip(), reasons[0])

    def test_a_package_that_only_shares_a_prefix_does_not_count(self):
        entries = [e for e in GOOD if "opensc" not in e[0]] + [(f"{DB}opensc-extra-1.0-1", "dir", b"")]
        self.assertEqual(verdict(rootfs(entries))[1], ["package opensc is not installed"])

    def test_old_base_commit_fails_and_unknown_does_not(self):
        fs = rootfs(GOOD)
        for status in ("behind", "diverged"):
            self.assertEqual(len(verdict(fs, "d12a9bc", status)[1]), 1)
        for status in ("ahead", "identical", "unknown"):
            self.assertEqual(verdict(fs, "d12a9bc", status)[1], [])


class Layers(unittest.TestCase):
    def test_whiteout_removes_what_an_earlier_layer_added(self):
        for gone in ("etc/pam.d/.wh.gdm-smartcard", "etc/pam.d/.wh..wh..opq"):
            with self.subTest(gone):
                self.assertEqual(len(verdict(rootfs(GOOD, [(gone, "file", b"")]))[1]), 1)
        self.assertEqual(len(verdict(rootfs(GOOD, [(f"{DB}.wh.sssd-1.0-1", "file", b"")]))[1]), 1)

    def test_a_later_layer_replaces_the_file(self):
        fs = rootfs(GOOD, [("etc/pam.d/gdm-smartcard", "file", b"auth required pam_unix.so\n")])
        self.assertEqual(len(verdict(fs)[1]), 1)

    def test_scan_dir_sees_an_unpacked_tree(self):
        with tempfile.TemporaryDirectory() as root:
            for name, kind, payload in GOOD:
                path = Path(root, name)
                path.parent.mkdir(parents=True, exist_ok=True)
                if kind == "dir":
                    path.mkdir()
                elif kind == "link":
                    path.symlink_to(payload)
                else:
                    path.write_bytes(payload)
            self.assertEqual(verdict(probe.scan_dir(root))[1], [])
            out = subprocess.run([sys.executable, str(ROOT / "scripts/check-marlin-smartcard-image"), "--rootfs", root],
                                 capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
            self.assertIn("PASS", out.stdout)
            Path(root, "etc/pam.d/gdm-smartcard").unlink()
            out = subprocess.run([sys.executable, str(ROOT / "scripts/check-marlin-smartcard-image"), "--rootfs", root],
                                 capture_output=True, text=True)
            self.assertEqual(out.returncode, 1)
            self.assertIn("FAIL", out.stdout)


class Commit(unittest.TestCase):
    def test_commit_comes_from_the_revision_then_the_version_then_the_index(self):
        base = probe.base_commit
        self.assertEqual(base({"config": {"Labels": {"org.opencontainers.image.revision": "8f4a898fdce7",
                                                     "org.opencontainers.image.version": "1111111"}}}, {}),
                         ("8f4a898fdce7", "label org.opencontainers.image.revision"))
        self.assertEqual(base({"config": {"Labels": {"org.opencontainers.image.version": "d12a9bc"}}}, {})[0], "d12a9bc")
        self.assertEqual(base({"config": {}}, {"org.opencontainers.image.revision": "d12a9bc6b393"}),
                         ("d12a9bc6b393", "index annotation org.opencontainers.image.revision"))
        self.assertEqual(base({"config": {"Labels": {"org.opencontainers.image.version": "v1.2"}}}, {}), ("", "unknown"))

    def test_compare_status(self):
        seen = []

        def fetch(url):
            seen.append(url)
            return {"status": "ahead"}
        self.assertEqual(probe.compare_status("8f4a898", fetch), "ahead")
        self.assertTrue(seen[0].endswith(f"/compare/{probe.TUNAOS_COMMIT}...8f4a898"))
        self.assertEqual(probe.compare_status("8f4a898", lambda url: {"status": "weird"}), "unknown")

        def down(url):
            raise OSError("offline")
        self.assertEqual(probe.compare_status("8f4a898", down), "unknown")


class Command(unittest.TestCase):
    def test_main_prints_digest_and_verdict_and_writes_evidence(self):
        images = {"a:tuna": ("sha256:" + "a" * 64, rootfs([e for e in GOOD if "ccid" not in e[0]]), {}, {}),
                  "a:tuna-testing": ("sha256:" + "b" * 64, rootfs(GOOD), {"config": {"Labels": {
                      "org.opencontainers.image.version": "8f4a898"}}}, {})}
        with tempfile.TemporaryDirectory() as tmp:
            evidence = Path(tmp, "evidence.json")
            stdout, sys.stdout = sys.stdout, io.StringIO()
            try:
                code = probe.main(["--json", str(evidence), "a:tuna", "a:tuna-testing"], images.__getitem__,
                                  lambda url: {"status": "ahead"})
                printed = sys.stdout.getvalue()
            finally:
                sys.stdout = stdout
            data = json.loads(evidence.read_text())
        self.assertEqual(code, 1)
        self.assertIn("a:tuna sha256:" + "a" * 64 + " FAIL", printed)
        self.assertIn("package ccid is not installed", printed)
        self.assertIn("a:tuna-testing sha256:" + "b" * 64 + " PASS", printed)
        self.assertEqual([r["verdict"] for r in data["results"]], ["FAIL", "PASS"])
        self.assertEqual(data["results"][1]["checks"]["base_commit"]["versus_56afba964"], "ahead")

    def test_an_unreadable_image_fails(self):
        def reader(ref):
            raise OSError("no such image")
        stdout, sys.stdout = sys.stdout, io.StringIO()
        try:
            self.assertEqual(probe.main(["a:x"], reader), 1)
            self.assertIn("cannot read the image: no such image", sys.stdout.getvalue())
        finally:
            sys.stdout = stdout


if __name__ == "__main__":
    unittest.main()
