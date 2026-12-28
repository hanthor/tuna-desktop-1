"""The probe for a published marlin image with tunaOS's smart-card login (#3123); no network."""
import email.message
import gzip
import hashlib
import http.client
import importlib.machinery
import importlib.util
import io
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import marlin_smartcard_image as probe

PAM = b"auth requisite pam_sss.so require_cert_auth allow_missing_name\nauth required pam_env.so\n"
DB = "usr/lib/sysimage/lib/pacman/local/"
LINK = "etc/systemd/system/sockets.target.wants/pcscd.socket"


def tar_bytes(entries):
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
    return buffer.getvalue()


def layer(entries):
    return tarfile.open(fileobj=io.BytesIO(tar_bytes(entries)))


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
            "no `auth` rule that runs pam_sss.so with require_cert_auth": [
                ("etc/pam.d/gdm-smartcard", "file", b"auth required pam_unix.so\n")] + GOOD[1:],
            "no `auth` rule that runs pam_sss.so with require_cert_auth ": [
                ("etc/pam.d/gdm-smartcard", "file", b"#auth requisite pam_sss.so "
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


def with_pam(text):
    return [("etc/pam.d/gdm-smartcard", "file", text)] + GOOD[1:]


class PamRules(unittest.TestCase):
    def reasons(self, text):
        return verdict(rootfs(with_pam(text)))[1]

    def test_only_an_enforcing_auth_rule_for_pam_sss_counts(self):
        for text in (
            b"account required pam_sss.so require_cert_auth\n",
            b"auth optional pam_sss.so require_cert_auth\nauth sufficient pam_permit.so\n",
            b"auth requisite pam_sss.so no_require_cert_auth\n",
            b"auth required pam_unix.so # pam_sss.so require_cert_auth\n",
            b"auth required pam_sss.so require_cert_authx\n",
            b"auth include pam_sss.so require_cert_auth\n",
            b"auth [success=ok default=ignore] pam_sss.so require_cert_auth\n",
            # A failing `sufficient` rule falls through to the rules after it.
            b"auth sufficient pam_sss.so require_cert_auth\nauth required pam_permit.so\n",
            # A failure status that is ignored or accepted lets a wrong or absent card through.
            b"auth [success=done auth_err=ignore default=die] pam_sss.so require_cert_auth\n",
            b"auth [success=done default=die auth_err=ok] pam_sss.so require_cert_auth\n",
            b"auth [success=ok default=die user_unknown=done] pam_sss.so require_cert_auth\n",
            b"auth [success=ok default=die authinfo_unavail=2] pam_sss.so require_cert_auth\n",
            b"auth [success=ok default=die cred_err=reset] pam_sss.so require_cert_auth\n",
            b"auth [success=ok default=die AUTH_ERR=IGNORE] pam_sss.so require_cert_auth\n",
            b"auth [success=ok default=dies] pam_sss.so require_cert_auth\n",
            b"auth [default] pam_sss.so require_cert_auth\n",
            b"auth [] pam_sss.so require_cert_auth\n",
            # An earlier rule that can end the stack, or skip the card check, comes first.
            b"auth sufficient pam_permit.so\nauth requisite pam_sss.so require_cert_auth\n",
            b"auth sufficient pam_unix.so\nauth required pam_sss.so require_cert_auth\n",
            b"auth [success=done default=ignore] pam_unix.so\nauth requisite pam_sss.so require_cert_auth\n",
            b"auth [success=1 default=ignore] pam_succeed_if.so uid = 0\nauth requisite pam_sss.so require_cert_auth\n",
            b"auth [success=ok default=ignore bogus] pam_unix.so\nauth requisite pam_sss.so require_cert_auth\n",
            b"auth include system-auth\nauth requisite pam_sss.so require_cert_auth\n",
            b"auth substack system-auth\nauth requisite pam_sss.so require_cert_auth\n",
            b"@include common-auth\nauth requisite pam_sss.so require_cert_auth\n",
            b"AUTH SUFFICIENT pam_permit.so\nauth requisite pam_sss.so require_cert_auth\n",
        ):
            with self.subTest(text):
                self.assertEqual(len(self.reasons(text)), 1)

    def test_the_accepted_spellings(self):
        for text in (
            PAM,
            b"auth required pam_sss.so require_cert_auth\n",
            b"auth required /usr/lib/security/pam_sss.so allow_missing_name require_cert_auth # card\n",
            b"-auth\t[success=done default=die]  pam_sss.so require_cert_auth\n",
            b"auth requisite pam_sss.so \\\n    require_cert_auth\n",
            b"#comment\n\nauth requisite pam_sss.so require_cert_auth\n",
            b"auth [success=ok default=die auth_err=die user_unknown=bad] pam_sss.so require_cert_auth\n",
            b"AUTH REQUISITE pam_sss.so require_cert_auth\n",
            # Earlier rules that cannot end the stack before the card check.
            b"auth required pam_env.so\nauth optional pam_faildelay.so\nauth requisite pam_sss.so require_cert_auth\n",
            b"auth [success=ok default=die] pam_env.so\nauth requisite pam_sss.so require_cert_auth\n",
            b"account include system-auth\nsession include system-auth\nauth requisite pam_sss.so require_cert_auth\n",
            # A rule after the card check cannot undo a failure of a required one.
            b"auth requisite pam_sss.so require_cert_auth\nauth sufficient pam_permit.so\n",
        ):
            with self.subTest(text):
                self.assertEqual(self.reasons(text), [])

    def test_the_hash_is_that_of_the_bytes_read(self):
        raw = PAM + b"# caf\xe9 \xff\n"
        checks, reasons = verdict(rootfs(with_pam(raw)))
        self.assertEqual(reasons, [])
        self.assertEqual(checks["pam_service"]["sha256"], hashlib.sha256(raw).hexdigest())

    def test_the_service_is_found_where_linux_pam_looks(self):
        for where in ("usr/etc/pam.d", "usr/lib/pam.d"):
            with self.subTest(where):
                checks, reasons = verdict(rootfs([(where + "/gdm-smartcard", "file", PAM)] + GOOD[1:]))
                self.assertEqual(reasons, [])
                self.assertEqual(checks["pam_service"]["path"], "/" + where + "/gdm-smartcard")

    def test_the_first_service_file_present_is_the_one_that_counts(self):
        entries = [("usr/lib/pam.d/gdm-smartcard", "file", PAM),
                   ("etc/pam.d/gdm-smartcard", "file", b"auth required pam_unix.so\n")] + GOOD[1:]
        self.assertEqual(len(verdict(rootfs(entries))[1]), 1)

    def test_a_link_in_place_of_the_service_is_named_not_followed(self):
        entries = [("etc/pam.d/gdm-smartcard", "link", "gdm-password")] + GOOD[1:]
        checks, reasons = verdict(rootfs(entries))
        self.assertEqual(len(reasons), 1)
        self.assertIn("is a link to gdm-password", reasons[0])
        self.assertEqual(checks["pam_service"]["sha256"], "")


class SocketUnit(unittest.TestCase):
    def reasons(self, *entries):
        return verdict(rootfs([e for e in GOOD if e[0] != LINK] + list(entries)))[1]

    def test_enable_links_must_name_the_socket(self):
        self.assertEqual(self.reasons((LINK, "link", "/usr/lib/systemd/system/pcscd.socket")), [])
        self.assertEqual(self.reasons((LINK, "link", "../../../../usr/lib/systemd/system/pcscd.socket")), [])
        for target in ("/dev/null", "/usr/lib/systemd/system/other.socket"):
            with self.subTest(target):
                reasons = self.reasons((LINK, "link", target))
                self.assertEqual(len(reasons), 1)
                self.assertIn("not to pcscd.socket", reasons[0])

    def test_a_mask_overrides_the_enable_link(self):
        reasons = self.reasons((LINK, "link", "/usr/lib/systemd/system/pcscd.socket"),
                               ("etc/systemd/system/pcscd.socket", "link", "/dev/null"))
        self.assertEqual(len(reasons), 1)
        self.assertIn("pcscd.socket is masked", reasons[0])

    def test_the_vendor_link_enables_it_and_an_etc_link_to_null_shadows_it(self):
        vendor = ("usr/lib/systemd/system/sockets.target.wants/pcscd.socket", "link", "../pcscd.socket")
        self.assertEqual(self.reasons(vendor), [])
        self.assertEqual(len(self.reasons(vendor, (LINK, "link", "/dev/null"))), 1)

    def test_a_mask_in_a_lower_layer_is_whited_out_by_a_later_one(self):
        fs = rootfs(GOOD + [("etc/systemd/system/pcscd.socket", "link", "/dev/null")],
                    [("etc/systemd/system/.wh.pcscd.socket", "file", b"")])
        self.assertEqual(verdict(fs)[1], [])


class LayerRules(unittest.TestCase):
    def test_a_leading_dot_slash_is_stripped_but_not_a_dot(self):
        dotted = [("./" + name, kind, payload) for name, kind, payload in GOOD]
        self.assertEqual(verdict(rootfs(dotted))[1], [])
        for gone in ("./.wh.etc", "/.wh.etc", ".wh.etc"):
            with self.subTest(gone):
                reasons = verdict(rootfs(dotted, [(gone, "file", b"")]))[1]
                self.assertEqual(len(reasons), 2, reasons)

    def test_an_opaque_directory_hides_lower_layers_only(self):
        same = rootfs([("etc/pam.d/gdm-smartcard", "file", PAM), ("etc/pam.d/.wh..wh..opq", "file", b"")], GOOD[1:])
        self.assertEqual(verdict(same)[1], [])
        later = rootfs(GOOD, [("etc/pam.d/.wh..wh..opq", "file", b""), ("etc/pam.d/other", "file", b"x")])
        self.assertEqual(len(verdict(later)[1]), 1)
        root = rootfs(GOOD, [(".wh..wh..opq", "file", b""), ("etc/pam.d/gdm-smartcard", "file", PAM)])
        self.assertEqual(verdict(root)[1][0], "package sssd is not installed")

    def test_a_whiteout_hides_lower_layers_only(self):
        fs = rootfs([("etc/pam.d/gdm-smartcard", "file", PAM), ("etc/pam.d/.wh.gdm-smartcard", "file", b"")], GOOD[1:])
        self.assertEqual(verdict(fs)[1], [])


def reply(body):
    stream = io.BytesIO(body)
    stream.headers = {}
    return stream


def challenge(url, scope="repository:tuna-os/marlin:pull"):
    headers = email.message.Message()
    headers["WWW-Authenticate"] = f'Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="{scope}"'
    return urllib.error.HTTPError(url, 401, "Unauthorized", headers, io.BytesIO())


class Registry(unittest.TestCase):
    """The registry client against a stub that serves what ghcr.io serves."""

    def stub(self, blobs, refuse_token=False):
        calls = []

        def opener(request, timeout=None):
            if isinstance(request, str):
                calls.append(("token", request))
                return reply(json.dumps({"token": "tok"}).encode())
            auth = request.get_header("Authorization") or dict(request.unredirected_hdrs).get("Authorization")
            calls.append((request.full_url, auth))
            if auth != "Bearer tok" or refuse_token:
                raise challenge(request.full_url)
            path = request.full_url.split("/v2/tuna-os/marlin/")[1]
            return reply(blobs[path])
        return opener, calls

    def test_the_token_challenge_is_answered_once_and_the_token_kept(self):
        opener, calls = self.stub({"manifests/x": b"{}", "blobs/y": b"z"})
        registry = probe.Registry("ghcr.io", "tuna-os/marlin", opener)
        with registry.open("manifests/x") as first:
            self.assertEqual(first.read(), b"{}")
        with registry.open("blobs/y") as second:
            self.assertEqual(second.read(), b"z")
        self.assertEqual([c[1] for c in calls if c[0] == "token"],
                         ["https://ghcr.io/token?service=ghcr.io&scope=repository%3Atuna-os%2Fmarlin%3Apull"])
        self.assertEqual([c[1] for c in calls if c[0] != "token"], [None, "Bearer tok", "Bearer tok"])

    def test_a_second_refusal_after_the_token_fails(self):
        opener, calls = self.stub({}, refuse_token=True)
        registry = probe.Registry("ghcr.io", "tuna-os/marlin", opener)
        with self.assertRaises(urllib.error.HTTPError):
            registry.open("manifests/x")
        self.assertEqual(len([c for c in calls if c[0] == "token"]), 1)

    def test_other_errors_and_unsafe_realms_are_not_retried(self):
        def gone(request, timeout=None):
            raise urllib.error.HTTPError(request.full_url, 404, "Not Found", email.message.Message(), io.BytesIO())
        with self.assertRaises(urllib.error.HTTPError) as caught:
            probe.Registry("ghcr.io", "tuna-os/marlin", gone).open("manifests/x")
        caught.exception.close()
        seen = []

        def plain_realm(request, timeout=None):
            seen.append(request)
            error = challenge(request.full_url)
            error.headers.replace_header("WWW-Authenticate", 'Bearer realm="http://ghcr.io/token"')
            raise error
        with self.assertRaises(urllib.error.HTTPError):
            probe.Registry("ghcr.io", "tuna-os/marlin", plain_realm).open("manifests/x")
        self.assertEqual(len(seen), 1)

    def test_the_bearer_token_does_not_follow_a_redirect(self):
        seen = []

        def opener(request, timeout=None):
            seen.append(request)
            return reply(b"z")
        registry = probe.Registry("ghcr.io", "tuna-os/marlin", opener)
        registry.token = "tok"
        registry.open("blobs/y")
        request = seen[0]
        self.assertEqual(request.unredirected_hdrs.get("Authorization"), "Bearer tok")
        self.assertNotIn("Authorization", request.headers)
        # What urllib builds for the redirected request carries only `headers`.
        redirected = urllib.request.HTTPRedirectHandler().redirect_request(
            request, None, 302, "Found", {}, "https://pkg-containers.example/blob")
        self.assertNotIn("authorization", [key.lower() for key, _ in redirected.header_items()])


class BreaksOff(io.BytesIO):
    """A registry reply that delivers `data` and then fails, as a dropped connection does."""

    def __init__(self, data, error):
        super().__init__(data)
        self.error = error

    def read(self, size=-1):
        chunk = super().read(size)
        if not chunk:
            raise self.error
        return chunk


def compress(kind, data):
    if kind == "gzip":
        return gzip.compress(data)
    return subprocess.run(["zstd", "-c", "-q"], input=data, capture_output=True, check=True).stdout


def digest_of(body):
    return "sha256:" + hashlib.sha256(body).hexdigest()


@unittest.skipUnless(shutil.which("zstd"), "zstd is needed to unpack zstd layers, as the probe needs it")
class ReadImage(unittest.TestCase):
    """read_image over a stub registry: index, manifest, config and real compressed layers."""

    def image(self, layers, config=None, index=True):
        blobs, descriptors = {}, []
        for media, body in layers:
            blobs["blobs/" + digest_of(body)] = body
            descriptors.append({"mediaType": media, "digest": digest_of(body)})
        config_body = json.dumps(config or {"created": "2026-12-27T10:08:00Z"}).encode()
        blobs["blobs/" + digest_of(config_body)] = config_body
        manifest = json.dumps({"mediaType": "application/vnd.oci.image.manifest.v1+json",
                               "config": {"digest": digest_of(config_body)}, "layers": descriptors}).encode()
        blobs["manifests/" + digest_of(manifest)] = manifest
        top = manifest
        if index:
            top = json.dumps({"mediaType": "application/vnd.oci.image.index.v1+json",
                              "annotations": {"org.opencontainers.image.revision": "8f4a898fdce7"},
                              "manifests": [{"digest": "sha256:" + "0" * 64, "platform": {"architecture": "arm64"}},
                                            {"digest": digest_of(manifest), "platform": {"architecture": "amd64"}}]}).encode()
        blobs["manifests/tuna-testing"] = top
        blobs["manifests/" + digest_of(top)] = top
        return blobs, top

    def read(self, blobs, ref="ghcr.io/tuna-os/marlin:tuna-testing"):
        served = []

        def opener(request, timeout=None):
            served.append(request.full_url)
            return reply(blobs[request.full_url.split("/v2/tuna-os/marlin/")[1]])
        return probe.read_image(ref, opener=opener), served

    def test_an_index_is_resolved_by_architecture_and_layers_stack(self):
        lower = tar_bytes(GOOD + [("etc/pam.d/gdm-smartcard", "file", b"auth required pam_unix.so\n")])
        upper = tar_bytes([("etc/pam.d/gdm-smartcard", "file", PAM), ("etc/pam.d/.wh.other", "file", b"")])
        blobs, top = self.image([("application/vnd.oci.image.layer.v1.tar+zstd", compress("zstd", lower)),
                                 ("application/vnd.oci.image.layer.v1.tar+gzip", compress("gzip", upper))])
        (digest, fs, config, annotations), served = self.read(blobs)
        self.assertEqual(digest, digest_of(top))
        self.assertEqual(config["created"], "2026-12-27T10:08:00Z")
        self.assertEqual(annotations["org.opencontainers.image.revision"], "8f4a898fdce7")
        self.assertEqual(verdict(fs)[1], [])
        self.assertNotIn("sha256:" + "0" * 64, " ".join(served))

    def test_a_whiteout_in_a_later_compressed_layer_removes_the_file(self):
        blobs, _ = self.image([("application/vnd.oci.image.layer.v1.tar+zstd", compress("zstd", tar_bytes(GOOD))),
                               ("application/vnd.docker.image.rootfs.diff.tar.gzip",
                                compress("gzip", tar_bytes([("etc/pam.d/.wh.gdm-smartcard", "file", b"")])))])
        (_, fs, _, _), _ = self.read(blobs)
        self.assertEqual(len(verdict(fs)[1]), 1)

    def test_a_manifest_without_an_index_and_a_plain_tar_layer(self):
        blobs, top = self.image([("application/vnd.oci.image.layer.v1.tar", tar_bytes(GOOD))], index=False)
        (digest, fs, _, annotations), _ = self.read(blobs, "ghcr.io/tuna-os/marlin@" + digest_of(top))
        self.assertEqual((digest, annotations, verdict(fs)[1]), (digest_of(top), {}, []))

    def test_an_image_without_the_architecture_is_an_error(self):
        blobs, _ = self.image([("application/vnd.oci.image.layer.v1.tar", tar_bytes(GOOD))])
        with self.assertRaisesRegex(OSError, "no s390x image"):
            probe.read_image("ghcr.io/tuna-os/marlin:tuna-testing", "s390x",
                             lambda r, timeout=None: reply(blobs[r.full_url.split("/v2/tuna-os/marlin/")[1]]))

    def test_an_unknown_layer_type_is_named(self):
        blobs, _ = self.image([("application/vnd.oci.image.layer.v1.tar+lz4", b"x")])
        with self.assertRaisesRegex(OSError, "unsupported layer type .*lz4"):
            self.read(blobs)

    def test_a_decompressor_is_not_left_running_when_the_stream_is_not_a_tar(self):
        spies = []

        class Spy(subprocess.Popen):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                spies.append(self)
        # Far more output than a pipe holds, so gzip blocks writing it.
        blobs, _ = self.image([("application/vnd.oci.image.layer.v1.tar+gzip", compress("gzip", b"x" * (8 << 20)))])
        with mock.patch.object(probe.subprocess, "Popen", Spy):
            with self.assertRaises(tarfile.TarError):
                self.read(blobs)
        self.assertEqual(len(spies), 1)
        process = spies[0]
        self.assertIsNotNone(process.poll())
        self.assertTrue(process.stdin.closed and process.stdout.closed)

    def test_a_reply_that_breaks_off_in_a_layer_fails_and_reaps_the_decompressor(self):
        body = compress("gzip", tar_bytes(GOOD) + b"\0" * (1 << 20))
        for command in (["gzip", "-dc"], ["zstd", "-dc"]):
            data = body if command[0] == "gzip" else compress("zstd", tar_bytes(GOOD) + b"\0" * (1 << 20))
            for error in (OSError("connection reset"), http.client.IncompleteRead(b"x", 10)):
                with self.subTest(command=command[0], error=type(error).__name__):
                    spies = []

                    class Spy(subprocess.Popen):
                        def __init__(self, *args, **kwargs):
                            super().__init__(*args, **kwargs)
                            spies.append(self)
                    outcome = []

                    def run():
                        try:
                            probe.read_layer(probe.Rootfs(), BreaksOff(data[:len(data) // 2], error), command, "x")
                        except BaseException as caught:
                            outcome.append(caught)
                    with mock.patch.object(probe.subprocess, "Popen", Spy):
                        thread = threading.Thread(target=run, daemon=True)
                        thread.start()
                        thread.join(20)
                    self.assertFalse(thread.is_alive(), "read_layer hangs on a reply that breaks off")
                    self.assertEqual(outcome, [error])
                    self.assertEqual(len(spies), 1)
                    self.assertIsNotNone(spies[0].poll())
                    self.assertTrue(spies[0].stdin.closed and spies[0].stdout.closed)

    def test_a_reply_that_breaks_off_in_a_plain_tar_layer_fails(self):
        error = http.client.IncompleteRead(b"x", 10)
        with self.assertRaises(http.client.IncompleteRead):
            probe.read_layer(probe.Rootfs(), BreaksOff(tar_bytes(GOOD)[:600], error), None, "x")

    def test_a_decompressor_that_exits_early_is_the_decompressors_failure(self):
        with self.assertRaises((OSError, tarfile.TarError)):
            probe.read_layer(probe.Rootfs(), io.BytesIO(b"not gzip" * (1 << 17)), ["gzip", "-dc"], "x")

    def test_a_reply_that_breaks_off_is_a_failed_image_not_a_crash(self):
        def reader(ref):
            raise http.client.IncompleteRead(b"x", 10)
        stdout, sys.stdout = sys.stdout, io.StringIO()
        try:
            self.assertEqual(probe.main(["a:x"], reader), 1)
            self.assertIn("cannot read the image", sys.stdout.getvalue())
        finally:
            sys.stdout = stdout

    def test_a_github_reply_that_breaks_off_is_an_unknown_status(self):
        def broken(url):
            raise http.client.IncompleteRead(b"x", 10)
        self.assertEqual(probe.compare_status("8f4a898", broken), "unknown")

    def test_a_corrupt_layer_fails_with_the_decompressors_name(self):
        good = compress("zstd", tar_bytes(GOOD))
        blobs, _ = self.image([("application/vnd.oci.image.layer.v1.tar+zstd", good[:-8] + b"\0" * 8)])
        with self.assertRaises((OSError, tarfile.TarError)):
            self.read(blobs)

    def test_github_reads_json(self):
        seen = []

        def opener(url, timeout=None):
            seen.append(url)
            return io.BytesIO(b'{"status": "ahead"}')
        self.assertEqual(probe.github("https://api.github.com/x", opener), {"status": "ahead"})
        self.assertEqual(seen, ["https://api.github.com/x"])


class IntegrationProof(unittest.TestCase):
    """scripts/tuna-marlin-smartcard-image-proof, the marlin-vm lane's gate for the probe."""

    PROOF = ROOT / "scripts/tuna-marlin-smartcard-image-proof"

    def run_proof(self, *args, env=None):
        with tempfile.TemporaryDirectory() as tmp:
            assertions = Path(tmp, "assertions.txt")
            run = subprocess.run([sys.executable, str(self.PROOF), "--assertions", str(assertions), *args],
                                 capture_output=True, text=True, env=env)
            return run, assertions.read_text()

    def test_it_records_a_pass_for_the_real_probe(self):
        run, line = self.run_proof()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertTrue(line.startswith("V-MARLIN-SMARTCARD-IMAGE-PROBE pass "), line)

    def test_it_records_a_fail_when_the_probe_accepts_everything(self):
        loader = importlib.machinery.SourceFileLoader("smartcard_proof", str(self.PROOF))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        proof = importlib.util.module_from_spec(spec)
        loader.exec_module(proof)
        with tempfile.TemporaryDirectory() as tmp:
            lenient = Path(tmp, "lenient")
            lenient.write_text("#!/bin/sh\nexit 0\n")
            lenient.chmod(0o755)
            proof.PROBE = lenient
            with mock.patch.object(sys, "executable", "/bin/sh"):
                problems = proof.prove()
        self.assertEqual(len(problems), 1 + len(proof.BROKEN))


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
