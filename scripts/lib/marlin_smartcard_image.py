"""Does a published marlin image carry tunaOS's smart-card login (#3123)?

tunaOS#6149 (merge commit 56afba964) makes `gdm-smartcard` run sssd's
`pam_sss.so` with `require_cert_auth`, installs sssd, opensc, pcsclite and ccid
and enables `pcscd.socket`. A smart-card unlock proof on the published image is
only meaningful on a digest that has all of it, so this probe checks the image
as the registry serves it (the source-built lane image does not count).

An image is read by digest from the registry's HTTP API, one layer at a time,
and only the few paths below are kept. Nothing is written to disk, and no
podman or skopeo is needed. `--rootfs DIR` checks an unpacked tree instead.
PASS needs every content check; the base commit is recorded and fails only
when it is known to be older than the tunaOS commit.

The service file is found as Linux-PAM finds it: `/etc/pam.d` first, then
`/usr/etc/pam.d` and `/usr/lib/pam.d`, and the first one present counts. The
check reads the file's own `auth` rules: some rule runs `pam_sss.so` with
`require_cert_auth` in a control a failure cannot slip past, and no earlier
`auth` rule can end the stack first (`sufficient`, `done`, a jump, an include
the probe does not read). Other PAM files and what a login does with the module
are not read, so PASS means the file enforces the card, not that a login was tried.
"""
import argparse
import hashlib
import http.client
import io
import json
import os
import posixpath
import re
import subprocess
import sys
import tarfile
import threading
import urllib.error
import urllib.parse
import urllib.request

TUNAOS_COMMIT = "56afba964"
TUNAOS_REPO = "tuna-os/tunaOS"
DEFAULT_IMAGES = ("ghcr.io/tuna-os/marlin:tuna", "ghcr.io/tuna-os/marlin:tuna-testing")
SERVICE = "gdm-smartcard"
PAM_FILES = ("etc/pam.d/gdm-smartcard", "usr/etc/pam.d/gdm-smartcard", "usr/lib/pam.d/gdm-smartcard")
SOCKET = "pcscd.socket"
# The enable link in /etc shadows the vendor one in /usr/lib; /etc's unit name
# linked to /dev/null masks the unit.
SOCKET_LINKS = ("etc/systemd/system/sockets.target.wants/" + SOCKET,
                "usr/lib/systemd/system/sockets.target.wants/" + SOCKET)
SOCKET_MASKS = ("etc/systemd/system/" + SOCKET,)
DB_DIRS = ("usr/lib/sysimage/lib/pacman/local/", "var/lib/pacman/local/")
PACKAGES = ("sssd", "opensc", "pcsclite", "ccid")
MAX_FILE = 65536
INDEX_TYPES = ("application/vnd.oci.image.index.v1+json",
               "application/vnd.docker.distribution.manifest.list.v2+json")
ACCEPT = ", ".join(INDEX_TYPES + ("application/vnd.oci.image.manifest.v1+json",
                                  "application/vnd.docker.distribution.manifest.v2+json"))
TIMEOUT = 60


def normalize(name):
    """A tar member's path from the image root, without `./`, `..` or a trailing slash."""
    return posixpath.normpath("/" + name)[1:]


class Rootfs:
    """The paths of interest from a stack of layers: small files, symlinks
    and the names of installed packages."""

    def __init__(self):
        self.files, self.links, self.packages = {}, {}, {}

    def forget(self, path, keep=()):
        """Drop `path` and what is under it, except the paths in `keep`: a
        whiteout hides what lower layers hold, not what its own layer added."""
        prefix = path + "/" if path else ""
        for table in (self.files, self.links):
            for key in [k for k in table if (k == path or k.startswith(prefix)) and k not in keep]:
                del table[key]
        for key in [k for k, v in self.packages.items() if (v == path or v.startswith(prefix)) and v not in keep]:
            del self.packages[key]

    def add(self, member, path, read):
        if member.isdir():
            for base in DB_DIRS:
                rest = path[len(base):] if path.startswith(base) else ""
                found = re.fullmatch(r"(.+)-[^-]+-[^-]+", rest)
                if found and found.group(1) in PACKAGES:
                    self.packages[found.group(1)] = path
        elif member.issym() and path in (*SOCKET_LINKS, *SOCKET_MASKS, *PAM_FILES):
            self.links[path] = member.linkname
        elif member.isreg() and path in PAM_FILES and member.size <= MAX_FILE:
            self.files[path] = read()

    def apply(self, tar):
        """Add one layer, which may whiteout what an earlier one put there."""
        added = set()
        for member in tar:
            path = normalize(member.name)
            directory, _, name = path.rpartition("/")
            if name == ".wh..wh..opq":
                self.forget(directory, added)
            elif name.startswith(".wh."):
                self.forget(directory + "/" + name[4:] if directory else name[4:], added)
            else:
                if not member.isdir():
                    self.forget(path)
                self.add(member, path, lambda m=member: tar.extractfile(m).read())
                added.add(path)


def scan_dir(root):
    """The same view of an unpacked tree, for tests and for a mounted image."""
    rootfs = Rootfs()
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as out:
        for base in (*PAM_FILES, *SOCKET_LINKS, *SOCKET_MASKS):
            full = os.path.join(root, base)
            if os.path.lexists(full):
                out.add(full, arcname=base)
        for base in DB_DIRS:
            full = os.path.join(root, base)
            if os.path.isdir(full):
                for entry in sorted(os.listdir(full)):
                    out.add(os.path.join(full, entry), arcname=base + entry, recursive=False)
    buffer.seek(0)
    with tarfile.open(fileobj=buffer) as tar:
        rootfs.apply(tar)
    return rootfs


def base_commit(config, index_annotations):
    """The tunaOS commit an image was built from, and where it came from."""
    labels = (config.get("config") or {}).get("Labels") or {}
    for source, value in (("label org.opencontainers.image.revision", labels.get("org.opencontainers.image.revision")),
                          ("label org.opencontainers.image.version", labels.get("org.opencontainers.image.version")),
                          ("index annotation org.opencontainers.image.revision",
                           (index_annotations or {}).get("org.opencontainers.image.revision"))):
        if value and re.fullmatch(r"[0-9a-f]{7,40}", value):
            return value, source
    return "", "unknown"


def compare_status(commit, fetch):
    """How `commit` stands against the tunaOS commit: ahead, identical,
    behind, diverged or unknown. `fetch(url)` returns the decoded JSON."""
    url = f"https://api.github.com/repos/{TUNAOS_REPO}/compare/{TUNAOS_COMMIT}...{commit}"
    try:
        status = fetch(url).get("status", "")
    except (OSError, ValueError, AttributeError, http.client.HTTPException):
        return "unknown"
    return status if status in ("ahead", "identical", "behind", "diverged") else "unknown"


def pam_lines(text):
    """The rules of a PAM file as (type, control, module, arguments), lowercased
    where PAM ignores case: comments cut at `#`, backslash continuations
    joined, a bracketed control kept whole, a leading `-` on the type (module
    may be missing) dropped, and `@include name` read as `auth include name`
    (it includes every type)."""
    rules = []
    for line in re.sub(r"\\\n", " ", text).splitlines():
        tokens = re.findall(r"\[[^\]]*\]|\S+", line.split("#", 1)[0])
        if tokens and tokens[0] == "@include":
            tokens = ["auth", "include"] + tokens[1:2]
        if len(tokens) >= 3:
            control = tokens[1] if tokens[1].startswith("[") else tokens[1].lower()
            rules.append((tokens[0].lstrip("-").lower(), control, tokens[2], tokens[3:]))
    return rules


def bracket_actions(control):
    """`[status=action ...]` as a dict, or None when it is not that."""
    actions = {}
    for pair in control[1:-1].split():
        status, _, action = pair.partition("=")
        if not status or not action:
            return None
        actions[status.lower()] = action.lower()
    return actions


def jumps_or_ends(action):
    """Does this action skip rules (a number) or end the stack (`done`)?"""
    return action == "done" or action.isdigit()


def enforces_cert_auth(rule):
    """Is this the `auth` rule that makes pam_sss.so demand a certificate, in
    a control that a failure of it cannot slip past? A required or requisite
    rule, or a bracket control that maps `default` and every other status
    except `success` to `die` or `bad`. `sufficient`, `optional`, `ignore`,
    `ok`, `done`, `reset` and a jump let a failure fall through."""
    kind, control, module, arguments = rule
    if kind != "auth" or posixpath.basename(module) != "pam_sss.so" or "require_cert_auth" not in arguments:
        return False
    if control.startswith("["):
        actions = bracket_actions(control)
        return bool(actions) and actions.get("default") in ("die", "bad") and all(
            action in ("die", "bad") for status, action in actions.items() if status != "success")
    return control in ("required", "requisite")


def can_end_stack_early(rule):
    """Can this earlier rule end the `auth` stack, or skip rules, so that a
    login succeeds without reaching a later rule? `sufficient`, `done`, a
    jump, and an include or substack of a file the probe does not read can;
    a control it cannot parse is treated as one that can."""
    kind, control, _, _ = rule
    if kind != "auth":
        return False
    if control.startswith("["):
        actions = bracket_actions(control)
        return actions is None or any(jumps_or_ends(action) for action in actions.values())
    return control not in ("required", "requisite", "optional")


def card_enforced(rules):
    """Does a login through these rules stop at the card check? Some `auth`
    rule must enforce it, with no earlier `auth` rule able to end the stack
    first."""
    for index, rule in enumerate(rules):
        if enforces_cert_auth(rule) and not any(can_end_stack_early(earlier) for earlier in rules[:index]):
            return True
    return False


def socket_state(rootfs):
    """(enabled, reason): the effective enable link, /etc's before the vendor's,
    must name pcscd.socket, and /etc must not mask the unit."""
    mask = next((p for p in SOCKET_MASKS if p in rootfs.links), "")
    if mask and rootfs.links[mask] == "/dev/null":
        return False, f"{SOCKET} is masked ({mask} is a link to /dev/null)"
    link = next((p for p in SOCKET_LINKS if p in rootfs.links), "")
    if not link:
        return False, f"{SOCKET} is not enabled in sockets.target.wants"
    target = rootfs.links[link]
    if posixpath.basename(target) != SOCKET:
        return False, f"{link} links to {target}, not to {SOCKET}"
    return True, ""


def judge(rootfs, commit, source, status):
    """The checks, as (checks, reasons)."""
    reasons, checks = [], {}
    path = next((p for p in PAM_FILES if p in rootfs.files or p in rootfs.links), "")
    raw = rootfs.files.get(path, b"")
    text = raw.decode("utf-8", "replace")
    enforced = card_enforced(pam_lines(text))
    checks["pam_service"] = {"path": "/" + path if path else "", "sha256": hashlib.sha256(raw).hexdigest() if path in rootfs.files
                             else "", "text": text, "pam_sss_require_cert_auth": enforced}
    if not path:
        reasons.append(f"/etc/pam.d/{SERVICE} is missing (also looked in /usr/etc/pam.d and /usr/lib/pam.d)")
    elif path in rootfs.links:
        reasons.append(f"/{path} is a link to {rootfs.links[path]}, which the probe does not follow")
    elif not enforced:
        reasons.append(f"/{path} has no `auth` rule that runs pam_sss.so with require_cert_auth "
                       "as required or requisite (or a bracket control that sends default and every failure to die or bad), "
                       "with no earlier `auth` rule that can end the stack first")
    checks["packages"] = {name: name in rootfs.packages for name in PACKAGES}
    reasons += [f"package {name} is not installed" for name in PACKAGES if name not in rootfs.packages]
    enabled, why = socket_state(rootfs)
    checks["pcscd_socket_enabled"] = enabled
    if not enabled:
        reasons.append(why)
    checks["base_commit"] = {"commit": commit, "determined_from": source, "versus_" + TUNAOS_COMMIT: status}
    if status in ("behind", "diverged"):
        reasons.append(f"base commit {commit} is {status} relative to tunaOS {TUNAOS_COMMIT}")
    return checks, reasons


class Registry:
    def __init__(self, host, repo, opener=urllib.request.urlopen):
        self.host, self.repo, self.opener, self.token = host, repo, opener, ""

    def open(self, path, accept=""):
        url = f"https://{self.host}/v2/{self.repo}/{path}"
        for _ in range(2):
            request = urllib.request.Request(url, headers={"Accept": accept} if accept else {})
            if self.token:
                # Not add_header: urllib would send that one on to wherever a
                # redirect leads, and ghcr redirects blobs to another host.
                request.add_unredirected_header("Authorization", "Bearer " + self.token)
            try:
                return self.opener(request, timeout=TIMEOUT)
            except urllib.error.HTTPError as error:
                challenge = error.headers.get("WWW-Authenticate", "")
                error.close()
                if error.code != 401 or self.token or not challenge.startswith("Bearer "):
                    raise
                fields = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
                if not fields.get("realm", "").startswith("https://"):
                    raise
                query = urllib.parse.urlencode({k: fields[k] for k in ("service", "scope") if k in fields})
                with self.opener(f"{fields['realm']}?{query}", timeout=TIMEOUT) as reply:
                    self.token = json.load(reply)["token"]
        raise OSError("registry refused the token")

    def json(self, path, accept=""):
        with self.open(path, accept) as reply:
            body = reply.read()
            return json.loads(body), "sha256:" + hashlib.sha256(body).hexdigest()


def decoder(media_type):
    """The command that unpacks a layer of this media type, or None for a plain tar."""
    if "zstd" in media_type:
        return ["zstd", "-dc"]
    if media_type.endswith(("gzip", "+gzip")):
        return ["gzip", "-dc"]
    if media_type.endswith("tar"):
        return None
    raise OSError(f"unsupported layer type {media_type}")


def read_layer(rootfs, blob, command, name):
    """Add one layer from the open registry reply `blob`. A decompressor that
    is still running when this returns or fails is killed and reaped."""
    if command is None:
        with tarfile.open(fileobj=blob, mode="r|") as tar:
            rootfs.apply(tar)
        return
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    failures = []
    feeder = threading.Thread(target=feed, args=(blob, process.stdin, failures), daemon=True)
    feeder.start()
    code = None
    try:
        with tarfile.open(fileobj=process.stdout, mode="r|") as tar:
            rootfs.apply(tar)
        while process.stdout.read(1 << 20):
            pass
        code = process.wait()
    except Exception:
        # `feed` records a broken reply before it closes the pipe, so by now it
        # is known: say that, not what the cut-off stream made tar say.
        if failures:
            raise failures[0] from None
        raise
    finally:
        if code is None:
            process.kill()
        process.stdout.close()
        feeder.join()
        process.stdin.close()
        process.wait()
    if failures:
        raise failures[0]
    if code:
        raise OSError(f"{command[0]} failed on {name}")


def read_image(ref, arch="amd64", opener=urllib.request.urlopen):
    """(digest, rootfs, config, index annotations) of `ref`, read from the registry."""
    host, _, rest = ref.partition("/")
    repo, _, tag = rest.partition("@") if "@" in rest else rest.partition(":")
    registry = Registry(host, repo, opener)
    top, digest = registry.json("manifests/" + tag, ACCEPT)
    annotations = {}
    if top.get("mediaType") in INDEX_TYPES or "manifests" in top:
        annotations = top.get("annotations", {})
        entry = next((m for m in top["manifests"] if m.get("platform", {}).get("architecture") == arch), None)
        if not entry:
            raise OSError(f"{ref} has no {arch} image")
        top, _ = registry.json("manifests/" + entry["digest"], ACCEPT)
    config, _ = registry.json("blobs/" + top["config"]["digest"])
    rootfs = Rootfs()
    for layer in top["layers"]:
        command = decoder(layer["mediaType"])
        with registry.open("blobs/" + layer["digest"]) as blob:
            read_layer(rootfs, blob, command, layer["digest"])
    return digest, rootfs, config, annotations


def feed(blob, pipe, failures):
    """Copy a registry reply into the decompressor, then close its input on
    every path, so that it ends and `read_layer` is not left waiting on it. A
    reply that breaks off is added to `failures`. A decompressor that has gone
    is not one: its exit status says so."""
    try:
        while chunk := blob.read(1 << 20):
            pipe.write(chunk)
    except BrokenPipeError:
        pass
    except (OSError, ValueError, http.client.HTTPException) as error:
        failures.append(error)
    finally:
        try:
            pipe.close()
        except (OSError, ValueError):
            pass


def github(url, opener=urllib.request.urlopen):
    with opener(url, timeout=TIMEOUT) as reply:
        return json.load(reply)


def check(ref, reader=read_image, fetch=github):
    digest, rootfs, config, annotations = reader(ref)
    commit, source = base_commit(config, annotations)
    status = compare_status(commit, fetch) if commit else "unknown"
    checks, reasons = judge(rootfs, commit, source, status)
    return {"image": ref, "digest": digest, "created": config.get("created", ""), "verdict": "FAIL" if reasons else "PASS",
            "reasons": reasons, "checks": checks}


def main(argv=None, reader=read_image, fetch=github):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("image", nargs="*", help="image refs; default: " + ", ".join(DEFAULT_IMAGES))
    parser.add_argument("--rootfs", help="check an unpacked tree instead of an image")
    parser.add_argument("--json", metavar="FILE", help="write the full evidence here")
    args = parser.parse_args(argv)
    if args.rootfs:
        def reader(ref):
            return "unknown", scan_dir(args.rootfs), {}, {}
        refs = [args.rootfs]
    else:
        refs = args.image or list(DEFAULT_IMAGES)
    results = []
    for ref in refs:
        try:
            results.append(check(ref, reader, fetch))
        except (OSError, ValueError, KeyError, tarfile.TarError, http.client.HTTPException) as error:
            results.append({"image": ref, "digest": "", "verdict": "FAIL", "reasons": [f"cannot read the image: {error}"],
                            "checks": {}})
    for result in results:
        print(f"{result['image']} {result['digest'] or 'no-digest'} {result['verdict']}")
        for reason in result["reasons"]:
            print(f"  - {reason}")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as out:
            json.dump({"tunaos_commit": TUNAOS_COMMIT, "results": results}, out, indent=2)
            out.write("\n")
    return 0 if all(r["verdict"] == "PASS" for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
