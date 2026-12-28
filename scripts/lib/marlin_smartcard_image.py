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
"""
import argparse
import hashlib
import io
import json
import os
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
PAM_FILES = ("etc/pam.d/gdm-smartcard", "usr/etc/pam.d/gdm-smartcard")
SOCKET_LINKS = ("etc/systemd/system/sockets.target.wants/pcscd.socket",
                "usr/lib/systemd/system/sockets.target.wants/pcscd.socket")
DB_DIRS = ("usr/lib/sysimage/lib/pacman/local/", "var/lib/pacman/local/")
PACKAGES = ("sssd", "opensc", "pcsclite", "ccid")
MAX_FILE = 65536
INDEX_TYPES = ("application/vnd.oci.image.index.v1+json",
               "application/vnd.docker.distribution.manifest.list.v2+json")
ACCEPT = ", ".join(INDEX_TYPES + ("application/vnd.oci.image.manifest.v1+json",
                                  "application/vnd.docker.distribution.manifest.v2+json"))
TIMEOUT = 60


class Rootfs:
    """The paths of interest from a stack of layers: small files, symlinks
    and the names of installed packages."""

    def __init__(self):
        self.files, self.links, self.packages = {}, {}, {}

    def forget(self, path):
        prefix = path + "/"
        for table in (self.files, self.links):
            for key in [k for k in table if k == path or k.startswith(prefix)]:
                del table[key]
        for key in [k for k, v in self.packages.items() if v == path or v.startswith(prefix)]:
            del self.packages[key]

    def add(self, member, read):
        path = member.name.lstrip("./").rstrip("/")
        if member.isdir():
            for base in DB_DIRS:
                rest = path[len(base):] if path.startswith(base) else ""
                found = re.fullmatch(r"(.+)-[^-]+-[^-]+", rest)
                if found and found.group(1) in PACKAGES:
                    self.packages[found.group(1)] = path
        elif member.issym() and path in SOCKET_LINKS:
            self.links[path] = member.linkname
        elif member.isreg() and path in PAM_FILES and member.size <= MAX_FILE:
            self.files[path] = read()

    def apply(self, tar):
        """Add one layer, which may whiteout what an earlier one put there."""
        for member in tar:
            directory, _, name = member.name.lstrip("./").rpartition("/")
            if name == ".wh..wh..opq":
                self.forget(directory)
            elif name.startswith(".wh."):
                self.forget(directory + "/" + name[4:] if directory else name[4:])
            else:
                if not member.isdir():
                    self.forget(member.name.lstrip("./"))
                self.add(member, lambda m=member: tar.extractfile(m).read())


def scan_dir(root):
    """The same view of an unpacked tree, for tests and for a mounted image."""
    rootfs = Rootfs()
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as out:
        for base in (*PAM_FILES, *SOCKET_LINKS):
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
    except (OSError, ValueError, AttributeError):
        return "unknown"
    return status if status in ("ahead", "identical", "behind", "diverged") else "unknown"


def judge(rootfs, commit, source, status):
    """The checks, as (passed, reasons)."""
    reasons, checks = [], {}
    path = next((p for p in PAM_FILES if p in rootfs.files), "")
    text = rootfs.files.get(path, b"").decode("utf-8", "replace")
    lines = [line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    sss = [line for line in lines if re.search(r"\bpam_sss\.so\b", line) and "require_cert_auth" in line]
    checks["pam_service"] = {"path": "/" + path if path else "", "sha256": hashlib.sha256(text.encode()).hexdigest()
                             if path else "", "text": text, "pam_sss_require_cert_auth": bool(sss)}
    if not path:
        reasons.append(f"/etc/pam.d/{SERVICE} is missing")
    elif not sss:
        reasons.append(f"/etc/pam.d/{SERVICE} has no pam_sss.so line with require_cert_auth")
    checks["packages"] = {name: name in rootfs.packages for name in PACKAGES}
    reasons += [f"package {name} is not installed" for name in PACKAGES if name not in rootfs.packages]
    link = next((p for p in SOCKET_LINKS if p in rootfs.links), "")
    checks["pcscd_socket_enabled"] = bool(link)
    if not link:
        reasons.append("pcscd.socket is not enabled in sockets.target.wants")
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
                request.add_header("Authorization", "Bearer " + self.token)
            try:
                return self.opener(request, timeout=TIMEOUT)
            except urllib.error.HTTPError as error:
                challenge = error.headers.get("WWW-Authenticate", "")
                if error.code != 401 or self.token or not challenge.startswith("Bearer "):
                    raise
                fields = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
                query = urllib.parse.urlencode({k: fields[k] for k in ("service", "scope") if k in fields})
                with self.opener(f"{fields['realm']}?{query}", timeout=TIMEOUT) as reply:
                    self.token = json.load(reply)["token"]
        raise OSError("registry refused the token")

    def json(self, path, accept=""):
        with self.open(path, accept) as reply:
            body = reply.read()
            return json.loads(body), "sha256:" + hashlib.sha256(body).hexdigest()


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
        decompress = ["zstd", "-dc"] if layer["mediaType"].endswith("zstd") else ["gzip", "-dc"]
        with registry.open("blobs/" + layer["digest"]) as blob:
            process = subprocess.Popen(decompress, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            threading.Thread(target=feed, args=(blob, process.stdin), daemon=True).start()
            with tarfile.open(fileobj=process.stdout, mode="r|") as tar:
                rootfs.apply(tar)
                while process.stdout.read(1 << 20):
                    pass
            if process.wait():
                raise OSError(f"{decompress[0]} failed on {layer['digest']}")
    return digest, rootfs, config, annotations


def feed(blob, pipe):
    """Copy a registry reply into the decompressor."""
    try:
        while chunk := blob.read(1 << 20):
            pipe.write(chunk)
        pipe.close()
    except OSError:
        pass


def github(url):
    with urllib.request.urlopen(url, timeout=TIMEOUT) as reply:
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
        except (OSError, ValueError, KeyError, tarfile.TarError) as error:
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
