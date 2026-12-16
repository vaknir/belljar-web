"""Wrap the exact tested wheel. Only --candidate permits unpublished development wheels."""

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import tarfile
import tempfile
import tomllib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERSION = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
BASE = f"belljar-{VERSION}"
URL = "https://github.com/vaknir/belljar-web"
MANIFEST = ROOT / "packaging/browser.json"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def stage(wheel, package, candidate):
    with zipfile.ZipFile(wheel) as archive:
        browser = json.loads(archive.read("belljar_web/_assets/packaging/browser.json"))
        if not candidate and not re.fullmatch(
            "sha256:[0-9a-f]{64}", browser.get("digest") or ""
        ):
            raise SystemExit("Refusing to ship an unpinned browser")
        if browser != json.loads(MANIFEST.read_text()) or browser["version"] != VERSION:
            raise SystemExit("Unexpected wheel manifest")
        if wheel.name != f"belljar_web-{VERSION}-py3-none-any.whl":
            raise SystemExit("Wrong wheel version")
        metadata = archive.read(f"belljar_web-{VERSION}.dist-info/METADATA").decode()
        for guide in (metadata, (ROOT / "docs/install.md").read_text()):
            if any(f"belljar-web{sep}{VERSION}" not in guide for sep in ("==", "@")):
                raise SystemExit("Installer instructions do not match the release")
    shutil.copytree(ROOT / "packaging/npm", package)
    for name in ("LICENSE", "THIRD_PARTY_NOTICES.md"):
        shutil.copyfile(ROOT / name, package / name)
    shutil.copyfile(ROOT / "docs/install.md", package / "README.md")
    shutil.copyfile(wheel, package / wheel.name)
    (package / "wheel.json").write_text(
        json.dumps({"sha256": sha(wheel), "wheel": wheel.name})
    )


def portable(package, out):
    subprocess.run(
        ["npm", "pack", "--ignore-scripts", "--pack-destination", out],
        cwd=package,
        check=True,
    )
    bundle = out / f"{BASE}.tar.gz"
    with tarfile.open(bundle, "w:gz") as tar:
        tar.add(package, arcname=BASE)
    (out / "belljar.rb").write_text(f'''class Belljar < Formula
  desc "Isolated browser MCP server"
  homepage "{URL}"
  url "{URL}/releases/download/v{VERSION}/{bundle.name}"
  sha256 "{sha(bundle)}"
  license "Apache-2.0"

  depends_on "node"
  depends_on "uv"

  def install
    libexec.install Dir["*"]
    bin.install_symlink libexec/"belljar.cjs" => "belljar"
  end

  def caveats
    "Start Docker, then run belljar setup as your regular user."
  end

  test do
    assert_match version.to_s, shell_output("#{{bin}}/belljar --version")
  end
end
''')
    shutil.copyfile(ROOT / "server.json", out / "server.json")
    shutil.copyfile(MANIFEST, out / "browser.json")


def native(package, out, target, sign):
    tree = package.parent / "root"
    prefix = tree / ("usr/local" if target == "macos" else "usr")
    (prefix / "bin").mkdir(parents=True)
    shutil.copytree(package, prefix / "lib/belljar")
    (prefix / "bin/belljar").symlink_to("../lib/belljar/belljar.cjs")
    if target == "macos":
        subprocess.run(
            [
                "pkgbuild",
                "--root",
                tree,
                "--identifier",
                "io.github.vaknir.belljar",
                "--version",
                VERSION,
                "--install-location",
                "/",
                "--ownership",
                "recommended",
                *(["--sign", sign] if sign else []),
                out / f"{BASE}.pkg",
            ],
            check=True,
        )
        return
    (tree / "DEBIAN").mkdir(mode=0o755)
    (tree / "DEBIAN/control").write_text(f"""Package: belljar-web
Version: {VERSION}
Section: utils
Priority: optional
Architecture: all
Maintainer: Vaknir <vaknir@users.noreply.github.com>
Depends: nodejs (>= 20)
Description: Belljar Web isolated browser MCP server
 Requires uv, npm and a running Docker daemon. Run belljar setup after installation.
""")
    subprocess.run(
        [
            "dpkg-deb",
            "--root-owner-group",
            "--build",
            tree,
            out / f"belljar-web_{VERSION}_all.deb",
        ],
        check=True,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=["portable", "macos", "linux"])
    parser.add_argument("wheel", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--candidate", action="store_true")
    parser.add_argument("--sign", help="Developer ID Installer identity for pkgbuild")
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        package = Path(tmp) / "belljar"
        stage(args.wheel, package, args.candidate)
        if args.target == "portable":
            portable(package, out)
        else:
            native(package, out, args.target, args.sign)


if __name__ == "__main__":
    main()
