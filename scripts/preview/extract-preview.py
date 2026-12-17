"""只从 GitHub artifact 的原始 ZIP 复制验证过的普通文件。"""
import os
import re
import shutil
import stat
import sys
import zipfile
import zlib
from pathlib import Path

# https://developers.cloudflare.com/workers/platform/limits/ （按 Free 上限）
MAX_FILES = 20_000
MAX_FILE = 25 * 1024 * 1024
MAX_TOTAL = 512 * 1024 * 1024
SITES = ("docs", "storybook", "demo")
CONTROL_FILES = {"_headers", "_redirects", "_worker.js", "_routes.json"}


def check_entries(entries):
    counts = dict.fromkeys(SITES, 0)
    total = 0
    seen = set()
    for item in entries:
        name = item.orig_filename
        parts = name.split("/")
        mode = stat.S_IFMT(item.external_attr >> 16)
        if (name != item.filename or name in seen or mode not in (0, stat.S_IFREG)
                or item.is_dir() or item.flag_bits & 1
                or item.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                or item.file_size > MAX_FILE):
            raise ValueError("Invalid ZIP entry")
        seen.add(name)
        if name == "manifest.json":
            continue  # 不解压、不解析，不能决定 PR、SHA 或上传范围。
        if (len(parts) < 2 or parts[0] not in SITES or len(name.encode()) > 1024
                or any(not re.fullmatch(r"[\w@()+,-][\w@().+, -]*", part)
                       or part.lower() in CONTROL_FILES for part in parts)):
            raise ValueError("Invalid asset path")
        counts[parts[0]] += 1
        total += item.file_size
        if counts[parts[0]] > MAX_FILES or total > MAX_TOTAL:
            raise ValueError("Too many assets")
    required = {"manifest.json", "demo/mockServiceWorker.js"} | {f"{site}/index.html" for site in SITES}
    if not required.issubset(seen):
        raise ValueError("Incomplete preview")


def extract(archive, target):
    with zipfile.ZipFile(archive) as package:
        check_entries(package.infolist())
        # 在受信目录下新建空目录；不恢复原 ZIP 的权限或链接，不允许覆盖。
        target.mkdir(mode=0o700)
        for item in package.infolist():
            if item.filename == "manifest.json":
                continue
            out = target / item.filename
            out.parent.mkdir(parents=True, exist_ok=True)
            with package.open(item) as src, out.open("xb") as dst:
                shutil.copyfileobj(src, dst)
                if dst.tell() != item.file_size:
                    raise ValueError("Incomplete file")


if __name__ == "__main__":
    try:
        extract(Path(sys.argv[1]), Path("deploy/preview/dist"))
    except (ValueError, OSError, RuntimeError, EOFError, zipfile.BadZipFile, zlib.error):
        print("Skipping invalid static preview artifact.")
        if not os.getenv("GITHUB_OUTPUT"):
            sys.exit(1)
    else:
        if os.getenv("GITHUB_OUTPUT"):
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
                output.write("valid=true\n")
