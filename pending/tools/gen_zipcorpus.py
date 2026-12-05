import io
import os
import pathlib
import random
import subprocess
import sys
import zipfile

root = pathlib.Path(sys.argv[1]).resolve()
out = root / "zipcorpus"
out.mkdir(exist_ok=True)
pool = sorted(p for p in (root / "fpcorpus").iterdir() if p.is_file() and p.stat().st_size <= 2 * 1024 * 1024)
random.seed(7)


class Pipe(io.RawIOBase):
    def __init__(self, handle):
        self.handle = handle

    def writable(self):
        return True

    def write(self, data):
        self.handle.write(data)
        return len(data)

    def seekable(self):
        return False

    def tell(self):
        raise OSError

    def seek(self, *args):
        raise OSError


def chosen():
    return random.sample(pool, random.randint(3, 40))


for index in range(40):
    for method, tag in ((zipfile.ZIP_DEFLATED, "deflate"), (zipfile.ZIP_STORED, "stored")):
        with zipfile.ZipFile(out / f"py-{tag}-{index:02}.zip", "w", method) as archive:
            for path in chosen()[:12]:
                archive.write(path, path.name)
    with open(out / f"py-streamed-{index:02}.zip", "wb") as handle:
        with zipfile.ZipFile(Pipe(handle), "w", zipfile.ZIP_DEFLATED) as archive:
            for path in chosen():
                archive.write(path, f"dir/{path.name}")
    with open(out / f"py-wide-{index:02}.zip", "wb") as handle:
        with zipfile.ZipFile(handle, "w", zipfile.ZIP_DEFLATED) as archive:
            for path in chosen()[:6]:
                with archive.open(path.name, "w", force_zip64=True) as entry:
                    entry.write(path.read_bytes())
    names = [path.name for path in chosen()[:15]]
    subprocess.run(
        [os.path.join(os.environ["SystemRoot"], "System32", "tar.exe"), "-a", "-cf", str(out / f"bsdtar-{index:02}.zip"), "-C", str(root / "fpcorpus"), *names],
        check=True,
    )
    listing = ",".join("'" + str(root / "fpcorpus" / name).replace("'", "''") + "'" for name in names)
    subprocess.run(
        ["powershell", "-NoProfile", "-Command", f"Compress-Archive -LiteralPath {listing} -DestinationPath '{out / f'ps-{index:02}.zip'}' -Force"],
        check=True,
    )
print(len(list(out.iterdir())), "files")
