"""Ed25519 only. Derive public material locally and discard comments."""
import asyncio
import base64
import hashlib
import os
from pathlib import Path
from tempfile import TemporaryDirectory


async def material(root, private=None):
    from .bitwarden import run

    with TemporaryDirectory(dir=root, prefix="credential-key-") as directory:
        path = Path(directory) / "key"
        env = dict(HOME=directory, TMPDIR=directory, PATH="/usr/bin:/bin")

        async def keygen(*options):
            return await asyncio.wait_for(run(env, "/usr/bin/ssh-keygen", *options,
                                              "-f", str(path)), 5)

        if private is None:
            await keygen("-q", "-t", "ed25519", "-N", "", "-C", "")
            private = path.read_text()
        else:
            if (not isinstance(private, str) or len(private) > 16384 or
                    not private.startswith("-----BEGIN OPENSSH PRIVATE KEY-----\n")
                    or not private.endswith("-----END OPENSSH PRIVATE KEY-----\n")):
                raise ValueError
            with open(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as f:
                f.write(private)
        raw = await keygen("-y", "-P", "")
        algorithm, encoded, *_ = raw.split()
        blob = base64.b64decode(encoded, validate=True)
        if (algorithm != b"ssh-ed25519" or len(blob) != 51 or
                not blob.startswith(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20")):
            raise ValueError
        digest = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
        return dict(privateKey=private, publicKey="ssh-ed25519 " + encoded.decode(),
                    keyFingerprint="SHA256:" + digest)
