"""FTP upload against vsftpd: log in with a weak account and STOR a tiny harmless in-memory file."""
import io
import string

from bots.common import FTP_WEAK_ACCOUNTS, ftp_session

ATTACK_TYPE = "ftp_upload"
DEFAULT_RATE = 0.5
TARGET_KEYS = ("ftp",)
EVENTS_PER_ACTION = 2.0  # login + upload

NAMES = ["shell.php", "cmd.php", "test.php", "update.sh", "x.sh", "payload.bin", "index.html",
         "backup.zip", "data.csv", ".hidden"]
# Inert test content: nothing here does anything if executed.
CONTENTS = [b"test\n", b"<?php echo 'test'; ?>\n", b"#!/bin/sh\necho test\n", b"<h1>test</h1>\n"]


def step(ctx):
    rng = ctx.rng
    stem = "".join(rng.choice(string.ascii_lowercase) for _ in range(rng.randint(4, 10)))
    name = rng.choice(NAMES) if rng.random() < 0.5 else stem + rng.choice([".txt", ".php", ".sh", ""])
    with ftp_session(ctx) as ftp:
        ftp.login(*rng.choice(FTP_WEAK_ACCOUNTS))
        ftp.storbinary(f"STOR {name}", io.BytesIO(rng.choice(CONTENTS)))
