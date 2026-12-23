"""Normal user: log in to vsftpd, list the directory, sometimes download or upload one file, then quit."""
import io

from bots.common import FTP_ACCOUNTS, ftp_session

ATTACK_TYPE = None
DEFAULT_RATE = 0.2
TARGET_KEYS = ("ftp",)
EVENTS_PER_ACTION = 1.65  # login, plus a download half the time and an upload 15% of the time

FILES = ["readme.txt", "report.txt", "notes.txt"]
UPLOADS = ["summary.txt", "minutes.txt", "todo.txt", "backup.zip", "data.csv", "draft.txt"]


def step(ctx):
    with ftp_session(ctx) as ftp:
        ftp.login(*ctx.rng.choice(FTP_ACCOUNTS))
        ftp.retrlines("LIST", lambda line: None)
        if ctx.rng.random() < 0.5:
            ftp.retrbinary("RETR " + ctx.rng.choice(FILES), io.BytesIO().write)
        if ctx.rng.random() < 0.15:
            ftp.storbinary("STOR " + ctx.rng.choice(UPLOADS), io.BytesIO(b"meeting notes\n"))
