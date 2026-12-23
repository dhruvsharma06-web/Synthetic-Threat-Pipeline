"""Normal user who mistypes: about 1 in 4 logins uses a wrong password, otherwise a correct one.

A typo is not an attack, so ATTACK_TYPE stays None.
"""
from bots.common import (
    BROWSER_AGENTS,
    FTP_ACCOUNTS,
    SSH_ACCOUNTS,
    VICTIM_ACCOUNTS,
    ftp_session,
    http,
    ssh_session,
)

ATTACK_TYPE = None
DEFAULT_RATE = 0.3
TARGET_KEYS = ("ssh", "ftp", "victim")
EVENTS_PER_ACTION = 1.0


def mistype(rng, password):
    """One plausible slip: swapped, doubled or missing character, caps lock, or a stray key."""
    i = rng.randrange(len(password) - 1)
    typo = rng.choice([
        password[:i] + password[i + 1] + password[i] + password[i + 2:],
        password[:i] + password[i] + password[i:],
        password[:-1],
        password.swapcase(),
        password + "x",
    ])
    return typo if typo != password else password + "x"


def step(ctx):
    rng = ctx.rng
    service = rng.choice(["ssh", "ftp", "victim"])
    accounts = {"ssh": SSH_ACCOUNTS, "ftp": FTP_ACCOUNTS, "victim": VICTIM_ACCOUNTS}[service]
    user, password = rng.choice(accounts)
    if rng.random() < 0.25:
        password = mistype(rng, password)
    # A wrong password raises on SSH/FTP; run() counts it as a rejection, which is the expected outcome.
    if service == "ssh":
        with ssh_session(ctx, user, password):
            pass
    elif service == "ftp":
        with ftp_session(ctx) as ftp:
            ftp.login(user, password)
    else:
        http(ctx, "POST", ctx.targets["victim"] + "/login", agents=BROWSER_AGENTS,
             data={"username": user, "password": password})
