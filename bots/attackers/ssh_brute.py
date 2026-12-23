"""SSH brute force against Cowrie: one login attempt per step, from a seeded wordlist."""
from bots.common import ssh_session

ATTACK_TYPE = "ssh_brute"
DEFAULT_RATE = 2.0
TARGET_KEYS = ("ssh",)
EVENTS_PER_ACTION = 1.0

USERS = ["root", "admin", "ubuntu", "test", "oracle", "postgres", "pi", "user", "git", "deploy",
         "guest", "ftpuser", "mysql", "support", "Admin"]
PASSWORDS = ["123456", "password", "admin", "root", "toor", "qwerty", "letmein", "12345678",
             "raspberry", "changeme", "P@ssw0rd", "welcome1", "111111", "abc123", "ubuntu", "user",
             "1234", "passw0rd"]


def step(ctx):
    with ssh_session(ctx, ctx.rng.choice(USERS), ctx.rng.choice(PASSWORDS)):
        pass
