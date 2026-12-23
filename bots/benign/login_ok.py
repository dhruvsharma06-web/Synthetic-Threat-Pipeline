"""Normal user: one successful SSH login to Cowrie, sometimes running an everyday command."""
from bots.common import SSH_ACCOUNTS, ssh_exec, ssh_session

ATTACK_TYPE = None
DEFAULT_RATE = 0.3
TARGET_KEYS = ("ssh",)
EVENTS_PER_ACTION = 1.5  # login, plus a command half the time

# Several of these are also what an intruder types first; the command alone must not give the class away.
COMMANDS = ["ls", "ls -la", "pwd", "df -h", "uptime", "whoami", "id", "uname -a", "free -m", "ps aux",
            "hostname", "w", "cat /etc/hostname"]


def step(ctx):
    with ssh_session(ctx, *ctx.rng.choice(SSH_ACCOUNTS)) as client:
        if ctx.rng.random() < 0.5:
            ssh_exec(ctx, client, ctx.rng.choice(COMMANDS))
