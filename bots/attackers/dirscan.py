"""Directory and file probing against DVWA: one request for a common sensitive path per step."""
from bots.common import http

ATTACK_TYPE = "dirscan"
DEFAULT_RATE = 2.0
TARGET_KEYS = ("dvwa",)
EVENTS_PER_ACTION = 1.0

PATHS = ["/admin", "/.git/config", "/.git/HEAD", "/.env", "/phpmyadmin/", "/config.php", "/config.php.bak",
         "/backup.zip", "/backup/", "/administrator", "/server-status", "/wp-login.php", "/wp-admin/",
         "/.svn/entries", "/db.sql", "/web.config", "/.htaccess", "/robots.txt", "/phpinfo.php", "/test/",
         "/old/", "/uploads/", "/login.php", "/setup.php", "/.DS_Store", "/api/", "/console"]


def step(ctx):
    path = ctx.rng.choice(PATHS)
    if ctx.rng.random() < 0.15:
        path = path.upper()
    method = "HEAD" if ctx.rng.random() < 0.25 else "GET"
    http(ctx, method, ctx.targets["dvwa"] + path)
