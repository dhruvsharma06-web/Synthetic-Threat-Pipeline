"""Normal user: one ordinary browser action on the DVWA or victim web app."""
from bots.common import BROWSER_AGENTS, VICTIM_ACCOUNTS, http

ATTACK_TYPE = None
DEFAULT_RATE = 0.4
TARGET_KEYS = ("dvwa", "victim")
EVENTS_PER_ACTION = 1.0

NAMES = ["Maria", "John", "Priya", "Chen", "Ahmed", "O'Brien", "Anna Smith"]
DVWA_PAGES = ["/", "/index.php", "/login.php", "/about.php", "/instructions.php",
              "/vulnerabilities/sqli/", "/vulnerabilities/xss_r/", "/vulnerabilities/fi/?page=include.php",
              "/vulnerabilities/exec/", "/vulnerabilities/brute/"]
VICTIM_PAGES = ["/", "/login"]
TYPOS = {"dvwa": ["/indx.php", "/logn.php", "/abuot.php", "/favicon.ico"], "victim": ["/logn", "/favicon.ico"]}


def step(ctx):
    rng = ctx.rng
    target = rng.choice(["dvwa", "victim"])
    base = ctx.targets[target]

    def send(method, path, **kwargs):
        http(ctx, method, base + path, agents=BROWSER_AGENTS, **kwargs)

    if rng.random() < 0.05:
        return send("GET", rng.choice(TYPOS[target]))
    if target == "victim":
        if rng.random() < 0.2:
            user, password = rng.choice(VICTIM_ACCOUNTS)
            return send("POST", "/login", data={"username": user, "password": password})
        return send("GET", rng.choice(VICTIM_PAGES))
    page = rng.choice(DVWA_PAGES)
    if page.endswith("/sqli/"):
        return send("GET", page, params={"id": str(rng.randint(1, 5)), "Submit": "Submit"})
    if page.endswith("/xss_r/"):
        return send("GET", page, params={"name": rng.choice(NAMES)})
    if page.endswith("/exec/") and rng.random() < 0.5:
        return send("POST", page, data={"ip": f"192.168.1.{rng.randint(1, 254)}", "Submit": "Submit"})
    return send("GET", page)
