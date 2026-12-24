"""Record the 2-3 minute demo video (PRD R6.3) of the dashboard detecting the lab's own bot traffic.

Needs a running range (profiles range + ml + ui) with a trained model. Only a caption bar is added to
the page. Exits 1 if something expected never shows; the video is saved either way.

Setup: pip install playwright && playwright install --with-deps chromium
Run:   python scripts/record_demo.py [--out demo/demo.webm]
"""
import argparse
import subprocess
import tempfile
import time
from pathlib import Path

import requests
from playwright.sync_api import sync_playwright
from smoke_range import ROOT, read_headers

# localhost, not 127.0.0.1: the API's default CORS origins only allow localhost.
URL, API = "http://localhost:8081", "http://127.0.0.1:8000"
SIZE = {"width": 1280, "height": 720}
WAIT = 45  # seconds: longest wait for anything expected on screen, container start-up included
# The bar stays left of the toast (bottom right). It is a popover so it can sit above the profile dialog.
CAPTION = """text => {
  const bar = document.getElementById('demo-caption') || document.body.appendChild(document.createElement('div'));
  Object.assign(bar, {id: 'demo-caption', popover: 'manual', textContent: text});
  bar.style.cssText = 'position:fixed;inset:auto auto 0 0;margin:0;width:720px;box-sizing:border-box;' +
    'padding:12px 18px;border:2px solid #7dd3fc;background:#000;color:#fff;font:600 18px/1.35 sans-serif';
  document.body.style.paddingBottom = '110px';
  if (bar.matches(':popover-open')) bar.hidePopover();
  bar.showPopover();
}"""
PAGES = [  # view, panel heading, caption
    ("Model", "Model card", "The model page: the card written by training."),
    ("Model", "Results", "Measured results of the baselines and models."),
    ("Model", "Targets", "Project targets, met or not, as training measured them."),
    ("Model", "Attack-type model", "The second model, which names the attack type."),
    ("Dataset", "Data card", "The dataset page: the data this model was trained from."),
    ("Dataset", "Rows by source", "Events by honeypot, label and attack type."),
    ("Dataset", "Targets", "Dataset targets, met or not.")]


def free_ips():
    """Bot addresses from .11 up that the API has no window for, so old results are not shown as new."""
    headers = read_headers()
    for n in range(11, 255):
        ip = f"172.30.127.{n}"
        response = requests.get(f"{API}/alerts", params={"src_ip": ip, "include_normal": True},
                                headers=headers, timeout=5)
        response.raise_for_status()
        if not response.json()["alerts"]:
            yield ip


def start_bot(bots, module, ip, seconds, rate):
    """Run one bot in its own container and address; labels go to /tmp, never into the training data."""
    name = f"demo-{ip.rsplit('.', 1)[1]}-{int(time.time())}"
    command = (f"ip addr add {ip}/32 dev eth0 && python -m bots {module} --bot-id {name} --rate {rate} "
               f"--duration {seconds} --src-ip {ip} --labels-dir /tmp")
    bots[name] = subprocess.Popen(["docker", "compose", "--profile", "range", "--profile", "bots", "run", "--rm",
                                   "--no-deps", "--name", name, "bots", "sh", "-c", command], cwd=ROOT)
    return bots[name]


def story(page, bots, seen):
    def say(text, seconds=0):
        print(f"caption: {text}", flush=True)
        page.evaluate(CAPTION, text)
        page.wait_for_timeout(seconds * 1000)

    def panel(title):
        return page.locator("section.panel", has=page.get_by_role("heading", name=title, exact=True))

    def button(ip):
        return page.get_by_role("button", name=f"Open profile for {ip}", exact=True)

    def need(locator, what):
        try:
            locator.first.wait_for(timeout=WAIT * 1000)
        except Exception as exc:
            raise RuntimeError(f"{what} never appeared within {WAIT} s") from exc
        return locator.first

    def show(locator):
        need(locator, str(locator)).evaluate("e => e.scrollIntoView({behavior: 'smooth', block: 'start'})")

    def alert(ip, what):
        row = need(page.locator(".alerts-grid .alert", has=button(ip)), f"the alert for {what} from {ip}")
        name, sure = (row.locator(part).inner_text() for part in (".grow > strong", ".confidence > strong"))
        seen[ip] = f"{name} from {ip}, {sure} confidence"
        return seen[ip]

    started = time.monotonic()
    page.goto(URL)
    need(page.get_by_text("Scoring API: online"), "the dashboard with its API online")
    page.wait_for_timeout(1500)
    old = page.locator(".alerts-grid .alert").count()
    say("A honeypot lab's live dashboard. " + ("Alerts from earlier lab runs are already listed; watch for new "
        "bot addresses." if old else "It is quiet: no window has been flagged."), 10)
    ips = free_ips()
    ip = next(ips)
    normal = start_bot(bots, "benign.browse", ip, 20, 0.5)
    say(f"Normal traffic first: our browsing bot, at {ip}, visits the lab's web apps.")
    events = panel("Live events").locator("li.row", has=button(ip))
    need(events, f"an event from the normal bot {ip}")
    show(panel("Live events"))
    normal.wait(timeout=60)
    need(events.locator(".tag-normal, .tag-attack"), f"a verdict for the normal bot {ip}")
    page.wait_for_timeout(3000)
    show(panel("Model alerts"))
    if page.locator(".alerts-grid .alert", has=button(ip)).count():
        print(f"WARNING false positive on the normal bot {ip}")
        say(f"The model flagged the normal bot {ip}. That is a false positive.", 8)
    else:
        say(f"The normal bot {ip} has been scored and has no alert.", 8)
    ssh_ip = next(ips)
    launched = time.monotonic()
    start_bot(bots, "attackers.ssh_brute", ssh_ip, 30, 1)
    say(f"Attack: our SSH brute force bot, at {ssh_ip}, is starting against the SSH honeypot.")
    text = alert(ssh_ip, "ssh_brute")
    say(f"{text}. On screen {time.monotonic() - launched:.1f} s after we asked Docker to start the bot "
        "(includes container start-up).", 12)

    attacks = {"SQL injection": next(ips), "command injection": next(ips)}
    for module, ip in zip(("attackers.sqli", "attackers.cmdi"), attacks.values(), strict=True):
        start_bot(bots, module, ip, 25, 1)
    say("Two more attack bots start against the vulnerable web app: SQL injection and command injection.")
    for what, ip in attacks.items():
        say(f"Our {what} bot. The dashboard says: {alert(ip, what)}.", 8)

    need(page.locator(".alerts-grid").get_by_role("button", name=f"Open profile for {ssh_ip}", exact=True),
         "the SSH bot's address").click()
    dialog = page.locator("dialog.profile")
    say(f"Clicking an address opens the attacker profile: {ssh_ip}, our SSH bot, and its model alerts.")
    need(dialog.locator(".alert"), "the model alerts in the profile")
    page.wait_for_timeout(6000)
    history = need(dialog.get_by_role("heading", name="Event history"), "the event history in the profile")
    say("The profile also lists the usernames and passwords tried, and the event history.", 3)
    for part in (dialog.get_by_role("heading", name="Usernames"), history):
        show(part)
        page.wait_for_timeout(4000)
    dialog.get_by_role("button", name="Close").click()

    for view, title, caption in PAGES:
        page.get_by_role("link", name=view, exact=True).click()
        show(panel(title))
        say(caption, 6)
    say("All traffic in this video is lab traffic made by our own bots, against our own containers. "
        "It is not real-world attack data.", max(10, 125 - (time.monotonic() - started)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT / "demo" / "demo.webm")
    out = parser.parse_args().out
    out.parent.mkdir(parents=True, exist_ok=True)
    bots, seen, code = {}, {}, 0
    with tempfile.TemporaryDirectory() as tmp, sync_playwright() as p:
        browser = p.chromium.launch()
        context = browser.new_context(viewport=SIZE, record_video_dir=tmp, record_video_size=SIZE)
        began = time.monotonic()
        page = context.new_page()
        try:
            story(page, bots, seen)
        except Exception as exc:
            print(f"FAIL {exc}", flush=True)
            code = 1
        finally:
            seconds = time.monotonic() - began
            try:
                context.close()  # finishes the video
                page.video.save_as(out)
                browser.close()
            finally:  # never leave a bot container behind
                for name, proc in bots.items():
                    proc.kill()
                    subprocess.run(["docker", "rm", "-f", name], cwd=ROOT, capture_output=True, timeout=30)
    print(f"saved {out}: {seconds:.0f} s")
    print("alerts seen: " + ("; ".join(seen.values()) or "none"))
    if not code and not 120 <= seconds <= 180:
        print(f"FAIL the video is {seconds:.0f} s, outside 120 to 180 s")
        code = 1
    return code


if __name__ == "__main__":
    raise SystemExit(main())
