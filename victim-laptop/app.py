import logging
import os
import time
from pathlib import Path

from flask import Flask, request

app = Flask(__name__)

ACCOUNTS = {"alice": "alice2024", "bob": "bob-files"}
log_dir = Path(os.environ.get("VICTIM_LOG_DIR", "/var/log/victim"))
log_dir.mkdir(parents=True, exist_ok=True)

logging.Formatter.converter = time.gmtime
handler = logging.FileHandler(log_dir / "victim_app.log", encoding="utf-8")
handler.setFormatter(logging.Formatter("%(asctime)s - %(levelname)s - %(message)s"))
logger = logging.getLogger("victim.requests")
logger.setLevel(logging.INFO)
logger.addHandler(handler)
logger.propagate = False


def single_line(value):
    return value.replace("\r", "").replace("\n", "")


@app.after_request
def log_request(response):
    if request.endpoint != "login" or request.method != "POST":
        target = request.environ.get("RAW_URI") or request.full_path.removesuffix("?")
        logger.info(
            "Request - %s %s - Status: %s - IP: %s",
            request.method, single_line(target), response.status_code, request.remote_addr,
        )
    return response


@app.route("/")
def home():
    return "<h1>Company Internal Portal</h1><p>Please navigate to /login</p>"


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password")
        identity = single_line(username), request.remote_addr
        if username in ACCOUNTS and ACCOUNTS[username] == password:
            logger.info("Successful login - User: %s - IP: %s", *identity)
            return "Login successful.", 200
        logger.warning("Failed login attempt - User: %s - IP: %s", *identity)
        return "Invalid credentials. This attempt has been logged.", 401

    return '''
        <form method="POST">
            Username: <input type="text" name="username"><br>
            Password: <input type="password" name="password"><br>
            <input type="submit" value="Login">
        </form>
    '''

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
