"""Run from the repository root after building frontend/dist. See README.md."""

import logging
import os
import secrets
import sys
import tempfile
from pathlib import Path
from threading import Thread

from flask import send_from_directory
from playwright.sync_api import sync_playwright
from werkzeug.serving import make_server

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "frontend" / "dist"
sys.path.insert(0, str(ROOT / "backend"))
from app import create_app, db  # noqa: E402


def exercise(page, url):
    errors = []
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    page.set_default_timeout(10000)
    page.goto(url + "/login")
    page.locator("[name=full_name]").fill("Test Administrator")
    page.locator("[name=email]").fill("owner@example.test")
    page.locator("[name=password]").fill(secrets.token_urlsafe(24))
    page.locator("button[type=submit]").click()
    page.wait_for_url("**/dashboard")
    page.get_by_text("Start your document register").wait_for()
    assert page.locator(".brand img").evaluate("img => img.naturalWidth > 0")

    page.get_by_text("Upload document", exact=True).click()
    page.locator("[name=title]").fill("Test agreement")
    page.locator("input[type=file]").set_input_files({
        "name": "agreement.txt", "mimeType": "text/plain", "buffer": b"Local test"
    })
    page.locator("button[type=submit]").click()
    page.wait_for_url("**/documents/1")
    page.get_by_text("Preview file").click()
    page.get_by_text("Local test", exact=True).wait_for()
    page.get_by_text("Close preview").click()
    sign = page.get_by_role("button", name="Sign Document")
    sign.click()
    sign.wait_for(state="hidden")
    page.get_by_role("button", name="Verify Integrity").click()
    page.get_by_text("File and signatures verified.").wait_for()

    page.get_by_text("Signature valid", exact=False).wait_for()
    page.get_by_role("link", name="Audit log").click()
    page.get_by_label("From (UTC)").fill("2099-01-01")
    page.get_by_text("No audit records", exact=False).wait_for()
    page.get_by_role("link", name="Overview").click()
    page.locator('.ledger a[href$="status=verified"]').click()
    page.get_by_role("link", name="Test agreement").wait_for()
    page.get_by_role("searchbox").fill("no match")
    page.get_by_text("Clear filters").click()
    page.get_by_role("link", name="Test agreement").wait_for()
    page.set_viewport_size({"width": 360, "height": 800})
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    menu = page.get_by_role("button", name="Toggle navigation")
    menu.click()
    page.keyboard.press("Escape")
    assert menu.get_attribute("aria-expanded") == "false"
    assert not errors, errors


def run(directory):
    app = create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": "sqlite:///" + str(directory / "test.db"),
        "JWT_SECRET_KEY": secrets.token_hex(),
        "SECRET_KEY": secrets.token_hex(),
        "UPLOAD_FOLDER": str(directory / "uploads"),
        "KEYS_FOLDER": str(directory / "keys"),
    })

    @app.get("/")
    @app.get("/<path:path>")
    def frontend(path=""):
        asset = path == "mark.svg" or path.startswith("assets/")
        return send_from_directory(DIST, path if asset else "index.html")

    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    server = make_server("127.0.0.1", 0, app)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(channel=os.getenv("BROWSER_CHANNEL"))
            try:
                exercise(browser.new_page(), f"http://127.0.0.1:{server.server_port}")
            finally:
                browser.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
        with app.app_context():
            db.engine.dispose()


if __name__ == "__main__":
    if not (DIST / "index.html").is_file():
        raise SystemExit("Build the frontend first with npm run build.")
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp))
    print("SecureDoc browser flow passed.")
