"""Optional browser smoke test for the packaged application. Uses only temporary data."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def check(page, url):
    errors = []
    external = []
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    page.on(
        "request",
        lambda req: (
            external.append(req.url)
            if not req.url.startswith(("http://127.0.0.1:", "blob:"))
            else None
        ),
    )
    page.goto(url)
    loc = page.locator
    page.set_default_timeout(5500)
    expect(loc(".metric.active strong")).to_have_text("40")
    loc("#period").select_option("14")
    expect(loc("#period")).to_have_value("14")
    loc(".metric.critical").click()
    expect(loc("tbody tr")).to_have_count(6)
    loc("#query").fill("Production")
    expect(loc("tbody tr")).to_have_count(1)
    loc(".title").first.click()
    loc("[data-act=asset]").first.click()
    expect(loc(".focus")).to_contain_text("portal.atlas.test")
    loc("#mapSelect").select_option("192.0.2.17")
    expect(loc(".focus")).to_contain_text("192.0.2.17")
    page.keyboard.press("Control+k")
    loc("#global").fill("billing-service")
    expect(loc("#matches")).to_contain_text("billing-service")
    page.keyboard.press("Escape")
    loc(".switch").click()
    loc("#create input").fill("Test lab")
    loc("#create button").click()
    expect(loc(".switch")).to_contain_text("Test lab")
    loc(".heading [data-act=import]").click()
    loc("#upload input").set_input_files(EXAMPLES / "headers.txt")
    loc("#upload .primary").click()
    expect(loc("#error")).not_to_be_empty()
    loc("#upload input").set_input_files(EXAMPLES / "zap.json")
    loc("#upload .primary").click()
    expect(loc(".metric.active strong")).to_have_text("2")
    page.reload()
    expect(loc(".switch")).to_contain_text("Test lab")
    loc(".title").first.click()
    loc("#edit select").select_option("Resolved")
    loc("#edit textarea").fill("Reviewed <example>")
    loc("#edit .primary").click()
    expect(loc(".metric.resolved strong")).to_have_text("1")
    loc("[data-act=export]").click()
    with page.expect_download() as download:
        loc("[data-val=json]").click()
    data = json.loads(download.value.path().read_bytes())
    assert data["findings"][0]["note"] == "Reviewed <example>"
    loc("nav [data-val=headers]").click()
    loc("[name=asset]").fill("app.example.test")
    loc("[name=text]").fill((EXAMPLES / "headers.txt").read_text())
    loc("#headers .primary").click()
    expect(loc("tbody tr")).to_have_count(3)
    loc("nav [data-val=hash]").click()
    sample = EXAMPLES / "zap.json"
    loc("#hash input[type=file]").set_input_files(sample)
    loc("[name=expect]").fill(hashlib.sha256(sample.read_bytes()).hexdigest())
    loc("#hash button").click()
    expect(loc("#result")).to_contain_text("Checksum matches")
    for width in (1280, 768, 390):
        page.set_viewport_size({"width": width, "height": 850})
        for key in (
            "overview",
            "findings",
            "assets",
            "map",
            "reports",
            "history",
            "headers",
            "hash",
        ):
            if width <= 900:
                loc(".crumbs button").click()
            loc(f"nav [data-val={key}]").click()
            expect(loc(f"nav [data-val={key}]")).to_have_attribute("aria-current", "page")
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), (key, width)
    assert not errors, errors
    assert not external, external


def main():
    with tempfile.TemporaryDirectory() as tmp, sync_playwright() as p:
        proc = subprocess.Popen(
            [sys.executable, str(ROOT / "dist" / "CyBrew.pyz"), "gui", "--no-browser"],
            cwd=tmp,
            env=dict(os.environ, CYBREW_HOME=tmp),
            stdout=subprocess.PIPE,
            text=True,
        )
        try:
            proc.stdout.readline()
            proc.stdout.readline()
            url = proc.stdout.readline().strip()
            if not url.startswith("http://127.0.0.1:"):
                raise RuntimeError("Build the zip app with python tools/portable.py first.")
            browser = p.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH"))
            try:
                check(browser.new_page(), url)
            finally:
                browser.close()
            print("Browser workflow passed for the portable application.")
        finally:
            proc.terminate()
            proc.wait(timeout=10)
            proc.stdout.close()


if __name__ == "__main__":
    main()
