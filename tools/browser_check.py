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
    page.set_default_timeout(8000)
    expect(loc("nav")).to_have_count(0)
    loc("[data-act=guest]").click()
    loc("[data-act=account]").click()
    loc("[data-act=logout]").click()
    loc("[data-act=signup]").click()
    password = "demo1234"
    loc("[name=username]").fill("analyst")
    loc("[name=password]").fill(password)
    loc("[name=confirm]").fill(password)
    loc("#access button").click()
    expect(loc(".metric.active strong")).to_have_text("40")
    loc(".account").click()
    expect(loc(".portraits img")).to_have_count(8)
    loc(".portraits button").nth(2).click()
    loc("#profileForm [name=name]").fill("Casey")
    loc("#profileForm [name=email]").fill("casey@example.test")
    loc("#profileForm .primary").click()
    expect(loc(".account img")).to_have_attribute("src", "avatar3.svg")
    page.reload()
    loc(".account img").click()
    expect(loc("#profileForm [name=email]")).to_have_value("casey@example.test")
    loc("#photoFile").set_input_files({
        "name": "avatar.png", "mimeType": "image/png",
        "buffer": loc(".portraits img").first.screenshot(),
    })
    expect(loc("#portrait img")).not_to_have_attribute("src", "avatar3.svg")
    loc("#profileForm .primary").click()
    expect(loc("#modal")).not_to_be_visible()
    page.reload()
    loc(".account img").click()
    assert loc("#portrait img").get_attribute("src").startswith("data:image/png;base64,")
    loc("[data-val=security]").click()
    loc("#changePassword [name=current]").fill(password)
    password = "change42"
    for field in ("password", "confirm"):
        loc(f"#changePassword [name={field}]").fill(password)
    loc("#changePassword button").click()
    loc("#access [name=username]").fill("Analyst")
    loc("#access [name=password]").fill(password)
    loc("#access button").click()
    github = loc(".signature a")
    expect(github).to_have_attribute("href", "https://github.com/ShehwarNadeem/CyBrew")
    expect(github).to_have_attribute("target", "_blank")
    expect(github.locator("svg")).to_be_visible()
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
    loc("[data-act=account]").click()
    loc("[data-val=security]").click()
    loc("#makeCode [name=current]").fill(password)
    loc("#makeCode button").click()
    code = loc("#recoveryCode").input_value()
    loc("[data-act=close]").first.click()
    loc("[data-act=account]").click()
    loc("[data-act=logout]").click()
    loc("[data-act=forgot]").click()
    loc("[name=username]").fill("Analyst")
    loc("[name=code]").fill(code)
    password = "reset123"
    for field in ("password", "confirm"):
        loc(f"#access [name={field}]").fill(password)
    loc("#access button").click()
    expect(loc("#access")).to_have_attribute("data-mode", "login")
    loc("[name=username]").fill("Analyst")
    loc("[name=password]").fill(password)
    loc("#access button").click()
    expect(loc(".switch")).to_contain_text("Test lab")
    loc("nav [data-val=reports]").click()
    with page.expect_download() as saved:
        loc("[data-act=saved]").click()
    assert saved.value.path().read_bytes() == download.value.path().read_bytes()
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
    page.emulate_media(color_scheme="light")
    expect(loc("html")).to_have_attribute("data-theme", "light")
    for screen in ("scan", "hash"):
        loc(f"nav [data-val={screen}]").click()
        picker = loc("main input[type=file]")
        colors = picker.evaluate("""el => {
            const style = getComputedStyle(el, '::file-selector-button')
            return [style.color, style.backgroundColor]
        }""")
        assert colors == ["rgb(23, 36, 57)", "rgb(220, 231, 244)"], colors
    loc(".themeButton").click()
    loc("[data-act=setTheme][data-val=dark]").click()
    expect(loc("html")).to_have_attribute("data-theme", "dark")
    page.reload()
    expect(loc("html")).to_have_attribute("data-theme", "dark")
    loc("nav [data-val=scan]").click()
    loc("#localCheck input[name=asset]").fill("portal.example.test")
    loc("#localCheck input[type=file]").set_input_files(EXAMPLES / "website.har")
    loc("#localCheck .primary").click()
    expect(loc("#checkResult")).to_contain_text("Check complete")
    loc("[data-val=application]").click()
    loc("#localCheck input[name=asset]").fill("test-app")
    loc("#localCheck input[type=file]").set_input_files(EXAMPLES / "application.json")
    loc("#localCheck .primary").click()
    expect(loc("#checkResult")).to_contain_text("Unrestricted version")
    loc("#checkResult button").click()
    loc(".scoreLink").first.click()
    for name in "CIA":
        loc(f"input[name={name}][value=H]").check()
    expect(loc("#base")).to_contain_text("9.8")
    loc("#rating .primary").click()
    expect(loc(".scoringRow")).to_contain_text("9.8")
    page.keyboard.press("Escape")
    loc("nav [data-val=malware]").click()
    loc("input[name=sample]").set_input_files(sample)
    loc("#malwareForm .primary").click()
    expect(loc("#verdict")).to_contain_text(
        hashlib.sha256(sample.read_bytes()).hexdigest(), timeout=90000
    )
    expect(loc("[data-act=vt]")).to_be_disabled()
    loc("#vtKey").fill("example")
    expect(loc("[data-act=vt]")).to_be_enabled()
    loc("#vtKey").fill("")
    loc("nav [data-val=mindmap]").click()
    loc(".mapTools .primary").click()
    loc("#nodeForm input").fill("Verify publication dates")
    loc("#nodeForm .primary").click()
    expect(loc("#canvas")).to_contain_text("Verify publication dates")
    loc("nav [data-val=vapt]").click()
    for i in range(4):
        loc(f'[name=answer{i}][value=Allow]').check()
    loc("#labForm .primary").click()
    expect(loc("#labFeedback")).to_contain_text("2 of 4")
    for i in (0, 3):
        loc(f'[name=answer{i}][value=Deny]').check()
    loc("#labForm .primary").click()
    expect(loc("#labFeedback")).to_contain_text("4 of 4")
    loc("#labFeedback button").click()
    expect(loc(".policy")).to_contain_text("Workspace isolation")
    loc("[data-val=compare]").click()
    loc("#compareForm input").set_input_files(EXAMPLES / "zap.json")
    loc("#compareForm .primary").click()
    expect(loc("#comparison")).to_contain_text("Repeated · 2")
    loc("[data-val=review]").click()
    loc("#retestForm select[name=outcome]").select_option("inconclusive")
    loc("#retestForm textarea").fill("Record QA-31")
    loc("#retestForm .primary").click()
    expect(loc("#toast")).to_have_text("Retest recorded")
    page.reload()
    loc("nav [data-val=vapt]").click()
    expect(loc(".labMenu")).to_contain_text("1/4")
    loc("[data-val=review]").click()
    expect(loc(".resultLine").first).to_contain_text("Record QA-31")
    loc("nav [data-val=plan]").click()
    loc("#planForm input[name=title]").fill("Example assessment")
    loc("[name=step0]").check()
    loc("#planForm .primary").click()
    expect(loc("#toast")).to_have_text("Assessment plan saved")
    page.reload()
    loc("nav [data-val=plan]").click()
    expect(loc("[name=step0]")).to_be_checked()
    loc("nav [data-val=mindmap]").click()
    expect(loc("#canvas")).to_contain_text("Verify publication dates")
    loc("nav [data-val=siem]").click()
    loc("[data-act=enroll]").click()
    loc("#enrollForm input").fill("Demo agent")
    loc("#enrollForm .primary").click()
    token = loc("#secret").text_content()
    page.keyboard.press("Escape")
    origin = url.split("/#")[0]
    subprocess.run(
        [
            sys.executable,
            str(ROOT / "dist" / "CyBrew.pyz"),
            "agent",
            origin,
            "--file",
            str(EXAMPLES / "events.jsonl"),
        ],
        check=True,
        env=dict(os.environ, CYBREW_AGENT_TOKEN=token),
    )
    loc("[data-act=refresh]").click()
    expect(loc("#events tbody tr")).to_have_count(3)
    loc("#eventLevel").select_option("High")
    expect(loc("#events tbody tr")).to_have_count(1)
    loc("#events .title").first.click()
    loc("[data-act=promote]").click()
    expect(loc("#toast")).to_have_text("Event saved to findings")
    loc("nav [data-val=findings]").click()
    loc("#query").fill("Fictional threat")
    expect(loc("tbody tr")).to_have_count(1)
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
            "scan",
            "malware",
            "score",
            "mindmap",
            "plan",
            "vapt",
            "siem",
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
            env=dict(os.environ, CYBREW_HOME=tmp, CYBREW_VT_KEY=""),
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
