"""Optional Playwright checks against an already-running static integration host."""
import json
import sys
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def main():
    url = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8765/archive/"
    root = Path(__file__).resolve().parents[1]
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1440, "height": 1100})
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto(url, wait_until="networkidle")
        page.keyboard.press("Tab")
        expect(page.get_by_role("link", name="Skip to workbench")).to_be_focused()
        expect(page.get_by_role("heading", level=1)).to_contain_text("clearer view")
        # A second locale catches implicit locale formatting during hydration.
        foreign = browser.new_page(locale="de-DE")
        foreign.on("pageerror", lambda error: errors.append(str(error)))
        foreign.goto(url, wait_until="networkidle")
        expect(foreign.get_by_role("heading", level=1)).to_contain_text("clearer view")
        foreign.close()
        for screen in ["Archive Explorer", "Profile Inspector", "Validation Lab", "Integrity Studio", "Provenance / Reports", "Overview"]:
            page.get_by_role("navigation").get_by_role("button", name=screen, exact=True).click()
            expect(page.get_by_role("navigation").get_by_role("button", name=screen, exact=True)).to_have_attribute("aria-current", "page")
            expect(page.get_by_role("heading", level=1)).to_be_visible()
        page.locator('input[aria-label="Open archive directory"]').set_input_files(root / "fixtures" / "RUN-SYN-204")
        expect(page.get_by_role("status")).to_contain_text("Local archive loaded")
        page.get_by_role("navigation").get_by_role("button", name="Integrity Studio", exact=True).click()
        page.get_by_role("button", name="Record current baseline").click()
        expect(page.get_by_role("heading", name="All file bytes match the baseline.")).to_be_visible()
        page.get_by_role("button", name="Try corruption", exact=True).click()
        expect(page.get_by_role("heading", name="Content differs from baseline.")).to_be_visible()
        page.get_by_role("navigation").get_by_role("button", name="Validation Lab", exact=True).click()
        page.get_by_role("textbox", name="Search findings").fill("PRF-003")
        expect(page.get_by_role("button").filter(has_text="Measurements must be finite")).to_have_count(1)
        page.get_by_role("navigation").get_by_role("button", name="Provenance / Reports", exact=True).click()
        with page.expect_download() as downloaded:
            page.get_by_role("button", name="JSON report", exact=False).click()
        # Stream download bytes without persisting user data.
        download = downloaded.value
        assert download.suggested_filename == "archive-report.json"
        page.locator('input[aria-label="Open individual JSON records"]').set_input_files(
            {"name": "bad.json", "mimeType": "application/json", "buffer": b"\xff"}
        )
        expect(page.get_by_role("status")).to_contain_text("Input rejected")
        page.get_by_role("button", name="Reset sample", exact=True).click()
        page.set_viewport_size({"width": 390, "height": 844})
        for screen in ["Overview", "Archive Explorer", "Profile Inspector", "Validation Lab", "Integrity Studio", "Provenance / Reports"]:
            page.get_by_role("navigation").get_by_role("button", name=screen, exact=True).click()
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), screen
        assert not errors, json.dumps(errors)
        browser.close()
    print("PASS: navigation, keyboard, ingestion, validation, integrity, download and mobile layout")


if __name__ == "__main__":
    main()
