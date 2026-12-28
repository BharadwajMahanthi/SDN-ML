"""Browser regression check against a fresh local console with live observations off."""

import argparse
import threading
from pathlib import Path

from playwright.sync_api import sync_playwright

from local_server import server

SIZES = (
    (320, 640),
    (360, 760),
    (390, 844),
    (430, 932),
    (540, 720),
    (541, 720),
    (620, 480),
    (621, 800),
    (680, 760),
    (768, 800),
    (820, 1180),
    (941, 720),
    (1024, 768),
    (1051, 768),
    (1200, 800),
    (1360, 800),
    (1440, 900),
    (1600, 900),
    (1920, 1080),
)

BOUNDS = """() => {
  const errors = [];
  const containers = 'html,.labtools,.device-library,.dockbody,.inspector,.part-list,.creation,.files';
  for (const el of document.querySelectorAll(containers)) {
    if (el.scrollWidth > el.clientWidth + 1) errors.push(el.className || el.nodeName);
  }
  for (const button of document.querySelectorAll('.desk button:not([hidden])')) {
    if (button.clientWidth && (button.scrollHeight > button.clientHeight + 1 ||
        button.scrollWidth > button.clientWidth + 1)) errors.push(button.outerHTML.slice(0,65));
  }
  const [a,b] = [...document.querySelectorAll('.launch-actions button')].map(el=>el.getBoundingClientRect());
  if (a && Math.max(b.left-a.right, b.top-a.bottom) < 11.9) errors.push('launch spacing');
  for (const button of document.querySelectorAll('.part-list button')) {
    const box = button.getBoundingClientRect();
    for(const child of button.children) {
      const row = child.getBoundingClientRect();
      if(row.bottom>box.bottom+1 || row.top<box.top-1) errors.push('GPU card');
    }
  }
  return [...new Set(errors)];
}"""


def verify(browser, url):
    page = browser.new_page()
    page.set_default_timeout(5000)
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(url)
    page.wait_for_selector(".launch-actions")

    def layout(stage):
        print(f"Checking {stage}", flush=True)
        for width, height in SIZES:
            page.set_viewport_size({"width": width, "height": height})
            page.wait_for_function(
                "width => innerWidth === width", arg=width, polling=25
            )
            issues = page.evaluate(BOUNDS)
            if issues:
                errors.append((stage, width, issues))

    layout("blank")
    page.set_viewport_size({"width": 320, "height": 640})
    page.click("#jump")
    page.wait_for_selector('dialog a[href="#network"]')
    page.keyboard.press("Escape")
    page.set_viewport_size({"width": 1440, "height": 900})
    page.wait_for_selector('aside nav a[aria-current="page"]')
    page.click(".device-library [data-do=gpu]")
    count = page.locator(".part-list button").count()
    assert count > 0
    page.check("#fits-bay")
    assert 0 < page.locator(".part-list button:visible").count() < count
    assert (
        page.locator('.part-list button:visible:not([data-fits="true"])').count() == 0
    )
    page.uncheck("#fits-bay")
    layout("GPU")
    page.click("[data-do=expand]")
    layout("expanded")
    page.click("[data-do=expand]")
    page.click("button[data-pane=library]")
    page.click("[data-chassis=s24]")
    assert page.locator(".jacks button").count() == 24
    page.click('[data-jack="24"]')
    page.click("[data-do=expand]")
    page.fill("#svi-vlan", "10")
    page.fill("#svi-address", "10.1.0.1/24")
    page.click("[data-set=svi]")
    page.click("[data-set=routing]")
    page.click(".config-group [data-do=store]")
    assert page.input_value("#jack-select") == "24"
    page.click("[data-set=unsvi]")
    assert not page.locator("[data-set=unsvi]").count()
    page.click("[data-set=restore]")
    page.wait_for_selector("[data-set=unsvi]")
    layout("config")
    page.reload()
    page.select_option("#layout", "routers")
    page.wait_for_selector(".traffic #src")
    layout("routed traffic")
    for width in (320, 768, 1440):
        page.set_viewport_size({"width": width, "height": 800})
        assert page.locator("#src").evaluate("s=>s.clientWidth") >= 200
    assert not errors, errors[:12]
    print(f"{len(SIZES)} sizes × 5 panels, {count} GPU entries, switch restore OK")


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument("browser", choices=["webkit", "firefox", "chromium", "chrome"])
    args = cli.parse_args()
    with server(Path(__file__).resolve().parents[4], None, 0, True) as http:
        thread = threading.Thread(target=http.serve_forever, daemon=True)
        thread.start()
        try:
            with sync_playwright() as driver:
                engine = "chromium" if args.browser == "chrome" else args.browser
                browser = getattr(driver, engine).launch(
                    channel="chrome" if args.browser == "chrome" else None,
                    timeout=15000,
                )
                try:
                    verify(browser, f"http://127.0.0.1:{http.server_port}/#lab")
                finally:
                    browser.close()
        finally:
            http.shutdown()
            thread.join()


if __name__ == "__main__":
    main()
