"""Optional Playwright test. No browser dependency is used by the server."""
from itertools import count
from pathlib import Path
import sys
import threading
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

from contract import encode
from server import Server
from service import Service
from test_service import RESET, advisory


def inspect(page, origin, service, output):
    sequence = count()
    endpoints = set()
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.on("request", lambda request: endpoints.add(urlsplit(request.url).netloc))
    page.set_default_timeout(3000)

    def send(path, body, caller="feed"):
        status, response = service.request("POST", path, "Bearer " + caller,
                                           str(next(sequence)), encode(body))
        assert status in (200, 201, 204), response

    def snapshot(name):
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        if output:
            page.screenshot(path=output / (name + ".png"))

    def verify(eco=""):
        summary = service.view.fleet.summary()
        for field, value in summary.items():
            expect(find("summary-" + field.replace("_", "-"))).to_have_text(str(value))
        query = "limit=50" + ("&ecosystem=" + eco if eco else "")
        expected = service.view.fleet.exposures(None, query)["exposures"]
        expect(find("exposures").locator(":scope > *")).to_have_count(len(expected))
        actual = find("exposures").evaluate("""container => [...container.children].map(
            row => [row.dataset.testid, ...[...row.children].slice(2).map(
                cell => [cell.dataset.testid, cell.textContent])])""")
        for item, rendered in zip(expected, actual):
            tag = f"exposure-{item['deployment_id']}/{item['advisory_id']}"
            state = "exploited" if item["exploited"] else "overdue" if item["overdue"] else "open"
            assert rendered == [tag, [tag+"-package", item["ecosystem"] + " " + item["package"]],
                                [tag+"-version", item["version"]], [tag+"-due", str(item["fix_by"])],
                                [tag+"-state", state]], rendered

    send("/_test/reset", RESET)
    page.set_viewport_size({"width": 1280, "height": 800})
    page.goto(origin + "/dashboard")
    find = page.get_by_test_id
    token, open_button = find("dashboard-token"), find("dashboard-open")
    expect(page.locator('[data-testid^="summary-"]:visible,[data-testid^="exposure-"]:visible')).to_have_count(0)
    snapshot("access")
    token.fill("red")
    open_button.click()
    expect(find("dashboard-error")).to_be_visible()
    expect(find("summary-day")).to_be_hidden()
    snapshot("denied")
    token.fill("ops")
    open_button.click()
    expect(find("dashboard-error")).to_be_hidden()
    verify()
    snapshot("empty")

    packages = [dict(ecosystem=eco, package=name, version=v) for eco, name, v in [
        ("heron", "libz", "1.9"), ("wren", "renderer", "2.0.0-rc.2+exp.7"),
        ("plain", "cache", "1.4.0"), ("crane", "resolver", "1:2.1~rc1-1")]]
    for pair in packages:
        send("/releases", dict(pair, day=0))
    for i in range(60):
        pair = packages[i % 4]
        body = advisory(f"ADV-{i:03}", severity=[90, 45, 80][i % 3], fixed=None)
        send("/advisories", dict(body, ecosystem=pair["ecosystem"], package=pair["package"]))
    send("/deployments/d1/scans", dict(day=0, packages=packages), "scanner")
    send("/advisories/ADV-000/exploited", dict(day=11, since=2))
    send("/advisories/ADV-001/amendments", dict(day=11, severity=95))
    send("/acceptances", dict(day=11, until=14, deployment_id="d1", advisory_id="ADV-001"), "red")
    refresh, select = find("dashboard-refresh"), find("exposures-ecosystem")
    refresh.click()
    verify()
    expect(page.locator(".accepted")).to_have_text("Risk accepted through day 14")
    expect(find("exposure-d1/ADV-001-state")).to_have_text("open")
    snapshot("fleet")
    assert set(select.locator("option").evaluate_all("opts => opts.map(o => o.value)")) == {
        "", "heron", "wren", "crane", "plain"}
    for eco in ["heron", "plain", "crane", "wren"]:
        select.select_option(eco)
        verify(eco)
    page.set_viewport_size({"width": 375, "height": 812})
    snapshot("mobile")
    send("/advisories/ADV-001/exploited", dict(day=12))
    send("/advisories/ADV-005/withdrawal", dict(day=12))
    refresh.click()
    verify("wren")
    expect(find("exposure-d1/ADV-001-state")).to_have_text("exploited")
    snapshot("mobile-revised")
    expect(select).to_have_value("wren")
    expect(token).to_have_value("ops")
    token.fill("not-ops")
    refresh.click()
    expect(find("dashboard-error")).to_be_visible()
    expect(find("exposures")).to_be_hidden()
    expect(find("summary-risk")).to_be_hidden()
    snapshot("mobile-denied")
    # Hold a successful response until after the next attempt has failed.
    page.evaluate("""() => {
        const request = window.fetch;
        window.fetch = async (url, opts) => {
            if (url !== '/summary') return request(url, opts);
            window.fetch = request;
            const response = await request(url, {...opts, signal: undefined});
            await new Promise(resolve => window.resumeRequest = resolve);
            return response;
        };
    }""")
    token.fill("ops")
    open_button.click()
    expect(page.locator("#loading")).to_be_visible()
    expect(find("summary-day")).to_be_hidden()
    page.wait_for_function("typeof window.resumeRequest === 'function'")
    token.fill("invalid")
    open_button.click()
    expect(find("dashboard-error")).to_be_visible()
    page.evaluate("window.resumeRequest()")
    page.wait_for_function("document.getElementById('error').hidden === false")
    expect(find("summary-day")).to_be_hidden()
    token.fill("ops")
    open_button.click()
    verify("wren")
    assert not errors, errors
    assert endpoints == {urlsplit(origin).netloc}
    print("Desktop, mobile, empty, loading, rejected, refresh and filtered views verified")


if __name__ == "__main__":
    directory = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    if directory:
        directory.mkdir(parents=True, exist_ok=True)
    service = Service(":memory:")
    with Server(("127.0.0.1", 0), service) as server, sync_playwright() as playwright:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        browser = playwright.chromium.launch()
        try:
            inspect(browser.new_page(), f"http://127.0.0.1:{server.server_port}", service, directory)
        finally:
            browser.close()
            server.shutdown()
            service.db.close()
