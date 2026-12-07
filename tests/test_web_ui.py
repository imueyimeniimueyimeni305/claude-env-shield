import json
import threading
import urllib.request

from claude_env_shield.web_ui import start_dashboard_server


def test_local_web_dashboard_serves_html_and_redacted_apis(tmp_path):
    server = start_dashboard_server(port=0, open_browser=False, home=tmp_path)
    port = server.server_address[1]
    assert server.server_address[0] == "127.0.0.1"

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
            html = resp.read().decode("utf-8")
            assert resp.status == 200
            assert "claude-env-shield" in html

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/triage?code=529", timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert data["status_code"] == 529
            assert len(data["hypotheses"]) >= 1

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/identities", timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert "slots" in data

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/uninstall-audit", timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert "cli_binaries" in data
            assert "browser_sqlite_traces" in data
    finally:
        server.shutdown()
        server.server_close()
