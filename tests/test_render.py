import pytest

from belljar_web import render as module


@pytest.mark.asyncio
async def test_risky_code_is_blocked_before_docker_execution(monkeypatch, tmp_path):
    (tmp_path / "state").mkdir()
    (tmp_path / "state/render-image.txt").write_text("sha256:" + "0" * 64)
    monkeypatch.setattr(module, "ROOT", tmp_path)

    async def fixture(url):
        return url, "<script>eval('bad')</script>", {}

    async def report(*args, **kwargs):
        return {"decision": "text_only", "complete": True, "_render_scripts": []}

    monkeypatch.setattr(module, "fetch", fixture)
    monkeypatch.setattr(module, "inspect", report)
    result = await module.render("https://example.com/")
    assert result["status"] == "blocked"


@pytest.mark.asyncio
async def test_missing_image_never_falls_back_to_host_browser(monkeypatch, tmp_path):
    monkeypatch.setattr(module, "ROOT", tmp_path)
    result = await module.render("https://example.com/")
    assert result["status"] == "unavailable"


@pytest.mark.asyncio
@pytest.mark.usefixtures('docker_required')
async def test_real_sandbox_executes_js_and_blocks_network(monkeypatch):
    async def fixture(url):
        return url, '''<main><p id="x">pending</p><p id="n">pending</p><p id="ua"></p><script>
        document.querySelector('#x').textContent='rendered locally';
        document.querySelector('#ua').textContent=navigator.userAgent;
        fetch('https://example.com').then(()=>document.querySelector('#n').textContent='LEAK')
        .catch(()=>document.querySelector('#n').textContent='network blocked');
        </script></main>''', {}

    monkeypatch.setattr(module, "fetch", fixture)
    result = await module.render("https://example.com/")
    assert result["status"] == "ok", result
    assert result["rendering"] == "offline_network_disabled"
    assert "rendered locally" in result["markdown"]
    assert "network blocked" in result["markdown"]
    from belljar_web.headers import USER_AGENT

    assert USER_AGENT in result["markdown"].replace("\\_", "_")
    assert "LEAK" not in result["markdown"]
