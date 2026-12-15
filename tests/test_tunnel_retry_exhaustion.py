"""Offline certification of the reconnect budget and fail-closed status."""
import io
import time

from tunnel import Tunnel


class ExitedChild:
    def __init__(self):
        self.stdout = io.StringIO("https://sample.trycloudflare.com\n")

    def poll(self):
        return 1


def test_reconnect_budget_exhaustion(tmp_path):
    children = []

    def launch(command, **kwargs):
        child = ExitedChild()
        children.append(child)
        return child

    tunnel = Tunnel(launch=launch, locate=lambda _: str(tmp_path / "cloudflared"))
    try:
        tunnel.start("quick", 8000, True, retries=1, origin_alive=lambda: True)
        deadline = time.monotonic() + 10
        while tunnel.status()["failure"] != "process_exited" and time.monotonic() < deadline:
            time.sleep(0.02)
        tunnel._watcher.join(timeout=2)
        status = tunnel.status()
        assert status["failure"] == "process_exited"
        assert status["retries_used"] == 1
        assert not status["retrying"]
        assert not status["process_running"]
        assert status["public_url"] is None
        assert tunnel.quick_host() is None
        assert not tunnel._watcher.is_alive()
        assert len(children) == 2
    finally:
        tunnel.stop()
    assert tunnel.status()["mode"] == "local"
    status = tunnel.status()
    assert status["failure"] is None
    assert status["retries_used"] == 0
    assert not status["retrying"]
    assert not status["process_running"]
    assert status["public_url"] is None
    assert tunnel.quick_host() is None
