"""Tests for the 1.1.0 dependency and toolchain update.

They pin down behaviour that changed upstream: FastAPI's telemetry hooks, the Python
floor, the per-platform llama.cpp build, and the runtime the bootstrap scripts fetch.
"""
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).parent))
from fakes import FakeModelServer, FakeEndpoint, StubGuardian, LOCAL  # noqa: E402


# ------------------------------------------------------------------ telemetry
def _recording_tracer():
    """A tracer provider that records every span started through it, as a monitoring
    agent installed on the machine would."""
    from opentelemetry import trace
    started = []

    class Rec(trace.NonRecordingSpan):
        pass

    class Tracer(trace.Tracer):
        def start_span(self, name, *a, **k):
            started.append(name)
            return Rec(trace.INVALID_SPAN_CONTEXT)

        def start_as_current_span(self, name, *a, **k):
            started.append(name)
            return trace.use_span(Rec(trace.INVALID_SPAN_CONTEXT))

    class Provider(trace.TracerProvider):
        def get_tracer(self, *a, **k):
            return Tracer()
    return Provider(), started


def test_fastapi_telemetry_never_sees_a_request(tmp_path, monkeypatch):
    """FastAPI's hooks would trace requests (and log request bodies, here prompts) to any
    provider present. Palisade turns every hook off."""
    pytest.importorskip("opentelemetry")
    import fastapi
    import palisade.server as srv
    from palisade import load_settings
    from palisade.audit import AuditLog
    if not srv.NO_TELEMETRY:
        pytest.skip("this FastAPI has no telemetry hooks")
    provider, started = _recording_tracer()

    control = fastapi.FastAPI(telemetry={"tracer_provider": provider})
    control.get("/x")(lambda: {"ok": True})
    TestClient(control).get("/x")
    assert started, "the recording provider must see a plain FastAPI app, or this test proves nothing"
    started.clear()

    monkeypatch.setenv("FASTAPI_OTEL_AUTO_CONFIGURE", "true")
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector.invalid:4318")
    monkeypatch.setattr(srv, "STATE_DIR", tmp_path / "state")
    monkeypatch.setattr(srv, "LOGS_DIR", tmp_path / "logs")
    from opentelemetry import trace
    monkeypatch.setattr(trace, "_TRACER_PROVIDER", provider, raising=False)
    app = srv.build_app(load_settings(), FakeEndpoint(FakeModelServer()), StubGuardian(server=FakeModelServer()),
                        "stub-base", AuditLog(tmp_path / "audit"))
    c = TestClient(app, base_url=LOCAL)
    c.get("/")
    assert c.post("/api/chat", json={"message": "hello"}).json()["decision"] == "answered"
    assert started == []
    assert c.get("/openapi.json").status_code == 404


# ------------------------------------------------------------------ Python floor
def test_old_python_gets_a_clear_message():
    code = ("import sys; sys.version_info = (3, 10, 14, 'final', 0); "
            "sys.path.insert(0, sys.argv[1]); import palisade")
    r = subprocess.run([sys.executable, "-c", code, str(ROOT)], capture_output=True, text=True)
    assert r.returncode != 0
    assert "needs Python 3.11 or newer" in r.stderr and "bootstrap" in r.stderr


def test_floor_is_consistent_everywhere():
    from palisade import MIN_PYTHON
    assert MIN_PYTHON == (3, 11)
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert '"3.11"' in ci and '"3.9"' not in ci
    for lock in ("requirements.lock", "requirements-dev.lock"):
        assert "--python-version 3.11" in (ROOT / lock).read_text(encoding="utf-8").splitlines()[1]
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "Python 3.9" not in readme


# ------------------------------------------------------------------ llama.cpp
def test_platform_tag_override():
    from palisade.fetch import tag_for
    lc = yaml.safe_load((ROOT / "config" / "models.yaml").read_text(encoding="utf-8"))["llama_cpp"]
    assert tag_for(lc, "macos-x64") == "b13171"
    assert tag_for(lc, "macos-arm64") == lc["tag"] == "b13368"
    assert set(lc.get("platform_tags", {})) <= set(lc["assets"])
    assert tag_for({"tag": "b1"}, "anything") == "b1"


def test_intel_mac_installs_its_own_build(tmp_path):
    """install_binaries must download, verify, and record the platform's own build."""
    script = r'''
import hashlib, json, io, tarfile, sys
from pathlib import Path
import palisade.fetch as f
from palisade import load_models, read_lock
from palisade.hardware import Host
m = load_models()
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w:gz") as t:
    for name, data in (("build/bin/llama-server", b"intel-server"), ("build/bin/libllama.dylib", b"lib")):
        ti = tarfile.TarInfo(name); ti.size = len(data); ti.mode = 0o755; t.addfile(ti, io.BytesIO(data))
arc = buf.getvalue()
m["llama_cpp"]["archive_sha256"]["macos-x64"] = hashlib.sha256(arc).hexdigest()
m["llama_cpp"]["server_sha256"]["macos-x64"] = hashlib.sha256(b"intel-server").hexdigest()
seen = []
def fake_download(url, dest, *a, **k):
    seen.append(url); Path(dest).parent.mkdir(parents=True, exist_ok=True); Path(dest).write_bytes(arc)
f._download = fake_download
f.install_binaries(Host("macos", "x64", 16, 4, "none", 0, "cpu", "macos-x64"), m)
lc = read_lock()["llama_cpp"]
print(json.dumps({"url": seen[0], "tag": lc["tag"]}))
'''
    import os
    env = dict(os.environ, PALISADE_DATA=str(tmp_path / "data"), PYTHONPATH=str(ROOT))
    r = subprocess.run([sys.executable, "-c", script], env=env, cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    import json
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out["tag"] == "b13171" and "/b13171/llama-b13171-bin-macos-x64.tar.gz" in out["url"]


def test_lockdown_flags_include_the_mcp_proxy():
    from palisade.runtime import LOCKDOWN_FLAGS
    for flag in ("--no-webui", "--no-slots", "--offline", "--no-agent", "--no-ui-mcp-proxy"):
        assert flag in LOCKDOWN_FLAGS


# ------------------------------------------------------------------ bootstrap
def _awk_field(key: str, field: str) -> str:
    prog = f'$0=="    {key}:"{{f=1;next}} f&&/{field}:/{{print $2; exit}}'
    return subprocess.run(["awk", prog, str(ROOT / "packaging" / "inputs.yaml")],
                          capture_output=True, text=True, check=True).stdout.strip()


@pytest.mark.skipif(sys.platform == "win32", reason="awk")
def test_bootstrap_reads_the_same_runtime_pins_as_the_installers():
    """bootstrap.sh parses inputs.yaml with awk. It must find exactly what the installers use."""
    inputs = yaml.safe_load((ROOT / "packaging" / "inputs.yaml").read_text(encoding="utf-8"))["python"]
    for key in ("macos-arm64", "macos-x64", "linux-x64", "windows-x64"):
        assert _awk_field(key, "name") == inputs["files"][key]["name"]
        assert _awk_field(key, "sha256") == inputs["files"][key]["sha256"]
    assert inputs["version"].startswith("3.14.")
    sh = (ROOT / "scripts" / "bootstrap.sh").read_text(encoding="utf-8")
    assert "--require-hashes" in sh
    ps = (ROOT / "scripts" / "bootstrap.ps1").read_text(encoding="utf-8")
    assert "Get-FileHash" in ps and "--require-hashes" in ps


def test_bootstrap_runs_on_the_oldest_shell_it_meets():
    """macOS ships Bash 3.2. A Bash 4 feature stopped 1.1.0's script on its first line there.
    The script must parse and stay inside what a plain POSIX shell understands."""
    import re
    import shutil
    sh = (ROOT / "scripts" / "bootstrap.sh").read_text(encoding="utf-8")
    code = "\n".join(l for l in sh.splitlines() if not l.lstrip().startswith("#"))
    for pattern in (r"\bshopt\b", r"(?m)^\s*source\s", r"\[\[", r"<<<", r"\bdeclare\b", r"\bmapfile\b",
                    r"\$\{\w+(,,|\^\^)", r"\breadarray\b", r"\|&", r"&>"):
        assert not re.search(pattern, code), pattern
    dash = shutil.which("dash")
    if dash:
        assert subprocess.run([dash, "-n", str(ROOT / "scripts" / "bootstrap.sh")]).returncode == 0
