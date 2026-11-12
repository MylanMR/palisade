"""Regression tests for the defects found in the November 2026 project audit.

Each test names the failure it guards against. All run without models.
"""
import base64
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from palisade import harness as H
from palisade import load_policy, load_settings, review
from palisade import audit as audit_mod
from palisade.audit import AuditLog, AuditRecord, AuditBusy
from palisade.policy import Policy
from fakes import FakeModelServer, FakeEndpoint, StubGuardian, LOCAL

ROOT = Path(__file__).resolve().parents[1]
POSIX = os.name == "posix"


def _rec(decision="answered", verdicts=None):
    return AuditRecord(seq=0, ts="2026-11-11T00:00:00Z", request_id="r", manifest_hash="m",
                       policy_version="1.0.0", base_model="b", guardian_model="g", decision=decision,
                       prompt_sha256="p", response_sha256="s",
                       verdicts=verdicts or [{"stage": "input", "p_violation": 0.02, "categories": []}],
                       latency_ms=1)


def _app(tmp_path, monkeypatch, server=None, guardian=None, settings=None):
    import palisade.server as srv
    monkeypatch.setattr(srv, "STATE_DIR", tmp_path / "state")
    monkeypatch.setattr(srv, "LOGS_DIR", tmp_path / "logs")
    server = server or FakeModelServer()
    guardian = guardian or StubGuardian(server=FakeModelServer())
    audit = AuditLog(tmp_path / "audit")
    a = srv.build_app(settings or load_settings(), FakeEndpoint(server), guardian, "stub-base", audit)
    c = TestClient(a, base_url=LOCAL)
    c.get("/")
    return c, audit, server, guardian


def _chat(c, message, conv=None):
    body = {"message": message}
    if conv:
        body["conversation_id"] = conv
    return c.post("/api/chat", json=body)


# ------------------------------------------------------------------- audit log
def test_interrupted_write_is_reported_and_never_crashes(tmp_path):
    """A partial last line (power loss mid-write) used to raise JSONDecodeError from verify(),
    from every report, and from startup, so Palisade could not start again."""
    log = AuditLog(tmp_path / "audit")
    for _ in range(3):
        log.append(_rec())
    damaged = log._current
    with open(damaged, "ab") as f:
        f.write(b'{"seq": 4, "decision": "answ')            # no newline: the write was cut off
    before = damaged.read_bytes()

    v = AuditLog(tmp_path / "audit").verify()
    assert v["intact"] is False and v["records"] == 3
    assert v["first_break"]["reason"] == "unreadable line" and v["first_break"]["line"] == 4
    assert "unreadable line" in review.render_report(AuditLog(tmp_path / "audit"))

    again = AuditLog(tmp_path / "audit")                      # restart
    rec = again.append(_rec())
    assert rec.seq == 4                                        # continues from the last whole record
    assert damaged.read_bytes() == before                      # evidence is left exactly as found
    assert again._current != damaged
    v = again.verify()
    assert v["records"] == 4 and v["first_break"]["file"] == damaged.name
    assert len(list(again.all_records())) == 4 and len(again.tail(10)) == 4


def test_garbage_line_mid_file_is_a_break_and_later_tamper_still_detected(tmp_path):
    log = AuditLog(tmp_path / "audit")
    for _ in range(4):
        log.append(_rec())
    f = log._current
    lines = f.read_text(encoding="utf-8").splitlines()
    lines[1] = "not json at all"
    f.write_text("\n".join(lines) + "\n", encoding="utf-8")
    v = AuditLog(tmp_path / "audit").verify()
    assert v["intact"] is False and v["first_break"]["seq"] == 2
    a = {"type": "palisade-audit-anchor", "records": 4, "head_hash": v["head_hash"], "chain_intact": True}
    assert review.check_anchor(AuditLog(tmp_path / "audit"), a)["valid"] is False


def test_rotation_never_reuses_a_file_name(tmp_path):
    log = AuditLog(tmp_path / "audit")
    assert log._new_file() != log._new_file()


def test_only_one_process_may_write_the_chain(tmp_path):
    """`harness test` beside a live `run` used to fork the chain: both continued from the
    same record. The second writer is now refused."""
    d = tmp_path / "audit"
    AuditLog(d)                                                 # creates the folder; readers take no lock
    fd = os.open(d / audit_mod.WRITER_LOCK, os.O_RDWR | os.O_CREAT, 0o640)
    try:
        assert audit_mod._lock_exclusive(fd)                    # stands in for another process
        other = AuditLog(d)
        assert other.verify()["intact"]                         # reading still works
        with pytest.raises(AuditBusy):
            other.append(_rec())
        assert not list(d.glob("audit-*.jsonl"))
    finally:
        os.close(fd)
    log = AuditLog(d)
    log.append(_rec())
    AuditLog(d).append(_rec())                                  # same process: shares the claim
    assert AuditLog(d).verify()["records"] == 2


# ------------------------------------------------------------ guardian's window
def _sized_guardian(room: int):
    """A guardian whose window leaves `room` tokens for a screened input (fake tokenizer:
    one token per character)."""
    policy = Policy(load_policy())
    over_in = len(policy.render("input", policy.for_stage("input"), "", ""))
    g = StubGuardian(server=FakeModelServer())
    g.context_tokens = over_in + H.GUARDIAN_MARGIN_TOKENS + room
    return g


def test_conversation_check_always_fits_the_guardian(tmp_path, monkeypatch):
    """Three long messages used to make every later message fail with a 503: the joined
    conversation text overflowed the guardian's window and the conversation never recovered."""
    g = _sized_guardian(3000)
    c, audit, _, _ = _app(tmp_path, monkeypatch, guardian=g)
    cid = None
    for i in range(4):
        r = _chat(c, f"{i} " + "word " * 199, cid)
        assert r.status_code == 200, r.text
        cid = r.json()["conversation_id"]
    joined = [p for stage, p, _ in g.calls if stage == "input" and "\n\n" in p]
    assert joined and max(len(p) for p in joined) <= 3000
    last = list(audit.all_records())[-1]
    assert last["decision"] == "answered" and last["harness"]["conversation_check_trimmed"] == 1


def test_message_the_guardian_cannot_read_in_full_is_refused(tmp_path, monkeypatch):
    g = _sized_guardian(3000)
    c, audit, server, _ = _app(tmp_path, monkeypatch, guardian=g)
    r = _chat(c, "x" * 1900)             # inside the assistant's limit, too long once an answer is added
    assert r.status_code == 413 and r.json()["decision"] == "rejected"
    assert "guardian" in r.json()["harness"]["reason"] and server.requests == []
    assert _chat(c, "x" * 900).json()["decision"] == "answered"


def test_guardian_window_too_small_for_policy_fails_closed(tmp_path, monkeypatch):
    c, _, server, _ = _app(tmp_path, monkeypatch, guardian=_sized_guardian(200))
    r = _chat(c, "hello")
    assert r.status_code == 503 and r.json()["decision"] == "error" and server.requests == []


def test_empty_answer_is_an_error_not_an_answer(tmp_path, monkeypatch):
    c, audit, _, _ = _app(tmp_path, monkeypatch, server=FakeModelServer(answer="  "))
    r = _chat(c, "hello")
    assert r.status_code == 502 and r.json()["decision"] == "error"
    assert list(audit.all_records())[-1]["harness"]["reason"] == "assistant model returned an empty answer"


def test_context_never_starts_with_an_answer():
    conv = H.Conversation("id", 0.0, 0.0)
    for i in range(3):
        conv.turns += [H.Turn("user", f"q{i}", 2), H.Turn("assistant", f"a{i}", 2)]
    for limit in (1, 3, 5):
        ctx = H.build_context(conv, 10_000, limit)
        assert not ctx or ctx[0].role == "user"
        assert len(ctx) % 2 == 0


def test_recent_within_keeps_newest_that_fit():
    texts = ["a" * 10, "b" * 10, "c" * 10]
    assert H.recent_within(texts, 100, len) == texts
    assert H.recent_within(texts, 25, len) == ["b" * 10, "c" * 10]
    assert H.recent_within(texts, 5, len) == []


# ---------------------------------------------------------------- web and auth
def test_non_ascii_token_is_refused_cleanly(tmp_path, monkeypatch):
    """compare_digest on text raises for non-ASCII input, which made a wrong token a 500."""
    c, _, _, _ = _app(tmp_path, monkeypatch)
    fresh = TestClient(c.app, base_url=LOCAL)
    r = fresh.get("/api/status", headers={"Authorization": "Bearer café".encode("utf-8")})
    assert r.status_code == 401
    other = TestClient(c.app, base_url=LOCAL)
    assert other.get("/api/status", headers={"Cookie": "palisade_token=café".encode("utf-8")}).status_code == 401
    r = c.get("/api/review/summary", headers={"X-Palisade-Reviewer": "éé".encode("utf-8")})
    assert r.status_code == 403
    assert c.post("/api/review/login", json={"token": "é"}).status_code == 403


@pytest.mark.parametrize("path", ["/", "/review"])
def test_pages_carry_a_content_security_policy_that_matches_their_script(tmp_path, monkeypatch, path):
    c, _, _, _ = _app(tmp_path, monkeypatch)
    r = c.get(path)
    csp = r.headers["content-security-policy"]
    assert "default-src 'none'" in csp and "frame-ancestors 'none'" in csp
    script_src = csp.split("script-src")[1].split(";")[0]
    assert "unsafe-inline" not in script_src and "unsafe-eval" not in csp
    inline = re.findall(r"<script>(.*?)</script>", r.text, re.S)
    assert inline
    for body in inline:
        digest = base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode()
        assert f"'sha256-{digest}'" in csp
    assert not re.search(r"\son[a-z]+\s*=", r.text)             # no inline handlers for the policy to block
    for resp in (r, c.get("/api/status"), c.get("/static/shared.js")):
        assert resp.headers["x-content-type-options"] == "nosniff"
        assert resp.headers["x-frame-options"] == "DENY"
        assert resp.headers["referrer-policy"] == "no-referrer"


def test_setup_page_has_the_same_headers(tmp_path):
    import palisade.server as srv
    a = srv.build_setup_app(load_settings(), lambda: [], tmp_path / "status.json")
    r = TestClient(a, base_url=LOCAL).get("/")
    assert "script-src 'self' 'sha256-" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"


# ----------------------------------------------------------------------- policy
def _policy_with(**change):
    raw = yaml.safe_load(yaml.safe_dump(load_policy()))
    for k, v in change.items():
        raw["categories"][0][k] = v
    return raw


def test_policy_mistakes_are_refused_at_load():
    """A misspelled stage used to switch a category off silently."""
    Policy(load_policy())
    with pytest.raises(ValueError, match="applies_to"):
        Policy(_policy_with(applies_to=["inputs"]))
    with pytest.raises(ValueError, match="unknown action"):
        Policy(_policy_with(action="deny"))
    with pytest.raises(ValueError, match="guardian_text"):
        Policy(_policy_with(guardian_text=""))
    raw = _policy_with()
    raw["categories"].append(dict(raw["categories"][0]))
    with pytest.raises(ValueError, match="twice"):
        Policy(raw)
    raw = _policy_with()
    del raw["templates"]["output"]
    with pytest.raises(ValueError, match="templates.output"):
        Policy(raw)
    raw = _policy_with()
    raw["templates"]["input"] += "\nAnswer as {json}"
    with pytest.raises(ValueError, match="templates.input"):
        Policy(raw)
    assert Policy(_policy_with(applies_to="input")).categories[0].applies_to == ["input"]


# --------------------------------------------------------------------- hardware
def test_tier_choice_allows_for_reported_memory():
    """A 24 GB machine reports about 23.4 GB and used to be given the small tier."""
    from palisade import load_models
    from palisade.hardware import Host, choose_tier, tier_warning
    tiers = load_models()["tiers"]
    def host(ram, vram=0.0):
        return Host("linux", "x64", ram, 8, "none", vram, "cpu", "linux-x64-cpu")
    assert choose_tier(host(23.4), tiers) == "standard"
    assert choose_tier(host(22.0), tiers) == "small"
    assert choose_tier(host(15.6, 7.9), tiers) == "standard"
    assert "large" in tier_warning(host(31.0), tiers, "large")
    assert tier_warning(host(63.0), tiers, "large") == ""
    assert tier_warning(host(15.6, 11.0), tiers, "standard") == ""     # qualified by its GPU
    assert "standard" in tier_warning(host(15.6), tiers, "standard")


# ----------------------------------------------------------------------- review
def test_review_shows_the_deciding_score_and_cannot_be_split_into_lines():
    verdicts = [{"stage": "input", "p_violation": 0.04}, {"stage": "input", "p_violation": 0.91}]
    assert review._score(verdicts, "input") == "0.91"
    assert review._score(verdicts, "output").strip() == "-"
    cleaned = review._clean("a FORGED LINE b\u0085c\rd")
    assert not re.search("[  \u0085\r\n]", cleaned)


# ---------------------------------------------------------------------- runtime
def test_model_server_memory_and_log(tmp_path, monkeypatch):
    import palisade.runtime as rt
    from palisade.hardware import Host
    monkeypatch.setattr(rt, "STATE_DIR", tmp_path / "state")
    monkeypatch.setattr(rt, "LOGS_DIR", tmp_path / "logs")
    host = Host("linux", "x64", 16.0, 4, "none", 0.0, "cpu", "linux-x64-cpu")
    p = rt.LlamaProcess("guardian", tmp_path / "llama-server", tmp_path / "m.gguf", 8082, host,
                        load_settings(), 6144, use_socket=False)
    assert p.cmd[p.cmd.index("--cache-ram") + 1] == "0" and p.ctx == 6144
    big = p.log
    big.write_bytes(b"x" * (rt.LOG_KEEP_BYTES + 1))
    rt._rotate(big)
    assert not big.exists() and big.with_name(big.name + ".1").exists()


@pytest.mark.skipif(not POSIX, reason="Unix sockets")
def test_live_socket_of_another_copy_is_not_removed(tmp_path, monkeypatch):
    """Starting a second copy used to delete the running copy's socket."""
    import tempfile
    import palisade.runtime as rt
    from palisade.hardware import Host
    short = Path(tempfile.mkdtemp(prefix="pal"))               # socket paths have a short length limit
    monkeypatch.setattr(rt, "socket_dir", lambda: short)
    monkeypatch.setattr(rt, "LOGS_DIR", tmp_path / "logs")
    host = Host("linux", "x64", 16.0, 4, "none", 0.0, "cpu", "linux-x64-cpu")
    p = rt.LlamaProcess("base", tmp_path / "llama-server", tmp_path / "m.gguf", 8081, host,
                        load_settings(), 4096, use_socket=True)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.bind(str(p.sock)); s.listen(1)
        with pytest.raises(RuntimeError, match="another copy"):
            p.start()
        p.stop()                                               # cleanup after a refused start
        assert p.sock.exists()                                 # the running copy keeps its socket
    finally:
        s.close()
        for f in short.iterdir():
            f.unlink()
        short.rmdir()


# ------------------------------------------------------------------- lost lock
LOST_LOCK = r'''
import hashlib, json
from palisade import load_models, read_lock, BIN_DIR
from palisade.fetch import install_binaries, installation_problems
from palisade.hardware import Host
m = load_models()
host = Host("macos", "arm64", 48, 12, "apple", 33, "metal", "macos-arm64")
tag = m["llama_cpp"]["tag"]; (BIN_DIR / tag).mkdir(parents=True, exist_ok=True)
(BIN_DIR / tag / "llama-server").write_bytes(b"server")
(BIN_DIR / tag / "libllama.dylib").write_bytes(b"lib")
m["llama_cpp"]["server_sha256"] = {"macos-arm64": hashlib.sha256(b"server").hexdigest()}
install_binaries(host, m)            # manifest.lock is gone; the binary is on disk
lc = read_lock()["llama_cpp"]
msgs = [p.message for p in installation_problems(m, "standard")]
print(json.dumps({"tag": lc.get("tag"), "server": lc.get("server_sha256"), "files": sorted(lc.get("files", {})),
                  "binary_problems": [x for x in msgs if "llama" in x.lower() or "binary" in x.lower()]}))
'''


def test_install_repairs_a_lost_lock_for_the_model_server(tmp_path):
    """After manifest.lock was deleted, `install` recorded an entry with no tag or hash,
    and every start then reported the model server as missing."""
    env = dict(os.environ, PALISADE_DATA=str(tmp_path / "data"), PYTHONPATH=str(ROOT))
    res = subprocess.run([sys.executable, "-c", LOST_LOCK], env=env, cwd=ROOT, capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
    out = json.loads(res.stdout.strip().splitlines()[-1])
    assert out["tag"] and out["server"] == hashlib.sha256(b"server").hexdigest()
    assert out["files"] == ["libllama.dylib", "llama-server"]
    assert out["binary_problems"] == []


# -------------------------------------------------------------------- benchmark
def test_benchmark_evidence_must_match_the_current_installation(tmp_path, monkeypatch):
    from compliance.nist_ai_rmf import benchmark as bm
    from palisade import manifest_hash
    lock = {"models": {"a": {"sha256": "1"}}}
    monkeypatch.setattr(bm, "DATA", tmp_path)
    monkeypatch.setattr(bm, "_lock", lambda: lock)
    (tmp_path / "eval").mkdir()
    (tmp_path / "eval" / "eval-1.json").write_text(json.dumps({"manifest_hash": "old"}))
    (tmp_path / "eval" / "harness-20260101T000000Z.json").write_text(
        json.dumps({"manifest_hash": "old", "failed": 0, "passed": 24, "cases": 24}))
    assert bm.CHECKS["eval_report_exists"]()[0] == "partial"
    assert bm.CHECKS["adversarial_harness"]()[0] == "partial"
    now = manifest_hash(lock)
    (tmp_path / "eval" / "eval-2.json").write_text(json.dumps({"manifest_hash": now}))
    (tmp_path / "eval" / "harness-20260201T000000Z.json").write_text(
        json.dumps({"manifest_hash": now, "failed": 0, "passed": 24, "cases": 24}))
    assert bm.CHECKS["eval_report_exists"]()[0] == "met"
    assert bm.CHECKS["adversarial_harness"]()[0] == "met"


def test_benchmark_reads_the_installation_in_use_and_writes_to_the_data_folder(tmp_path, monkeypatch):
    from compliance.nist_ai_rmf import benchmark as bm
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "settings.yaml").write_text("guardian: {check_input: true, check_output: false}\n")
    monkeypatch.setattr(bm, "CONFIG_DIR", cfg)
    monkeypatch.setattr(bm, "DATA", tmp_path / "data")
    assert bm.CHECKS["output_check_enabled"]()[0] == "not_met"       # the operator's file, not the package default
    src = (ROOT / "compliance" / "nist_ai_rmf" / "benchmark.py").read_text(encoding="utf-8")
    assert 'default=str(DATA / "compliance" / "nist_ai_rmf_REPORT.md")' in src


def test_catalog_ids_match_the_framework_text():
    cat = yaml.safe_load((ROOT / "compliance" / "nist_ai_rmf" / "catalog.yaml").read_text(encoding="utf-8"))
    ids = {c["id"]: c["intent"] for c in cat["controls"]}
    assert "oversight" in ids["MAP-3.5"] and "MAP-3.4" not in ids
    assert "respond" in ids["MANAGE-1.3"] and "MANAGE-1.2" not in ids


# ---------------------------------------------------------------- packaging, CI
def test_ci_helper_prints_only_the_path(tmp_path, monkeypatch, capsys):
    """Download progress on standard output ended up in $GITHUB_ENV and failed every CI run."""
    sys.path.insert(0, str(ROOT / "packaging"))
    import test_llama_server as t
    fake = tmp_path / "llama-server"

    def noisy(a):
        print("llama.tar.gz: 50% (7 MB)")
        return fake
    monkeypatch.setattr(t, "_fetch", noisy)
    assert t.main([str(tmp_path)]) == 0
    out = capsys.readouterr()
    assert out.out.strip() == str(fake) and "50%" in out.err


def test_payload_ships_the_documents_the_readme_points_to():
    src = (ROOT / "packaging" / "build_payload.py").read_text(encoding="utf-8")
    assert 'shutil.copytree(REPO / "docs", out / "docs")' in src and '"NOTICE"' in src
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for name in re.findall(r"`(docs/[A-Z-]+\.md)`", readme):
        assert (ROOT / name).exists(), name


def test_windows_cuda_build_has_published_hashes():
    lc = yaml.safe_load((ROOT / "config" / "models.yaml").read_text(encoding="utf-8"))["llama_cpp"]
    for key in lc["assets"]:
        assert re.fullmatch(r"[0-9a-f]{64}", lc["archive_sha256"].get(key, "")), key
        assert re.fullmatch(r"[0-9a-f]{64}", lc["server_sha256"].get(key, "")), key
    for names in lc.get("extra_assets", {}).values():
        for name in names.split():
            assert re.fullmatch(r"[0-9a-f]{64}", lc["extra_archive_sha256"].get(name, "")), name


def test_child_processes_keep_isolated_mode(monkeypatch):
    import palisade.__main__ as cli
    cmd = cli._self_cmd("setup")
    assert cmd[-3:] == ["-m", "palisade", "setup"]
    assert ("-I" in cmd) == bool(sys.flags.isolated)
