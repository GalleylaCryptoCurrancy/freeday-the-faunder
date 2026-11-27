"""Smoke tests — no network, no targets. Run: python3 -m pytest tests/ -q
(or plain: python3 tests/test_smoke.py)"""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from freeday.gate import Gate
from freeday.planner import Runner
from freeday.report import generate
from freeday.scope import Scope
from freeday.store import Store


def make_scope(tmp):
    p = Path(tmp) / "scope.json"
    p.write_text('{"program":"T","allow":["example.com"],"deny":["admin.example.com"],"max_rate_per_min":45}')
    return Scope.load(str(p))


def test_scope_rules():
    s = make_scope(tempfile.mkdtemp())
    assert s.check("example.com")[0]
    assert s.check("https://api.example.com/x")[0]
    assert not s.check("admin.example.com")[0]      # deny wins
    assert not s.check("evil.com")[0]               # not in scope
    assert not s.check("")[0]                       # fail closed


def test_store_and_report_flow():
    tmp = tempfile.mkdtemp()
    st = Store(Path(tmp) / "t.db")
    a = st.add_asset("domain", "example.com")
    fid = st.add_finding("Test lead", "high", asset_id=a, source_tool="nuclei")
    assert st.findings(status="lead")[0]["id"] == fid
    assert generate(st, "T", Path(tmp) / "r") == []  # leads never render
    st.set_finding_status(fid, "verified")
    out = generate(st, "T", Path(tmp) / "r")
    assert len(out) == 1 and "Test lead" in out[0].read_text()


def test_planner_refuses_out_of_scope():
    tmp = tempfile.mkdtemp()
    st = Store(Path(tmp) / "t.db")
    r = Runner(make_scope(tmp), st, Gate(mode="auto"), Path(tmp))
    try:
        r.plan("https://notinscope.io")
        raise AssertionError("planner accepted an out-of-scope target")
    except PermissionError:
        pass


def test_gate_modes():
    g = Gate(mode="auto", approve_active=False)
    assert g.ask("probe", "example.com", active=False) is True
    assert g.ask("scan", "example.com", active=True) is False
    g2 = Gate(mode="auto", approve_active=True)
    assert g2.ask("scan", "example.com", active=True) is True


if __name__ == "__main__":
    test_scope_rules(); test_store_and_report_flow()
    test_planner_refuses_out_of_scope(); test_gate_modes()
    print("all smoke tests passed")
