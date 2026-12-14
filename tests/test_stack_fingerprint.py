"""`vapt-stack-fingerprint` — identify and record the application technology stack.

Confirms the HTML/header detection logic (frontend framework + build tool, Express+Helmet
backend, web server, WAF) and that the worker output normalizes into one structured
technology_stack observation the Discovery tab can render.
"""
from __future__ import annotations

import json
import os
from importlib.machinery import SourceFileLoader

import pytest
from vapt_agents.normalize import normalize
from vapt_tools import REGISTRY

_WORKER = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "workers", "bin", "vapt-stack-fingerprint",
)
sf = SourceFileLoader("vapt_stack_fingerprint", _WORKER).load_module()

_VITE_HTML = (
    '<!doctype html><html><head><title>x</title>'
    '<script type="module" crossorigin src="/assets/index-DTI1r6c4.js"></script>'
    '<link rel="stylesheet" href="/assets/index-abc.css"></head>'
    '<body><div id="root"></div></body></html>'
)
_NEXT_HTML = '<html><body><div id="__next"></div><script src="/_next/static/x.js"></script></body></html>'


def test_detect_vite_react():
    fw, build, ev = sf._detect_frontend(_VITE_HTML, "createRoot react-dom vite vite vite")
    assert fw == "React"
    assert build == "Vite"
    assert ev


def test_detect_nextjs_not_misread_as_vite():
    fw, build, _ = sf._detect_frontend(_NEXT_HTML, "react-dom createRoot")
    assert build == "Next.js"          # the whole point: don't mislabel Next as Vite
    assert fw == "React"


def test_detect_backend_express_helmet():
    # Helmet's default header set + no x-powered-by still ⇒ Express
    headers = {
        "X-DNS-Prefetch-Control": "off", "X-Download-Options": "noopen",
        "X-Permitted-Cross-Domain-Policies": "none", "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "SAMEORIGIN", "X-XSS-Protection": "0",
        "X-RateLimit-Limit": "20",
    }
    backend, ev = sf._detect_backend(headers, "", "")
    assert backend == "Express (Node.js)"
    assert any("Helmet" in e for e in ev)


def test_detect_backend_express_404_signature():
    backend, ev = sf._detect_backend({}, "", "Cannot GET /nope")
    assert backend == "Express (Node.js)"


def test_detect_server_and_waf():
    server, waf = sf._detect_server({"Server": "cloudflare", "CF-RAY": "abc"})
    assert server == "cloudflare" and waf == "Cloudflare"
    server2, waf2 = sf._detect_server({"Server": "nginx/1.18.0"})
    assert server2 == "nginx/1.18.0" and waf2 == ""


def test_unreachable_target_is_graceful(monkeypatch):
    monkeypatch.setattr(sf, "_get", lambda *a, **k: None)
    rc = sf.main(["--target", "203.0.113.9"])
    assert rc == 0


def test_output_normalizes_with_structured_stack():
    sample = json.dumps({"findings": [{
        "type": "technology_stack", "severity": "info", "url": "https://x",
        "evidence": "Stack: React (Vite) / Express (Node.js) / nginx", "confirmed": True,
        "stack": {"frontend": "React", "build_tool": "Vite",
                  "frontend_label": "React (Vite)", "backend": "Express (Node.js)",
                  "server": "nginx", "waf": "", "url": "https://x", "host": "x"},
    }], "trace": []})
    obs = normalize("stack_fingerprint", [{"stdout": sample}])
    assert len(obs) == 1
    o = obs[0]
    assert o.title == "Technology stack: React (Vite) / Express (Node.js) / nginx"
    assert o.detail["backend"] == "Express (Node.js)"
    assert o.detail["build_tool"] == "Vite"
    assert o.detail["class"] == "technology_stack"


def test_registered_p1_recon_and_argv():
    spec = REGISTRY.get("stack_fingerprint")
    assert spec.policy_class.name.startswith("P1")
    argv = spec.build_argv({"target": "1.2.3.4", "host_header": "ex.com"})
    assert argv[-2:] == ["--host-header", "ex.com"]
    with pytest.raises(ValueError):
        spec.build_argv({"target": "1.2.3.4", "host_header": "ex.com; rm -rf /"})
