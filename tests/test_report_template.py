"""Report template: severity palette, page numbers, footer (no 'Default'),
findings-summary columns, blockers section, appendix endpoints table, methodology.
"""
from __future__ import annotations

from vapt_agents import report as R


def _data(**kw):
    d = R.ReportData(
        run_id="r", engagement_name="Eng", project_name=kw.get("project_name", "Default"),
        testing_mode="black_box", target_type="web", generated_at="2026-01-01",
    )
    d.findings_by_sev = kw.get("findings_by_sev", {s: [] for s in R.SEVERITY_ORDER})
    d.counts = {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    d.blockers = kw.get("blockers", [])
    d.discovered_endpoints = kw.get("discovered_endpoints", [])
    d.domains = kw.get("domains", ["http://localhost:3001"])
    return d


def test_report_severity_palette():
    html = R.render_html(_data(), title="t")
    for color in ("#6e0801", "#e61102", "#008504", "#0ac8f7"):
        assert color in html


def test_page_number_counter_present():
    html = R.render_html(_data(), title="t")
    assert "counter(page)" in html


def test_running_header_bar_present():
    # The red header bar repeats per page via a CSS running element.
    html = R.render_html(_data(), title="t")
    assert "run-header" in html
    assert "element(pageHeader)" in html
    assert "running(pageHeader)" in html


def test_no_inline_section_break_or_footer_divs():
    # Continuous flow: no manual page-break / inline footer divs remain.
    html = R.render_html(_data(), title="t")
    assert '<div class="section-break"></div>' not in html
    assert 'class="page-footer"' not in html


def test_footer_drops_default_project_name():
    html = R.render_html(_data(project_name="Default"), title="t")
    # The in-flow footer must not print the placeholder "Default".
    assert "<span>Default</span>" not in html


def test_findings_summary_has_no_affected_asset_column():
    html = R.render_html(_data(), title="t")
    assert "<th>Affected asset</th>" not in html


def test_findings_summary_cvss_is_integer_and_colored():
    crit = {"title": "SQLi", "severity": "critical", "cvss": 9.8, "cvss_vector": "",
            "framework_refs": {"cwe": ["CWE-89"]}, "observations": [], "target_url": "http://x"}
    html = R.render_html(_data(findings_by_sev={**{s: [] for s in R.SEVERITY_ORDER},
                                                "critical": [crit]}), title="t")
    import re
    m = re.search(r"5\. Findings summary.*?</table>", html, re.S)
    seg = m.group(0)
    assert "sev-critical" in seg          # colored severity
    assert "<td>10</td>" in seg           # 9.8 -> integer 10
    assert "." not in re.search(r"<td>(\d+(?:\.\d+)?)</td>\s*<td>CWE", seg).group(1)


def test_blockers_section_rendered():
    html = R.render_html(_data(blockers=["Coverage gap: csrf_probe: ran but did not complete"]),
                         title="t")
    assert "Testing constraints and blockers" in html
    assert "csrf_probe" in html


def test_appendix_endpoints_table():
    eps = ["http://localhost:3001/rest/products/search",
           "http://localhost:3001/rest/memories"]
    html = R.render_html(_data(discovered_endpoints=eps), title="t")
    assert "Endpoints discovered during the engagement" in html
    assert "/rest/products/search" in html and "/rest/memories" in html


def test_methodology_svg_padded_viewbox():
    svg = R._build_methodology_svg()
    assert svg.startswith("<svg") and 'viewBox="-14 -14' in svg
    # Larger, bold labels + circular number badges.
    assert 'font-weight="700"' in svg and "<circle" in svg
