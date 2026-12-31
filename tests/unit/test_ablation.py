from __future__ import annotations

from audit_lab.ablation import all_guards_effective, render_ablation_markdown, run_ablation_suite


def test_ablation_suite_proves_all_guards_effective() -> None:
    rows = run_ablation_suite()
    assert len(rows) == 8
    ids = {row.guard_id for row in rows}
    assert {"oci_latent_layer_scan", "process_group_killpg", "json_depth_limit"} <= ids
    assert all_guards_effective(rows) is True
    md = render_ablation_markdown(rows)
    assert "| Guard | Attack |" in md
    assert "`BLOCKED`" in md and "`BYPASSED`" in md
