# Copyright 2026 Alibaba Cloud
# Licensed under the Apache License, Version 2.0.
"""Offline regression tests for reportgen JSON validation and semantic binding."""

import json

import pytest

from reportgen import ReportError, Row
from reportgen.loaders import conversation_hash, l1, l2, l3, legacy_l1, legacy_l2
from reportgen.model import digest
from reportgen.render import report
from reportgen.semantic import attach


def _save(path, document):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _l1_row(**overrides):
    case = {"id": "fixture", "domain": "json", "mode": "direct-default", "input": "original"}
    return {"case": case, "output": "short", "tokens_before": 10, "tokens_after": 5} | overrides


def _l2_doc(*, entry_overrides=None, **row_overrides):
    raw = {
        "sample_id": "fixture",
        "input": "original",
        "output": "short",
        "tokens_before": 10,
        "tokens_after": 5,
        "latency_s": 0.01,
        "entry": {"post_tool": {"disposition": "applied"}},
    } | row_overrides
    entry = {"side": "tokenless", "mode": "default", "category": "json", "row": raw}
    return {"rows": [entry | (entry_overrides or {})]}


def _l3_doc(**overrides):
    scenario = {
        "suite": "scenario",
        "scenario": "fixture",
        "content_type": "json",
        "tokens_before": 10,
        "tokenless_rate": 0.5,
        "tokenless_ms": 1,
        "tokenless_retention": [1, 1],
        "tokenless_entry_points": ["PostTool json"],
    } | overrides
    return {"scenarios": [scenario]}


def _semantic_fixture(tmp_path, *, unit_overrides=None, stats_overrides=None, omit_comp=False):
    in_hash, out_hash = digest("original"), digest("short")
    row = Row(
        "l1",
        "tokenless",
        "direct-default",
        "fixture",
        "json",
        10,
        5,
        in_hash,
        out_hash,
        "syn",
    )
    ident = {"row_id": "syn/fixture", "side": "tokenless", "variant": "direct-default"}
    unit = ident | {"original": in_hash, "compressed": out_hash} | (unit_overrides or {})
    if omit_comp:
        unit.pop("compressed", None)
    conds = {"inline": {"missing_pairs": 0, "semantic_retention": {"pooled": 0.85}}}
    stats_row = ident | {"conditions": conds} | (stats_overrides or {})
    directory = tmp_path / "scores"
    _save(directory / "plan.json", {"layer": "l1", "units": [unit]})
    _save(directory / "stats.json", {"layer": "l1", "rows": [stats_row]})
    return row, directory


@pytest.mark.parametrize("loader", [l1, l2, l3])
@pytest.mark.parametrize("payload", [[], "bad", 123, None, True])
def test_loaders_reject_non_object_json_roots(tmp_path, loader, payload):
    with pytest.raises(ReportError):
        loader(_save(tmp_path / "input.json", payload))


def test_legacy_loaders_reject_malformed_containers(tmp_path):
    cases = [
        (l1, legacy_l1, []),
        (l1, legacy_l1, {"legacy_estimates": []}),
        (l1, legacy_l1, {"legacy_estimates": {"canonical": []}}),
        (l1, legacy_l1, {"canonical": []}),
        (l1, legacy_l1, {"canonical": {"response": "bad"}}),
        (l2, legacy_l2, []),
        (l2, legacy_l2, {"summary": [], "categories": []}),
        (l2, legacy_l2, {"summary": {"mode": 123}, "categories": []}),
        (l2, legacy_l2, {"categories": ["bad"]}),
        (l2, legacy_l2, {"categories": [{"category": "json", "tokenless": "bad"}]}),
    ]
    for index, (loader, legacy_fn, payload) in enumerate(cases):
        with pytest.raises(ReportError):
            loader(_save(tmp_path / f"legacy-{index}.json", payload))
        with pytest.raises(ReportError):
            legacy_fn(payload)


def test_l1_validation_null_fallbacks_and_mechanism_string(tmp_path):
    with pytest.raises(ReportError, match="缺少 rows"):
        l1(_save(tmp_path / "l1-empty.json", {}))

    bad_docs = [
        {"component_domains": [], "rows": []},
        {"rows": "not-a-list"},
        {"rows": [{"case": [], "sample_id": "s1"}]},
        {"rows": [{"case": "bad", "sample_id": "s1"}]},
        {"rows": [{"case": {"id": None}}]},
        {"rows": [_l1_row(mechanism=123)]},
        {"rows": [_l1_row(disposition=123)]},
        {"rows": [_l1_row(retention_form=[])]},
    ]
    for index, doc in enumerate(bad_docs):
        with pytest.raises(ReportError):
            l1(_save(tmp_path / f"l1-bad-{index}.json", doc))

    in_hash, out_hash = digest("fallback input"), digest("fallback output")
    fallback_row = {
        "case": {"id": None, "mode": None, "domain": None, "input": None},
        "sample_id": "fallback-id",
        "mode": "direct-default",
        "domain": "json",
        "input": "fallback input",
        "output": "fallback output",
        "input_sha256": None,
        "payload_hash": in_hash,
        "output_sha256": None,
        "output_hash": out_hash,
        "mechanism": None,
        "entry": "json_cleanup",
        "tokens_before": 10,
        "tokens_after": 5,
    }
    doc = {"set": None, "component_domains": {"set": "inner-set", "rows": [fallback_row]}}
    row = l1(_save(tmp_path / "l1-fb.json", doc))[0]
    assert (row.dataset, row.sample, row.mode, row.category) == (
        "inner-set",
        "fallback-id",
        "direct-default",
        "json",
    )
    assert (row.input_hash, row.output_hash, row.mechanism) == (in_hash, out_hash, "json_cleanup")

    hash_only = {
        "component_domains": None,
        "rows": [
            {
                "case": {"id": "hash-only"},
                "input_sha256": None,
                "payload_hash": in_hash,
                "output_sha256": None,
                "output_hash": out_hash,
            }
        ],
    }
    hash_row = l1(_save(tmp_path / "l1-hash.json", hash_only))[0]
    assert (hash_row.input_hash, hash_row.output_hash) == (in_hash, out_hash)

    null_row = _l1_row(mechanism=None, entry=None, disposition=None, retention_form=None)
    null_rows = l1(_save(tmp_path / "l1-null.json", {"rows": [null_row]}))
    assert null_rows[0].mechanism == "unknown" and "原测量未提供已知处理标记" in report(null_rows)


def test_l2_l3_and_conversation_hash_validation_and_operations(tmp_path):
    l2_null = _l2_doc(
        entry_overrides={"entry_kind": None},
        entry={"post_tool": {"disposition": None, "recoverability": None}},
    )
    l2_rows = l2(_save(tmp_path / "l2-null.json", l2_null))
    assert l2_rows[0].mechanism == "ContentRouter" and "原测量未提供已知处理标记" in report(l2_rows)

    bad_l2 = [
        {"rows": "not-a-list"},
        _l2_doc(entry_overrides={"entry_kind": 123}),
        _l2_doc(entry="bad"),
        _l2_doc(entry=[]),
        _l2_doc(entry={"post_tool": "bad"}),
        _l2_doc(entry={"post_tool": []}),
        _l2_doc(entry={"post_tool": {"applied_operations": "json_cleanup"}}),
        _l2_doc(entry={"post_tool": {"applied_operations": [123]}}),
        _l2_doc(latency_basis=["in-process"]),
    ]
    for index, doc in enumerate(bad_l2):
        with pytest.raises(ReportError):
            l2(_save(tmp_path / f"l2-bad-{index}.json", doc))

    for payload in ([], None, {"messages": None}, {"messages": "bad"}, {"messages": ["bad"]}):
        with pytest.raises(ReportError):
            conversation_hash(payload)

    bad_l3 = [
        {"summary": [], "scenarios": _l3_doc()["scenarios"]},
        _l3_doc(tokenless_lifecycle="bad"),
        _l3_doc(tokenless_lifecycle=[]),
        _l3_doc(tokenless_lifecycle={"operations": "json_cleanup"}),
        _l3_doc(tokenless_lifecycle={"operations": [123]}),
        _l3_doc(headroom_strategies="router"),
        _l3_doc(headroom_strategies=[123]),
    ]
    for index, doc in enumerate(bad_l3):
        with pytest.raises(ReportError):
            l3(_save(tmp_path / f"l3-bad-{index}" / "report.json", doc))

    base_lc = {
        "suite": "scenario",
        "scenario": "fixture",
        "side": "tokenless",
        "mode_id": "unknown",
        "input": {"messages": []},
    }
    bad_lc = [
        123,
        None,
        {"rows": "bad"},
        {"rows": None},
        {"rows": ["bad"]},
        {"rows": [base_lc | {"suite": ["unhashable"]}]},
        {"rows": [base_lc | {"input": "bad"}]},
        {"rows": [base_lc | {"output": "bad"}]},
        {"rows": [base_lc | {"input": {"messages": ["bad"]}}]},
    ]
    for index, lc in enumerate(bad_lc):
        report_path = _save(tmp_path / f"l3-lc-{index}" / "report.json", _l3_doc())
        _save(report_path.with_name("lifecycle.json"), lc)
        with pytest.raises(ReportError):
            l3(report_path)

    valid_l2 = _l2_doc(
        entry={"post_tool": {"disposition": "applied", "applied_operations": ["json_cleanup"]}}
    )
    assert l2(_save(tmp_path / "l2-ok.json", valid_l2))[0].mechanism == "json_cleanup"
    valid_l3 = _l3_doc(
        tokenless_lifecycle={"operations": ["json_cleanup"]}, headroom_strategies=["router"]
    )
    rows = l3(_save(tmp_path / "l3-ok" / "report.json", valid_l3))
    assert rows[0].mechanism == "json_cleanup" and rows[1].mechanism == "router"


def test_l3_list_lifecycle_skips_null_input_and_hashes_valid_entries(tmp_path):
    report_path = _save(tmp_path / "l3-list" / "report.json", _l3_doc())
    input_doc = {"messages": [{"role": "user", "content": "original"}]}
    output_doc = {"messages": [{"role": "assistant", "content": "short"}]}
    lifecycle = [
        {
            "suite": "scenario",
            "scenario": "fixture",
            "side": "tokenless",
            "mode_id": "unknown",
            "input": None,
        },
        {
            "suite": "scenario",
            "scenario": "fixture",
            "side": "tokenless",
            "mode_id": "unknown",
            "input": input_doc,
            "output": output_doc,
        },
    ]
    _save(report_path.with_name("lifecycle.json"), lifecycle)
    rows = l3(report_path)
    assert rows[0].input_hash == conversation_hash(input_doc)
    assert rows[0].output_hash == conversation_hash(output_doc)


@pytest.mark.parametrize("bad_mode", [123, ["recovery"], True, ""])
def test_l3_rejects_invalid_tokenless_mode(tmp_path, bad_mode):
    summary_doc = _l3_doc() | {"summary": {"tokenless_mode": bad_mode}}
    with pytest.raises(ReportError, match="tokenless_mode"):
        l3(_save(tmp_path / "summary-mode" / "report.json", summary_doc))

    report_path = _save(tmp_path / "lc-mode" / "report.json", _l3_doc())
    _save(report_path.with_name("lifecycle.json"), {"rows": [], "tokenless_mode": bad_mode})
    with pytest.raises(ReportError, match="tokenless_mode"):
        l3(report_path)


def test_l3_accepts_matching_string_tokenless_mode(tmp_path):
    report_path = _save(
        tmp_path / "valid-mode" / "report.json",
        _l3_doc() | {"summary": {"tokenless_mode": "recovery"}},
    )
    _save(report_path.with_name("lifecycle.json"), {"rows": [], "tokenless_mode": "recovery"})
    rows = l3(report_path)
    assert rows[0].mode == "recovery"


def test_semantic_validation_hashes_metrics_and_empty_conditions(tmp_path, capsys):
    bad_docs = [
        ([], {"layer": "l1", "rows": []}),
        ({"layer": "l1", "units": []}, []),
        ({"layer": "l1", "units": None}, {"layer": "l1", "rows": []}),
        ({"layer": "l1", "units": ["bad"]}, {"layer": "l1", "rows": []}),
        ({"layer": "l1", "units": []}, {"layer": "l1", "rows": None}),
        ({"layer": "l1", "units": []}, {"layer": "l1", "rows": ["bad"]}),
    ]
    for index, (plan_doc, stats_doc) in enumerate(bad_docs):
        directory = tmp_path / f"docs-{index}"
        _save(directory / "plan.json", plan_doc)
        _save(directory / "stats.json", stats_doc)
        with pytest.raises(ReportError):
            attach([], [("l1", directory)])

    bad_units = [
        {"row_id": ["unhashable"]},
        {"side": 123},
        {"variant": ""},
        *(
            {field: bad}
            for field in ("original", "compressed")
            for bad in (["unhashable"], "A" * 64, "g" * 64, "short")
        ),
    ]
    for index, overrides in enumerate(bad_units):
        row, directory = _semantic_fixture(tmp_path / f"unit-{index}", unit_overrides=overrides)
        with pytest.raises(ReportError):
            attach([row], [("l1", directory)])

    metric_fields = (
        "semantic_retention",
        "task_retention",
        "task_solve_original",
        "task_solve_compressed",
        "accuracy_original",
        "latency_paired_diff_s",
        "mcnemar",
    )
    bad_stats = [
        {"row_id": ["unhashable"]},
        {"side": None},
        {"conditions": []},
        {"conditions": None},
        {"conditions": {"inline": "bad"}},
        *({"conditions": {"inline": {"missing_pairs": 0, f: []}}} for f in metric_fields),
        {"conditions": {"inline": {"missing_pairs": 0, "semantic_retention": "bad"}}},
    ]
    for index, overrides in enumerate(bad_stats):
        row, directory = _semantic_fixture(tmp_path / f"stats-{index}", stats_overrides=overrides)
        with pytest.raises(ReportError):
            attach([row], [("l1", directory)])

    for omit_comp in (True, False):
        row, directory = _semantic_fixture(
            tmp_path / f"no-comp-{omit_comp}",
            unit_overrides={"compressed": None},
            omit_comp=omit_comp,
        )
        attach([row], [("l1", directory)])
        assert row.semantic == {}
    capsys.readouterr()

    row, empty_dir = _semantic_fixture(tmp_path / "empty", stats_overrides={"conditions": {}})
    attach([row], [("l1", empty_dir)])
    err = capsys.readouterr().err
    assert row.semantic == {} and row.unbound_score_directories == [("l1", 1)]
    assert "L1 模型目录 1" in err and "未绑定" in err
    assert "## 未绑定的模型测题证据" in report([row])

    inc_row, inc_dir = _semantic_fixture(
        tmp_path / "incomplete", stats_overrides={"conditions": {"inline": {"missing_pairs": 1}}}
    )
    attach([inc_row], [("l1", inc_dir)])
    assert inc_row.semantic == {} and inc_row.unbound_score_directories == []
    assert capsys.readouterr().err == ""
    assert "模型测题作答不完整，保持率不作为完整成绩" in inc_row.notes


def test_semantic_rejects_unbound_stats_row_and_empty_condition_name(tmp_path):
    row, missing_dir = _semantic_fixture(
        tmp_path / "missing-unit", stats_overrides={"row_id": "syn/other"}
    )
    with pytest.raises(ReportError, match="不能绑定实际输入"):
        attach([row], [("l1", missing_dir)])

    row, empty_name_dir = _semantic_fixture(
        tmp_path / "empty-cond-name",
        stats_overrides={"conditions": {"": {"missing_pairs": 0}}},
    )
    with pytest.raises(ReportError, match="条件名必须是非空字符串"):
        attach([row], [("l1", empty_name_dir)])
