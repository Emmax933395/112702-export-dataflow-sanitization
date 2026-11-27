"""审计引擎测试：使用临时目录中的合成描述，不接触任何真实个人资料。"""
import json
import tempfile
import unittest
from pathlib import Path

import audit
from audit import audit as run_audit, derive_fragments, build_registry, main

BASE_SOURCES = [
    {"id": "f1", "field": "worker_ref", "classification": "personal",
     "approved_receivers": ["finance"]},
    {"id": "f2", "field": "work_count", "classification": "aggregate",
     "approved_receivers": ["finance", "village"]},
    {"id": "app1", "transform": "group-summary", "result_class": "aggregate",
     "minimum_group": 8},
]


def write_records(directory, sources=None, templates=None, release=None):
    directory = Path(directory)
    (directory / "sources.json").write_text(
        json.dumps(sources if sources is not None else BASE_SOURCES, ensure_ascii=False))
    (directory / "templates.json").write_text(
        json.dumps(templates if templates is not None else [], ensure_ascii=False))
    (directory / "release.json").write_text(
        json.dumps(release if release is not None else [], ensure_ascii=False))
    return directory


class ShippedRecordsTests(unittest.TestCase):
    def setUp(self):
        self.report = run_audit(Path(__file__).with_name("records"))
        self.channels = {c["channel"]: c for c in self.report["channels"]}

    def test_rename_derived_field_keeps_personal_class(self):
        village = self.channels["village"]
        ext1 = next(t for t in village["templates"] if t["template"] == "ext-r1")
        exposure = ext1["exposures"][0]
        self.assertEqual(exposure["output"], "section_ref")
        self.assertEqual(exposure["data_category"], "personal")
        self.assertFalse(exposure["channel_allowed"])
        self.assertTrue(
            any("不在已批准处理清单" in r for r in exposure["reasons"]))

    def test_village_active_leak_is_open_and_attributable(self):
        finding = next(f for f in self.channels["village"]["findings"]
                       if f["template"] == "ext-r1")
        self.assertEqual(finding["kind"], "unauthorized_receiver")
        self.assertEqual(finding["data_category"], "personal")
        self.assertEqual(finding["source_fields"], ["worker_ref"])
        self.assertEqual(finding["receiver_scope"], "village")
        self.assertEqual(finding["approved_receivers"], ["finance"])
        self.assertTrue(finding["active_release"])
        self.assertIn(finding["finding_id"],
                      self.report["buckets"]["open_active_leaks"])

    def test_finance_internal_output_is_legal_not_flagged(self):
        finance = self.channels["finance"]
        self.assertEqual(finance["findings"], [])
        self.assertEqual(len(finance["legal_internal"]), 1)
        legal = finance["legal_internal"][0]
        self.assertEqual(legal["template"], "int-r1")
        self.assertEqual(legal["data_category"], "personal")
        self.assertIn(legal["finding_id"] if "finding_id" in legal
                      else f"finance/int-r1/allowed/{legal['output']}",
                      self.report["buckets"]["legal_internal"])

    def test_fix_on_one_template_does_not_propagate_to_other_channel(self):
        # finance 与 village 引用同一 shared-v1：village 违规不影响 finance 合法性。
        finance = self.channels["finance"]
        self.assertTrue(all(e["channel_allowed"]
                            for t in finance["templates"] for e in t["exposures"]))
        ext1 = next(t for t in self.channels["village"]["templates"]
                    if t["template"] == "ext-r1")
        self.assertFalse(all(e["channel_allowed"] for e in ext1["exposures"]))

    def test_partial_group_fix_fails_design_and_regression_gate(self):
        ext2 = next(t for t in self.channels["village"]["templates"]
                    if t["template"] == "ext-r2")
        self.assertFalse(ext2["design_compliant"])
        kinds = {i["kind"] for i in ext2["design_issues"]}
        self.assertIn("below_minimum_group", kinds)
        self.assertIn("unresolved_fragment", kinds)
        gate = ext2["regression_gate"]
        self.assertFalse(gate["complete"])
        self.assertEqual(gate["tested_groups"], [12])
        self.assertEqual(gate["missing_groups"], [4])
        group_finding = next(f for f in self.channels["village"]["findings"]
                             if f["kind"] == "unauthorized_receiver"
                             and "group=4" in (f["output"] or ""))
        self.assertEqual(group_finding["data_category"], "personal")
        self.assertFalse(group_finding["active_release"])

    def test_staged_fix_is_not_treated_as_released(self):
        ext2 = next(f for f in self.channels["village"]["findings"]
                    if f["template"] == "ext-r2")
        self.assertFalse(ext2["gates"]["release"]["this_template_active"])
        self.assertEqual(ext2["gates"]["release"]["active_template"], "ext-r1")
        self.assertNotIn(ext2["finding_id"],
                         self.report["buckets"]["converged"])

    def test_undefined_fragment_is_an_evidence_gap(self):
        self.assertTrue(any("shared-v2" in w for w in self.report["warnings"]))
        unresolved = [f for f in self.channels["village"]["findings"]
                      if f["kind"] == "unresolved_fragment"]
        self.assertTrue(unresolved)

    def test_report_exit_code_is_nonzero_while_risks_open(self):
        with tempfile.TemporaryDirectory() as directory:
            write_records(directory)  # 空模板/发布，无未决问题
            self.assertEqual(main(["--records", directory]), 0)
        self.assertEqual(main(["--records",
                               str(Path(__file__).with_name("records"))]), 1)


class DerivationSemanticsTests(unittest.TestCase):
    def _fragments(self, templates, sources=None):
        registry, approvals, _ = build_registry(sources or BASE_SOURCES)
        fragments, warnings = derive_fragments(templates, registry, approvals)
        return fragments, warnings

    def test_annotation_filtered_is_not_evidence_of_filtering(self):
        fragments, _ = self._fragments([
            {"id": "fr", "fragment": "f", "output": "o", "from": ["worker_ref"],
             "transform": "rename", "note": "已过滤"}
        ])
        self.assertEqual(fragments["f"]["effective_class"], "personal")
        self.assertFalse(fragments["f"]["downgraded"])
        self.assertTrue(any("注释" in r for r in fragments["f"]["reasons"]))

    def test_approved_unconditional_transform_downgrades(self):
        sources = BASE_SOURCES + [
            {"id": "app2", "transform": "hash-id", "result_class": "aggregate"}]
        fragments, _ = self._fragments([
            {"id": "fr", "fragment": "f", "output": "o", "from": ["worker_ref"],
             "transform": "hash-id"}
        ], sources)
        self.assertEqual(fragments["f"]["effective_class"], "aggregate")
        self.assertTrue(fragments["f"]["downgraded"])
        # 接收范围取同类别字段的批准名单并集。
        self.assertEqual(fragments["f"]["approved_receivers"],
                         ["finance", "village"])

    def test_conditional_transform_without_group_evidence_stays_personal(self):
        fragments, _ = self._fragments([
            {"id": "fr", "fragment": "f", "output": "o", "from": ["worker_ref"],
             "transform": "group-summary"}
        ])
        self.assertEqual(fragments["f"]["effective_class"], "personal")
        self.assertFalse(fragments["f"]["downgraded"])

    def test_unknown_source_field_is_conservatively_personal(self):
        fragments, warnings = self._fragments([
            {"id": "fr", "fragment": "f", "output": "o",
             "from": ["ghost_field"], "transform": "hash-x"}
        ], BASE_SOURCES + [
            {"id": "app3", "transform": "hash-x", "result_class": "aggregate"}])
        self.assertEqual(fragments["f"]["effective_class"], "personal")
        self.assertTrue(any("ghost_field" in w for w in warnings))


class GateAndChannelTests(unittest.TestCase):
    def test_converged_release_lands_in_converged_bucket(self):
        templates = [
            {"id": "t1", "channel": "village", "uses": [], "template": "v1",
             "transform": "group-summary", "group_counts": [10]},
        ]
        release = [
            {"id": "ev1", "template": "v1", "tested_groups": [10], "result": "pass"},
            {"id": "r1", "channel": "village", "template": "v1", "state": "active"},
        ]
        with tempfile.TemporaryDirectory() as directory:
            write_records(directory, templates=templates, release=release)
            report = run_audit(directory)
        channel = report["channels"][0]
        self.assertEqual(channel["findings"], [])
        self.assertEqual(report["buckets"]["open_active_leaks"], [])
        self.assertEqual(report["buckets"]["regression_insufficient"], [])

    def test_failing_regression_keeps_gate_open(self):
        templates = [
            {"id": "t1", "channel": "village", "uses": [], "template": "v1",
             "transform": "group-summary", "group_counts": [10]},
        ]
        release = [
            {"id": "ev1", "template": "v1", "tested_groups": [10], "result": "fail"},
            {"id": "r1", "channel": "village", "template": "v1", "state": "active"},
        ]
        with tempfile.TemporaryDirectory() as directory:
            write_records(directory, templates=templates, release=release)
            report = run_audit(directory)
        gate = report["channels"][0]["templates"][0]["regression_gate"]
        self.assertFalse(gate["complete"])
        self.assertEqual(gate["failing_evidence"], ["ev1"])

    def test_channel_fix_isolation_shared_fragment(self):
        templates = [
            {"id": "fr1", "fragment": "old", "output": "section_ref",
             "from": ["worker_ref"], "transform": "rename"},
            {"id": "fr2", "fragment": "new", "output": "section_ref",
             "from": ["worker_ref"], "transform": "hash-id"},
            {"id": "t-old", "channel": "village", "uses": ["old"], "template": "ext1"},
            {"id": "t-fix", "channel": "village", "uses": ["new"], "template": "ext2"},
            {"id": "t-fin", "channel": "finance", "uses": ["old"], "template": "int1"},
        ]
        sources = BASE_SOURCES + [
            {"id": "app2", "transform": "hash-id", "result_class": "aggregate"}]
        release = [
            {"id": "r1", "channel": "village", "template": "ext1", "state": "active"},
            {"id": "r2", "channel": "village", "template": "ext2", "state": "staged",
             "activated": None},
            {"id": "r3", "channel": "finance", "template": "int1", "state": "active"},
        ]
        with tempfile.TemporaryDirectory() as directory:
            write_records(directory, sources=sources, templates=templates,
                          release=release)
            report = run_audit(directory)
        channels = {c["channel"]: c for c in report["channels"]}
        self.assertTrue(any(f["active_release"]
                            for f in channels["village"]["findings"]))
        self.assertEqual(channels["finance"]["findings"], [])
        # 修复版本对 village 已属合法输出，但旧版本仍在役，不推定收敛。
        self.assertEqual(channels["village"]["active_template"], "ext1")
        self.assertTrue(any(i["template"] == "ext2"
                            for i in channels["village"]["legal_internal"]))

    def test_suspended_channel_lists_restoration_boundaries(self):
        templates = [
            {"id": "t1", "channel": "village", "uses": [], "template": "v1",
             "transform": "group-summary", "group_counts": [4, 12]},
            {"id": "t2", "channel": "village", "uses": [], "template": "v2",
             "transform": "group-summary", "group_counts": [12]},
        ]
        release = [
            {"id": "ev1", "template": "v2", "tested_groups": [12], "result": "pass"},
            {"id": "r1", "channel": "village", "template": "v1",
             "state": "suspended", "activated": None},
        ]
        with tempfile.TemporaryDirectory() as directory:
            write_records(directory, templates=templates, release=release)
            report = run_audit(directory)
        channel = report["channels"][0]
        self.assertEqual(channel["release_state"], "suspended")
        codes = {b["code"] for b in channel["restoration_boundaries"]}
        self.assertIn("regression_gap", codes)       # v1 缺分组 4/12 的回归
        self.assertIn("activation_required", codes)  # 无 active 发布记录
        self.assertIn("village",
                      report["buckets"]["suspended_restoration"])

    def test_next_round_records_reuse_same_checks(self):
        templates = [
            {"id": "fr", "fragment": "round2", "output": "o",
             "from": ["work_count"], "transform": "rename"},
            {"id": "t", "channel": "village", "uses": ["round2"],
             "template": "r2-v1"},
        ]
        release = [
            {"id": "r", "channel": "village", "template": "r2-v1",
             "state": "active"},
        ]
        with tempfile.TemporaryDirectory() as directory:
            write_records(directory, templates=templates, release=release)
            report_a = run_audit(directory)
            report_b = run_audit(directory)
        self.assertEqual(json.dumps(report_a, sort_keys=True, ensure_ascii=False),
                         json.dumps(report_b, sort_keys=True, ensure_ascii=False))
        # aggregate 且 village 在批准名单内：无问题。
        self.assertEqual(report_a["channels"][0]["findings"], [])


class LoaderTests(unittest.TestCase):
    def test_missing_required_source_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "sources.json").write_text("[]")
            (path / "templates.json").write_text("[]")
            with self.assertRaises(audit.AuditError):
                run_audit(path)

    def test_malformed_json_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "sources.json").write_text("[")
            (path / "templates.json").write_text("[]")
            (path / "release.json").write_text("[]")
            with self.assertRaises(ValueError):
                run_audit(path)

    def test_text_report_renders_per_channel(self):
        report = run_audit(Path(__file__).with_name("records"))
        text = audit.render_text(report)
        self.assertIn("渠道 village", text)
        self.assertIn("渠道 finance", text)
        self.assertIn("在途泄露", text)
        self.assertIn("合法内部接收", text)

    def test_channel_filter_scopes_report_buckets_and_exit_code(self):
        records = Path(__file__).with_name("records")
        filtered = run_audit(records, channel_filter="finance")
        self.assertEqual([c["channel"] for c in filtered["channels"]], ["finance"])
        self.assertEqual(filtered["buckets"]["open_active_leaks"], [])
        with self.assertRaises(audit.AuditError):
            run_audit(records, channel_filter="no-such-channel")


if __name__ == "__main__":
    unittest.main()
