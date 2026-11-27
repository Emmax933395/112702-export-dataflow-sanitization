"""合作社导出审计工具的行为验证。

覆盖：
- 种子合成资料上的确定结论（共享片段衍生字段、渠道授权差异、三态）；
- 改版资料的离线回归（设计已修 / 证据不足 / 发布端收敛）；
- 审计核定（受影响模板、数据类别、接收范围）；
- 渠道临时停止后的待恢复边界；
- 共享片段修复不自动推及其他渠道；
- “注释已过滤”不被当作处理。
"""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import audit
from audit import (
    audit_directory, audit_sources, canonical_channel,
    legacy_column_name_scan, load_audit_bundle,
)

ROOT = Path(__file__).resolve().parent
RECORDS = ROOT / "records"


def write_fixture(directory, *, sources=None, templates=None, release=None,
                 decisions=None):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    defaults = {
        "sources": [
            {"id": "field-p", "field": "worker_ref",
             "classification": "personal", "approved_receivers": ["finance"]},
            {"id": "field-w", "field": "work_count",
             "classification": "aggregate",
             "approved_receivers": ["finance", "village"]},
            {"id": "approved-scope", "transform": "group-summary",
             "result_class": "aggregate", "minimum_group": 8},
        ],
        "templates": [
            {"id": "alias-M", "fragment": "shared-v1", "output": "section_ref",
             "from": ["worker_ref"], "transform": "rename"},
            {"id": "ext-1", "channel": "village", "uses": ["shared-v1"],
             "template": "ext-r1"},
            {"id": "int-1", "channel": "finance", "uses": ["shared-v1"],
             "template": "int-r1"},
            {"id": "ext-2", "channel": "village", "uses": ["shared-v2"],
             "template": "ext-r2", "transform": "group-summary",
             "group_counts": [4, 12]},
        ],
        "release": [
            {"id": "observed-x", "channel": "village", "template": "ext-r1",
             "state": "active"},
            {"id": "test-x", "template": "ext-r2", "tested_groups": [12],
             "result": "pass"},
            {"id": "ack-x", "template": "ext-r2", "channel": "village",
             "state": "staged", "activated": None},
        ],
    }
    payload = {
        "sources.json": sources if sources is not None else defaults["sources"],
        "templates.json": templates if templates is not None else defaults["templates"],
        "release.json": release if release is not None else defaults["release"],
    }
    for name, rows in payload.items():
        (directory / name).write_text(
            json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
    if decisions is not None:
        (directory / "decisions.json").write_text(
            json.dumps(decisions, ensure_ascii=False, indent=2), encoding="utf-8")
    return directory


def finding_by_code(report, code, channel=None, template=None):
    return [f for f in report["findings"]
            if f["code"] == code
            and (channel is None or f.get("channel") == channel)
            and (template is None or f.get("template") == template)]


class SeedAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = audit_directory(RECORDS)

    def test_seed_loads_three_sources(self):
        names = {item["source"] for item in self.report["source_inventory"]}
        self.assertEqual(names, {"sources", "templates", "release"})

    def test_detects_renamed_derived_sensitive_field_to_village(self):
        hits = finding_by_code(self.report, "unauthorized_sensitive_output",
                               channel="village", template="ext-r1")
        self.assertEqual(len(hits), 1)
        f = hits[0]
        self.assertEqual(f["severity"], "critical")
        self.assertEqual(f["status"], "live_unhandled")
        self.assertEqual(f["fragment"], "shared-v1")
        self.assertEqual(f["output"], "section_ref")
        self.assertEqual(f["source_fields"], ["worker_ref"])
        self.assertIn("personal", f["data_categories"])
        self.assertEqual(f["approved_receivers"], ["finance"])

    def test_affected_templates_include_shared_users_but_finance_authorized(self):
        f = finding_by_code(self.report, "unauthorized_sensitive_output")[0]
        self.assertIn("ext-r1", f["affected_templates"])
        self.assertIn("int-r1", f["affected_templates"])
        self.assertIn("int-r1", f["authorized_templates"])
        self.assertNotIn("ext-r1", f["authorized_templates"])

    def test_finance_internal_output_is_not_a_risk(self):
        finance = next(c for c in self.report["channels"]
                       if c["channel"] == "finance")
        self.assertEqual(finance["unresolved_risk_count"], 0)
        self.assertEqual(finance["state"], "authorized_internal_use")
        codes = [f["code"] for f in finance["unresolved_risks"]]
        self.assertNotIn("unauthorized_sensitive_output", codes)
        auth = [f for f in self.report["findings"]
                if f["code"] == "authorized_sensitive_use"
                and f["channel"] == "finance"]
        self.assertEqual(len(auth), 1)

    def test_village_is_live_leak(self):
        village = next(c for c in self.report["channels"]
                       if c["channel"] == "village")
        self.assertEqual(village["state"], "live_leak_unresolved")
        self.assertIn("ext-r1", village["adopted_templates"])
        self.assertIn("ext-r2", village["staged_templates"])
        self.assertGreaterEqual(village["unresolved_risk_count"], 3)

    def test_sub_threshold_group_is_caught(self):
        hits = finding_by_code(self.report, "sub_threshold_group",
                               template="ext-r2")
        self.assertEqual(len(hits), 1)
        checks = hits[0]["constraint_checks"]
        failed = [c for c in checks if not c["pass"]]
        self.assertTrue(any(c["value"] == 4 and c["required"] == 8
                            for c in failed))

    def test_regression_coverage_gap_on_group_four(self):
        hits = finding_by_code(self.report,
                               "incomplete_regression_coverage",
                               template="ext-r2")
        self.assertEqual(len(hits), 1)
        self.assertIn(4.0, hits[0]["missing_groups"])

    def test_tri_state_checkpoints_seed(self):
        a = next(a for a in self.report["templates"]
                 if a["template"] == "ext-r2")
        self.assertEqual(a["design_state"], "partially_fixed_in_design")
        self.assertEqual(a["regression_state"],
                         "regression_evidence_insufficient")
        self.assertEqual(a["release_state"],
                         "release_staged_pending_activation")
        self.assertFalse(a["converged"])
        a1 = next(a for a in self.report["templates"]
                  if a["template"] == "ext-r1")
        self.assertEqual(a1["release_state"],
                         "release_vulnerable_version_active")

    def test_legacy_column_scan_misses_alias(self):
        scan = self.report["legacy_column_scan"]
        self.assertTrue(scan["blind_spot_confirmed"])
        missed_columns = {m["column"] for m in scan["missed_derived_fields"]}
        self.assertIn("section_ref", missed_columns)

    def test_supplier_line_listed_without_records(self):
        supplier = next(c for c in self.report["channels"]
                        if c["channel"] == "supplier")
        self.assertEqual(supplier["state"], "no_export_records")

    def test_report_is_json_serializable(self):
        json.dumps(self.report, ensure_ascii=False)


class RevisedRegressionTests(unittest.TestCase):
    def test_fully_fixed_revision_converges(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = write_fixture(tmp, templates=[
                {"id": "alias-M", "fragment": "shared-v1",
                 "output": "section_ref", "from": ["worker_ref"],
                 "transform": "rename"},
                {"id": "int-1", "channel": "finance", "uses": ["shared-v1"],
                 "template": "int-r1"},
                {"id": "ext-2", "channel": "village", "uses": ["shared-v2"],
                 "template": "ext-r2", "transform": "group-summary",
                 "group_counts": [12]},
            ], release=[
                {"id": "observed-y", "channel": "village",
                 "template": "ext-r2", "state": "active",
                 "at": "2026-11-20T10:00:00+08:00"},
                {"id": "old-x", "channel": "village", "template": "ext-r1",
                 "state": "superseded",
                 "at": "2026-11-20T10:00:00+08:00"},
                {"id": "test-y", "template": "ext-r2",
                 "tested_groups": [12], "result": "pass"},
            ])
            report = audit_directory(d)
            a = next(a for a in report["templates"]
                     if a["template"] == "ext-r2")
            self.assertEqual(a["design_state"], "fixed_in_design")
            self.assertEqual(a["regression_state"], "regression_verified")
            self.assertEqual(a["release_state"], "release_converged")
            self.assertTrue(a["converged"])
            village = next(c for c in report["channels"]
                           if c["channel"] == "village")
            self.assertEqual(village["state"], "release_converged")
            self.assertEqual(village["unresolved_risk_count"], 0)

    def test_design_fixed_but_no_test_is_insufficient_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = write_fixture(tmp, templates=[
                {"id": "ext-2", "channel": "village", "uses": ["shared-v2"],
                 "template": "ext-r2", "transform": "group-summary",
                 "group_counts": [12]},
            ], release=[
                {"id": "ack-y", "template": "ext-r2", "channel": "village",
                 "state": "staged", "activated": None},
            ])
            report = audit_directory(d)
            a = next(a for a in report["templates"]
                     if a["template"] == "ext-r2")
            self.assertEqual(a["design_state"], "fixed_in_design")
            self.assertEqual(a["regression_state"],
                             "regression_evidence_insufficient")
            self.assertFalse(a["converged"])

    def test_comment_claim_alone_is_not_filtering(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = write_fixture(tmp, sources=[
                {"id": "p", "field": "id_card",
                 "classification": "personal",
                 "approved_receivers": ["finance"]},
            ], templates=[
                {"id": "r1", "fragment": "f1", "output": "idcopy",
                 "from": ["id_card"], "note": "已过滤，可外发"},
                {"id": "t1", "channel": "village", "uses": ["f1"],
                 "template": "tpl-9"},
            ], release=[
                {"id": "o1", "channel": "village", "template": "tpl-9",
                 "state": "active"},
            ])
            report = audit_directory(d)
            claims = finding_by_code(
                report, "filter_claim_without_processing")
            self.assertEqual(len(claims), 1)
            leaks = finding_by_code(report, "unauthorized_sensitive_output")
            self.assertEqual(len(leaks), 1)
            self.assertEqual(leaks[0]["status"], "live_unhandled")

    def test_fix_does_not_propagate_to_other_channel_on_old_fragment(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = write_fixture(tmp, templates=[
                {"id": "alias-M", "fragment": "shared-v1",
                 "output": "section_ref", "from": ["worker_ref"],
                 "transform": "rename"},
                # 村集体改走新片段 + 合规聚合
                {"id": "ext-2", "channel": "village", "uses": ["shared-v2"],
                 "template": "ext-r2", "transform": "group-summary",
                 "group_counts": [12]},
                # 供应商渠道仍引用旧片段
                {"id": "sup-1", "channel": "supplier", "uses": ["shared-v1"],
                 "template": "sup-r1"},
                # 财务继续合法使用旧片段
                {"id": "int-1", "channel": "finance", "uses": ["shared-v1"],
                 "template": "int-r1"},
            ], release=[
                {"id": "o-v", "channel": "village", "template": "ext-r2",
                 "state": "active"},
                {"id": "t-v", "template": "ext-r2", "tested_groups": [12],
                 "result": "pass"},
                {"id": "o-s", "channel": "supplier", "template": "sup-r1",
                 "state": "active"},
            ])
            report = audit_directory(d)
            by_channel = {c["channel"]: c for c in report["channels"]}
            # 村集体已收敛
            self.assertEqual(by_channel["village"]["unresolved_risk_count"], 0)
            # 供应商没有被“自动修复”，仍然泄露
            sup_leaks = finding_by_code(
                report, "unauthorized_sensitive_output",
                channel="supplier", template="sup-r1")
            self.assertEqual(len(sup_leaks), 1)
            self.assertEqual(sup_leaks[0]["status"], "live_unhandled")
            # 财务合法输出仍保留
            self.assertEqual(by_channel["finance"]["state"],
                             "authorized_internal_use")

    def test_baseline_comparison_reports_resolution(self):
        with tempfile.TemporaryDirectory() as old, \
                tempfile.TemporaryDirectory() as new:
            write_fixture(old)
            write_fixture(new, templates=[
                {"id": "ext-2", "channel": "village", "uses": ["shared-v2"],
                 "template": "ext-r2", "transform": "group-summary",
                 "group_counts": [12]},
            ], release=[
                {"id": "oy", "channel": "village", "template": "ext-r2",
                 "state": "active"},
                {"id": "ty", "template": "ext-r2", "tested_groups": [12],
                 "result": "pass"},
            ])
            report = audit_directory(new, baseline=old)
            comp = report["comparison"]
            self.assertGreaterEqual(comp["resolved_count"], 1)
            self.assertEqual(comp["new_count"], 0)
            self.assertTrue(any(t["channel"] == "village"
                                for t in comp["channel_transitions"]))

    def test_orphan_vulnerable_template_is_dormant_debt_not_live(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = write_fixture(tmp)
            # 改版：observed 直接改指 ext-r2 并激活，旧 ext-r1 绑定仍留在模板册
            rel = json.loads((Path(d) / "release.json").read_text())
            for row in rel:
                if row["id"] == "observed-x":
                    row["template"] = "ext-r2"
                if row["id"] == "ack-x":
                    row["state"] = "active"
                    row["activated"] = "2026-11-22T10:00:00+08:00"
            for row in rel:
                if row["id"] == "test-x":
                    row["tested_groups"] = [4, 12]
            (Path(d) / "release.json").write_text(
                json.dumps(rel, ensure_ascii=False))
            tpl = json.loads((Path(d) / "templates.json").read_text())
            for row in tpl:
                if row["id"] == "ext-2":
                    row["group_counts"] = [12]
            (Path(d) / "templates.json").write_text(
                json.dumps(tpl, ensure_ascii=False))
            report = audit_directory(d)
            v = next(c for c in report["channels"]
                     if c["channel"] == "village")
            self.assertEqual(v["live_risk_count"], 0)
            self.assertGreaterEqual(v["dormant_risk_count"], 1)
            self.assertEqual(v["state"], "release_converged_template_debt")
            suspended = audit_directory(d, suspend=["village"])
            vs = next(c for c in suspended["channels"]
                      if c["channel"] == "village")
            self.assertTrue(vs["resumable"])
            self.assertTrue(any(b["id"] == "dormant-template-debt"
                                and b["status"] == "advisory"
                                for b in vs["pending_boundaries"]))

    def test_alias_keys_are_tolerated(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = write_fixture(tmp, sources=[
                {"id": "p1", "name": "mobile", "sensitivity": "personal",
                 "allowed_channels": ["finance"]},
                {"id": "s1", "transform": "bucket",
                 "result_classification": "aggregate",
                 "min_group_size": 5},
            ], templates=[
                {"id": "g", "fragment": "f", "output_field": "m2",
                 "source_fields": ["mobile"], "transform": "rename"},
                {"id": "b", "channel": "village", "uses": ["f"],
                 "template": "t"},
            ], release=[{"id": "r", "channel": "village",
                          "template": "t", "state": "active"}])
            report = audit_directory(d)
            self.assertTrue(finding_by_code(
                report, "unauthorized_sensitive_output"))

    def test_same_checks_work_on_next_template_generation(self):
        # 下一轮模板改了 id/字段名，规则仍是数据驱动，不应依赖固定 id
        with tempfile.TemporaryDirectory() as tmp:
            d = write_fixture(tmp, sources=[
                {"id": "c1", "field": "phone_no",
                 "classification": "sensitive",
                 "approved_receivers": ["finance"]},
                {"id": "s1", "transform": "bucket10",
                 "result_class": "aggregate", "minimum_group": 10},
            ], templates=[
                {"id": "g1", "fragment": "f-x", "output": "contact_alias",
                 "from": ["phone_no"], "transform": "rename"},
                {"id": "b1", "channel": "village", "uses": ["f-x"],
                 "template": "tpl-next"},
            ], release=[
                {"id": "r1", "channel": "village", "template": "tpl-next",
                 "state": "active"},
            ])
            report = audit_directory(d)
            leaks = finding_by_code(report, "unauthorized_sensitive_output")
            self.assertEqual(len(leaks), 1)
            self.assertEqual(leaks[0]["output"], "contact_alias")
            self.assertIn("phone_no", leaks[0]["source_fields"])


class DecisionTests(unittest.TestCase):
    def test_confirm_decision_certifies_three_scopes(self):
        report = audit_directory(RECORDS)
        fid = finding_by_code(
            report, "unauthorized_sensitive_output")[0]["id"]
        decisions = [{
            "finding": fid, "decision": "confirmed", "by": "auditor-li",
            "at": "2026-11-27T10:00:00+08:00",
            "templates": ["ext-r1", "int-r1"],
            "categories": ["personal", "worker_ref"],
            "receivers": ["village"],
        }]
        with tempfile.TemporaryDirectory() as tmp:
            d = write_fixture(tmp, decisions=decisions)
            loaded, file_decisions = load_audit_bundle(d)
            self.assertEqual(len(file_decisions), 1)
            report2 = audit_directory(d)
            cert = report2["certified_issues"]
            self.assertEqual(len(cert), 1)
            issue = cert[0]
            self.assertEqual(issue["issue_id"], fid)
            self.assertEqual(issue["affected_templates"],
                             ["ext-r1", "int-r1"])
            self.assertEqual(issue["data_categories"],
                             ["personal", "worker_ref"])
            self.assertEqual(issue["recipient_scope"], ["village"])
            self.assertEqual(issue["adjudication"]["by"], "auditor-li")

    def test_dismissed_decision_clears_unresolved(self):
        report = audit_directory(RECORDS, decisions=[{
            "code": "incomplete_regression_coverage", "channel": "village",
            "template": "ext-r2", "decision": "dismissed",
            "by": "auditor-li",
        }])
        gap = finding_by_code(report, "incomplete_regression_coverage")[0]
        self.assertFalse(gap["open"])
        village = next(c for c in report["channels"]
                       if c["channel"] == "village")
        ids = [f["id"] for f in village["unresolved_risks"]]
        self.assertNotIn(gap["id"], ids)

    def test_certified_issue_carries_regression_status(self):
        base = audit_directory(RECORDS)
        fid = finding_by_code(
            base, "unauthorized_sensitive_output")[0]["id"]
        decisions = [{"finding": fid, "decision": "confirmed",
                      "by": "auditor-li"}]
        with tempfile.TemporaryDirectory() as old, \
                tempfile.TemporaryDirectory() as new:
            write_fixture(old)
            write_fixture(new, templates=[
                {"id": "ext-2", "channel": "village", "uses": ["shared-v2"],
                 "template": "ext-r2", "transform": "group-summary",
                 "group_counts": [12]},
            ], release=[
                {"id": "oy", "channel": "village", "template": "ext-r2",
                 "state": "active"},
                {"id": "ty", "template": "ext-r2", "tested_groups": [12],
                 "result": "pass"},
            ])
            report = audit_directory(new, baseline=old, decisions=decisions)
            cert = [i for i in report["certified_issues"]
                    if i["issue_id"] == fid]
            self.assertEqual(len(cert), 1)
            self.assertEqual(cert[0]["regression"]["state"],
                             "resolved_in_revision")


class SuspensionTests(unittest.TestCase):
    def test_seed_village_suspension_lists_open_boundaries(self):
        report = audit_directory(RECORDS, suspend=["village"])
        v = next(c for c in report["channels"] if c["channel"] == "village")
        self.assertTrue(v["suspended"])
        self.assertEqual(v["state"], "suspended_pending_restore")
        self.assertFalse(v["resumable"])
        ids = [b["id"] for b in v["pending_boundaries"]]
        self.assertIn("suspension-lifted-by-owner", ids)
        self.assertIn("adopted-version-clean", ids)
        self.assertIn("regression-evidence-complete", ids)
        self.assertIn("release-activated-and-observed", ids)
        self.assertIn("shared-fragment-propagation", ids)
        action = next(b for b in v["pending_boundaries"]
                      if b["id"] == "suspension-lifted-by-owner")
        self.assertEqual(action["status"], "action")

    def test_fixed_revision_suspension_is_resumable(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = write_fixture(tmp, templates=[
                {"id": "ext-2", "channel": "village", "uses": ["shared-v2"],
                 "template": "ext-r2", "transform": "group-summary",
                 "group_counts": [12]},
            ], release=[
                {"id": "oy", "channel": "village", "template": "ext-r2",
                 "state": "active"},
                {"id": "ty", "template": "ext-r2", "tested_groups": [12],
                 "result": "pass"},
            ])
            report = audit_directory(d, suspend=["village"])
            v = next(c for c in report["channels"]
                     if c["channel"] == "village")
            self.assertEqual(v["state"], "suspended_ready_to_restore")
            self.assertTrue(v["resumable"])

    def test_suspension_record_in_data_is_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = write_fixture(tmp, release=[
                {"id": "stop-1", "channel": "village", "state": "suspended",
                 "at": "2026-11-27T08:00:00+08:00",
                 "reason": "应急停止 ext-r1"},
            ])
            report = audit_directory(d)
            v = next(c for c in report["channels"]
                     if c["channel"] == "village")
            self.assertTrue(v["suspended"])


class CliTests(unittest.TestCase):
    def test_cli_json_and_check_exit_code(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "audit.py"),
             "--records", str(RECORDS), "--format", "json"],
            capture_output=True, text=True, cwd=str(ROOT))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertGreaterEqual(data["summary"]["critical_open"], 1)

        check = subprocess.run(
            [sys.executable, str(ROOT / "audit.py"),
             "--records", str(RECORDS), "--check"],
            capture_output=True, text=True, cwd=str(ROOT))
        self.assertEqual(check.returncode, 2)

    def test_confirm_subcommand_writes_decisions(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_fixture(tmp)
            report = audit_directory(tmp)
            fid = finding_by_code(
                report, "unauthorized_sensitive_output")[0]["id"]
            rc = audit.main([
                "confirm", fid, "--records", tmp, "--by", "auditor-li",
                "--templates", "ext-r1,int-r1",
                "--categories", "personal", "--receivers", "village",
            ])
            self.assertEqual(rc, 0)
            path = Path(tmp) / "decisions.json"
            rows = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(rows[0]["finding"], fid)
            again = audit_directory(tmp)
            self.assertEqual(len(again["certified_issues"]), 1)

    def test_records_view_audit_passthrough(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "records_view.py"), "audit",
             "--records", str(RECORDS), "--format", "text"],
            capture_output=True, text=True, cwd=str(ROOT))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("村集体", proc.stdout)
        self.assertIn("section_ref", proc.stdout)


class ApiAliasTests(unittest.TestCase):
    def test_records_view_lazy_audit_api(self):
        import records_view
        self.assertTrue(hasattr(records_view, "audit_directory"))
        report = records_view.audit_directory(RECORDS)
        risks = records_view.findings_for_channel(report, "village")
        self.assertGreaterEqual(len(risks), 1)

    def test_audit_records_accepts_loaded_sources(self):
        sources = load_audit_bundle(RECORDS)[0]
        report = audit.audit_records(sources)
        self.assertIn("channels", report)

    def test_channel_aliases(self):
        self.assertEqual(canonical_channel("供应商"), "supplier")
        self.assertEqual(canonical_channel("内部核算"), "finance")
        self.assertEqual(canonical_channel("村集体"), "village")


if __name__ == "__main__":
    unittest.main()
