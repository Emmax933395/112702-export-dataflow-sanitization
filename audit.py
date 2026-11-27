"""本地审计引擎：只读合成描述，核对敏感字段衍生、渠道接收范围与修复发布证据。

设计原则：
* 只读取资料目录中的 JSON 合成描述，不接触任何原始个人资料，也没有网络访问。
* 衍生字段是否降敏，只认来源资料中登记的“已批准处理”及其可证实条件
  （如最小分组）；rename 之类的非批准处理、以及 note/comment 上的
  “已过滤”文字都不构成过滤证据，衍生字段沿用来源字段的敏感类别。
* 共享片段被多个渠道引用时逐渠道独立判定：一个渠道补上处理，不自动
  推及另一渠道；合法的内部接收（接收方在批准名单内）只登记为合法，
  不产生问题、也不要求删除。
* 修复状态分三个门独立呈现：设计门（模板处理是否合规）、回归门
  （离线证据是否覆盖全部声明工况）、发布门（在役版本是否已切换）。
"""
import argparse
import json
import sys
from pathlib import Path

# 隔离模式（python3 -I）下解释器不自动加入脚本目录，这里只显式加入工具自身
# 所在目录；资料目录始终以参数传入，绝不进入模块搜索路径。
sys.path.insert(0, str(Path(__file__).resolve().parent))

from records_view import load_sources

REQUIRED_SOURCES = ("sources", "templates", "release")

# 敏感级别：未知类别按 personal 保守处理。
SENSITIVITY_RANK = {"aggregate": 1, "personal": 2}
UNKNOWN_CLASS_RANK = SENSITIVITY_RANK["personal"]

ACTIVE_STATES = {"active"}
SUSPENDED_STATES = {"suspended", "paused"}
STAGED_STATES = {"staged"}

# 这些自由文本字段永远不构成处理证据。
ANNOTATION_KEYS = ("note", "comment", "remark", "description", "memo")


class AuditError(ValueError):
    """资料结构不完整、无法开展审计。"""


def _rank(classification):
    return SENSITIVITY_RANK.get(classification, UNKNOWN_CLASS_RANK)


def _receivers_for_class(classification, registry, approval):
    """批准处理结果类别的接收方：批准记录自带名单优先，否则取同类别字段名单的并集。"""
    declared = approval.get("approved_receivers")
    if declared:
        return list(declared)
    union = set()
    for entry in registry.values():
        if entry["classification"] == classification:
            union.update(entry["approved_receivers"])
    return sorted(union)


def build_registry(source_rows):
    """从来源资料建立字段登记表与已批准处理表。"""
    registry = {}
    approvals = {}
    warnings = []
    for row in source_rows:
        if "field" in row:
            field = row["field"]
            classification = row.get("classification")
            receivers = row.get("approved_receivers", [])
            if not isinstance(field, str) or not field:
                raise AuditError(f"来源记录 {row.get('id')} 缺少字段名")
            if not isinstance(receivers, list) or any(not isinstance(x, str) for x in receivers):
                raise AuditError(f"字段 {field} 的 approved_receivers 必须是字符串数组")
            if classification not in SENSITIVITY_RANK:
                warnings.append(f"字段 {field} 的类别 {classification!r} 未登记，按 personal 保守判定")
            registry[field] = {
                "source_id": row["id"],
                "field": field,
                "classification": classification,
                "approved_receivers": list(receivers),
            }
        elif "transform" in row and "result_class" in row:
            approvals[row["transform"]] = {
                "source_id": row["id"],
                "transform": row["transform"],
                "result_class": row["result_class"],
                "minimum_group": row.get("minimum_group"),
                "approved_receivers": row.get("approved_receivers"),
            }
        else:
            warnings.append(f"来源记录 {row.get('id')} 既非字段登记也非处理批准，已跳过")
    return registry, approvals, warnings


def derive_fragments(template_rows, registry, approvals):
    """逐个片段推导衍生输出的有效敏感类别与接收范围。"""
    fragments = {}
    warnings = []
    for row in template_rows:
        if "fragment" not in row:
            continue
        name = row["fragment"]
        sources = row.get("from", [])
        transform = row.get("transform")
        reasons = []
        unknown = [f for f in sources if f not in registry]
        if unknown:
            reasons.append(f"来源字段 {sorted(unknown)} 无登记，按 personal 保守判定")
            warnings.append(f"片段 {name}（记录 {row['id']}）引用了未登记字段 {sorted(unknown)}")
        known = [registry[f] for f in sources if f in registry]
        base_class = max(
            (entry["classification"] for entry in known),
            key=_rank,
            default="personal",
        )
        base_receivers = sorted({r for entry in known for r in entry["approved_receivers"]})
        effective_class = base_class
        effective_receivers = base_receivers
        downgraded = False

        annotation = next((row[k] for k in ANNOTATION_KEYS if k in row), None)
        if annotation is not None:
            reasons.append(f"存在注释性说明（{annotation!r}），注释不构成处理证据")
        approval = approvals.get(transform)
        if unknown:
            reasons.append("存在未登记的来源字段，衍生来源无法证实，即使处理已批准也不予降敏")
        elif approval is None:
            reasons.append(
                f"处理 {transform!r} 不在已批准处理清单 {sorted(approvals)} 内，"
                "衍生字段沿用来源敏感类别"
            )
        elif approval.get("minimum_group") is not None:
            reasons.append(
                f"处理 {transform!r} 属有条件批准：最小分组 {approval['minimum_group']}，"
                "片段自身未提供分组规模，条件无法证实，不予降敏"
            )
        else:
            effective_class = approval["result_class"]
            effective_receivers = _receivers_for_class(effective_class, registry, approval)
            downgraded = True
            reasons.append(f"处理 {transform!r} 已批准，输出降为 {effective_class}")
        fragments[name] = {
            "record_id": row["id"],
            "fragment": name,
            "output": row.get("output"),
            "transform": transform,
            "source_fields": list(sources),
            "effective_class": effective_class,
            "approved_receivers": effective_receivers,
            "downgraded": downgraded,
            "reasons": reasons,
        }
    return fragments, warnings


def _evaluate_own_transform(row, approvals):
    """评估渠道模板自带处理（如 group-summary）在每个声明分组上的合规性。"""
    transform = row.get("transform")
    if not transform:
        return None
    group_counts = row.get("group_counts", [])
    approval = approvals.get(transform)
    issues = []
    per_group = []
    if approval is None:
        issues.append({
            "kind": "unapproved_transform",
            "detail": f"处理 {transform!r} 未获批准，不能作为脱敏依据",
        })
        return {"transform": transform, "approval": None, "per_group": per_group,
                "issues": issues, "compliant": False}
    minimum = approval.get("minimum_group")
    if minimum is not None:
        if not group_counts:
            issues.append({
                "kind": "missing_group_evidence",
                "detail": f"处理 {transform!r} 要求最小分组 {minimum}，但未声明任何分组规模",
            })
        for size in group_counts:
            ok = size >= minimum
            per_group.append({"group": size, "minimum": minimum, "compliant": ok})
            if not ok:
                issues.append({
                    "kind": "below_minimum_group",
                    "group": size,
                    "minimum": minimum,
                    "detail": f"分组 {size} 低于最小分组 {minimum}，该工况输出仍按 personal 判定",
                })
    return {
        "transform": transform,
        "approval": approval["source_id"],
        "result_class": approval["result_class"],
        "minimum_group": minimum,
        "per_group": per_group,
        "issues": issues,
        "compliant": not issues,
    }


def evaluate_channel_templates(template_rows, fragments, registry, approvals):
    """逐渠道模板评估暴露面与设计门；共享片段的各渠道互不推定。"""
    evaluations = []
    warnings = []
    for row in template_rows:
        if "channel" not in row or "template" not in row:
            continue
        channel = row["channel"]
        template = row["template"]
        uses = row.get("uses", [])
        unresolved = [name for name in uses if name not in fragments]
        design_issues = []
        for name in unresolved:
            warnings.append(
                f"模板 {template}（渠道 {channel}，记录 {row['id']}）引用的片段 "
                f"{name} 缺少定义记录，衍生来源无法核对")
            design_issues.append({
                "kind": "unresolved_fragment",
                "fragment": name,
                "detail": f"片段 {name} 缺少定义记录，衍生来源无法核对",
            })
        exposures = []
        for name in uses:
            fragment = fragments.get(name)
            if fragment is None:
                continue
            allowed = channel in fragment["approved_receivers"]
            exposures.append({
                "fragment": name,
                "output": fragment["output"],
                "source_fields": fragment["source_fields"],
                "data_category": fragment["effective_class"],
                "approved_receivers": fragment["approved_receivers"],
                "channel_allowed": allowed,
                "reasons": fragment["reasons"],
            })
        own = _evaluate_own_transform(row, approvals)
        # 即使片段未定义，也从模板行可读取的来源字段回退归集，保证问题可核定。
        fallback_fields = sorted({
            f for name in uses if name in fragments
            for f in fragments[name]["source_fields"]
        })
        fallback_receivers = sorted({
            r for name in uses if name in fragments
            for r in fragments[name]["approved_receivers"]
        })
        if own is not None:
            design_issues.extend(own["issues"])
            # 自带处理未覆盖的低分组合规点，对该渠道构成 personal 暴露。
            for point in own["per_group"]:
                if not point["compliant"]:
                    exposures.append({
                        "fragment": None,
                        "output": f"{own['transform']}:group={point['group']}",
                        "source_fields": fallback_fields,
                        "data_category": "personal",
                        "approved_receivers": fallback_receivers,
                        "channel_allowed": False,
                        "reasons": [f"分组 {point['group']} 低于最小分组 {point['minimum']}，"
                                    "该工况不满足批准条件"],
                    })
        evaluations.append({
            "record_id": row["id"],
            "channel": channel,
            "template": template,
            "uses": list(uses),
            "unresolved_fragments": unresolved,
            "exposures": exposures,
            "own_transform": own,
            "design_issues": design_issues,
            "design_compliant": not design_issues
            and all(e["channel_allowed"] for e in exposures),
            "declared_groups": list(row.get("group_counts", [])),
            "performs_sanitizing": own is not None,
        })
    return evaluations, warnings


def evaluate_release(release_rows, evaluations):
    """汇总发布采用情况与离线回归证据，计算回归门与发布门。"""
    adoption = {}
    tests = {}
    warnings = []
    for row in release_rows:
        if "tested_groups" in row:
            tests.setdefault(row["template"], []).append({
                "record_id": row["id"],
                "tested_groups": list(row.get("tested_groups", [])),
                "result": row.get("result"),
            })
            continue
        if "channel" not in row or "state" not in row:
            warnings.append(f"发布记录 {row.get('id')} 缺少 channel/state，已跳过")
            continue
        state = row["state"]
        if state not in ACTIVE_STATES | SUSPENDED_STATES | STAGED_STATES:
            warnings.append(f"发布记录 {row['id']} 状态 {state!r} 未识别，按未激活处理")
        adoption.setdefault(row["channel"], []).append({
            "record_id": row["id"],
            "template": row.get("template"),
            "state": state,
            "activated": row.get("activated"),
        })

    by_key = {(e["channel"], e["template"]): e for e in evaluations}
    for ev in evaluations:
        evidence = tests.get(ev["template"], [])
        required = set(ev["declared_groups"])
        tested = {g for item in evidence if item["result"] == "pass"
                  for g in item["tested_groups"]}
        failing = [item["record_id"] for item in evidence if item["result"] != "pass"]
        missing = sorted(required - tested)
        if ev["performs_sanitizing"]:
            if required:
                complete = not failing and not missing
            else:
                complete = not failing and any(i["result"] == "pass" for i in evidence)
        else:
            complete = None  # 该模板不承担脱敏，回归门不适用
        ev["regression_gate"] = {
            "complete": complete,
            "required_groups": sorted(required),
            "tested_groups": sorted(tested),
            "missing_groups": missing,
            "failing_evidence": failing,
            "evidence_ids": [i["record_id"] for i in evidence],
        }

    for channel, items in adoption.items():
        for item in items:
            ev = by_key.get((channel, item["template"]))
            if ev is None:
                warnings.append(
                    f"发布记录 {item['record_id']} 采用的模板 {item['template']} "
                    f"在渠道 {channel} 下没有模板定义"
                )
    return adoption, tests, warnings


def _finding_id(channel, template, kind, output):
    return f"{channel}/{template}/{kind}/{output or '-'}"


def build_findings(evaluations, adoption, fragments):
    """把不合规暴露与设计缺陷组织为可核定的问题，并逐门给出修复状态。"""
    findings = []
    legal_internal = []
    active_by_channel = {
        channel: next((i for i in items if i["state"] in ACTIVE_STATES), None)
        for channel, items in adoption.items()
    }
    for ev in evaluations:
        channel = ev["channel"]
        active = active_by_channel.get(channel)
        active_is_this = bool(active and active["template"] == ev["template"])
        for exposure in ev["exposures"]:
            common = {
                "channel": channel,
                "template": ev["template"],
                "receiver_scope": channel,
                "output": exposure["output"],
                "source_fields": exposure["source_fields"],
                "data_category": exposure["data_category"],
                "approved_receivers": exposure["approved_receivers"],
                "template_record": ev["record_id"],
                "reasons": exposure["reasons"],
            }
            if exposure["channel_allowed"]:
                legal_internal.append({**common, "kind": "allowed_receiver"})
                continue
            findings.append({
                "finding_id": _finding_id(channel, ev["template"],
                                          "unauthorized_receiver", exposure["output"]),
                "kind": "unauthorized_receiver",
                "active_release": active_is_this,
                "gates": _gates(ev, active_is_this, active),
                **common,
            })
        for issue in ev["design_issues"]:
            if issue["kind"] == "unresolved_fragment":
                findings.append({
                    "finding_id": _finding_id(channel, ev["template"],
                                              "unresolved_fragment", issue["fragment"]),
                    "kind": "unresolved_fragment",
                    "channel": channel,
                    "template": ev["template"],
                    "receiver_scope": channel,
                    "output": issue["fragment"],
                    "source_fields": [],
                    "data_category": None,
                    "approved_receivers": [],
                    "template_record": ev["record_id"],
                    "active_release": active_is_this,
                    "reasons": [issue["detail"]],
                    "gates": _gates(ev, active_is_this, active),
                })
            elif issue["kind"] == "below_minimum_group":
                # 已并入 exposures 时不重复建档，仅保留非暴露类缺陷的扩展位。
                continue
    return findings, legal_internal, active_by_channel


def _gates(ev, active_is_this, active):
    return {
        "design": {
            "compliant": ev["design_compliant"],
            "issues": ev["design_issues"],
        },
        "regression": ev["regression_gate"],
        "release": {
            "active_template": active["template"] if active else None,
            "this_template_active": active_is_this,
        },
    }


def restoration_boundaries(channel, evaluations, adoption):
    """停用渠道恢复前必须补齐的边界，按门列清待证事项。"""
    boundaries = []
    channel_evs = [e for e in evaluations if e["channel"] == channel]
    compliant = [e for e in channel_evs if e["design_compliant"]]
    if not compliant:
        boundaries.append({
            "code": "no_compliant_design",
            "description": "渠道内不存在设计门全合规的模板版本，恢复前须先改版",
        })
    for ev in channel_evs:
        for name in ev["unresolved_fragments"]:
            boundaries.append({
                "code": "fragment_definition_missing",
                "template": ev["template"],
                "description": f"需补齐片段 {name} 的字段引用与处理定义记录",
            })
        gate = ev["regression_gate"]
        if gate["complete"] is False:
            missing = gate["missing_groups"]
            boundaries.append({
                "code": "regression_gap",
                "template": ev["template"],
                "description": "离线回归需覆盖全部声明分组"
                               + (f"，当前缺 {missing}" if missing else ""),
            })
    states = [i["state"] for i in adoption.get(channel, [])]
    if not any(s in ACTIVE_STATES for s in states):
        boundaries.append({
            "code": "activation_required",
            "description": "恢复时须由发布方提交指向合规版本的 active 发布记录",
        })
    return boundaries


def audit(records_dir, channel_filter=None):
    """对一个资料目录执行完整审计，返回结构化报告。"""
    sources = load_sources(Path(records_dir))
    missing = [name for name in REQUIRED_SOURCES if name not in sources]
    if missing:
        raise AuditError(f"资料目录缺少必需来源：{missing}")
    registry, approvals, warnings = build_registry(sources["sources"])
    fragments, frag_warnings = derive_fragments(
        sources["templates"], registry, approvals)
    evaluations, template_warnings = evaluate_channel_templates(
        sources["templates"], fragments, registry, approvals)
    adoption, _tests, release_warnings = evaluate_release(
        sources["release"], evaluations)
    findings, legal_internal, active_by_channel = build_findings(
        evaluations, adoption, fragments)

    channels = []
    all_channels = sorted({ev["channel"] for ev in evaluations} | set(adoption))
    for channel in all_channels:
        if channel_filter and channel != channel_filter:
            continue
        states = [i["state"] for i in adoption.get(channel, [])]
        suspended = any(s in SUSPENDED_STATES for s in states) and not any(
            s in ACTIVE_STATES for s in states)
        active = active_by_channel.get(channel)
        ch_evs = [e for e in evaluations if e["channel"] == channel]
        ch_findings = [f for f in findings if f["channel"] == channel]
        ch_legal = [f for f in legal_internal if f["channel"] == channel]
        channels.append({
            "channel": channel,
            "release_state": "suspended" if suspended else (
                "active" if active else "not_active"),
            "active_template": active["template"] if active else None,
            "adoption_records": [i["record_id"] for i in adoption.get(channel, [])],
            "templates": ch_evs,
            "findings": ch_findings,
            "legal_internal": ch_legal,
            "restoration_boundaries": (
                restoration_boundaries(channel, evaluations, adoption)
                if suspended else []),
        })

    if channel_filter and not channels:
        known = sorted(all_channels)
        raise AuditError(
            f"渠道 {channel_filter!r} 不存在；资料中登记的渠道为 {known}")

    buckets = _bucketize(channels)
    return {
        "records_dir": str(records_dir),
        "approved_transforms": sorted(approvals),
        "channels": channels,
        "buckets": buckets,
        "warnings": warnings + frag_warnings + template_warnings + release_warnings,
    }


def _bucketize(channels):
    """按门状态分桶；同一模板可同时落入多个未过门的桶。"""
    buckets = {
        "open_active_leaks": [],
        "design_open": [],
        "design_fixed": [],
        "regression_insufficient": [],
        "converged": [],
        "legal_internal": [],
        "suspended_restoration": [],
    }
    for ch in channels:
        for finding in ch["findings"]:
            gates = finding["gates"]
            entry = finding["finding_id"]
            if finding["active_release"] and not gates["design"]["compliant"]:
                buckets["open_active_leaks"].append(entry)
            if not gates["design"]["compliant"]:
                if not finding["active_release"]:
                    buckets["design_open"].append(entry)
                continue
            if gates["regression"]["complete"] and gates["release"]["this_template_active"]:
                buckets["converged"].append(entry)
            else:
                buckets["design_fixed"].append(entry)
                if gates["regression"]["complete"] is False:
                    buckets["regression_insufficient"].append(entry)
        for item in ch["legal_internal"]:
            buckets["legal_internal"].append(
                f"{item['channel']}/{item['template']}/allowed/{item['output'] or '-'}")
        if ch["release_state"] == "suspended":
            buckets["suspended_restoration"].append(ch["channel"])
    for key in buckets:
        buckets[key] = sorted(set(buckets[key]))
    return buckets


def render_text(report):
    """渲染中文文本报告，按发布线路逐条说明未处理的泄露风险。"""
    lines = [f"审计资料目录：{report['records_dir']}",
             f"已批准处理：{', '.join(report['approved_transforms']) or '无'}", ""]
    for ch in report["channels"]:
        lines.append(f"渠道 {ch['channel']}｜发布状态：{ch['release_state']}"
                     + (f"｜在役版本：{ch['active_template']}" if ch["active_template"] else ""))
        if ch["adoption_records"]:
            lines.append(f"  发布证据：{', '.join(ch['adoption_records'])}")
        if not ch["findings"] and not ch["legal_internal"]:
            lines.append("  无模板评估记录")
        for item in ch["legal_internal"]:
            lines.append(f"  [合法内部接收] 模板 {item['template']} 输出 {item['output']}"
                         f"（类别 {item['data_category']}）→ {item['receiver_scope']} 在批准名单内")
        for finding in ch["findings"]:
            lines.append(f"  [问题 {finding['finding_id']}]")
            lines.append(f"    类型：{finding['kind']}")
            if finding["data_category"]:
                lines.append(f"    数据类别：{finding['data_category']}｜"
                             f"来源字段：{finding['source_fields']}｜输出：{finding['output']}")
                lines.append(f"    接收范围：{finding['receiver_scope']}｜"
                             f"批准接收方：{finding['approved_receivers']}")
            for reason in finding["reasons"]:
                lines.append(f"    判定依据：{reason}")
            gates = finding["gates"]
            design = gates["design"]
            lines.append(f"    设计门：{'合规' if design['compliant'] else '未过'}")
            for issue in design["issues"]:
                lines.append(f"      - {issue.get('detail', issue['kind'])}")
            reg = gates["regression"]
            if reg["complete"] is None:
                lines.append("    回归门：不适用（该模板不承担脱敏处理）")
            else:
                lines.append(
                    f"    回归门：{'充分' if reg['complete'] else '证据不足'}"
                    f"（证据 {reg['evidence_ids'] or '无'}，已测 {reg['tested_groups']}，"
                    f"缺 {reg['missing_groups']}，失败证据 {reg['failing_evidence']}）")
            rel = gates["release"]
            lines.append(f"    发布门：{'在役' if rel['this_template_active'] else '未在役'}"
                         f"（渠道在役版本：{rel['active_template'] or '无'}）")
        if ch["restoration_boundaries"]:
            lines.append("  停用待恢复边界：")
            for boundary in ch["restoration_boundaries"]:
                lines.append(f"      - [{boundary['code']}] {boundary['description']}")
        lines.append("")
    buckets = report["buckets"]
    lines.append("汇总分桶：")
    labels = [
        ("open_active_leaks", "在途泄露（发布端未收敛）"),
        ("design_open", "设计未闭环（在役外版本仍有设计缺陷）"),
        ("design_fixed", "设计中已修、待回归或发布"),
        ("regression_insufficient", "回归证据不足"),
        ("converged", "发布端确已收敛"),
        ("legal_internal", "合法内部接收（不得删除）"),
        ("suspended_restoration", "停用渠道（见待恢复边界）"),
    ]
    for key, label in labels:
        values = buckets[key]
        lines.append(f"  {label}：{values if values else '无'}")
    if report["warnings"]:
        lines.append("")
        lines.append("审计警告：")
        for warning in report["warnings"]:
            lines.append(f"  - {warning}")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--records", type=Path,
                        default=Path(__file__).with_name("records"),
                        help="合成资料目录，下一轮改版资料可传新目录沿用同一核对方式")
    parser.add_argument("--channel", help="只输出指定发布线路")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args(argv)
    try:
        report = audit(args.records, args.channel)
    except (AuditError, ValueError, OSError) as error:
        parser.error(str(error))
    if args.format == "json":
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(render_text(report))
    outstanding = bool(
        report["buckets"]["open_active_leaks"]
        or report["buckets"]["design_open"]
        or report["buckets"]["design_fixed"]
        or report["buckets"]["regression_insufficient"]
        or report["buckets"]["suspended_restoration"]
    )
    return 1 if outstanding else 0


if __name__ == "__main__":
    raise SystemExit(main())
