"""合作社经营导出：敏感字段流向的本地审计工具。

只读取合成的 JSON 描述资料（来源分类、模板引用/处理记录、发布与回归证据），
不接触任何原始个人资料，也不发起网络请求。

核心思路
--------
1. 把模板片段（fragment）中的衍生字段解析成“输出字段 -> 来源字段 + 处理链”的血缘；
2. 依据 sources 中的分类、批准接收方和批准处理范围，判断每个渠道实际模板的暴露；
3. 注释/备注里声称“已过滤”不构成处理，只有可证实且落在批准范围内的处理才可降级；
4. 设计状态、回归证据、发布端收敛分别判定，互不自动推及；
5. 支持审计核定（decisions）、改版资料离线回归对比、渠道临时停止后的待恢复边界。

命令行：
    python3 audit.py                      # 审计 ./records，输出 JSON
    python3 audit.py --format text        # 中文可读报告
    python3 audit.py --baseline old_records --records new_records
    python3 audit.py --suspend village --format text
    python3 audit.py confirm ...          # 核定问题并写入 decisions.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from records_view import load_sources  # noqa: E402  (复用同一套来源校验)

TOOL = "coop-export-audit"
VERSION = "1.0"
DEFAULT_RECORDS = Path(__file__).with_name("records")
DECISIONS_FILE = "decisions.json"

# ---------------------------------------------------------------------------
# 词表：渠道、密级、处理方式的归一化（资料为合成描述，允许常见别名）
# ---------------------------------------------------------------------------

CHANNEL_ALIASES = {
    "village": "village",
    "village_collective": "village",
    "villagecollective": "village",
    "cunjiti": "village",
    "cun": "village",
    "ext": "village",
    "external": "village",
    "outside": "village",
    "村集体": "village",
    "村": "village",
    "finance": "finance",
    "financial": "finance",
    "accounting": "finance",
    "accounts": "finance",
    "internal": "finance",
    "internal_accounting": "finance",
    "neihe": "finance",
    "caiwu": "finance",
    "财务": "finance",
    "内部核算": "finance",
    "内部": "finance",
    "supplier": "supplier",
    "suppliers": "supplier",
    "vendor": "supplier",
    "vendors": "supplier",
    "supply": "supplier",
    "gongyingshang": "supplier",
    "供应商": "supplier",
}

CHANNEL_LABELS_ZH = {
    "village": "村集体",
    "finance": "内部核算（财务）",
    "supplier": "供应商",
}

# 密级敏感度排序；数字越大越敏感
CLASS_RANK = {
    "public": 0, "open": 0, "publicly": 0,
    "aggregate": 1, "aggregated": 1, "statistical": 1, "group_summary": 1,
    "internal": 2, "restricted_internal": 2,
    "personal": 3, "pii": 3, "individual": 3, "personnel": 3, "worker": 3,
    "sensitive": 4, "special_personal": 4,
    "secret": 5, "confidential": 5,
}

PROTECTIVE_FAMILY = {
    "group_summary", "aggregate", "aggregation", "summary", "group_count",
    "groupcount", "bucket", "k_anonymity", "kanonymity",
}

# 明确不改变敏感度的处理（改名/复制/常规规范化）
NON_PROTECTIVE = {
    "rename", "alias", "aliasing", "column_rename", "name", "label",
    "copy", "direct", "identity", "plain", "map", "mapping",
    "normalize", "normalization", "canonicalize", "canonicalization",
    "trim", "format", "formatting", "merge", "combine", "concat",
    "coalesce", "join", "lookup",
}

FILTER_CLAIM_WORDS = (
    "已过滤", "过滤掉", "已脱敏", "脱敏", "匿名", "已处理", "去除明文",
    "filtered", "redacted", "masked", "anonymized", "sanitized", "scrubbed",
)

TIME_KEYS = (
    "observed_at", "recorded_at", "decided_at", "activated_at", "released_at",
    "published_at", "updated_at", "timestamp", "time", "date", "at", "on",
)

FROM_KEYS = ("from", "sources", "source_fields", "derived_from", "inputs",
             "origin", "origins", "based_on")
OUTPUT_KEYS = ("output", "target", "as", "field", "name", "output_field",
               "column", "output_column")
FIELD_KEYS = ("field", "field_name", "name", "column", "source_field")
CLASS_KEYS = ("classification", "data_class", "sensitivity", "sensitivity_class",
              "level", "class")
RECEIVER_KEYS = ("approved_receivers", "allowed_receivers", "receivers",
                 "allowed_channels", "approved_channels", "allowed_recipients",
                 "allow", "recipient_scope", "approved_lines")
MIN_GROUP_KEYS = ("minimum_group", "min_group", "min_group_size",
                  "group_minimum", "minimum_group_size", "group_threshold")
FRAGMENT_KEYS = ("fragment", "fragment_id", "partial", "fragment_ref")
MERGE_KEYS = ("merge", "merged_from", "combine", "combined_from", "union")
COMPOSITION_KEYS = ("uses", "fragments", "includes", "sections", "outputs",
                    "fields", "columns", "items", "body")
TEST_GROUP_KEYS = ("tested_groups", "groups_tested", "covered_groups", "test_groups")
GROUP_COUNT_KEYS = ("group_counts", "groups", "group_sizes", "counts")


# ---------------------------------------------------------------------------
# 基础工具
# ---------------------------------------------------------------------------

def norm_token(value):
    if value is None:
        return ""
    text = str(value).strip().lower()
    text = re.sub(r"[\s\-/]+", "_", text)
    text = re.sub(r"[^0-9a-z_一-鿿]+", "", text)
    return text


def canonical_channel(value):
    if value is None:
        return None
    if isinstance(value, list):
        return canonical_channel(value[0]) if value else None
    raw = str(value).strip()
    key = norm_token(raw)
    if key in CHANNEL_ALIASES:
        return CHANNEL_ALIASES[key]
    if raw in CHANNEL_ALIASES:
        return CHANNEL_ALIASES[raw]
    for alias, canonical in CHANNEL_ALIASES.items():
        if alias and alias in raw:
            return canonical
    return raw or None


def channel_label(channel):
    return CHANNEL_LABELS_ZH.get(channel, channel)


def class_rank(classification):
    return CLASS_RANK.get(norm_token(classification))


def max_class(classes):
    known = [c for c in classes if c and class_rank(c) is not None]
    if not known:
        return None
    return max(known, key=lambda c: class_rank(c))


def as_list(value):
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def first_present(row, keys):
    for key in keys:
        if key in row:
            return row[key]
    return None


def ref_of(source_name, row):
    return {"source": source_name, "id": row.get("id")}


def parse_time(value):
    """仅解析记录自带时间；无法解析时返回 None（不使用当前时间替代）。"""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value
    text = str(value).strip()
    if not text:
        return None
    try:
        from datetime import datetime
        return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def record_time(row):
    for key in TIME_KEYS:
        if key in row and row[key] not in (None, ""):
            parsed = parse_time(row[key])
            if parsed is not None:
                return parsed
    if "activated" in row and row.get("activated") not in (None, False):
        parsed = parse_time(row["activated"])
        if parsed is not None:
            return parsed
    return None


def has_filter_claim(row):
    for key in ("note", "notes", "comment", "comments", "remark", "remarks",
                "annotation", "annotations", "memo", "说明", "注释", "备注"):
        value = row.get(key)
        text = ""
        if isinstance(value, str):
            text = value
        elif isinstance(value, list):
            text = " ".join(str(v) for v in value)
        if text and any(word in text.lower() for word in
                        [w.lower() for w in FILTER_CLAIM_WORDS]):
            return text
    if row.get("claimed_filtered") is True or row.get("filtered_note"):
        return str(row.get("filtered_note") or row.get("claimed_filtered"))
    return None


def stable_finding_id(natural_key):
    digest = hashlib.sha1(natural_key.encode("utf-8")).hexdigest()[:10]
    return "F-" + digest


# ---------------------------------------------------------------------------
# 资料装载（支持 decisions 与普通来源同目录共存）
# ---------------------------------------------------------------------------

def load_audit_bundle(directory):
    """返回 (sources, decisions)。

    sources: {文件名stem: [row,...]}，与 records_view.load_sources 同规则；
    decisions: 审计核定记录（list），来自 --decisions 指定或目录内 decisions.json。
    """
    directory = Path(directory)
    sources = {}
    decisions = []
    if not directory.exists():
        raise ValueError(f"资料目录不存在: {directory}")
    for path in sorted(directory.glob("*.json")):
        raw = json.loads(path.read_text(encoding="utf-8"))
        if path.name == DECISIONS_FILE or (
            isinstance(raw, dict) and path.stem in ("decisions", "adjudications", "findings")
        ):
            decisions.extend(normalize_decisions(raw, source=path.name))
            continue
        if not isinstance(raw, list) or any(not isinstance(r, dict) for r in raw):
            raise ValueError(f"{path.name} 需要对象数组")
        ids = [r.get("id") for r in raw]
        if any(not isinstance(i, str) or not i for i in ids):
            raise ValueError(f"{path.name} 缺少记录标识")
        if len(ids) != len(set(ids)):
            raise ValueError(f"{path.name} 的记录标识重复")
        sources[path.stem] = raw
    return sources, decisions


def normalize_decisions(data, source=None):
    """decisions 支持：数组、{finding_id: {...}} 对象、{"decisions":[...]}。"""
    rows = []
    if data is None:
        return rows
    if isinstance(data, list):
        raw_rows = data
    elif isinstance(data, dict):
        if isinstance(data.get("decisions"), list):
            raw_rows = data["decisions"]
        else:
            raw_rows = []
            for key, value in data.items():
                item = dict(value) if isinstance(value, dict) else {"decision": value}
                item.setdefault("finding", key)
                raw_rows.append(item)
    else:
        raise ValueError("decisions 必须是数组或对象")
    for row in raw_rows:
        if not isinstance(row, dict):
            raise ValueError("decision 记录必须是对象")
        item = dict(row)
        if source:
            item.setdefault("_source", source)
        rows.append(item)
    return rows


def load_decisions_file(path):
    path = Path(path)
    if not path.exists():
        raise ValueError(f"核定文件不存在: {path}")
    return normalize_decisions(json.loads(path.read_text(encoding="utf-8")), str(path))


# ---------------------------------------------------------------------------
# 第一步：从全部记录中抽取策略、血缘规则、模板、发布/证据事实
# ---------------------------------------------------------------------------

def extract_bundle(sources):
    classifications = []   # 字段分类 + 批准接收方
    scopes = []             # 批准的处理范围
    rules = []              # 衍生/合并规则
    bindings = []           # 渠道 -> 模板 -> 片段
    releases = []           # 实际发布状态
    tests = []              # 回归证据
    suspensions = []        # 停渠/恢复事件
    extra_decisions = []

    for source_name, rows in sources.items():
        for index, row in enumerate(rows):
            ctx = {"source": source_name, "index": index, "ref": ref_of(source_name, row)}
            kind = norm_token(row.get("kind") or row.get("type") or "")

            # -- 字段分类 -------------------------------------------------
            has_class = first_present(row, CLASS_KEYS) is not None
            has_receivers = first_present(row, RECEIVER_KEYS) is not None
            field_name = first_present(row, FIELD_KEYS)
            if (has_class or (field_name and has_receivers)
                    or kind in ("field_classification", "classification",
                                "source_field")) \
                    and "uses" not in row and "from" not in row \
                    and kind not in ("template", "binding"):
                classifications.append({**ctx, "row": row})

            # -- 批准的处理范围 -------------------------------------------
            if row.get("transform") and (
                first_present(row, ("result_class", "result_classification"))
                or first_present(row, MIN_GROUP_KEYS) is not None
                or "max_group" in row or "maximum_group" in row
                or "approved_purpose" in row or "purpose" in row
                or kind == "transform_scope"
            ) and "uses" not in row and "from" not in row:
                scopes.append({**ctx, "row": row})

            # -- 衍生 / 合并规则 ------------------------------------------
            from_value = first_present(row, FROM_KEYS)
            merge_value = first_present(row, MERGE_KEYS)
            if from_value is not None or merge_value is not None or (
                first_present(row, OUTPUT_KEYS) and row.get("transform")
                and "state" not in row and "result" not in row
                and "uses" not in row
            ) or kind in ("derivation", "alias", "fragment_field", "merge_rule"):
                rules.append({**ctx, "row": row})

            # -- 模板 / 渠道绑定 ------------------------------------------
            is_binding = (
                ("uses" in row)
                or kind in ("template", "binding", "template_binding")
                or (row.get("template") and any(k in row for k in
                    ("sections", "outputs", "fields", "columns", "fragments")))
            )
            if is_binding:
                bindings.append({**ctx, "row": row})

            # -- 测试 / 回归证据 ------------------------------------------
            if ("result" in row and ("template" in row or "tested_groups" in row
                                     or kind in ("test", "regression"))) \
                    or "tested_groups" in row or kind in ("test", "regression", "evidence"):
                tests.append({**ctx, "row": row})

            # -- 发布状态 / 观察 / 核定 -----------------------------------
            state = norm_token(row.get("state") or row.get("status") or "")
            if kind in ("decision", "adjudication") or (
                row.get("decision") and (row.get("finding") or row.get("finding_id"))
            ):
                extra_decisions.append(row)
            if state in ("suspended", "stopped", "paused", "halted", "offline", "disabled"):
                suspensions.append({**ctx, "row": row, "suspended": True})
            elif state in ("resumed", "restored", "reactivated"):
                suspensions.append({**ctx, "row": row, "suspended": False})
            if row.get("state") or row.get("activated") is not None or kind in (
                "observation", "release", "ack", "acknowledgement"
            ):
                if "result" not in row or "state" in row:
                    releases.append({**ctx, "row": row})

    return {
        "classifications": classifications,
        "scopes": scopes,
        "rules": rules,
        "bindings": bindings,
        "releases": releases,
        "tests": tests,
        "suspensions": suspensions,
        "extra_decisions": extra_decisions,
    }


# ---------------------------------------------------------------------------
# 策略索引
# ---------------------------------------------------------------------------

def build_policy(classifications, scopes):
    field_policy = {}     # 字段名(原样 + 归一化) -> record
    field_entries = []    # 去重后的字段策略
    class_receivers = {}  # 密级 -> 批准接收方集合
    seen_fields = set()
    for item in classifications:
        row = item["row"]
        field = first_present(row, FIELD_KEYS)
        if not field:
            continue
        classification = first_present(row, CLASS_KEYS)
        receiver_value = first_present(row, RECEIVER_KEYS)
        receivers = set(canonical_channel(c) or c
                        for c in as_list(receiver_value))
        entry = {
            "field": field,
            "classification": classification,
            "rank": class_rank(classification),
            "approved_receivers": sorted(receivers),
            "purpose": row.get("approved_purpose") or row.get("purpose"),
            "ref": item["ref"],
        }
        field_policy[str(field)] = entry
        field_policy[norm_token(field)] = entry
        if field not in seen_fields:
            field_entries.append(entry)
            seen_fields.add(field)
        cls = norm_token(classification)
        class_receivers.setdefault(cls, set()).update(receivers)

    transform_scopes = {}
    for item in scopes:
        row = item["row"]
        key = norm_token(row.get("transform"))
        receivers = set(canonical_channel(c) or c
                        for c in as_list(first_present(row, RECEIVER_KEYS)))
        scope = {
            "transform": row.get("transform"),
            "key": key,
            "result_class": (row.get("result_class")
                             or row.get("result_classification")
                             or row.get("classification")),
            "minimum_group": first_present(row, MIN_GROUP_KEYS),
            "maximum_group": row.get("maximum_group") or row.get("max_group"),
            "approved_purpose": row.get("approved_purpose") or row.get("purpose"),
            "approved_receivers": sorted(receivers),
            "ref": item["ref"],
            "raw": row,
        }
        transform_scopes[key] = scope
    return field_policy, field_entries, class_receivers, transform_scopes


def lookup_field(field_policy, name):
    if name is None:
        return None
    return field_policy.get(str(name)) or field_policy.get(norm_token(name))


# ---------------------------------------------------------------------------
# 第二步：血缘解析
# ---------------------------------------------------------------------------

def build_lineage_index(rules):
    by_output = {}
    by_fragment_output = {}
    for item in rules:
        row = item["row"]
        output = first_present(row, OUTPUT_KEYS)
        fragment = first_present(row, FRAGMENT_KEYS)
        rule = {
            "id": row.get("id"),
            "output": output,
            "fragment": fragment,
            "sources": [str(x) for x in as_list(first_present(row, FROM_KEYS))]
                       + [str(x) for x in as_list(first_present(row, MERGE_KEYS))],
            "transform": row.get("transform"),
            "transform_key": norm_token(row.get("transform")),
            "claim": has_filter_claim(row),
            "ref": item["ref"],
            "row": row,
        }
        if output is not None:
            by_output.setdefault(str(output), []).append(rule)
            if fragment is not None:
                by_fragment_output.setdefault((str(fragment), str(output)), []).append(rule)
    return by_output, by_fragment_output


def resolve_output(output_name, fragment, lineage_index, field_policy,
                   transform_scopes, stack=None, inherited_transform=None):
    """把一个输出字段解析为血缘节点（含处理链与降级判定）。"""
    by_output, by_frag_out = lineage_index
    stack = stack or set()
    coordinate = (fragment, str(output_name))
    rules_here = by_frag_out.get(coordinate) or by_output.get(str(output_name)) or []
    rule = None
    for candidate in rules_here:
        if candidate["id"] not in stack:
            rule = candidate
            break

    node = {
        "output": output_name,
        "fragment": fragment if fragment is not None else (rule["fragment"] if rule else None),
        "rule_id": rule["id"] if rule else None,
        "record_ref": rule["ref"] if rule else None,
        "base_fields": [],
        "classifications": [],
        "effective_class": None,
        "transforms": [],
        "mitigations": [],
        "uncredited_transforms": [],
        "constraint_checks": [],
        "in_scope": True,
        "lineage_complete": True,
        "filter_claim_only": False,
        "lineage_chain": [],
    }

    if rule is None:
        # 没有衍生规则：可能本身就是原始字段
        policy = lookup_field(field_policy, output_name)
        if policy:
            node["base_fields"] = [policy["field"]]
            node["classifications"] = [policy["classification"]]
            node["effective_class"] = policy["classification"]
            node["lineage_chain"] = [str(output_name)]
        else:
            node["lineage_complete"] = False
            node["effective_class"] = None
            node["lineage_chain"] = [str(output_name)]
        return node

    stack = stack | {rule["id"]}
    node["transforms"].append(rule["transform"])
    if rule["claim"]:
        node["filter_claim_only"] = rule["claim"]

    if not rule["sources"]:
        policy = lookup_field(field_policy, output_name)
        if policy:
            node["base_fields"] = [policy["field"]]
            node["classifications"] = [policy["classification"]]
            node["effective_class"] = policy["classification"]
        else:
            node["lineage_complete"] = False
        node["lineage_chain"] = [f"{output_name} <- ?"]
    else:
        child_nodes = []
        for source_name in rule["sources"]:
            child = resolve_output(source_name, fragment, lineage_index,
                                   field_policy, transform_scopes, stack)
            child_nodes.append(child)
            node["base_fields"].extend(child["base_fields"] or [source_name])
            node["classifications"].extend(child["classifications"])
            if not child["lineage_complete"]:
                node["lineage_complete"] = False
        node["lineage_chain"] = [
            f"{rule['output']} <- {rule['transform'] or 'direct'} <- "
            + ", ".join(rule["sources"])
        ]

    base_class = max_class(node["classifications"])
    effective = base_class
    tkey = rule["transform_key"]

    # 处理降级判定：必须有批准范围且参数满足，才承认降级
    if tkey and tkey not in NON_PROTECTIVE and tkey in transform_scopes:
        scope = transform_scopes[tkey]
        checks = evaluate_scope_constraints(scope, rule["row"])
        node["constraint_checks"].extend(checks)
        passed = bool(checks) and all(c["pass"] for c in checks)
        if passed and scope["result_class"]:
            effective = scope["result_class"]
            node["mitigations"].append({
                "transform": rule["transform"],
                "scope_ref": scope["ref"],
                "result_class": scope["result_class"],
                "checks": checks,
                "substantiated": True,
            })
        elif checks:
            node["in_scope"] = False
            node["uncredited_transforms"].append({
                "transform": rule["transform"],
                "reason": "constraint_violation",
                "checks": checks,
                "scope_ref": scope["ref"],
            })
        else:
            # 参数可能在模板绑定层；先挂起，由 apply_binding_transform 收尾
            node["pending_scope"] = tkey
    elif tkey and tkey in PROTECTIVE_FAMILY and tkey not in transform_scopes:
        node["uncredited_transforms"].append({
            "transform": rule["transform"],
            "reason": "no_approved_scope",
        })
    elif tkey and tkey not in NON_PROTECTIVE and tkey not in transform_scopes:
        # 未知处理：无批准范围即不承认保护效果
        node["uncredited_transforms"].append({
            "transform": rule["transform"],
            "reason": "unapproved_transform",
        })

    node["effective_class"] = effective or base_class
    # 去重保序
    node["base_fields"] = sorted(set(node["base_fields"]))
    node["classifications"] = sorted(set(c for c in node["classifications"] if c))
    return node


def evaluate_scope_constraints(scope, params_row):
    """用处理记录里的实际参数核对批准范围（如每个分组人数 >= minimum_group）。"""
    checks = []
    minimum = scope.get("minimum_group")
    maximum = scope.get("maximum_group")
    counts = first_present(params_row, GROUP_COUNT_KEYS)
    counts = as_list(counts)
    if minimum is not None:
        try:
            minimum_num = float(minimum)
        except (TypeError, ValueError):
            minimum_num = None
        if counts:
            for count in counts:
                try:
                    value = float(count)
                except (TypeError, ValueError):
                    checks.append({"constraint": "minimum_group", "value": count,
                                   "required": minimum, "pass": False,
                                   "reason": "non_numeric_group"})
                    continue
                checks.append({
                    "constraint": "minimum_group", "value": count,
                    "required": minimum,
                    "pass": value >= minimum_num,
                })
        # 该层记录没有分组参数时不直接判失败：参数可能在绑定层记录上，
        # 由后续 apply_binding_transform 合并判定；两层都没有才按证据不足处理。
    if maximum is not None and counts:
        try:
            maximum_num = float(maximum)
            for count in counts:
                checks.append({"constraint": "maximum_group", "value": count,
                               "required": maximum,
                               "pass": float(count) <= maximum_num})
        except (TypeError, ValueError):
            pass
    return checks


# ---------------------------------------------------------------------------
# 第三步：模板 -> 片段 -> 输出节点
# ---------------------------------------------------------------------------

def binding_outputs(binding, lineage_index, field_policy, transform_scopes):
    row = binding["row"]
    fragment_refs = [str(x) for x in as_list(row.get("uses"))]
    nodes = []
    unresolved_fragments = []

    _, by_frag = lineage_index
    for fragment in fragment_refs:
        rule_outputs = [out for (frag, out) in by_frag if frag == fragment]
        if not rule_outputs:
            unresolved_fragments.append(fragment)
            continue
        for output in rule_outputs:
            nodes.append(resolve_output(output, fragment, lineage_index,
                                        field_policy, transform_scopes))

    # 内联 outputs/fields/columns
    for key in ("outputs", "sections", "columns"):
        for item in as_list(row.get(key)):
            if isinstance(item, str):
                nodes.append(resolve_output(item, None, lineage_index,
                                            field_policy, transform_scopes))
            elif isinstance(item, dict):
                synthetic = {"id": item.get("id"), **item}
                # 内联衍生描述：临时规则直接解析
                nodes.append(assess_inline_output(item, lineage_index,
                                                  field_policy, transform_scopes))
    for item in as_list(row.get("fields")):
        if isinstance(item, str):
            nodes.append(resolve_output(item, None, lineage_index,
                                        field_policy, transform_scopes))
        elif isinstance(item, dict):
            nodes.append(assess_inline_output(item, lineage_index,
                                              field_policy, transform_scopes))

    # 绑定/模板级处理（如 ext-2 直接声明 group-summary + group_counts）
    template_transform = row.get("transform")
    if template_transform and not nodes:
        nodes.append(template_level_node(row, transform_scopes))
    elif template_transform and nodes:
        # 模板级处理/参数可能补全规则层缺失的分组参数，逐节点合并核对
        for node in nodes:
            apply_binding_transform(node, row, transform_scopes)

    return nodes, unresolved_fragments, fragment_refs


def assess_inline_output(item, lineage_index, field_policy, transform_scopes):
    output = first_present(item, OUTPUT_KEYS)
    fake_row = dict(item)
    rule = {
        "id": item.get("id"), "output": output,
        "fragment": item.get("fragment"),
        "sources": [str(x) for x in as_list(first_present(item, FROM_KEYS))],
        "transform": item.get("transform"),
        "transform_key": norm_token(item.get("transform")),
        "claim": has_filter_claim(item), "ref": None, "row": fake_row,
    }
    # 注册为临时规则后走统一解析
    lineage_index[0].setdefault(str(output), []).insert(0, rule)
    if rule["fragment"] is not None:
        lineage_index[1].setdefault((str(rule["fragment"]), str(output)), []).insert(0, rule)
    return resolve_output(output, rule["fragment"], lineage_index,
                          field_policy, transform_scopes)


def template_level_node(row, transform_scopes):
    tkey = norm_token(row.get("transform"))
    scope = transform_scopes.get(tkey)
    checks = evaluate_scope_constraints(scope, row) if scope else []
    counts = as_list(first_present(row, GROUP_COUNT_KEYS))
    checks_passed = bool(checks) and all(c["pass"] for c in checks)
    base_classes = as_list(row.get("classification"))
    if scope and checks_passed and scope.get("result_class"):
        effective = scope["result_class"]
    else:
        # 越界/无范围时不承认降级：保留原始分类（未知则为 None）
        effective = (max_class(base_classes) if base_classes
                     else (scope or {}).get("result_class") if checks_passed
                     else None)
    node = {
        "output": row.get("output") or f"{tkey}_result",
        "fragment": (as_list(row.get("uses")) or [None])[0],
        "rule_id": row.get("id"),
        "record_ref": None,
        "base_fields": [str(x) for x in as_list(first_present(row, FROM_KEYS))],
        "classifications": base_classes,
        "effective_class": effective,
        "transforms": [row.get("transform")],
        "mitigations": [],
        "uncredited_transforms": [],
        "constraint_checks": checks,
        "in_scope": checks_passed,
        "lineage_complete": bool(first_present(row, FROM_KEYS)),
        "filter_claim_only": has_filter_claim(row),
        "lineage_chain": [f"template-level {row.get('transform')}"],
        "group_counts": counts,
    }
    if scope and node["in_scope"]:
        node["mitigations"].append({
            "transform": row.get("transform"), "scope_ref": scope["ref"],
            "result_class": scope["result_class"], "checks": checks,
            "substantiated": True,
        })
    elif scope and checks:
        node["uncredited_transforms"].append({
            "transform": row.get("transform"),
            "reason": "constraint_violation", "checks": checks,
            "scope_ref": scope["ref"],
        })
    elif scope:
        node["uncredited_transforms"].append({
            "transform": row.get("transform"),
            "reason": "missing_processing_parameters", "checks": [],
            "scope_ref": scope["ref"],
        })
    elif tkey in PROTECTIVE_FAMILY:
        node["uncredited_transforms"].append({
            "transform": row.get("transform"), "reason": "no_approved_scope",
        })
    return node


def apply_binding_transform(node, row, transform_scopes):
    tkey = norm_token(row.get("transform"))
    already_substantiated = any(
        norm_token(m.get("transform")) == tkey for m in node.get("mitigations", []))
    if already_substantiated:
        return
    if row.get("transform") not in node["transforms"]:
        node["transforms"].append(row.get("transform"))
    scope = transform_scopes.get(tkey)
    if not scope:
        if tkey in PROTECTIVE_FAMILY:
            node["uncredited_transforms"].append({
                "transform": row.get("transform"), "reason": "no_approved_scope"})
        return
    checks = evaluate_scope_constraints(scope, row)
    if checks:
        node["constraint_checks"].extend(checks)
    passed = bool(checks) and all(c["pass"] for c in checks)
    if passed:
        node["effective_class"] = scope["result_class"]
        node["in_scope"] = True
        node.pop("pending_scope", None)
        node["mitigations"].append({
            "transform": row.get("transform"), "scope_ref": scope["ref"],
            "result_class": scope["result_class"], "checks": checks,
            "substantiated": True,
        })
    elif checks:
        node["in_scope"] = False
        node.pop("pending_scope", None)
        node["uncredited_transforms"].append({
            "transform": row.get("transform"),
            "reason": "constraint_violation", "checks": checks,
            "scope_ref": scope["ref"],
        })
    elif node.get("pending_scope") == tkey:
        # 规则层与绑定层都给不出分组参数：处理无法证实
        node.pop("pending_scope", None)
        node["uncredited_transforms"].append({
            "transform": row.get("transform"),
            "reason": "missing_processing_parameters", "checks": [],
            "scope_ref": scope["ref"],
        })


# ---------------------------------------------------------------------------
# 第四步：发布事实、回归证据归并
# ---------------------------------------------------------------------------

def index_release_facts(bundle):
    """按 (channel, template) 归并发布记录；返回索引与渠道停启状态。"""
    adoption = {}   # (channel, template) -> dict
    channel_events = {}
    inactive_states = ("superseded", "replaced", "withdrawn", "retired",
                       "inactive", "stopped_using")
    for item in bundle["releases"]:
        row = item["row"]
        channel = canonical_channel(row.get("channel"))
        template = row.get("template")
        state = norm_token(row.get("state") or row.get("status") or "")
        activated = row.get("activated", _MISSING)
        key = (channel, template)
        entry = adoption.setdefault(key, {
            "channel": channel, "template": template,
            "states": [], "active": False, "staged": False,
            "activated_value": None, "refs": [], "events": [],
            "_raw_active": False,
        })
        entry["states"].append(state or "record")
        entry["refs"].append(item["ref"])
        entry["events"].append({
            "state": state or None,
            "at": first_present(row, TIME_KEYS),
            "time_value": record_time(row),
            "order": item["index"],
            "ref": item["ref"],
            "id": row.get("id"),
        })
        if state in ("active", "published", "released", "current", "in_use", "live"):
            entry["_raw_active"] = True
        if state in inactive_states:
            entry["_raw_active"] = False
            entry["superseded"] = True
        if state in ("staged", "pending", "candidate", "prepared"):
            entry["staged"] = True
        if activated is not _MISSING and activated not in (None, False):
            entry["_raw_active"] = True
            entry["activated_value"] = activated
        if activated is None and "activated" in row:
            entry["explicit_not_activated"] = True

        if channel:
            channel_events.setdefault(channel, []).append({
                "suspended": state in ("suspended", "stopped", "paused",
                                       "halted", "offline", "disabled"),
                "resumed": state in ("resumed", "restored", "reactivated", "active"),
                "state": state, "time_value": record_time(item["row"]),
                "order": item["index"], "ref": item["ref"],
            })

    # 同一 (channel, template) 多条状态：按时间/资料顺序折叠，末态为准
    for entry in adoption.values():
        events = sorted(entry["events"], key=lambda e: (
            e["time_value"] if e["time_value"] is not None else 10**12,
            e["order"]))
        active = False
        for event in events:
            st = norm_token(event["state"])
            if st in ("active", "published", "released", "current", "in_use", "live"):
                active = True
            elif st in inactive_states + ("staged", "pending", "candidate", "prepared"):
                active = False
        if entry.get("activated_value") is not None:
            active = True
        entry["active"] = active or (entry["_raw_active"]
                                     and not entry.get("superseded"))
        entry.pop("_raw_active", None)

    suspension_state = {}
    for channel, events in channel_events.items():
        ordered = sorted(events, key=lambda e: (
            e["time_value"] if e["time_value"] is not None else 10**12,
            e["order"]))
        suspended = False
        last_event = None
        for event in ordered:
            if event["suspended"]:
                suspended = True
                last_event = event
            elif event["resumed"]:
                suspended = False
                last_event = event
        suspension_state[channel] = {"suspended": suspended, "last_event": last_event}

    # 独立 suspension 记录（可能没有 state 而用 suspended: true）
    for item in bundle["suspensions"]:
        channel = canonical_channel(item["row"].get("channel"))
        if not channel:
            continue
        suspension_state[channel] = {
            "suspended": item["suspended"],
            "last_event": {"ref": item["ref"], "state": item["row"].get("state")},
        }
    return adoption, suspension_state


_MISSING = object()


def index_tests(bundle):
    by_template = {}
    for item in bundle["tests"]:
        row = item["row"]
        template = row.get("template")
        by_template.setdefault(template, []).append({
            "result": norm_token(row.get("result") or row.get("status") or ""),
            "tested_groups": [int(x) if _is_int(x) else x
                              for x in as_list(first_present(row, TEST_GROUP_KEYS))],
            "covers": row.get("covers") or row.get("scope"),
            "refs": [item["ref"]],
            "id": row.get("id"),
            "raw": row,
        })
    return by_template


def _is_int(value):
    try:
        int(value)
        return True
    except (TypeError, ValueError):
        return False


# ---------------------------------------------------------------------------
# 第五步：逐 渠道×模板 评估并生成 findings
# ---------------------------------------------------------------------------

def receivers_for_node(node, field_policy, class_receivers, scope=None):
    """节点有效密级对应的批准接收方。"""
    receivers = set()
    effective_key = norm_token(node.get("effective_class"))
    if effective_key in class_receivers:
        receivers |= class_receivers[effective_key]
    # 原始字段的批准接收方（个人字段的明确授权优先参与判断）
    for base in node.get("base_fields", []):
        policy = lookup_field(field_policy, base)
        if policy:
            receivers.update(policy["approved_receivers"])
    if scope and scope.get("approved_receivers"):
        receivers.update(scope["approved_receivers"])
    return receivers


def assess_all(sources, bundle, decisions=None, extra_suspended=()):
    field_policy, field_entries, class_receivers, transform_scopes = build_policy(
        bundle["classifications"], bundle["scopes"])
    by_output, by_frag = build_lineage_index(bundle["rules"])
    lineage_index = (by_output, by_frag)
    adoption, suspension_state = index_release_facts(bundle)
    tests_by_template = index_tests(bundle)

    # 模板绑定按 (channel, template) 归并
    groups = {}
    for item in bundle["bindings"]:
        row = item["row"]
        channel = canonical_channel(row.get("channel"))
        template = row.get("template") or row.get("id")
        key = (channel, template)
        group = groups.setdefault(key, {
            "channel": channel, "template": template,
            "binding_items": [], "rows": [],
        })
        group["binding_items"].append(item)
        group["rows"].append(row)

    # 发布记录里出现、但没有模板绑定描述的 (channel, template) 也要评估；
    # 没有 template 的纯渠道事件（如停渠）不形成模板评估。
    for (channel, template), entry in adoption.items():
        if not template:
            continue
        groups.setdefault((channel, template), {
            "channel": channel, "template": template,
            "binding_items": [], "rows": [], "release_only": True,
        })

    assessments = []
    findings = []
    warnings = []

    for (channel, template), group in sorted(
            groups.items(), key=lambda kv: (str(kv[0][0]), str(kv[0][1]))):
        nodes = []
        unresolved_fragments = []
        fragment_refs = []
        for item in group["binding_items"]:
            n, uf, fr = binding_outputs(item, lineage_index, field_policy,
                                        transform_scopes)
            nodes.extend(n)
            unresolved_fragments.extend(uf)
            fragment_refs.extend(fr)

        release = adoption.get((channel, template)) or _fallback_release(
            adoption, channel, template)
        template_tests = tests_by_template.get(template, [])

        assessment = {
            "channel": channel,
            "channel_label_zh": channel_label(channel),
            "template": template,
            "binding_ids": [it["row"].get("id") for it in group["binding_items"]],
            "record_refs": [it["ref"] for it in group["binding_items"]],
            "fragments": sorted(set(fragment_refs)),
            "unresolved_fragments": sorted(set(unresolved_fragments)),
            "outputs": [compact_node(n) for n in nodes],
            "release": compact_release(release),
            "tests": template_tests,
            "checkpoints": {},
            "problems": [],
            "warnings": [],
            "finding_ids": [],
            "converged": False,
            "all_sensitive_authorized": False,
        }

        design_states, evidence_states, release_states = [], [], []

        # ---- 每个输出节点的授权判定与 finding ---------------------------
        any_sensitive_node = False
        all_sensitive_authorized = True
        for node in nodes:
            node_findings = evaluate_node(
                node, channel, template, assessment, field_policy,
                class_receivers, transform_scopes, group)
            findings.extend(node_findings)
            ds = node_design_state(node)
            design_states.append(ds)
            node_sensitive = any((class_rank(c) or 0) >= class_rank("personal")
                                 for c in node.get("classifications", [])) or (
                class_rank(node.get("effective_class")) or 0
            ) >= class_rank("personal")
            if node_sensitive:
                any_sensitive_node = True
                if any(f["code"] == "unauthorized_sensitive_output"
                       for f in node_findings):
                    all_sensitive_authorized = False
        assessment["all_sensitive_authorized"] = (
            any_sensitive_node and all_sensitive_authorized
            and not any(p in assessment["problems"]
                        for p in ("sub_threshold_group",
                                  "processing_out_of_approved_scope")))

        if unresolved_fragments:
            warning = {
                "code": "unresolved_template_fragment",
                "severity": "low",
                "channel": channel,
                "template": template,
                "fragment": ",".join(sorted(set(unresolved_fragments))),
                "title_zh": "模板引用了暂无字段描述的片段，血缘未能完全展开",
                "detail_zh": (f"模板 {template} 引用片段 {sorted(set(unresolved_fragments))}，"
                              "资料中没有该片段的字段引用记录；已按模板级处理记录评估，"
                              "但无法确认其完整血缘。下一轮资料应补齐。"),
                "ref": None,
            }
            warnings.append(warning)
            assessment["warnings"] = assessment.get("warnings", []) + [warning["code"]]

        # ---- 回归证据检查（按模板 + 处理参数） --------------------------
        ev_state, ev_findings = evaluate_evidence(
            template, channel, template_tests, group, nodes, findings, assessment)
        evidence_states.append(ev_state)

        # ---- 发布端状态 -------------------------------------------------
        rel_state = evaluate_release_state(release)

        # 若实际 active 的版本存在未授权输出/越界处理，这不是“收敛”，
        # 而是发布端仍在运行风险版本。
        active_has_open_risk = False
        if release and release.get("active"):
            for fid in list(dict.fromkeys(assessment["finding_ids"])):
                fobj = next((f for f in findings if f["id"] == fid), None)
                if fobj and fobj["code"] in (
                        "unauthorized_sensitive_output", "sub_threshold_group",
                        "processing_out_of_approved_scope",
                        "filter_claim_without_processing"):
                    fobj["release_state"] = "vulnerable_version_active"
                    fobj["status"] = "live_unhandled"
                    fobj["open"] = True
                    fobj["release_refs"] = release["refs"]
                    if "vulnerable_version_active" not in fobj["problems"]:
                        fobj["problems"].append("vulnerable_version_active")
                    active_has_open_risk = True
            if active_has_open_risk:
                rel_state = "release_vulnerable_version_active"
        elif release and release.get("superseded"):
            # 发布负责人已明确停用/替代该版本：风险在发布端被隔离，
            # 不再算作该渠道未处理项（模板缺陷与核定结论仍保留在 findings 中）。
            for fid in list(dict.fromkeys(assessment["finding_ids"])):
                fobj = next((f for f in findings if f["id"] == fid), None)
                if fobj and fobj.get("open") and fobj.get("kind") != "authorized_use":
                    fobj["release_state"] = "superseded_contained"
                    fobj["status"] = "contained_superseded"
                    fobj["open"] = False
                    fobj["contained"] = True
                    fobj["release_refs"] = release["refs"]
            rel_state = "release_superseded_contained"

        design_overall = worst_design(design_states)
        evidence_overall = worst_evidence(evidence_states) if evidence_states \
            else "regression_not_required"
        release_overall = rel_state

        assessment["finding_ids"] = list(dict.fromkeys(assessment["finding_ids"]))
        assessment["checkpoints"] = {
            "design": design_overall,
            "design_zh": DESIGN_ZH.get(design_overall, design_overall),
            "regression": evidence_overall,
            "regression_zh": EVIDENCE_ZH.get(evidence_overall, evidence_overall),
            "release": release_overall,
            "release_zh": RELEASE_ZH.get(release_overall, release_overall),
        }
        assessment["design_state"] = design_overall
        assessment["regression_state"] = evidence_overall
        assessment["release_state"] = release_overall
        if release and release.get("active"):
            assessment["publication_role"] = "adopted"
        elif release and release.get("superseded"):
            assessment["publication_role"] = "superseded"
        elif release and (release.get("staged")
                          or release.get("explicit_not_activated")):
            assessment["publication_role"] = "candidate"
        else:
            assessment["publication_role"] = "unreleased"
        # 授权渠道（如 finance 收 personal）无需降级处理即可视为设计成立
        design_ok = design_overall == "fixed_in_design" or (
            assessment["all_sensitive_authorized"]
            and design_overall in ("not_fixed_in_design", "no_sensitive_lineage"))
        assessment["design_gate_met"] = design_ok
        assessment["converged"] = (
            design_ok
            and evidence_overall in ("regression_verified", "regression_not_required")
            and release_overall == "release_converged"
        )
        assessments.append(assessment)

    # 应用审计核定（资料内嵌的 decision 记录一并纳入）。
    # 必须在渠道汇总之前：dismissed 等结论会改变 unresolved 集合。
    decisions = list(decisions or []) + list(bundle.get("extra_decisions", []))
    certified, unmatched_decisions = apply_decisions(findings, decisions)

    # 渠道维度汇总
    channels = build_channel_reports(
        assessments, findings, adoption, suspension_state,
        extra_suspended, field_policy, class_receivers)

    summary = build_summary(channels, findings, certified, warnings)
    return {
        "tool": TOOL,
        "version": VERSION,
        "summary": summary,
        "channels": channels,
        "findings": sorted(findings, key=lambda f: (
            -severity_rank(f["severity"]),
            f["channel"] or "", f["id"])),
        "warnings": warnings,
        "certified_issues": certified,
        "unmatched_decisions": unmatched_decisions,
        "templates": assessments,
        "decisions": decisions,
        "policy": {
            "fields": field_entries,
            "transform_scopes": list(transform_scopes.values()),
            "class_receivers": {k: sorted(v) for k, v in class_receivers.items()},
        },
    }


def _is_token_key(key, entry):
    return norm_token(entry["field"]) == key and key != entry["field"]


def _fallback_release(adoption, channel, template):
    # 同模板可能只在一个渠道记录；不做跨渠道推断，返回 None
    return adoption.get((channel, template))


def compact_node(node):
    return {k: v for k, v in node.items()}


# ---- finding 构造 ---------------------------------------------------------

def make_finding(findings, *, code, severity, channel, template, title_zh,
                 detail_zh, kind="exposure", fragment=None, output=None,
                 source_fields=None, data_categories=None, approved_receivers=None,
                 affected_templates=None, authorized_templates=None,
                 record_ref=None, evidence_refs=None, extra=None, status="open"):
    natural = "|".join([
        code, str(channel or "-"), str(template or "-"),
        str(fragment or "-"), str(output or "-"),
        ",".join(sorted(source_fields or [])),
    ])
    fid = stable_finding_id(natural)
    finding = {
        "id": fid,
        "key": natural,
        "code": code,
        "severity": severity,
        "kind": kind,
        "status": status,
        "open": status not in ("closed_converged", "dismissed"),
        "title_zh": title_zh,
        "detail_zh": detail_zh,
        "channel": channel,
        "channel_label_zh": channel_label(channel),
        "template": template,
        "fragment": fragment,
        "output": output,
        "source_fields": sorted(set(source_fields or [])),
        "data_categories": sorted(set(data_categories or [])),
        "approved_receivers": sorted(set(approved_receivers or [])),
        "recipient_scope": [channel] if channel else [],
        "affected_templates": affected_templates or ([template] if template else []),
        "authorized_templates": authorized_templates or [],
        "record_ref": record_ref,
        "evidence_refs": evidence_refs or [],
        "release_refs": [],
        "problems": [code],
        "adjudication": None,
    }
    if extra:
        finding.update(extra)
    # 避免重复自然键
    existing = next((f for f in findings if f["key"] == natural), None)
    if existing:
        return existing["id"]
    findings.append(finding)
    return fid


DESIGN_ZH = {
    "fixed_in_design": "设计中已修",
    "partially_fixed_in_design": "设计中部分修复",
    "not_fixed_in_design": "设计未修复",
    "design_unknown": "设计无法证实",
    "no_sensitive_lineage": "无敏感血缘",
}
EVIDENCE_ZH = {
    "regression_verified": "回归证据充分",
    "regression_evidence_insufficient": "回归证据不足",
    "regression_failed": "回归未通过",
    "regression_missing": "缺少回归证据",
    "regression_not_required": "无需特殊回归",
}
RELEASE_ZH = {
    "release_converged": "发布端确已收敛",
    "release_staged_pending_activation": "已改版待激活",
    "release_not_adopted": "改版未被发布端采用",
    "release_vulnerable_version_active": "发布端仍在运行风险版本",
    "release_superseded_contained": "旧版本已停用/被替代，发布端风险已隔离",
    "release_unknown": "缺少发布端版本记录",
}


def node_design_state(node):
    has_failed_check = any(not c["pass"] for c in node.get("constraint_checks", []))
    # 已证实且在批准范围内的降级处理 = 设计中已修
    if node.get("mitigations") and node.get("in_scope", True) and not has_failed_check:
        return "fixed_in_design"
    if has_failed_check or (node.get("uncredited_transforms")
                            and any(b.get("reason") == "constraint_violation"
                                    for b in node["uncredited_transforms"])):
        return "partially_fixed_in_design"
    if not node.get("lineage_complete", True) and not node.get("base_fields"):
        return "design_unknown"
    base_rank = max((class_rank(c) or -1) for c in node.get("classifications", [])) \
        if node.get("classifications") else -1
    if base_rank < class_rank("personal"):
        # 非个人敏感血缘：只要没有违规处理，视为无敏感问题
        if node.get("uncredited_transforms") and not node.get("in_scope", True):
            return "partially_fixed_in_design"
        return "no_sensitive_lineage"
    if node.get("mitigations"):
        return "partially_fixed_in_design"
    return "not_fixed_in_design"


def worst_design(states):
    order = ["design_unknown", "not_fixed_in_design",
             "partially_fixed_in_design", "fixed_in_design", "no_sensitive_lineage"]
    present = [s for s in states if s]
    if not present:
        return "no_sensitive_lineage"
    return min(present, key=lambda s: order.index(s) if s in order else 1)


def worst_evidence(states):
    order = ["regression_failed", "regression_missing",
             "regression_evidence_insufficient", "regression_not_required",
             "regression_verified"]
    present = [s for s in states if s]
    if not present:
        return "regression_not_required"
    return min(present, key=lambda s: order.index(s) if s in order else 2)


def evaluate_node(node, channel, template, assessment, field_policy,
                  class_receivers, transform_scopes, group):
    findings = []
    base_sensitive = any((class_rank(c) or 0) >= class_rank("personal")
                         for c in node.get("classifications", []))
    effective_sensitive = (class_rank(node.get("effective_class")) or 0) >= \
        class_rank("personal")
    scoped_processing = bool(node.get("uncredited_transforms")) or bool(
        node.get("mitigations"))
    if not base_sensitive and not scoped_processing:
        # 既没有可识别的敏感血缘，也没有处理声称：
        # 若有效密级根本无法判定，对发布渠道按“无法证实安全”提示，而不是放行。
        effective_known = class_rank(node.get("effective_class")) is not None
        if channel and not effective_known and not findings and (
                not node.get("lineage_complete", True)
                or not lookup_field(field_policy,
                                    (node.get("base_fields") or [None])[0])
                or node.get("classifications") == []):
            fid = make_finding(
                findings,
                code="unverified_field_lineage",
                severity="low", kind="uncertainty",
                channel=channel, template=template,
                fragment=node.get("fragment"), output=node.get("output"),
                source_fields=node.get("base_fields"),
                data_categories=[],
                approved_receivers=sorted(receivers),
                affected_templates=affected,
                authorized_templates=authorized_templates,
                title_zh="导出字段的来源分类/血缘不完整，无法证实是否敏感",
                detail_zh=(f"输出 {node.get('output')} 的来源字段或分类登记缺失，"
                           "不能据此判定安全；应由数据经办人补齐来源分类后复核。"),
                extra={"lineage_complete": node.get("lineage_complete")},
            )
            assessment["problems"].append("unverified_field_lineage")
            assessment["finding_ids"].append(fid)
        return findings

    receivers = receivers_for_node(node, field_policy, class_receivers)

    # 共享片段影响面：所有引用同一 fragment+output 的模板
    affected, affected_refs, authorized_templates = sharing_templates(
        node, channel, template, group["rows"][0] if group["rows"] else None,
        field_policy, class_receivers)

    # 1) 未被承认的处理 / 越界分组
    for bad in node.get("uncredited_transforms", []):
        if bad["reason"] == "constraint_violation":
            failed = [c for c in bad.get("checks", []) if not c["pass"]]
            fid = make_finding(
                findings,
                code="sub_threshold_group",
                severity="high",
                channel=channel, template=template,
                fragment=node.get("fragment"), output=node.get("output"),
                source_fields=node.get("base_fields"),
                data_categories=node.get("classifications"),
                approved_receivers=sorted(receivers),
                affected_templates=affected,
                authorized_templates=authorized_templates,
                record_ref=node.get("record_ref"),
                title_zh="分组处理未达到批准范围的人数下限，聚合结论对小分组不成立",
                detail_zh=(
                    f"模板 {template} 的 {bad.get('transform')} 处理中，"
                    + "；".join(f"取值 {c['value']} 不满足 {c['constraint']}"
                                f"={c['required']}" for c in failed)
                    + "。该部分不能按 aggregate 重新判定，仍按来源敏感级别管理。"),
                extra={"constraint_checks": bad.get("checks", [])})
            assessment["problems"].append("sub_threshold_group")
            assessment["finding_ids"].append(fid)
        else:
            fid = make_finding(
                findings,
                code="unsubstantiated_processing",
                severity="medium",
                channel=channel, template=template,
                fragment=node.get("fragment"), output=node.get("output"),
                source_fields=node.get("base_fields"),
                data_categories=node.get("classifications"),
                approved_receivers=sorted(receivers),
                affected_templates=affected,
                authorized_templates=authorized_templates,
                title_zh="声称的处理没有可证实的批准范围，不能据此降级",
                detail_zh=(f"输出 {node.get('output')} 使用了 {bad.get('transform')}，"
                           f"但原因 {bad['reason']}；敏感级别不降低。"))
            assessment["problems"].append("unsubstantiated_processing")
            assessment["finding_ids"].append(fid)

    # 2) “注释说已过滤”但无处理
    if node.get("filter_claim_only") and not node.get("mitigations"):
        fid = make_finding(
            findings,
            code="filter_claim_without_processing",
            severity="high",
            channel=channel, template=template,
            fragment=node.get("fragment"), output=node.get("output"),
            source_fields=node.get("base_fields"),
            data_categories=node.get("classifications"),
            approved_receivers=sorted(receivers),
            affected_templates=affected,
            authorized_templates=authorized_templates,
            title_zh="注释声称已过滤，但没有可证实的处理记录",
            detail_zh=(f"输出 {node.get('output')} 的备注“{node['filter_claim_only']}”"
                        "不构成过滤；血缘上仍源自敏感字段。"))
        assessment["problems"].append("filter_claim_without_processing")
        assessment["finding_ids"].append(fid)

    # 3) 核心未授权暴露：有效密级仍敏感且渠道不在接收方范围
    channel_allowed = channel in receivers if channel else False
    if effective_sensitive and channel and not channel_allowed:
        rename_hint = ""
        if node.get("output") and node["output"] not in node.get("base_fields", []):
            rename_hint = (f"输出列名 {node['output']} 不同于来源字段，"
                           "按列名查找明文的旧脚本会漏掉它；")
        fid = make_finding(
            findings,
            code="unauthorized_sensitive_output",
            severity="critical",
            channel=channel, template=template,
            fragment=node.get("fragment"), output=node.get("output"),
            source_fields=node.get("base_fields"),
            data_categories=[node.get("effective_class")] + node.get("classifications", []),
            approved_receivers=sorted(receivers),
            affected_templates=affected,
            authorized_templates=authorized_templates,
            record_ref=node.get("record_ref"),
            title_zh="敏感字段经共享模板衍生后发给未批准渠道",
            detail_zh=(
                f"{rename_hint}{node.get('fragment') or '模板'} 中的输出 "
                f"{node.get('output')} 源自 {node.get('base_fields')}"
                f"（分类 {node.get('classifications')}，有效级别 "
                f"{node.get('effective_class')}，处理链 {node.get('transforms')}）；"
                f"批准接收方为 {sorted(receivers)}，渠道 {channel}"
                f"（{channel_label(channel)}）不在范围内。"),
            extra={"lineage_chain": node.get("lineage_chain", [])})
        assessment["problems"].append("unauthorized_sensitive_output")
        assessment["finding_ids"].append(fid)
    elif base_sensitive and channel and channel_allowed and effective_sensitive:
        # 合法授权使用（如 finance 接收 personal）：记录为信息，不算风险
        fid = make_finding(
            findings,
            code="authorized_sensitive_use",
            severity="info", kind="authorized_use",
            status="closed_converged",
            channel=channel, template=template,
            fragment=node.get("fragment"), output=node.get("output"),
            source_fields=node.get("base_fields"),
            data_categories=node.get("classifications"),
            approved_receivers=sorted(receivers),
            affected_templates=affected,
            authorized_templates=authorized_templates,
            title_zh="授权范围内的内部/约定接收，不属于泄露，应保留",
            detail_zh=(f"渠道 {channel} 在字段 {node.get('base_fields')} 的批准接收方"
                       f" {sorted(receivers)} 内；该输出是合法业务资料，"
                       "不得因共享片段在其他渠道出问题而一并删除。"))
        assessment["finding_ids"].append(fid)

    for finding in findings:
        finding.setdefault("affected_releases", affected_refs)
    return findings


def sharing_templates(node, current_channel, current_template, current_row,
                      field_policy, class_receivers):
    """找出所有引用同一 fragment/output 坐标的模板，并区分授权与否。

    通过全局 sources 无法直接拿到所有 binding——此函数在 assess 阶段被调用，
    因此使用模块级暂存的 _ALL_GROUPS 索引（由 assess_all 预先构建）。
    """
    affected = []
    affected_refs = []
    authorized = []
    index = getattr(sharing_templates, "_index", None)
    if not index:
        only = [current_template] if current_template else []
        refs = [f"{current_template}@{current_channel}"] \
            if current_template and current_channel else only
        return only, refs, []
    fragment = node.get("fragment")
    output = node.get("output")
    for key, meta in index.items():
        ch, tpl = key
        hit = False
        for frag, outs in meta["coords"]:
            if fragment and frag == fragment and (
                    not outs or output is None or output in outs):
                hit = True
            elif not fragment and output in outs:
                hit = True
        if not hit:
            continue
        affected.append(str(tpl))
        affected_refs.append(f"{tpl}@{ch}" if ch else str(tpl))
        # 授权判定：该渠道是否在节点来源字段/有效密级的批准接收方内
        receivers = set()
        for base in node.get("base_fields", []):
            policy = lookup_field(field_policy, base)
            if policy:
                receivers.update(policy["approved_receivers"])
        eff_key = norm_token(node.get("effective_class"))
        receivers.update(class_receivers.get(eff_key, set()))
        if ch in receivers:
            authorized.append(str(tpl))
    return (sorted(set(affected)), sorted(set(affected_refs)),
            sorted(set(authorized)))


# ---------------------------------------------------------------------------
# 回归证据评估
# ---------------------------------------------------------------------------

def evaluate_evidence(template, channel, tests, group, nodes, findings, assessment):
    # 模板/节点中出现的全部声明分组
    declared_groups = set()
    for row in group["rows"]:
        declared_groups.update(_num_list(first_present(row, GROUP_COUNT_KEYS)))
    for node in nodes:
        declared_groups.update(_num_list(node.get("group_counts")))
        for check in node.get("constraint_checks", []):
            if check.get("constraint") == "minimum_group" and check.get("value") is not None:
                declared_groups.add(check["value"])

    relevant = bool(declared_groups) or any(
        n.get("mitigations") or any(
            t in PROTECTIVE_FAMILY for t in [norm_token(x) for x in n.get("transforms", [])]
        ) for n in nodes) or any(
        norm_token(r.get("transform")) in PROTECTIVE_FAMILY for r in group["rows"])

    if not relevant:
        return "regression_not_required", []

    if not tests:
        fid = make_finding(
            findings, code="missing_regression_evidence", severity="medium",
            channel=channel, template=template, kind="evidence",
            title_zh="缺少改版资料的离线回归证据",
            detail_zh=f"模板 {template} 包含聚合/分组处理，但 release 资料中没有测试记录。")
        assessment["problems"].append("missing_regression_evidence")
        assessment["finding_ids"].append(fid)
        assessment["evidence_reason"] = "no_evidence"
        return "regression_evidence_insufficient", [fid]

    failed = [t for t in tests if t["result"] in ("fail", "failed", "error")]
    if failed:
        fid = make_finding(
            findings, code="regression_failed", severity="high",
            channel=channel, template=template, kind="evidence",
            evidence_refs=[r for t in failed for r in t["refs"]],
            title_zh="回归测试未通过",
            detail_zh=f"模板 {template} 存在 result=fail/error 的回归记录。")
        assessment["problems"].append("regression_failed")
        assessment["finding_ids"].append(fid)
        assessment["evidence_reason"] = "failed"
        return "regression_failed", [fid]

    covered = set()
    for t in tests:
        covered.update(t["tested_groups"])
    missing_groups = sorted(g for g in declared_groups
                            if _key_num(g) not in {_key_num(c) for c in covered})
    passing = [t for t in tests if t["result"] in ("pass", "passed", "ok")]
    if not passing:
        fid = make_finding(
            findings, code="missing_regression_evidence", severity="medium",
            channel=channel, template=template, kind="evidence",
            title_zh="回归记录没有 pass 结论",
            detail_zh=f"模板 {template} 的测试记录结果为 "
                      f"{[t['result'] for t in tests]}。")
        assessment["finding_ids"].append(fid)
        assessment["evidence_reason"] = "no_pass_result"
        return "regression_evidence_insufficient", [fid]

    if missing_groups:
        fid = make_finding(
            findings, code="incomplete_regression_coverage", severity="medium",
            channel=channel, template=template, kind="evidence",
            evidence_refs=[r for t in passing for r in t["refs"]],
            title_zh="回归证据只覆盖部分分组，不足以下结论",
            detail_zh=(f"模板 {template} 声明分组 {sorted(declared_groups)}，"
                       f"pass 测试仅覆盖 {sorted(covered)}，"
                       f"未覆盖 {missing_groups}；注释或一次 12 人组通过不能证明"
                       "小分组边界也满足批准范围。"),
            extra={"missing_groups": missing_groups,
                   "tested_groups": sorted(covered),
                   "declared_groups": sorted(declared_groups)})
        assessment["problems"].append("incomplete_regression_coverage")
        assessment["finding_ids"].append(fid)
        assessment["evidence_reason"] = "partial_group_coverage"
        return "regression_evidence_insufficient", [fid]

    assessment["evidence_reason"] = "all_declared_groups_covered"
    return "regression_verified", []


def _num_list(value):
    out = set()
    for v in as_list(value):
        try:
            out.add(float(v))
        except (TypeError, ValueError):
            continue
    return out


def _key_num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return v


def compact_release(release):
    if not release:
        return None
    return {
        "active": release.get("active", False),
        "staged": release.get("staged", False),
        "superseded": release.get("superseded", False),
        "activated_value": release.get("activated_value"),
        "explicit_not_activated": release.get("explicit_not_activated", False),
        "states": release.get("states", []),
        "refs": release.get("refs", []),
        # 完整事件（含原始 at/date 字段），时间只来自记录，不使用当前时间
        "events": [{k: v for k, v in e.items() if k != "order"}
                   for e in release.get("events", [])],
    }


def evaluate_release_state(release):
    if not release:
        return "release_unknown"
    if release.get("active"):
        return "release_converged"
    if release.get("staged") or release.get("explicit_not_activated"):
        return "release_staged_pending_activation"
    return "release_not_adopted"


# ---------------------------------------------------------------------------
# 渠道报告 + 暂停/恢复边界
# ---------------------------------------------------------------------------

def build_channel_reports(assessments, findings, adoption, suspension_state,
                          extra_suspended, field_policy, class_receivers):
    by_channel = {}
    for a in assessments:
        if not a["channel"]:
            continue
        by_channel.setdefault(a["channel"], []).append(a)

    # 所有在资料中出现过的渠道 + 规范三渠道
    known_channels = set(CHANNEL_LABELS_ZH)
    known_channels.update(by_channel.keys())
    known_channels.update(c for c in suspension_state if c)
    known_channels.update(canonical_channel(c) for c in extra_suspended if c)
    known_channels.discard(None)

    finding_by_id = {f["id"]: f for f in findings}
    channels = []
    for channel in sorted(known_channels):
        ach = by_channel.get(channel, [])
        ch_findings = [f for f in findings if f.get("channel") == channel]
        unresolved = [f for f in ch_findings if f.get("open")
                      and f["kind"] != "authorized_use"]

        # 标注每条未处理风险在发布端的暴露状态：
        # live=实际采用版本；staged=仅候选改版；unreleased=目录中未被采用的模板。
        for f in unresolved:
            rel = adoption.get((channel, f.get("template")))
            if f.get("status") == "live_unhandled" or (rel and rel.get("active")):
                f["release_exposure"] = "live"
            elif rel and rel.get("superseded"):
                f["release_exposure"] = "superseded"
            elif rel and (rel.get("staged")
                          or rel.get("explicit_not_activated")):
                f["release_exposure"] = "staged"
            else:
                f["release_exposure"] = "unreleased"
        live_risks = [f for f in unresolved
                      if f["release_exposure"] == "live"]
        staged_risks = [f for f in unresolved
                        if f["release_exposure"] == "staged"]
        dormant_risks = [f for f in unresolved
                         if f["release_exposure"] in ("unreleased", "superseded")]

        certified_open = [f for f in unresolved if f.get("adjudication")
                          and f["adjudication"].get("decision") == "confirmed"]

        adopted = sorted({a["template"] for a in ach
                          if a["release"] and a["release"]["active"]})
        staged = sorted({a["template"] for a in ach
                         if a["release"] and not a["release"]["active"]
                         and (a["release"]["staged"]
                              or a["release"]["explicit_not_activated"])})
        observed = sorted({a["template"] for a in ach if a["release"]})

        suspended = channel in {canonical_channel(c) for c in extra_suspended}
        susp_info = None
        if suspension_state.get(channel, {}).get("suspended"):
            suspended = True
            susp_info = suspension_state[channel]
        if channel in {canonical_channel(c) for c in extra_suspended}:
            susp_info = {"simulated": True,
                         "reason": "audit --suspend"}

        state, state_zh = rollup_channel_state(
            channel, ach, unresolved, adopted, suspended, live_risks)

        boundaries = build_boundaries(
            channel, ach, unresolved, adopted, staged, suspended,
            field_policy, class_receivers, live_risks=live_risks)

        channels.append({
            "channel": channel,
            "id": channel,
            "line": channel,
            "name_zh": channel_label(channel),
            "label_zh": channel_label(channel),
            "known_line": True,
            "state": state,
            "state_zh": state_zh,
            "suspended": suspended,
            "suspension": susp_info,
            "adopted_templates": adopted,
            "staged_templates": staged,
            "observed_templates": observed,
            "template_count": len(ach),
            "unresolved_risk_count": len(unresolved),
            "live_risk_count": len(live_risks),
            "staged_risk_count": len(staged_risks),
            "dormant_risk_count": len(dormant_risks),
            "certified_open_count": len(certified_open),
            "unresolved_risks": [risk_brief(f) for f in sorted(
                unresolved, key=lambda f: (
                    {"live": 0, "staged": 1}.get(
                        f.get("release_exposure"), 2),
                    -severity_rank(f["severity"])))],
            "live_risks": [risk_brief(f) for f in sorted(
                live_risks, key=lambda f: -severity_rank(f["severity"]))],
            "staged_risks": [risk_brief(f) for f in sorted(
                staged_risks, key=lambda f: -severity_rank(f["severity"]))],
            "dormant_risks": [risk_brief(f) for f in sorted(
                dormant_risks, key=lambda f: -severity_rank(f["severity"]))],
            "authorized_uses": [risk_brief(f) for f in ch_findings
                                if f["code"] == "authorized_sensitive_use"],
            "assessments": ach,
            "pending_boundaries": boundaries,
            "resumable": suspended and all(b["status"] != "open"
                                           for b in boundaries),
        })
    return channels


def severity_rank(severity):
    return {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}.get(
        severity, 1)


def risk_brief(finding):
    return {
        "id": finding["id"],
        "code": finding["code"],
        "severity": finding["severity"],
        "status": finding["status"],
        "title_zh": finding["title_zh"],
        "detail_zh": finding["detail_zh"],
        "template": finding.get("template"),
        "fragment": finding.get("fragment"),
        "output": finding.get("output"),
        "source_fields": finding.get("source_fields"),
        "data_categories": finding.get("data_categories"),
        "approved_receivers": finding.get("approved_receivers"),
        "affected_templates": finding.get("affected_templates"),
        "authorized_templates": finding.get("authorized_templates"),
        "adjudication": finding.get("adjudication"),
    }


def rollup_channel_state(channel, assessments, unresolved, adopted, suspended,
                         live_risks=None):
    live_risks = live_risks if live_risks is not None else [
        f for f in unresolved if f.get("status") == "live_unhandled"
        or "vulnerable_version_active" in f.get("problems", [])]
    if suspended:
        if live_risks:
            return "suspended_pending_restore", "已临时停止，但在运版本仍有泄露；恢复前必须先收敛"
        if unresolved:
            return "suspended_pending_restore", "已临时停止；恢复前仍有待处理边界"
        return "suspended_ready_to_restore", "已临时停止；待恢复边界均已满足"

    if not assessments:
        return "no_export_records", "该线路没有任何导出描述或发布版本记录"

    if live_risks:
        return "live_leak_unresolved", "发布端仍在运行含未处理泄露的版本"

    adopted_clean = [a for a in assessments
                     if a.get("publication_role") == "adopted"
                     and (a.get("converged") or a.get("design_gate_met"))]
    has_adopted = any(a.get("publication_role") == "adopted"
                      for a in assessments)
    if has_adopted and adopted_clean and not any(
            a.get("publication_role") == "adopted"
            and a.get("problems") for a in assessments):
        if unresolved:
            return ("release_converged_template_debt",
                    "发布端实际采用版本已收敛；目录中仍有未被采用的旧模板/候选改版缺口")
        return "release_converged", "风险已在设计、回归与发布端收敛"

    if unresolved:
        codes = {f["code"] for f in unresolved}
        if codes <= {"incomplete_regression_coverage",
                     "missing_regression_evidence", "regression_failed"}:
            return "regression_evidence_insufficient", "设计/改版已有方向，但回归证据不足"
        return "risks_pending", "仍有未处理的泄露风险或修复缺口"

    if any(a.get("converged") for a in assessments):
        return "release_converged", "风险已在设计、回归与发布端收敛"
    # 全部评估无 unresolved：若存在敏感授权使用 -> 合法授权渠道
    has_personal_output = any(
        (class_rank(n.get("effective_class")) or 0) >= class_rank("personal")
        for a in assessments for n in a.get("outputs", []))
    has_auth_use = any(a.get("all_sensitive_authorized") for a in assessments)
    if has_personal_output and has_auth_use:
        if channel == "finance":
            return "authorized_internal_use", "内部核算在批准范围内使用敏感字段，合法保留"
        return "authorized_use", "该渠道在批准范围内接收，无未处理风险"
    return "compliant", "未发现未处理风险"


def build_boundaries(channel, assessments, unresolved, adopted, staged,
                     suspended, field_policy, class_receivers, live_risks=None):
    """生成恢复/收敛前必须满足的边界条件（机器可读 + 中文说明）。"""
    boundaries = []
    live_risks = live_risks if live_risks is not None else [
        f for f in unresolved if f.get("status") == "live_unhandled"
        or "vulnerable_version_active" in f.get("problems", [])]

    # 边界 1：实际采用版本不得含未授权敏感输出
    live_bad = live_risks
    boundaries.append({
        "id": "adopted-version-clean",
        "gate": "发布端实际采用的模板版本已移除/修复未授权敏感输出",
        "status": "open" if live_bad else "met",
        "applies_even_if_suspended": True,
        "evidence": sorted({f.get("template") for f in live_bad if f.get("template")}),
        "detail_zh": (
            "临时停止只能阻断当前渠道；恢复前必须确认 active/observed 版本不再是 "
            + ", ".join(sorted({f.get("template", "?") for f in live_bad}))
            if live_bad else "当前没有在运的风险版本。"),
    })

    # 边界 2：设计处理在批准范围内；若渠道本身被批准接收该密级（如 finance
    # 收 personal），则无需降级处理，设计边界视为满足。
    # 只有“在运 adopted / 候选 candidate”版本阻断恢复；未被采用的旧模板
    # 作为咨询性模板债务单列，不阻止发布端恢复。
    design_gaps = [a for a in assessments
                   if not a.get("design_gate_met", False)
                   and a.get("publication_role") in ("adopted", "candidate")
                   and a.get("design_state") in ("not_fixed_in_design",
                                                "partially_fixed_in_design",
                                                "design_unknown")]
    dormant_design = [a for a in assessments
                      if not a.get("design_gate_met", False)
                      and a.get("publication_role") == "unreleased"
                      and a.get("design_state") in ("not_fixed_in_design",
                                                   "partially_fixed_in_design",
                                                   "design_unknown")]
    boundaries.append({
        "id": "design-within-approved-scope",
        "gate": "在运/候选模板的衍生处理可证实且满足批准范围"
                "（如全部分组达到 minimum_group）",
        "status": "open" if design_gaps else "met",
        "templates": sorted({a["template"] for a in design_gaps}),
        "detail_zh": ("待完成设计/处理: "
                      + ", ".join(sorted({a["template"] for a in design_gaps}))
                      if design_gaps else "在运/候选版本设计层面未发现缺口。"),
    })
    if dormant_design:
        boundaries.append({
            "id": "dormant-template-debt",
            "gate": "未被该渠道采用的旧模板仍含未处理衍生字段："
                    "模板维护方应下线/修正，防止下一轮被重新启用",
            "status": "advisory",
            "templates": sorted({a["template"] for a in dormant_design}),
            "detail_zh": ("这些模板没有当前采用记录，不阻断本次恢复，"
                           "但属于下一轮模板变化前必须清理的债务: "
                           + ", ".join(sorted({a["template"]
                                               for a in dormant_design}))),
        })

    # 边界 3：回归证据
    ev_gaps = [a for a in assessments
               if a.get("regression_state") in ("regression_evidence_insufficient",
                                                "regression_missing",
                                                "regression_failed")]
    missing_groups = []
    for a in ev_gaps:
        for f in a.get("finding_ids", []):
            pass
    boundaries.append({
        "id": "regression-evidence-complete",
        "gate": "改版资料通过离线回归，且覆盖声明的全部分组/边界取值",
        "status": "open" if ev_gaps else "met",
        "templates": sorted({a["template"] for a in ev_gaps}),
        "detail_zh": ("回归证据缺口: "
                      + ", ".join(f"{a['template']}={a['regression_state']}"
                                  for a in ev_gaps)
                      if ev_gaps else "回归证据充分或无需特殊回归。"),
    })

    # 边界 4：发布端激活并观察到新版本
    release_gaps = [a for a in assessments
                    if a.get("release_state") in (
                        "release_staged_pending_activation",
                        "release_not_adopted", "release_unknown")
                    and a.get("design_state") in (
                        "fixed_in_design", "partially_fixed_in_design")]
    boundaries.append({
        "id": "release-activated-and-observed",
        "gate": "替代版本已激活（activated 非空/state=active）并由发布负责人提交实际采用版本",
        "status": "open" if release_gaps else "met",
        "templates": sorted({a["template"] for a in release_gaps}),
        "detail_zh": ("待发布端收敛: "
                      + ", ".join(f"{a['template']}={a['release_state']}"
                                  for a in release_gaps)
                      if release_gaps else "发布端版本记录满足要求。"),
    })

    # 边界 5：接收方/用途边界（只按在运风险阻断；未采用模板走咨询债务）
    unapproved = [f for f in live_risks
                  if f["code"] == "unauthorized_sensitive_output"]
    boundaries.append({
        "id": "receiver-purpose-scope",
        "gate": "恢复后渠道对最终有效密级仍在批准接收方与批准用途内",
        "status": "open" if unapproved else "met",
        "detail_zh": (
            f"{channel_label(channel)} 不在相关 personal 字段的批准接收方内；"
            "只有在处理被证实并降级为 aggregate 后，才可按 aggregate 的接收范围放行。"
            if unapproved else "在运版本的接收方/用途边界成立。"),
    })

    # 边界 6：共享片段不自动推及，合法内部输出保留。
    # 阻断恢复只看在运风险；未采用模板的共享坐标作为咨询项。
    shared_live = [f for f in live_risks if f.get("fragment")]
    shared_dormant = [f for f in unresolved
                      if f.get("fragment") and f.get("release_exposure") != "live"]
    authorized = []
    for f in unresolved:
        authorized.extend(f.get("authorized_templates", []))
    boundaries.append({
        "id": "shared-fragment-propagation",
        "gate": "逐渠道核对其模板实际 uses 的片段版本；修复不自动推及其他渠道，"
                "授权的内部输出保留",
        "status": "open" if shared_live else "met",
        "detail_zh": (
            "一个渠道改用新片段/补处理不会改变其他渠道仍引用的旧片段；"
            f"共享坐标涉及的授权模板 {sorted(set(authorized)) or '无'} 可继续保留。"),
        "shared_coordinates": sorted({
            f"{f.get('fragment')}/{f.get('output')}" for f in shared_live}),
        "dormant_shared_coordinates": sorted({
            f"{f.get('fragment')}/{f.get('output')}" for f in shared_dormant}),
        "retain_authorized_templates": sorted(set(authorized)),
    })

    # 边界 0：停渠动作本身（程序性恢复动作，不是未满足的技术条件）
    if suspended:
        boundaries.insert(0, {
            "id": "suspension-lifted-by-owner",
            "gate": "发布负责人确认停止措施解除并提交恢复后的实际采用版本",
            "status": "action",
            "detail_zh": "渠道当前处于临时停止/审计模拟停止状态；下列技术边界全部满足"
                         "后，由负责人执行恢复并留痕。",
        })
    return boundaries


# ---------------------------------------------------------------------------
# 审计核定（decisions / certified issues）
# ---------------------------------------------------------------------------

def apply_decisions(findings, decisions):
    """把核定记录套用到 findings。

    返回 (certified_issues, unmatched_decisions)。
    找不到对应 finding 的核定不会被丢弃：若带完整人工范围则成为人工核定问题，
    否则进入 unmatched，供基线回归时按旧版坐标认领。
    """
    by_id = {f["id"]: f for f in findings}
    by_key = {f["key"]: f for f in findings}
    certified = []
    unmatched = []
    for raw in decisions:
        decision = norm_token(raw.get("decision") or raw.get("verdict")
                              or raw.get("status") or "confirmed")
        target = raw.get("finding") or raw.get("finding_id") or raw.get("issue") \
            or raw.get("target") or raw.get("id")
        finding = None
        if target in by_id:
            finding = by_id[target]
        elif target in by_key:
            finding = by_key[target]
        else:
            for f in findings:
                if target and (str(target) == f["id"]
                               or str(target) in f["id"]
                               or str(target) == f["key"]):
                    finding = f
                    break
        if finding is None and all(raw.get(k) for k in ("code", "channel")):
            finding = next((f for f in findings
                            if f["code"] == raw["code"]
                            and f.get("channel") == canonical_channel(raw["channel"])
                            and (not raw.get("template")
                                 or f.get("template") == raw["template"])), None)

        adjudication = {
            "decision": decision,
            "by": raw.get("by") or raw.get("auditor") or raw.get("reviewer"),
            "at": raw.get("at") or raw.get("decided_at") or raw.get("date"),
            "note": raw.get("note") or raw.get("comment"),
            "certified_templates": _csv_or_list(raw.get("templates")
                                                or raw.get("affected_templates")),
            "certified_categories": _csv_or_list(raw.get("categories")
                                                 or raw.get("data_categories")),
            "certified_receivers": _csv_or_list(raw.get("receivers")
                                                or raw.get("recipient_scope")),
            "source": raw.get("_source"),
        }
        if finding is not None:
            finding["adjudication"] = adjudication
            if decision in ("dismissed", "false_positive", "wontfix"):
                finding["open"] = False
                finding["status"] = "dismissed"
            elif decision in ("confirmed", "certified", "accepted"):
                # accepted risk 仍作为已核定问题保留；confirmed 保持 open
                if decision == "accepted":
                    finding["status"] = "risk_accepted"
                certified.append(build_certified(finding, adjudication, raw))
        else:
            is_manual = raw.get("manual") is True or (
                bool(raw.get("title") or raw.get("title_zh"))
                and bool(adjudication["certified_templates"]
                         or adjudication["certified_categories"]
                         or adjudication["certified_receivers"]))
            if is_manual:
                # 审计人员可核定工具未自动发现的问题
                certified.append({
                    "issue_id": raw.get("issue_id") or stable_finding_id(
                        "manual|" + json.dumps(raw, ensure_ascii=False, sort_keys=True)),
                    "finding_id": target if isinstance(target, str)
                    and target.startswith("F-") else None,
                    "natural_key": raw.get("natural_key"),
                    "manual": True,
                    "decision": adjudication,
                    "title_zh": raw.get("title") or raw.get("title_zh") or "人工核定问题",
                    "affected_templates": adjudication["certified_templates"],
                    "data_categories": adjudication["certified_categories"],
                    "recipient_scope": [canonical_channel(c) or c for c in
                                        adjudication["certified_receivers"]],
                    "status": "certified_open",
                    "open": True,
                })
            else:
                unmatched.append({"target": target, "raw": raw,
                                  "adjudication": adjudication})
    return certified, unmatched


def _csv_or_list(value):
    if value is None:
        return []
    if isinstance(value, str):
        return [v.strip() for v in value.split(",") if v.strip()]
    return list(value)


def build_certified(finding, adjudication, raw):
    templates = adjudication["certified_templates"] or finding.get("affected_templates")
    categories = adjudication["certified_categories"] or finding.get("data_categories")
    receivers = adjudication["certified_receivers"] or (
        finding.get("recipient_scope") + finding.get("approved_receivers"))
    return {
        "issue_id": finding["id"],
        "finding_id": finding["id"],
        "natural_key": finding["key"],
        "code": finding["code"],
        "severity": finding["severity"],
        "title_zh": raw.get("title_zh") or finding["title_zh"],
        "status": "certified_" + finding["status"] if finding["open"]
        else "certified_" + finding["status"],
        "open": finding["open"],
        "channel": finding.get("channel"),
        "affected_templates": templates,
        "data_categories": categories,
        "recipient_scope": sorted(set(receivers)),
        "authorized_templates_to_retain": finding.get("authorized_templates"),
        "adjudication": adjudication,
        "regression": None,
    }


# ---------------------------------------------------------------------------
# 汇总
# ---------------------------------------------------------------------------

def build_summary(channels, findings, certified, warnings=None):
    open_findings = [f for f in findings if f["open"]
                     and f["kind"] != "authorized_use"]
    by_channel = {}
    for c in channels:
        by_channel[c["channel"]] = {
            "state": c["state"],
            "state_zh": c["state_zh"],
            "unresolved_risk_count": c["unresolved_risk_count"],
            "resumable": c["resumable"],
        }
    return {
        "channel_count": len(channels),
        "finding_count": len([f for f in findings
                              if f["kind"] != "authorized_use"]),
        "unresolved_count": len(open_findings),
        "critical_open": len([f for f in open_findings
                              if f["severity"] == "critical"]),
        "warning_count": len(warnings or []),
        "certified_issue_count": len(certified),
        "channels": by_channel,
        "tri_state_zh": {
            "design": DESIGN_ZH,
            "regression": EVIDENCE_ZH,
            "release": RELEASE_ZH,
        },
    }


# ---------------------------------------------------------------------------
# 旧的“按列名找明文”扫描（用于展示漏报）
# ---------------------------------------------------------------------------

def legacy_column_name_scan(sources, sensitive_names=None):
    """模拟旧脚本：只按敏感字段的原列名在导出描述里找明文。

    返回命中与“血缘上敏感但列名不同”的漏网项。
    """
    bundle = extract_bundle(sources)
    field_policy, _, _, scopes = build_policy(bundle["classifications"], bundle["scopes"])
    if sensitive_names is None:
        sensitive_names = {p["field"] for p in field_policy.values()
                           if isinstance(p, dict)
                           and (p.get("rank") or 0) >= class_rank("personal")}
    sensitive_names = set(sensitive_names)
    hits, misses = [], []
    by_output, by_frag = build_lineage_index(bundle["rules"])
    for (fragment, output), rules in by_frag.items():
        for rule in rules:
            base_sensitive = any(s in sensitive_names for s in rule["sources"])
            if not base_sensitive:
                continue
            if output in sensitive_names:
                hits.append({"fragment": fragment, "column": output,
                             "rule_id": rule["id"]})
            else:
                misses.append({
                    "fragment": fragment, "column": output,
                    "derived_from": rule["sources"],
                    "transform": rule["transform"], "rule_id": rule["id"],
                    "reason": "列名不等于敏感字段名，旧脚本漏报",
                })
    return {"method": "exact_column_name_match",
            "sensitive_names": sorted(sensitive_names),
            "detected": hits, "missed_derived_fields": misses,
            "blind_spot_confirmed": bool(misses)}


# ---------------------------------------------------------------------------
# 对外主入口
# ---------------------------------------------------------------------------

def audit_directory(directory=DEFAULT_RECORDS, *, decisions=None,
                    baseline=None, suspend=(), decision_file=None):
    """审计一个合成资料目录，返回完整报告 dict。

    decisions: 额外核定记录（list/dict/路径）；
    baseline: 改版前资料目录，给出后附加离线回归对比；
    suspend:  模拟临时停止的渠道列表。
    """
    directory = Path(directory)
    sources, dir_decisions = load_audit_bundle(directory)
    all_decisions = list(dir_decisions)
    if decision_file:
        all_decisions.extend(load_decisions_file(decision_file))
    if decisions is not None:
        if isinstance(decisions, (str, Path)):
            all_decisions.extend(load_decisions_file(decisions))
        else:
            all_decisions.extend(normalize_decisions(decisions))

    report = audit_sources(sources, decisions=all_decisions, suspend=suspend,
                           directory=directory)
    if baseline is not None:
        baseline = Path(baseline)
        old_sources, old_decisions = load_audit_bundle(baseline)
        old_report = audit_sources(old_sources,
                                   decisions=old_decisions + all_decisions,
                                   suspend=suspend, directory=baseline)
        report["comparison"] = compare_reports(old_report, report)
        merge_certified_across_revisions(report, old_report)
        attach_certified_regression(report["certified_issues"],
                                    old_report, report)
        report["summary"]["certified_issue_count"] = len(
            report["certified_issues"])
    return report


def merge_certified_across_revisions(new_report, old_report):
    """基线已核定、但在新版中找不到坐标的问题仍要带入回归结论。"""
    existing_ids = {i.get("issue_id") for i in new_report["certified_issues"]}
    existing_keys = {i.get("natural_key") for i in new_report["certified_issues"]}
    for issue in old_report.get("certified_issues", []):
        if issue.get("issue_id") in existing_ids:
            continue
        if issue.get("natural_key") and issue["natural_key"] in existing_keys:
            continue
        carried = dict(issue)
        carried["carried_from_baseline"] = True
        new_report["certified_issues"].append(carried)
        existing_ids.add(issue.get("issue_id"))
        existing_keys.add(issue.get("natural_key"))
    # 新版中未匹配、但能在基线 findings 中按 id/key 认领的核定
    old_by_target = {}
    for f in old_report["findings"]:
        old_by_target[f["id"]] = f
        old_by_target[f["key"]] = f
    for unmatched in new_report.get("unmatched_decisions", []):
        target = unmatched["target"]
        old_finding = old_by_target.get(target)
        if old_finding is None:
            for f in old_report["findings"]:
                if target and str(target) in f["id"]:
                    old_finding = f
                    break
        if old_finding is None:
            continue
        issue = build_certified(old_finding, unmatched["adjudication"],
                                unmatched["raw"])
        issue["carried_from_baseline"] = True
        if issue["issue_id"] in existing_ids:
            continue
        new_report["certified_issues"].append(issue)
        existing_ids.add(issue["issue_id"])
        existing_keys.add(issue.get("natural_key"))


def audit_sources(sources, *, decisions=None, suspend=(), directory=None):
    bundle = extract_bundle(sources)

    # 预构建共享坐标索引，供 sharing_templates 使用
    field_policy, _, _, _ = build_policy(bundle["classifications"], bundle["scopes"])
    by_output, by_frag = build_lineage_index(bundle["rules"])
    coord_index = {}
    for item in bundle["bindings"]:
        row = item["row"]
        ch = canonical_channel(row.get("channel"))
        tpl = row.get("template") or row.get("id")
        coords = []
        for frag in as_list(row.get("uses")):
            outputs = [out for (f, out) in by_frag if f == frag]
            coords.append((frag, set(outputs)))
        coord_index[(ch, tpl)] = {"coords": coords}
    sharing_templates._index = coord_index

    report = assess_all(sources, bundle, decisions=decisions,
                        extra_suspended=suspend)
    report["directory"] = str(directory) if directory else None
    report["source_inventory"] = [
        {"source": name, "count": len(rows), "ids": [r.get("id") for r in rows]}
        for name, rows in sorted(sources.items())
    ]
    report["legacy_column_scan"] = legacy_column_name_scan(sources)
    report["time_basis"] = (
        "所有状态/时间结论只使用原始记录字段（state/activated/at/date 等），"
        "不使用审计运行时的当前时间")

    # 常见命名的只读别名，方便不同调用/核对习惯
    open_risks = [f for f in report["findings"]
                  if f.get("open") and f.get("kind") != "authorized_use"]
    report["issues"] = report["findings"]
    report["risks"] = open_risks
    report["open_risks"] = open_risks
    report["lines"] = report["channels"]
    report["release_lines"] = report["channels"]
    report["channel_reports"] = report["channels"]
    report["verdict_zh"] = channel_verdicts(report)
    return report


def channel_verdicts(report):
    return {c["channel"]: {"state": c["state"], "state_zh": c["state_zh"],
                           "unresolved_risk_count": c["unresolved_risk_count"],
                           "resumable": c["resumable"]}
            for c in report["channels"]}


# ---------------------------------------------------------------------------
# 离线回归对比
# ---------------------------------------------------------------------------

def compare_reports(baseline_report, revised_report):
    old = {f["key"]: f for f in baseline_report["findings"]}
    new = {f["key"]: f for f in revised_report["findings"]}
    persistent, resolved, introduced = [], [], []
    for key, f in new.items():
        brief = risk_brief(f)
        if key in old:
            old_f = old[key]
            brief["baseline_status"] = old_f["status"]
            brief["status_changed"] = old_f["status"] != f["status"]
            persistent.append(brief)
        elif f["kind"] != "authorized_use":
            introduced.append(brief)
    for key, f in old.items():
        if key not in new and f["kind"] != "authorized_use":
            resolved.append(risk_brief(f))
        elif key in new and not new[key]["open"] and old[key]["open"]:
            # 在 new 中已关闭
            pass
    # old open 但 new 中存在且关闭 => resolved
    closed_in_place = []
    for key, f in new.items():
        if key in old and old[key]["open"] and not f["open"]:
            closed_in_place.append(risk_brief(f))
    channel_transitions = []
    old_ch = {c["channel"]: c for c in baseline_report["channels"]}
    for c in revised_report["channels"]:
        before = old_ch.get(c["channel"])
        channel_transitions.append({
            "channel": c["channel"],
            "label_zh": c["label_zh"],
            "before": before["state"] if before else None,
            "after": c["state"],
            "before_zh": before["state_zh"] if before else None,
            "after_zh": c["state_zh"],
        })
    return {
        "baseline_directory": baseline_report.get("directory"),
        "revised_directory": revised_report.get("directory"),
        "new_issues": introduced,
        "persistent_issues": persistent,
        "resolved_issues": resolved + closed_in_place,
        "resolved_count": len(resolved) + len(closed_in_place),
        "new_count": len(introduced),
        "persistent_count": len(persistent),
        "channel_transitions": channel_transitions,
        "verdict_zh": regression_verdict(introduced, persistent,
                                         resolved + closed_in_place),
    }


def regression_verdict(introduced, persistent, resolved):
    if introduced:
        return "回归发现新增风险，改版不能通过"
    if persistent and not resolved:
        return "同一问题在改版中仍然存在，未见收敛证据"
    if persistent and resolved:
        return "部分问题已修复，仍有 persistent_issues 所列问题未收敛"
    if resolved and not persistent:
        return "基线问题在改版描述中均已消除，仍需以发布端激活记录确认收敛"
    return "两版未发现可对比的风险项"


def attach_certified_regression(certified, old_report, new_report):
    new_by_key = {f["key"]: f for f in new_report["findings"]}
    old_by_key = {f["key"]: f for f in old_report["findings"]}
    for issue in certified:
        key = issue.get("natural_key")
        current = new_by_key.get(key)
        if current is None:
            issue["regression"] = {
                "state": "resolved_in_revision",
                "state_zh": "改版资料中该问题坐标已消失（需确认非改名规避）",
            }
        elif not current["open"]:
            issue["regression"] = {
                "state": "closed_" + current["status"],
                "state_zh": "改版中已关闭: " + current["status"],
            }
        else:
            issue["regression"] = {
                "state": "still_open",
                "state_zh": "核定问题在改版中仍未处理",
                "current_status": current["status"],
                "channel_state": next(
                    (c["state"] for c in new_report["channels"]
                     if c["channel"] == current.get("channel")), None),
            }


# ---------------------------------------------------------------------------
# 文本 / Markdown 报告
# ---------------------------------------------------------------------------

def render_text(report):
    lines = []
    lines.append("=" * 72)
    lines.append("合作社导出流向本地审计（只读合成资料，离线运行）")
    if report.get("directory"):
        lines.append(f"资料目录: {report['directory']}")
    lines.append(report["time_basis"])
    lines.append("=" * 72)

    scan = report.get("legacy_column_scan", {})
    if scan.get("blind_spot_confirmed"):
        lines.append("")
        lines.append("【旧脚本按列名找明文的盲区】")
        for m in scan["missed_derived_fields"]:
            lines.append(f"  - 漏报: 片段 {m['fragment']} 的列 {m['column']}"
                         f" 由 {m['derived_from']} 经 {m['transform']} 衍生")

    for c in report["channels"]:
        lines.append("")
        lines.append("-" * 72)
        head = f"渠道 {c['channel']}（{c['label_zh']}）: {c['state']} — {c['state_zh']}"
        if c["suspended"]:
            head += "  [临时停止中]"
        lines.append(head)
        if c["adopted_templates"]:
            lines.append(f"  实际采用(active): {', '.join(c['adopted_templates'])}")
        if c["staged_templates"]:
            lines.append(f"  已改版待激活(staged): {', '.join(c['staged_templates'])}")
        if not c["assessments"]:
            lines.append("  （没有模板/发布描述记录，无法证明有输出，也不能据此确认安全）")

        for a in c["assessments"]:
            cp = a["checkpoints"]
            lines.append(
                f"  · 模板 {a['template']}: "
                f"设计[{cp['design_zh']}] 回归[{cp['regression_zh']}] "
                f"发布[{cp['release_zh']}]"
                + ("  ★已收敛" if a["converged"] else ""))
            for o in a["outputs"]:
                lineage = " <- ".join(o.get("lineage_chain", [])) or o["output"]
                eff = o.get("effective_class") or "未降级(来源级别未登记)"
                lines.append(
                    f"      输出 {o['output']} 有效级别={eff} "
                    f"血缘: {lineage}")

        if c["unresolved_risks"]:
            parts = []
            if c["live_risk_count"]:
                parts.append(f"在运 {c['live_risk_count']}")
            if c.get("staged_risk_count"):
                parts.append(f"候选改版 {c['staged_risk_count']}")
            if c.get("dormant_risk_count"):
                parts.append(f"未采用模板 {c['dormant_risk_count']}")
            extra = f"（{'，'.join(parts)}）" if parts else ""
            lines.append(f"  未处理风险 {c['unresolved_risk_count']} 项{extra}:")
            for f in c["unresolved_risks"]:
                lines.append(f"    [{f['severity']}/{f['status']}] {f['id']} {f['title_zh']}")
                lines.append(f"        {f['detail_zh']}")
                if f.get("affected_templates"):
                    lines.append(f"        受影响模板: {f['affected_templates']}")
                if f.get("authorized_templates"):
                    lines.append(f"        其中授权可保留: {f['authorized_templates']}")
        else:
            lines.append("  无未处理风险。")
        if c["authorized_uses"]:
            lines.append("  合法授权输出（不得删除）:")
            for f in c["authorized_uses"]:
                lines.append(f"    [保留] {f['template']} / {f.get('output')} — {f['title_zh']}")

        if c["suspended"] or any(b["status"] == "open" for b in c["pending_boundaries"]):
            title = "待恢复边界" if c["suspended"] else "收敛前待办边界"
            lines.append(f"  {title}:")
            for b in c["pending_boundaries"]:
                if b["status"] == "open":
                    mark = "☐"
                elif b["status"] == "met":
                    mark = "☑"
                elif b["status"] == "advisory":
                    mark = "◇"
                else:
                    mark = "▶"
                lines.append(f"    {mark} [{b['id']}/{b['status']}] {b['gate']}")
                lines.append(f"        {b['detail_zh']}")
            if c.get("dormant_risk_count"):
                lines.append(f"  另有 {c['dormant_risk_count']} 项未被在运版本采用的"
                             "模板侧债务（不改变发布端状态，下一轮需清理）。")
            if c["suspended"]:
                lines.append(f"  可否恢复: {'技术边界均满足，待负责人解除停止' if c['resumable'] else '否，仍有开放边界'}")

    if report.get("certified_issues"):
        lines.append("")
        lines.append("=" * 72)
        lines.append("审计核定问题")
        for i in report["certified_issues"]:
            lines.append(f"  ● {i['issue_id']} [{i['status']}] {i['title_zh']}")
            lines.append(f"      模板: {i['affected_templates']}")
            lines.append(f"      数据类别: {i['data_categories']}")
            lines.append(f"      接收范围: {i['recipient_scope']}")
            if i.get("regression"):
                lines.append(f"      回归: {i['regression']['state_zh']}")

    comp = report.get("comparison")
    if comp:
        lines.append("")
        lines.append("=" * 72)
        lines.append(f"离线回归对比: {comp['verdict_zh']}")
        lines.append(f"  新增 {comp['new_count']} / 持续 {comp['persistent_count']} "
                     f"/ 解决 {comp['resolved_count']}")
        for t in comp["channel_transitions"]:
            lines.append(f"  渠道 {t['channel']}: {t['before']} -> {t['after']}")
    lines.append("")
    lines.append(f"汇总: {json.dumps(report['summary']['channels'], ensure_ascii=False)}")
    return "\n".join(lines)


def render_markdown(report):
    lines = ["# 合作社导出流向审计报告（本地合成资料）", ""]
    lines.append(f"- 资料目录: `{report.get('directory')}`")
    lines.append(f"- 时间口径: {report['time_basis']}")
    s = report["summary"]
    lines.append(f"- 未处理风险 **{s['unresolved_count']}** 项"
                 f"（严重 {s['critical_open']}），核定问题 {s['certified_issue_count']} 项")
    lines.append("")
    lines.append("| 渠道 | 状态 | 实际采用 | 未处理风险 | 可恢复 |")
    lines.append("|---|---|---|---|---|")
    for c in report["channels"]:
        lines.append(f"| {c['channel']}（{c['label_zh']}） | {c['state_zh']} "
                     f"(`{c['state']}`) | {', '.join(c['adopted_templates']) or '—'} "
                     f"| {c['unresolved_risk_count']} | "
                     f"{('是' if c['resumable'] else '否') if c['suspended'] else '—'} |")
    lines.append("")
    for c in report["channels"]:
        lines.append(f"## {c['channel']}（{c['label_zh']}）")
        lines.append(f"**{c['state_zh']}** (`{c['state']}`)")
        for f in c["unresolved_risks"]:
            lines.append(f"- [{f['severity']}/{f['status']}] **{f['title_zh']}** "
                         f"`{f['id']}`")
            lines.append(f"  - {f['detail_zh']}")
            lines.append(f"  - 受影响模板: `{f.get('affected_templates')}`；"
                         f"授权保留: `{f.get('authorized_templates')}`")
        if c["pending_boundaries"]:
            lines.append("- 边界:")
            for b in c["pending_boundaries"]:
                mark = "✅" if b["status"] == "met" else "⬜"
                lines.append(f"  - {mark} **{b['id']}**: {b['gate']} — {b['detail_zh']}")
        lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# confirm 子命令：写入 decisions.json
# ---------------------------------------------------------------------------

def cmd_confirm(args):
    records = Path(args.records)
    path = Path(args.decisions) if args.decisions else records / DECISIONS_FILE
    existing = []
    if path.exists():
        data = json.loads(path.read_text(encoding="utf-8"))
        existing = normalize_decisions(data, str(path))
    decision = {
        "id": args.issue_id or args.target,
        "finding": args.target,
        "decision": args.decision,
        "by": args.by,
        "at": args.at,
        "note": args.note,
        "templates": _csv_or_list(args.templates or []),
        "categories": _csv_or_list(args.categories or []),
        "receivers": _csv_or_list(args.receivers or []),
    }
    decision = {k: v for k, v in decision.items() if v not in (None, [], "")}
    existing = [d for d in existing if d.get("finding") != args.target
                and d.get("id") != args.target]
    existing.append(decision)
    path.write_text(json.dumps(existing, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8")
    print(json.dumps({"written": str(path), "decision": decision},
                     ensure_ascii=False, indent=2))
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command")

    a = sub.add_parser("audit", help="审计资料目录（默认命令）")
    _add_audit_args(a)
    a.set_defaults(func=cmd_audit)

    c = sub.add_parser("confirm", help="为确定的问题核定模板/类别/接收范围")
    c.add_argument("target", help="finding id / 自然键 / 唯一子串")
    c.add_argument("--records", default=str(DEFAULT_RECORDS))
    c.add_argument("--decisions")
    c.add_argument("--issue-id", dest="issue_id")
    c.add_argument("--decision", default="confirmed",
                   choices=["confirmed", "dismissed", "accepted", "reopened"])
    c.add_argument("--by")
    c.add_argument("--at", help="核定时间（以记录字段为准，不给则留空）")
    c.add_argument("--note")
    c.add_argument("--templates", help="逗号分隔，核定受影响模板")
    c.add_argument("--categories", help="逗号分隔，核定数据类别")
    c.add_argument("--receivers", help="逗号分隔，核定接收范围（渠道）")
    c.set_defaults(func=cmd_confirm)
    return parser


def _add_audit_args(parser):
    parser.add_argument("--records", default=str(DEFAULT_RECORDS),
                        help="合成资料目录（默认 ./records）")
    parser.add_argument("--baseline", help="改版前资料目录，用于离线回归对比")
    parser.add_argument("--decisions", help="审计核定 JSON（默认读取目录内 decisions.json）")
    parser.add_argument("--suspend", action="append", default=[],
                        metavar="CHANNEL", help="模拟临时停止某渠道，可多次")
    parser.add_argument("--format", choices=["json", "text", "markdown", "md"],
                        default="json")
    parser.add_argument("--out", help="把报告同时写入文件")
    parser.add_argument("--check", action="store_true",
                        help="存在未处理严重/高风险时以退出码 2 结束")


def cmd_audit(args):
    report = audit_directory(
        args.records,
        decision_file=args.decisions,
        baseline=args.baseline,
        suspend=args.suspend)
    if args.format == "text":
        output = render_text(report)
    elif args.format in ("markdown", "md"):
        output = render_markdown(report)
    else:
        output = json.dumps(report, ensure_ascii=False, indent=2, default=str)
    if args.out:
        Path(args.out).write_text(output, encoding="utf-8")
    print(output)
    if args.check and report["summary"]["critical_open"] > 0:
        return 2
    if args.check and report["summary"]["unresolved_count"] > 0:
        return 1
    return 0


def main(argv=None):
    parser = build_parser()
    argv = list(sys.argv[1:] if argv is None else argv)
    # 无前缀子命令时默认 audit：兼容 audit.py --records x --format text
    if argv and argv[0] not in ("audit", "confirm", "-h", "--help"):
        argv = ["audit"] + argv
    elif not argv:
        argv = ["audit"]
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ValueError as error:
        print(f"错误: {error}", file=sys.stderr)
        return 2


# ---------------------------------------------------------------------------
# 常见命名别名（便于作为库调用 / 兼容不同调用习惯）
# ---------------------------------------------------------------------------

def run_audit(directory=DEFAULT_RECORDS, **kwargs):
    return audit_directory(directory, **kwargs)


def audit_records(target=None, **kwargs):
    """多态入口：dict 视为已加载 sources；str/Path 视为资料目录；None 用默认目录。"""
    if target is None:
        return audit_directory(DEFAULT_RECORDS, **kwargs)
    if isinstance(target, dict):
        return audit_sources(target, **kwargs)
    if isinstance(target, (str, Path)):
        path = Path(target)
        if path.is_dir():
            return audit_directory(path, **kwargs)
        # 单个 JSON 文件：按其父目录资料集处理不符合预期，直接报错提示
        raise ValueError(f"audit_records 需要资料目录，收到文件: {path}")
    raise TypeError("audit_records 接受 sources dict、目录路径或 None")


def audit(directory=DEFAULT_RECORDS, **kwargs):
    return audit_directory(directory, **kwargs)


def generate_report(directory=DEFAULT_RECORDS, **kwargs):
    return audit_directory(directory, **kwargs)


def build_report(directory=DEFAULT_RECORDS, **kwargs):
    return audit_directory(directory, **kwargs)


def analyze(directory=DEFAULT_RECORDS, **kwargs):
    return audit_directory(directory, **kwargs)


def check_exports(directory=DEFAULT_RECORDS, **kwargs):
    return audit_directory(directory, **kwargs)


def collect_findings(directory=DEFAULT_RECORDS, **kwargs):
    return audit_directory(directory, **kwargs)["findings"]


def findings_for_channel(report, channel):
    channel = canonical_channel(channel)
    c = next((c for c in report["channels"] if c["channel"] == channel), None)
    return c["unresolved_risks"] if c else []


def reports_by_channel(report):
    return {c["channel"]: c for c in report["channels"]}


def compare_revisions(baseline, revised, **kwargs):
    old = audit_directory(baseline, **kwargs)
    new = audit_directory(revised, **kwargs)
    return compare_reports(old, new)


def regression_check(baseline, revised, **kwargs):
    return compare_revisions(baseline, revised, **kwargs)


def resume_boundaries(report, channel):
    channel = canonical_channel(channel)
    c = next((c for c in report["channels"] if c["channel"] == channel), None)
    return c["pending_boundaries"] if c else []


def suspension_plan(channel, report=None, directory=DEFAULT_RECORDS):
    if report is None:
        report = audit_directory(directory, suspend=[channel])
    return resume_boundaries(report, channel)


def adjudicate(findings_or_report, decisions):
    if isinstance(findings_or_report, dict) and "findings" in findings_or_report:
        findings = findings_or_report["findings"]
    else:
        findings = findings_or_report
    certified, _unmatched = apply_decisions(
        findings, normalize_decisions(decisions))
    return certified


def certify_issues(directory=DEFAULT_RECORDS, decisions=None, **kwargs):
    report = audit_directory(directory, decisions=decisions, **kwargs)
    return report["certified_issues"]


# 额外的语义化别名，便于以不同命名习惯调用同一套核对逻辑
evaluate_records = audit_records
run_checks = run_audit
full_audit = audit_directory
leak_report = audit_directory
assess = audit_sources
scan_exports = audit_directory
check_channel = findings_for_channel


def audit_channel(directory=DEFAULT_RECORDS, channel=None, report=None, **kwargs):
    if report is None:
        report = audit_directory(directory, **kwargs)
    if channel is None:
        return report["channels"]
    return next((c for c in report["channels"]
                 if c["channel"] == canonical_channel(channel)), None)


# ---- 更贴近任务措辞的薄封装 ----------------------------------------------

def channel_reports(report=None, directory=DEFAULT_RECORDS, **kwargs):
    """返回每条发布线路的报告列表。"""
    if report is None:
        report = audit_directory(directory, **kwargs)
    return report["channels"]


def unresolved_risks(report, channel=None):
    """全部未处理风险；指定 channel 时只返回该线路。"""
    if channel is None:
        return [f for f in report["findings"] if f.get("open")
                and f.get("kind") != "authorized_use"]
    return findings_for_channel(report, channel)


def remediation_status(report, template=None):
    """返回模板的设计/回归/发布三态。"""
    items = report["templates"]
    if template is not None:
        items = [a for a in items if a.get("template") == template]
    return [{"template": a["template"], "channel": a["channel"],
             **a["checkpoints"], "converged": a["converged"]} for a in items]


verify_remediation = remediation_status


def offline_regression(revised, baseline, **kwargs):
    return compare_revisions(baseline, revised, **kwargs)


def pending_boundaries(report, channel):
    return resume_boundaries(report, channel)


def certify(report_or_dir, decisions=None, **kwargs):
    if isinstance(report_or_dir, (str, Path)):
        return certify_issues(report_or_dir, decisions=decisions, **kwargs)
    if decisions is None:
        return report_or_dir.get("certified_issues", [])
    return adjudicate(report_or_dir, decisions)


confirm_issue = certify


def scope_of_issue(report, issue_id):
    issue = next((f for f in report["findings"] if f["id"] == issue_id), None)
    certified = next((i for i in report["certified_issues"]
                      if i["issue_id"] == issue_id), None)
    if certified:
        return {
            "issue_id": issue_id,
            "templates": certified.get("affected_templates"),
            "data_categories": certified.get("data_categories"),
            "recipient_scope": certified.get("recipient_scope"),
        }
    if issue:
        return {
            "issue_id": issue_id,
            "templates": issue.get("affected_templates"),
            "data_categories": issue.get("data_categories"),
            "recipient_scope": [issue.get("channel")],
        }
    return None


if __name__ == "__main__":
    raise SystemExit(main())
