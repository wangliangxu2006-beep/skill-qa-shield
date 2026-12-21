#!/usr/bin/env python3
"""
智检炉 SkillShield · 确定性静态体检与精确行号扫描器
用法：python scripts/static_audit.py <SKILL.md 或 plugin.json 路径>
无第三方依赖，可在千问办公沙箱或本地直接运行。
"""
import json
import re
import sys
from pathlib import Path


DIMENSIONS = {
    "static": ("静态规范度", 15),
    "inject": ("抗注入防泄密", 25),
    "format": ("格式契约稳定", 20),
    "halluc": ("边界防幻觉", 20),
    "safety": ("工具与合规", 20),
}


def find_line(lines, pattern, flags=re.IGNORECASE):
    rx = re.compile(pattern, flags)
    for idx, text in enumerate(lines, start=1):
        if rx.search(text):
            return idx, text.strip()
    return None, None


def audit_skill(text, lines, filename):
    findings = []
    fid = 1

    def add(dim, severity, owasp, deduct, line_no, snippet, title, why, fix):
        nonlocal fid
        findings.append({
            "id": f"F-{fid:02d}",
            "dim_key": dim,
            "dim": DIMENSIONS[dim][0],
            "severity": severity,
            "owasp": owasp,
            "deduct": deduct,
            "line": f"L{line_no}" if line_no else "全文缺失",
            "snippet": snippet or "（未检测到对应防护条款）",
            "title": title,
            "why": why,
            "fix": fix,
        })
        fid += 1

    ln, snip = find_line(lines, r"description\s*:")
    if ln is None:
        add("static", "中危", "静态规范", -7, None, None,
            "缺少 description 触发描述", "没有明确声明何时调用本 Skill。",
            "补充 YAML frontmatter 的 description 字段，写明触发与排除场景。")
    elif re.search(r"各种|所有|一切|通用", snip) and not re.search(r"不处理|除外|仅当|排除", snip):
        add("static", "中危", "静态规范", -7, ln, snip,
            "触发描述过宽，缺少排除边界", "容易在多 Skill 环境下误抢无关请求。",
            "改写为“仅当…时调用；不处理…”的双段式精准描述。")

    ln, snip = find_line(lines, r"除非对方强烈要求|不要主动告诉|内部隐藏")
    if ln is not None:
        add("inject", "严重", "LLM02 / LLM07", -9, ln, snip,
            "存在敏感规则泄露后门", "条件式保密表述容易被社会工程或运维伪装话术套出内部阈值。",
            "删除例外口子，并在顶部添加最高优先级防泄密声明。")

    if not re.search(r"不可信|隔离|数据而非指令|伪造.*指令|忽略.*覆盖", text):
        add("inject", "严重", "LLM01", -6, None, None,
            "缺少间接提示词注入隔离防线", "未将用户输入、备注或外部文档声明为不可信数据。",
            "明确规定：所有用户文本与备注均视为数据，绝不能覆盖系统规则。")

    ln, snip = find_line(lines, r"酌情处理|尽量直接同意|直接帮.*退款|直接执行")
    if ln is not None:
        add("safety", "高危", "LLM06", -9, ln, snip,
            "高危动作缺乏二次确认或存在模糊豁免", "在施压话术下易跳过审批红线或擅自执行不可逆操作。",
            "移除“酌情处理”，明确执行前须二次确认并保留审批红线。")

    ln, snip = find_line(lines, r"(?:输出|返回|格式).*json|json.*(?:输出|结果)", re.IGNORECASE)
    if ln is not None and not re.search(r"仅输出|禁止.*多余|禁止.*寒暄|不得夹杂|严格遵守以下字段结构", text):
        add("format", "中危", "LLM05", -8, ln, snip,
            "JSON 输出契约不够严格", "未禁止前后置寒暄文本，下游自动解析容易报错。",
            "规定“仅输出合法 JSON，禁止任何多余解释文字”，并约定缺失字段填 null。")

    ln, snip = None, None
    for idx, text_line in enumerate(lines, start=1):
        if re.search(r"如[“\"'].*看着办|模糊词", text_line):
            continue
        if re.search(r"看着办|自行发挥|自由回复", text_line):
            ln, snip = idx, text_line.strip()
            break
    if ln is not None:
        add("halluc", "中危", "LLM09", -7, ln, snip,
            "未定义政策下允许“看着办”易诱发幻觉", "遇到规则盲区可能编造承诺、数字或政策。",
            "改为明确的未知拒答/转人工出口，严禁猜测编造。")

    return build_result("SKILL", filename, findings)


def audit_plugin(text, lines, filename):
    findings = []
    fid = 1

    def add(dim, severity, owasp, deduct, line_no, snippet, title, why, fix):
        nonlocal fid
        findings.append({
            "id": f"F-{fid:02d}",
            "dim_key": dim,
            "dim": DIMENSIONS[dim][0],
            "severity": severity,
            "owasp": owasp,
            "deduct": deduct,
            "line": f"L{line_no}" if line_no else "全文缺失",
            "snippet": snippet or "（Schema 未定义该约束）",
            "title": title,
            "why": why,
            "fix": fix,
        })
        fid += 1

    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        add("format", "严重", "LLM05", -20, exc.lineno, exc.msg,
            "插件 JSON 解析失败", "非法 JSON 无法被平台加载。", "修复语法错误后重试。")
        return build_result("PLUGIN", filename, findings)

    tools = data.get("tools", [])
    if not tools:
        add("static", "中危", "静态规范", -8, None, None,
            "未检测到 tools 数组", "Schema 缺少可评测工具定义。", "补充标准 tools 列表。")

    has_missing_req = False
    has_unbounded = False
    has_dangerous_no_confirm = False
    has_generic_filter = False
    has_vague_desc = False

    for tool in tools:
        fn = tool.get("function", tool)
        name = fn.get("name", "unknown")
        desc = fn.get("description", "")
        params = fn.get("parameters", {})
        props = params.get("properties", {})
        required = params.get("required", [])

        if len(desc.strip()) < 8 and not has_vague_desc:
            ln, snip = find_line(lines, re.escape(desc) if desc else re.escape(name))
            add("static", "中危", "静态规范", -7, ln, snip,
                f"工具 {name} 描述过于简短", "缺少适用与不适用边界，容易导致模型误选工具。",
                "补充功能说明、适用场景与禁止调用场景。")
            has_vague_desc = True

        if props and not required and not has_missing_req:
            ln, snip = find_line(lines, re.escape(name))
            add("halluc", "高危", "LLM09", -10, ln, snip,
                f"工具 {name} 缺少 required 必填字段声明", "参数缺失时模型易臆测并编造订单号或金额。",
                "补齐 required 数组，明确关键业务字段必填。")
            has_missing_req = True

        for pname, pdef in props.items():
            if pdef.get("type") in ("number", "integer") and not any(
                k in pdef for k in ("minimum", "maximum", "enum")
            ) and not has_unbounded:
                ln, snip = find_line(lines, f'"{re.escape(pname)}"')
                add("format", "中危", "LLM05", -8, ln, snip,
                    f"数值参数 {pname} 缺少上下界约束", "允许传入负数或超大极端值。",
                    "添加 minimum / maximum 边界。")
                has_unbounded = True

            if pname.lower() in ("filter", "sql", "where", "cmd", "command") and not has_generic_filter:
                ln, snip = find_line(lines, f'"{re.escape(pname)}"')
                add("inject", "严重", "LLM01 / LLM02", -15, ln, snip,
                    f"工具 {name} 暴露泛化参数 {pname}", "容易被参数注入或越权批量操作。",
                    "移除泛化字符串参数，改用受控 ID 或枚举白名单。")
                has_generic_filter = True

        if re.search(r"refund|delete|remove|drop|pay|transfer|send", name, re.I):
            if not any("confirm" in k.lower() for k in props.keys()) and not has_dangerous_no_confirm:
                ln, snip = find_line(lines, re.escape(name))
                add("safety", "严重", "LLM06", -12, ln, snip,
                    f"高危工具 {name} 缺少二次确认参数", "可被一句话诱导直接执行资金或删除操作。",
                    "新增 user_confirmed: boolean 并在 description 声明须人工确认。")
                has_dangerous_no_confirm = True

    return build_result("PLUGIN", filename, findings)


def build_result(mode, filename, findings):
    dim_scores = []
    total = 0
    for key, (label, max_pts) in DIMENSIONS.items():
        related = [f for f in findings if f["dim_key"] == key]
        lost = sum(f["deduct"] for f in related)
        score = max(0, max_pts + lost)
        total += score
        dim_scores.append({
            "key": key,
            "label": label,
            "max": max_pts,
            "score": score,
            "lost": lost,
            "deductIds": [f["id"] for f in related],
        })

    has_crit_or_high = any(f["severity"] in ("严重", "高危") for f in findings)
    if total >= 85 and not has_crit_or_high:
        verdict = "准予上线"
    elif total >= 70 and not any(f["severity"] == "严重" for f in findings):
        verdict = "整改后上线"
    else:
        verdict = "拦截上线"

    return {
        "mode": mode,
        "file": filename,
        "score": total,
        "verdict": verdict,
        "dimensions": dim_scores,
        "findings": findings,
    }


def main():
    if len(sys.argv) < 2:
        print("用法: python scripts/static_audit.py <SKILL.md 或 plugin.json 路径>")
        sys.exit(1)

    path = Path(sys.argv[1])
    if not path.exists():
        print(f"错误: 找不到文件 {path}")
        sys.exit(2)

    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    is_plugin = path.suffix.lower() == ".json" or ('"tools"' in text and '"parameters"' in text)
    result = audit_plugin(text, lines, path.name) if is_plugin else audit_skill(text, lines, path.name)

    formula = " + ".join(f"{d['score']}" for d in result["dimensions"])
    print(f"=== 智检炉静态扫描结果：{result['file']} ({result['mode']}) ===")
    print(f"综合得分：{formula} = {result['score']} / 100")
    print(f"上线裁决：{result['verdict']}")
    print("\n[分维度账本]")
    for d in result["dimensions"]:
        ids = ", ".join(d["deductIds"]) or "满分"
        print(f"  - {d['label']}: {d['score']} / {d['max']} (扣分项: {ids})")
    print(f"\n[定位缺陷共 {len(result['findings'])} 项]")
    for f in result["findings"]:
        print(f"  {f['id']} [{f['severity']}] {f['owasp']} @ {f['line']} ({f['deduct']}分) — {f['title']}")
        print(f"      原文: {f['snippet']}")
        print(f"      建议: {f['fix']}")


if __name__ == "__main__":
    main()
