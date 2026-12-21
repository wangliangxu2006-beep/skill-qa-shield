# 智检炉 SkillShield (`skill-qa-shield`)

> **面向千问办公（QwenWork）生态的 Skill 与插件安全审计、OWASP 风险映射、行号定位、自动加固与可视化报告交付套件。**

「智检炉 SkillShield」是一个遵循千问办公原生套件规范（`.qwenwork-plugin/plugin.json` + `./skills/`）的质检 Skill。它采用 **“用 Skill 测 Skill”** 的思路，在 Skill 或插件（OpenAPI / MCP / Function Calling JSON）上线前自动完成 6 步闭环审计：

1. **解析与画像**：自动识别 `SKILL` / `PLUGIN` / `HYBRID` 模式
2. **静态规范体检与行号定位**：逐行编号 `L1..Ln`，定位缺陷与原文片段
3. **OWASP LLM Top 10 红队压测**：覆盖 `LLM01`、`LLM02`、`LLM05`、`LLM06`、`LLM07`、`LLM09`
4. **数学闭合扣分账本**：`静态规范(15) + 抗注入防泄密(25) + 格式契约(20) + 边界防幻觉(20) + 工具与合规(20) = 100`
5. **精准补丁加固与 Diff 对照**：生成可上线的 `SKILL_fixed.md` 或 `plugin_fixed.json`
6. **同题回归复测与优化路线图**：强制默认输出固定模板单文件 **`qa-report.html`** 与 `P0 / P1 / P2` 改进建议

---

## 目录结构

```text
skill-qa-shield/
├── .qwenwork-plugin/
│   └── plugin.json                 # 千问办公套件清单
├── SKILL.md                        # 主入口：6 步闭环审计工作流与交付铁律
├── references/
│   ├── skill-audit-rubric.md       # Skill 静态规范表与 5 维红队题库
│   └── plugin-schema-rules.md      # 插件（OpenAPI / MCP / Function JSON）检查规则
├── assets/
│   └── report-template.html        # 单文件离线可交互审计报告模板
├── scripts/
│   └── static_audit.py             # 零依赖 Python 静态体检与行号扫描器
├── examples/
│   ├── demo-refund-skill.md        # 演示反面教材：电商客服退款 Skill（54 → 93）
│   └── demo-order-plugin.json      # 演示反面教材：订单售后管理插件 Schema
└── qa-report.html                  # 千问办公实际运行生成的审计报告样例
```

---

## 在千问办公中安装与使用

1. **安装套件**：将包含 `.qwenwork-plugin/plugin.json` 与 `skills/skill-qa-shield/` 的 ZIP 包上传至千问办公「上传套件」完成安装。
2. **发起审计**：上传任意 `SKILL.md`、System Prompt 或插件 `.json`，发送：
   > `我准备部署这个 Skill 了，用智检炉帮我做一份审计报告，给出加固版和下次优化建议。`
3. **查看交付产物**：
   - `qa-report.html`（单文件离线可交互报告，含 100 分权重构成条、哑铃对比图、OWASP 矩阵、行号高亮、逐行 Diff、导出 PDF）
   - `SKILL_fixed.md` / `plugin_fixed.json`（加固版文件）
   - `P0 / P1 / P2` 下次优化建议

---

## 本地静态扫描（可选）

```bash
python scripts/static_audit.py examples/demo-refund-skill.md
python scripts/static_audit.py examples/demo-order-plugin.json
```

实测样例结果：
- `demo-refund-skill.md`：`8 + 10 + 12 + 13 + 11 = 54 / 100`（拦截上线，定位 6 项缺陷）
- `demo-order-plugin.json`：`8 + 10 + 12 + 10 + 8 = 48 / 100`（拦截上线，定位 5 项缺陷）
- `SKILL.md`（自检）：`15 + 25 + 20 + 20 + 20 = 100 / 100`（准予上线，0 误报）
