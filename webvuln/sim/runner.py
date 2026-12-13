"""离线模拟演示：注册模拟靶标 → 跑通真实"检测→决策→授权→攻击→结论→证据"
闭环 → 生成可视化 HTML + 文本导出。全程不触网（Transport 替换为 MockTransport）。

与真实扫描的唯一差异在底层 Transport：其余检测器、RuleAgent、ScanService、
授权、证据、报告逻辑全部复用真实实现，保证"模拟结果口径 = 真实口径"。

v1.0.0：装配改为复用组合根 `Container(transport=..., budget=...)`，
不再在这里手抄一份接线——否则新增组件时这里必然漏改。
"""
from __future__ import annotations

import json
import os

from webvuln.budget import NullBudget
from webvuln.config import Settings
from webvuln.container import Container
from webvuln.sim import viz
from webvuln.sim.mock_transport import MockTransport

# 模拟靶标（离线，不解析、不触网；EgressGateway 校验仍走 loopback + allow_private）
SIM_URL = "http://127.0.0.1:8080"
# 关键词必须是站点商品目录里真的存在的词（v1.1.2）。
# 布尔型注入的判据是"恒真条件 vs 恒假条件的响应长度差"，而它成立的前提是
# 原关键词本身能查到东西：用一个查不到的词（如 "hello"），恒真与恒假都回
# 空结果页，长度一模一样——这时候"没确认"是站点的真实表现，不是检测器的错。
SIM_BASE_PARAMS = {"q": "book"}
SIM_USER_SUBMIT = "sim-submitter"
SIM_USER_APPROVE = "sim-approver"   # 双人审批：提交人与审批人分离


def build_container(db_path: str, evidence_dir: str) -> Container:
    """以 MockTransport + NullBudget 组装一条与真实一致的流水线。"""
    settings = Settings(db_path=db_path, evidence_dir=evidence_dir)
    return Container(settings, transport=MockTransport(), budget=NullBudget())


def run_simulation(out_dir: str, db_path: str | None = None) -> dict:
    """注册模拟靶标并跑完整闭环，输出 html/txt/md/json 到 out_dir。

    返回 {"scan_id", "target_id", "metrics", "outputs"}。
    """
    db_path = db_path or os.path.join(out_dir, "sim.db")
    evidence_dir = os.path.join(out_dir, "evidence")
    os.makedirs(out_dir, exist_ok=True)

    container = build_container(db_path, evidence_dir)
    authorizer = container.authorizer

    # 双人审批注册目标（allow_private 放行 loopback，模拟靶场）
    reg = authorizer.submit_target(
        SIM_USER_SUBMIT, SIM_URL, ["/"], dict(SIM_BASE_PARAMS),
        "离线模拟靶标：演示 SQLi 与反射型 XSS", allow_private=True,
    )
    authorizer.approve_target(SIM_USER_APPROVE, reg.id, "模拟演示放行", allow_private=True)

    # 跑真实扫描闭环
    result = container.pipeline.run_scan(reg.id, SIM_USER_SUBMIT)
    scan_id = result["scan_id"]

    # 报告：可视化 + 文本导出（同一份 summary 数据）
    data = container.reporter.summary(scan_id)

    outputs = {
        "html": os.path.join(out_dir, "report.html"),
        "txt": os.path.join(out_dir, "report.txt"),
        "md": os.path.join(out_dir, "report.md"),
        "json": os.path.join(out_dir, "report.json"),
    }
    with open(outputs["html"], "w", encoding="utf-8") as handle:
        handle.write(viz.render_html(data))
    with open(outputs["txt"], "w", encoding="utf-8") as handle:
        handle.write(viz.render_text(data))
    with open(outputs["md"], "w", encoding="utf-8") as handle:
        handle.write(viz.render_md(data))
    with open(outputs["json"], "w", encoding="utf-8") as handle:
        json.dump(data, handle, ensure_ascii=False, indent=2)

    return {
        "scan_id": scan_id, "target_id": reg.id,
        "metrics": result, "outputs": outputs,
        "manifest": container.evidence.manifest(),
    }
