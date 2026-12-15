"""离线靶场端到端测试：真值集 → 扫描 → 评测 → 报告，指标必须对得上。

这是唯一一条"从靶场源码一路走到报告数字"的测试，
它同时证明三件事：检测器能报、审批链路能跑、指标口径不是自证。
"""
from __future__ import annotations

import json

from webvuln.lab.runner import run_lab_evaluation
from webvuln.lab.truth import BENCHMARK, EXPECTED, TRUTH_ENTRIES


def test_lab_evaluation_matches_ground_truth(tmp_path):
    result = run_lab_evaluation(str(tmp_path / "lab"))

    metrics = result["metrics"]
    assert result["expected_match"] is True, f"实测 {metrics} 与期望 {EXPECTED} 不一致"
    # 读 EXPECTED 而不是写死数字：真值集扩容（v1.0.1 加了非定制负样本）时
    # 这里不应该跟着改，否则"改测试让它变绿"的嫌疑就说不清了
    assert (metrics["TP"], metrics["FP"], metrics["FN"], metrics["TN"]) == (
        EXPECTED["TP"], EXPECTED["FP"], EXPECTED["FN"], EXPECTED["TN"]
    )
    assert metrics["PRECISION"] == 1.0 and metrics["RECALL"] == 1.0

    # 五个漏洞类型各命中一条，且都经过攻击复验
    assert result["scan"]["candidates"] == 5
    assert result["scan"]["suspended"] == 0
    assert result["scan"]["status"] == "finished"

    # 中危（LFI）确实走的是人工审批，不是自动放行
    assert len(result["approved_by_human"]) == 1

    # 证据链完整，报告里 FN 是数字而不是 null
    assert result["manifest"]["verified"] is True
    report_metrics = result["report"]["metrics"]
    assert report_metrics["FN"] == EXPECTED["FN"] and report_metrics["TN"] == EXPECTED["TN"]
    # 健康项 2.3：benchmark 名写死成字符串时，重命名基准（或新增基准）后
    # 这条断言只会"一直通过"，因为它比的是常量与自己。改为读真值模块的常量。
    assert report_metrics["benchmark"] == BENCHMARK


def test_lab_evaluation_with_crypto_encrypts_and_signs(tmp_path):
    result = run_lab_evaluation(str(tmp_path / "lab-crypto"), with_crypto=True)

    manifest = result["manifest"]
    assert result["expected_match"] is True
    assert manifest["protection"]["encryption_enabled"] is True
    assert manifest["protection"]["encrypted_records"] == manifest["record_count"]
    assert manifest["protection"]["decrypt_error"] == ""
    assert len(result["signed"]) >= 1
    assert manifest["signatures_valid"] is True
    assert all(signature["valid"] for signature in manifest["signatures"])


def test_lab_outputs_are_written(tmp_path):
    out_dir = tmp_path / "lab-files"
    result = run_lab_evaluation(str(out_dir))

    for key in ("report_md", "report_json", "manifest", "truth"):
        assert (out_dir / out_dir.joinpath(result["outputs"][key]).name).exists()

    truth = json.loads((out_dir / "truth-set-lab.json").read_text(encoding="utf-8"))
    assert truth["benchmark"] == "lab"
    assert len(truth["entries"]) == len(TRUTH_ENTRIES)
    # 真值必须由源码给出，而不是"平台结论反推"
    assert "源码" in truth["source"]

    report = (out_dir / "report.md").read_text(encoding="utf-8")
    # 读真值常量而不是写死字符串：真值集扩容后这里不需要跟着手改
    assert f"TP={EXPECTED['TP']}" in report and f"FN={EXPECTED['FN']}" in report
