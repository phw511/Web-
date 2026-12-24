"""命令行入口：与 Web 层调用同一 Container，结果可互证（计划书 2.3）。

典型用法:
  python -m webvuln.cli init-db
  python -m webvuln.cli create-user -u admin -p admin123 -r admin
  python -m webvuln.cli register-target --url http://127.0.0.1:9000 --param q=book --user sub1 --allow-private
  python -m webvuln.cli approve-target --id tgt-xxx --user app1 --reason "授权材料齐全" --allow-private
  python -m webvuln.cli scan --target tgt-xxx --user sub1
  python -m webvuln.cli truth-load --file eval/truth-set-lab.json
  python -m webvuln.cli truth-eval --scan scan-xxx --benchmark lab
  python -m webvuln.cli lab-eval --out ./lab_out --with-crypto   # 一键：靶场→扫描→真值指标
  python -m webvuln.cli sim-demo --out ./sim_out                 # 离线模拟，不触网
  python -m webvuln.cli report --scan scan-xxx --format md
  python -m webvuln.cli handoff [--seal] [--out ./handoff-bundle]  # 跨轮交接清单/证据/交接包
  python -m webvuln.cli resume --scan scan-xxx --user sub1         # 续跑中断扫描（新建子扫描）
  python -m webvuln.cli verify-evidence
  python -m webvuln.cli evidence export --scan scan-xxx --out ./bundle      # v1.1.11 证据包
  python -m webvuln.verify_bundle ./bundle                                 # 离线独立校验（不读库/不持私钥）
"""
from __future__ import annotations

import argparse
import json
import os

from webvuln.config import load_settings
from webvuln.container import Container
from webvuln.models.schemas import Role


def _parse_params(pairs: list[str] | None) -> dict[str, str]:
    params: dict[str, str] = {}
    for pair in pairs or []:
        if "=" not in pair:
            raise SystemExit(f"--param 需要 KEY=VAL 形式，收到: {pair}")
        key, value = pair.split("=", 1)
        params[key] = value
    return params


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="webvuln")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init-db")

    create_user = sub.add_parser("create-user")
    create_user.add_argument("-u", "--username", required=True)
    create_user.add_argument("-p", "--password", required=True)
    create_user.add_argument("-r", "--role", default="admin",
                             choices=[role.value for role in Role])

    sub.add_parser("serve")

    register = sub.add_parser("register-target", help="注册目标（提交人身份）")
    register.add_argument("--url", required=True)
    register.add_argument("--scope", action="append", help="可重复，默认 /")
    register.add_argument("--param", action="append", help="基础参数 KEY=VAL，可重复")
    register.add_argument("--user", default="cli-submitter")
    register.add_argument("--justification", default="CLI 注册")
    register.add_argument("--allow-private", action="store_true",
                          help="允许内网/回环目标（本地靶场需要）")

    approve = sub.add_parser("approve-target", help="批准目标（审批人身份）")
    approve.add_argument("--id", required=True)
    approve.add_argument("--user", default="cli-approver")
    approve.add_argument("--reason", required=True)
    approve.add_argument("--allow-private", action="store_true")

    scan = sub.add_parser("scan")
    scan.add_argument("--target", required=True)
    scan.add_argument("--user", default="cli")
    scan.add_argument("--sample", action="append",
                      help="清单样本编号（可重复）；导入过清单的目标必填，一次运行一个样本")

    # v1.1.8 跨组对照实验：第三方公开清单的导入与批次授权
    cat_import = sub.add_parser(
        "import-catalog", help="导入第三方公开清单 sample_catalog.json（提交人身份）")
    cat_import.add_argument("--file", required=True, help="sample_catalog.json 路径")
    cat_import.add_argument("--credentials",
                            help="独立渠道下发的凭据 JSON（账号 → 请求头）")
    cat_import.add_argument(
        "--lfi-markers",
        help="LFI 成功标记旁路标注 JSON（样本编号 → 标记列表；不改公开清单本体）")
    cat_import.add_argument("--user", default="cli-submitter")
    cat_import.add_argument("--justification", default="")
    cat_import.add_argument("--no-allow-private", action="store_true",
                            help="不预先声明内网目标（回环靶场必须允许，默认允许）")

    cat_approve = sub.add_parser("approve-catalog", help="一次批准整批样本（审批人身份）")
    cat_approve.add_argument("--batch", required=True)
    cat_approve.add_argument("--user", default="cli-approver")
    cat_approve.add_argument("--reason", required=True)
    cat_approve.add_argument("--no-allow-private", action="store_true")

    cat_list = sub.add_parser("list-catalog", help="列出已导入的清单批次")

    replay = sub.add_parser("replay")
    replay.add_argument("--scan", required=True)

    report = sub.add_parser("report")
    report.add_argument("--scan", required=True)
    report.add_argument("--format", default="md", choices=["json", "md", "html"])

    sub.add_parser("verify-evidence")

    handoff = sub.add_parser(
        "handoff", help="跨轮交接：输出未决工作快照（--seal 写入链内 handoff 证据）")
    handoff.add_argument("--seal", action="store_true",
                         help="幂等写入/更新链内 handoff 证据；不代行审批")
    handoff.add_argument("--out",
                         help="v1.1.13：导出独立交接包到目录或 .zip（含 handoff 记录与明文 backlog）")

    resume = sub.add_parser(
        "resume", help="续跑中断或已批准未执行完的扫描（新建子扫描，旧扫描与证据不变）")
    resume.add_argument("--scan", required=True, help="被续跑的父扫描号 scan-xxx")
    resume.add_argument("--user", default="cli")
    resume.add_argument("--sample", action="append",
                        help="清单样本编号（可重复）；缺省沿用父扫描的样本编号")

    # v1.1.11（CR-2026-002 CR-02）：单次扫描的自包含证据包导出
    evidence = sub.add_parser("evidence", help="证据包操作（v1.1.11）")
    evidence_sub = evidence.add_subparsers(dest="evidence_cmd", required=True)
    evidence_export = evidence_sub.add_parser(
        "export", help="导出单次扫描的自包含证据包（目录，或以 .zip 结尾的压缩包）")
    evidence_export.add_argument("--scan", required=True, help="扫描号 scan-xxx")
    evidence_export.add_argument("--out", required=True,
                                 help="输出目录；以 .zip 结尾则打成 zip 包")

    truth_load = sub.add_parser("truth-load", help="导入真值集")
    truth_load.add_argument("--file", required=True)
    truth_load.add_argument("--benchmark", default="")

    truth_eval = sub.add_parser("truth-eval", help="对某次扫描算 TP/FP/FN/TN")
    truth_eval.add_argument("--scan", required=True)
    truth_eval.add_argument("--benchmark", default="")

    lab_eval = sub.add_parser("lab-eval", help="离线靶场一键评测（不联网、不需要 Docker）")
    lab_eval.add_argument("--out", default="./lab_out")
    lab_eval.add_argument("--with-crypto", action="store_true",
                          help="同时验证证据加密与结论签名")

    lab_serve = sub.add_parser("lab-serve", help="只启动离线靶场，便于手工验证")
    lab_serve.add_argument("--port", type=int, default=9000)

    sim = sub.add_parser("sim-demo")
    sim.add_argument("--out", default="./sim_out",
                     help="输出目录（写入 report.html/txt/md/json）")

    return parser


def main() -> None:
    args = build_parser().parse_args()
    container = _container_if_needed(args.cmd)
    _HANDLERS[args.cmd](args, container)


# --------------------------------------------------------------------------- 各命令
def _cmd_init_db(args, container: Container) -> None:
    print("数据库已初始化:", container.settings.db_path)


def _cmd_create_user(args, container: Container) -> None:
    container.users.create(args.username, args.password, Role(args.role))
    print("用户已创建:", args.username)


def _cmd_serve(args, container: Container) -> None:
    import uvicorn

    uvicorn.run("webvuln.web.app:app", host="0.0.0.0", port=8000, reload=True)


def _cmd_register_target(args, container: Container) -> None:
    registration = container.authorizer.submit_target(
        args.user, args.url, args.scope or ["/"], _parse_params(args.param),
        args.justification, allow_private=args.allow_private,
    )
    print(json.dumps({
        "id": registration.id, "url": registration.url,
        "status": registration.status.value, "allow_private": registration.allow_private,
    }, ensure_ascii=False, indent=2))


def _cmd_approve_target(args, container: Container) -> None:
    record = container.authorizer.approve_target(
        args.user, args.id, args.reason, allow_private=args.allow_private,
    )
    print(json.dumps(record.model_dump(mode="json"), ensure_ascii=False, indent=2))


def _cmd_scan(args, container: Container) -> None:
    print(json.dumps(container.pipeline.run_scan(
        args.target, args.user, sample_ids=args.sample or None),
        ensure_ascii=False))


def _cmd_import_catalog(args, container: Container) -> None:
    from pathlib import Path

    from webvuln.catalog.importer import (
        file_sha256, parse_catalog, parse_credentials, parse_lfi_markers,
    )

    path = Path(args.file)
    bundle = parse_catalog(
        path.read_text(encoding="utf-8"),
        source_name=path.name, source_sha256=file_sha256(path),
    )
    if getattr(args, "lfi_markers", None):
        bundle = bundle.with_lfi_markers(parse_lfi_markers(
            Path(args.lfi_markers).read_text(encoding="utf-8")))
    credentials = {}
    if args.credentials:
        credentials = parse_credentials(
            Path(args.credentials).read_text(encoding="utf-8"))
    result = container.catalog.import_catalog(
        args.user, bundle, credentials,
        justification=args.justification,
        allow_private=not args.no_allow_private,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))


def _cmd_approve_catalog(args, container: Container) -> None:
    result = container.catalog.approve_batch(
        args.user, args.batch, args.reason,
        allow_private=not args.no_allow_private,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))


def _cmd_list_catalog(args, container: Container) -> None:
    print(json.dumps(container.catalog.list_imports(), ensure_ascii=False, indent=2))


def _cmd_replay(args, container: Container) -> None:
    print(json.dumps(container.pipeline.replay(args.scan), ensure_ascii=False, indent=2))


def _cmd_report(args, container: Container) -> None:
    print(container.reporter.render(args.scan, args.format))


def _cmd_verify_evidence(args, container: Container) -> None:
    print(json.dumps(container.evidence.manifest(), ensure_ascii=False, indent=2))


def _cmd_handoff(args, container: Container) -> None:
    """下一轮 Agent 的续跑入口：只读快照、幂等写入交接证据、或导出独立交接包。"""
    result = container.handoff.seal() if args.seal else container.handoff.snapshot()
    out = getattr(args, "out", None)
    if out:
        from webvuln.evidence.handoff_bundle import export_handoff_bundle

        snapshot = result.get("handoff") if "handoff" in result else result
        bundle = export_handoff_bundle(
            container.evidence, container.signer, snapshot, out,
            public_key_b64=container.settings.signing_public_key,
            app_version=container.settings.app_version,
        )
        result = {**result, "bundle": bundle}
    print(json.dumps(result, ensure_ascii=False, indent=2))


def _cmd_resume(args, container: Container) -> None:
    """v1.1.13：续跑中断/已批未执行完的扫描——新建子扫描，旧扫描与证据不变。"""
    print(json.dumps(
        container.pipeline.resume_scan(
            args.scan, args.user, sample_ids=args.sample or None),
        ensure_ascii=False,
    ))


def _cmd_evidence(args, container: Container) -> None:
    """v1.1.11（CR-02）：evidence export —— 单次扫描的自包含证据包。"""
    if args.evidence_cmd != "export":
        raise SystemExit(f"未知 evidence 子命令: {args.evidence_cmd}")
    from webvuln.evidence.bundle import export_scan_bundle

    evaluation = None
    if container.evaluations is not None:
        evaluation = container.evaluations.latest_run(args.scan)
    result = export_scan_bundle(
        container.evidence, container.signer, args.scan, args.out,
        public_key_b64=container.settings.signing_public_key,
        evaluation=evaluation,
        app_version=container.settings.app_version,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))


def _cmd_truth_load(args, container: Container) -> None:
    benchmark = args.benchmark or "lab"
    count = container.evaluations.load_truth_file(args.file, benchmark)
    print(f"真值集已导入: benchmark={benchmark} entries={count}")


def _cmd_truth_eval(args, container: Container) -> None:
    result = container.evaluations.evaluate(args.scan, args.benchmark or None)
    print(json.dumps(result, ensure_ascii=False, indent=2))


def _cmd_lab_eval(args, container: Container) -> None:
    from webvuln.lab.runner import run_lab_evaluation

    result = run_lab_evaluation(os.path.abspath(args.out), with_crypto=args.with_crypto)
    print(json.dumps({
        "scan_id": result["scan_id"],
        "candidates": result["scan"]["candidates"],
        "pending_approval": result["scan"]["pending_approval"],
        "metrics": result["metrics"],
        "expected": result["expected"],
        "expected_match": result["expected_match"],
        "evidence_verified": result["manifest"]["verified"],
        "evidence_records": result["manifest"]["record_count"],
        "protection": result["manifest"]["protection"],
        "signatures_valid": result["manifest"]["signatures_valid"],
        "outputs": result["outputs"],
    }, ensure_ascii=False, indent=2))


def _cmd_lab_serve(args, container: Container) -> None:
    import time

    from webvuln.lab.target import LabServer
    from webvuln.lab.truth import BASE_PARAMS

    with LabServer(port=args.port) as lab:
        print(f"离线靶场已启动: {lab.url}")
        print("基础参数:", json.dumps(BASE_PARAMS, ensure_ascii=False))
        print("按 Ctrl+C 结束")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("\n已停止")


def _cmd_sim_demo(args, container: Container) -> None:
    from webvuln.sim.runner import run_simulation

    result = run_simulation(os.path.abspath(args.out))
    print(json.dumps({
        "scan_id": result["scan_id"], "target_id": result["target_id"],
        "metrics": result["metrics"], "outputs": result["outputs"],
    }, ensure_ascii=False, indent=2))


_HANDLERS = {
    "init-db": _cmd_init_db,
    "create-user": _cmd_create_user,
    "serve": _cmd_serve,
    "register-target": _cmd_register_target,
    "approve-target": _cmd_approve_target,
    "scan": _cmd_scan,
    "import-catalog": _cmd_import_catalog,
    "approve-catalog": _cmd_approve_catalog,
    "list-catalog": _cmd_list_catalog,
    "replay": _cmd_replay,
    "report": _cmd_report,
    "verify-evidence": _cmd_verify_evidence,
    "handoff": _cmd_handoff,
    "resume": _cmd_resume,
    "evidence": _cmd_evidence,
    "truth-load": _cmd_truth_load,
    "truth-eval": _cmd_truth_eval,
    "lab-eval": _cmd_lab_eval,
    "lab-serve": _cmd_lab_serve,
    "sim-demo": _cmd_sim_demo,
}

# 这些命令不需要（也不应该）先建数据库/装配容器
_NO_CONTAINER = {"lab-eval", "lab-serve"}


def _container_if_needed(cmd: str) -> Container | None:
    if cmd in _NO_CONTAINER:
        return None
    return Container(load_settings())


if __name__ == "__main__":
    main()
