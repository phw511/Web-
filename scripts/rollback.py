#!/usr/bin/env python
"""回滚演练：快照 -> 破坏 -> 恢复 -> 校验，一条命令跑完并给出结论。

为什么单独一个脚本而不是写进 CLI：
回滚要在"代码可能已经坏了"的场景下还能用，所以本脚本只用标准库，
不 import 项目代码；证据链校验通过调用平台自己的 `verify-evidence` 完成，
避免在这里复制一份哈希算法（两份实现必然漂移）。

用法:
  python scripts/rollback.py drill                                  # 完整演练（自造数据）
  python scripts/rollback.py snapshot --out snapshots/v1            # 给当前数据打快照
  python scripts/rollback.py verify                                 # 只校验当前证据链
  python scripts/rollback.py restore --snapshot snapshots/v1        # 从快照恢复并校验

默认数据位置：--data data/app.db、--evidence evidence（可用环境变量覆盖）。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time

DEFAULT_DATA = os.environ.get("WEBVULN_DB_PATH", os.path.join("data", "app.db"))
DEFAULT_EVIDENCE = os.environ.get("WEBVULN_EVIDENCE_DIR", "evidence")
SNAPSHOT_META = "snapshot.json"
ANCHOR_NAME = "evidence.anchor.json"


# --------------------------------------------------------------------- 基础工具
def _sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _head_hash(evidence_dir: str) -> str:
    chain = os.path.join(evidence_dir, "chain.jsonl")
    if not os.path.exists(chain):
        return ""
    head = ""
    with open(chain, encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                head = json.loads(line)["hash"]
    return head


def _record_count(evidence_dir: str) -> int:
    chain = os.path.join(evidence_dir, "chain.jsonl")
    if not os.path.exists(chain):
        return 0
    with open(chain, encoding="utf-8") as handle:
        return sum(1 for line in handle if line.strip())


def _run_verify(data_path: str, evidence_dir: str) -> dict:
    """调用平台自己的 verify-evidence，返回 {"ok":bool,"detail":str,"raw":str}。"""
    env = dict(os.environ)
    env["WEBVULN_DB_PATH"] = data_path
    env["WEBVULN_EVIDENCE_DIR"] = evidence_dir
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "webvuln.cli", "verify-evidence"],
            capture_output=True, text=True, encoding="utf-8", env=env, timeout=120,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "detail": f"无法调用平台校验: {exc}", "raw": ""}
    if proc.returncode != 0:
        return {"ok": False, "detail": "平台校验进程失败", "raw": (proc.stderr or "")[-800:]}
    try:
        manifest = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return {"ok": False, "detail": "校验输出不是合法 JSON", "raw": proc.stdout[-800:]}
    return {
        "ok": bool(manifest.get("verified")),
        "detail": f"记录 {manifest.get('record_count')} 条，版本 {manifest.get('app_version')}",
        "raw": json.dumps(manifest, ensure_ascii=False)[:400],
    }


# ------------------------------------------------------------------------- 命令
def _anchor_file(evidence_dir: str) -> str:
    """锚点文件在证据目录之外（v1.0.2）：`evidence/` → `evidence.anchor.json`。

    快照必须带上它。否则"备份 → 系统继续写入 → 事故 → 恢复旧快照"这条路径上，
    恢复出来的链与仍指向新链的锚点不符，`verify()` 会误报"证据被篡改"。
    """
    return os.path.abspath(evidence_dir) + ".anchor.json"


def snapshot(out_dir: str, data_path: str, evidence_dir: str) -> dict:
    os.makedirs(out_dir, exist_ok=True)
    files = {}
    if os.path.exists(data_path):
        shutil.copy2(data_path, os.path.join(out_dir, os.path.basename(data_path)))
        files[os.path.basename(data_path)] = _sha256_file(data_path)
    if os.path.isdir(evidence_dir):
        shutil.copytree(evidence_dir, os.path.join(out_dir, "evidence"), dirs_exist_ok=True)
        chain = os.path.join(evidence_dir, "chain.jsonl")
        if os.path.exists(chain):
            files["evidence/chain.jsonl"] = _sha256_file(chain)
    anchor = _anchor_file(evidence_dir)
    if os.path.exists(anchor):
        shutil.copy2(anchor, os.path.join(out_dir, ANCHOR_NAME))
        files[ANCHOR_NAME] = _sha256_file(anchor)

    meta = {
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "data_path": data_path,
        "evidence_dir": evidence_dir,
        "anchor_path": anchor,
        "head_hash": _head_hash(evidence_dir),
        "record_count": _record_count(evidence_dir),
        "files": files,
    }
    with open(os.path.join(out_dir, SNAPSHOT_META), "w", encoding="utf-8") as handle:
        json.dump(meta, handle, ensure_ascii=False, indent=2)
    return meta


def restore(snapshot_dir: str, data_path: str, evidence_dir: str) -> dict:
    meta_path = os.path.join(snapshot_dir, SNAPSHOT_META)
    if not os.path.exists(meta_path):
        raise SystemExit(f"快照缺少 {SNAPSHOT_META}: {snapshot_dir}")
    with open(meta_path, encoding="utf-8") as handle:
        meta = json.load(handle)

    stamp = time.strftime("%Y%m%d-%H%M%S")
    if os.path.exists(data_path):
        shutil.copy2(data_path, f"{data_path}.bak-{stamp}")
    if os.path.isdir(evidence_dir):
        shutil.copytree(evidence_dir, f"{evidence_dir}.bak-{stamp}", dirs_exist_ok=True)
    anchor = _anchor_file(evidence_dir)
    if os.path.exists(anchor):
        shutil.copy2(anchor, f"{anchor}.bak-{stamp}")

    os.makedirs(os.path.dirname(data_path) or ".", exist_ok=True)
    saved_db = os.path.join(snapshot_dir, os.path.basename(data_path))
    if os.path.exists(saved_db):
        shutil.copy2(saved_db, data_path)
    saved_evidence = os.path.join(snapshot_dir, "evidence")
    if os.path.isdir(saved_evidence):
        shutil.copytree(saved_evidence, evidence_dir, dirs_exist_ok=True)
    saved_anchor = os.path.join(snapshot_dir, ANCHOR_NAME)
    if os.path.exists(saved_anchor):
        shutil.copy2(saved_anchor, anchor)

    return {"meta": meta, "backup_suffix": stamp}


def verify(data_path: str, evidence_dir: str) -> dict:
    return _run_verify(data_path, evidence_dir)


def drill(work_dir: str) -> int:
    """完整演练：造数据 → 快照 → 破坏 → 恢复 → 校验，全部结果打印出来。"""
    work_dir = os.path.abspath(work_dir)
    shutil.rmtree(work_dir, ignore_errors=True)
    os.makedirs(work_dir, exist_ok=True)
    live = os.path.join(work_dir, "live")
    data_path = os.path.join(live, "data", "app.db")
    evidence_dir = os.path.join(live, "evidence")

    print("[1/5] 生成一份真实数据（离线靶场评测）...")
    proc = subprocess.run(
        [sys.executable, "-m", "webvuln.cli", "lab-eval", "--out", live],
        capture_output=True, text=True, encoding="utf-8", timeout=300,
    )
    if proc.returncode != 0:
        print("  跳过：无法生成数据（平台代码不可用）")
        print((proc.stderr or "")[-600:])
        return 2
    print("  完成")

    print("[2/5] 打快照 ...")
    snap = os.path.join(work_dir, "snapshot-v1")
    meta = snapshot(snap, data_path, evidence_dir)
    print(f"  head={meta['head_hash'][:16]}… records={meta['record_count']}")

    print("[3/5] 校验快照本身 ...")
    before = verify(data_path, evidence_dir)
    print(f"  verified={before['ok']} {before['detail']}")
    if not before["ok"]:
        print("  失败：快照前证据链就不通过，先修数据再来演练")
        return 1

    print("[4/5] 模拟事故：篡改证据链一行 ...")
    chain = os.path.join(evidence_dir, "chain.jsonl")
    with open(chain, encoding="utf-8") as handle:
        lines = handle.readlines()
    if len(lines) >= 2:
        lines[1] = lines[1].replace('"kind":', '"kind":"tampered-', 1)
        with open(chain, "w", encoding="utf-8") as handle:
            handle.writelines(lines)
    tampered = verify(data_path, evidence_dir)
    print(f"  verified={tampered['ok']} （期望 False：篡改必须被发现）")
    if tampered["ok"]:
        print("  失败：篡改未被发现，防篡改能力不可信")
        return 1

    print("[5/5] 从快照恢复并校验 ...")
    restore(snap, data_path, evidence_dir)
    after = verify(data_path, evidence_dir)
    restored_head = _head_hash(evidence_dir)
    print(f"  verified={after['ok']} {after['detail']}")
    print(f"  head={restored_head[:16]}… 与快照一致={restored_head == meta['head_hash']}")
    if not after["ok"] or restored_head != meta["head_hash"]:
        print("  失败：恢复后证据链与快照不一致")
        return 1

    print("\n演练通过：快照可恢复、篡改可发现、恢复后可校验。")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="rollback")
    parser.add_argument("--data", default=DEFAULT_DATA)
    parser.add_argument("--evidence", default=DEFAULT_EVIDENCE)
    sub = parser.add_subparsers(dest="cmd", required=True)

    snap = sub.add_parser("snapshot")
    snap.add_argument("--out", required=True)

    sub.add_parser("verify")

    restore_cmd = sub.add_parser("restore")
    restore_cmd.add_argument("--snapshot", required=True)

    drill_cmd = sub.add_parser("drill")
    drill_cmd.add_argument("--work", default=".rollback_drill")

    args = parser.parse_args()
    if args.cmd == "snapshot":
        meta = snapshot(args.out, args.data, args.evidence)
        print(json.dumps(meta, ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "verify":
        result = verify(args.data, args.evidence)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result["ok"] else 1
    if args.cmd == "restore":
        info = restore(args.snapshot, args.data, args.evidence)
        result = verify(args.data, args.evidence)
        print(json.dumps({"restore": info["meta"]["head_hash"],
                          "backup_suffix": info["backup_suffix"],
                          "verify": result}, ensure_ascii=False, indent=2))
        return 0 if result["ok"] else 1
    return drill(args.work)


if __name__ == "__main__":
    raise SystemExit(main())
