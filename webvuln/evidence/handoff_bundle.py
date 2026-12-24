"""独立交接包导出（v1.1.13）：跨轮交接的自包含、可离线校验产物。

## 为什么单独成包，而不是并进单扫描证据包

单扫描证据包（`evidence/bundle.py`，ADR-0014）按 `scan_id` 导出、只做链校验与
锚点验签，`records.jsonl` 保持密文、不解明文。跨轮交接的消费者是下一轮的 AI
Agent / 人：既要校验"交接记录未被改过"，也要**直接读到** backlog 才能续跑。
两者目标不同，硬并进同一个格式会破坏单扫描包的明文零暴露口径与既有校验输出。

## 包内 7 个条目

| 文件 | 内容 |
|---|---|
| `records.jsonl` | 链内全部 `kind=handoff` 记录（`scan_id=handoff-backlog`），保持密文形态 |
| `backlog.json` | 导出时的明文快照：四类待办 + `next_action` + `resume_policy` + `handoff_digest` |
| `evidence.anchor.json` | 导出时由平台 Ed25519 私钥签署的交接级锚点：绑定记录集合、`backlog.json` 的 SHA-256、链头 |
| `public_key.b64` | 验签公钥（base64-DER，与平台 `WEBVULN_SIGNING_PUBLIC_KEY` 同口径） |
| `manifest.json` | 包清单：类型 `handoff`、记录数、链头、records_root、backlog_sha256、文件列表 |
| `SHA256SUMS` | 其余文件的 SHA-256（文件级完整性，不是信任根） |
| `README.txt` | 离线复核步骤、续跑阅读指引与篡改错误码表 |

私钥与证据主密钥**绝不入包**；导出只读：不改证据链、不写数据库、不代行审批。
`backlog.json` 里的 `resume_policy` 明文禁止 Agent 代批（只交接不代批，ADR-0016）。
"""
from __future__ import annotations

import hashlib
import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

HANDOFF_BUNDLE_VERSION = "1.0"
HANDOFF_SCAN_ID = "handoff-backlog"

RECORDS_FILE = "records.jsonl"
BACKLOG_FILE = "backlog.json"
ANCHOR_FILE = "evidence.anchor.json"
PUBLIC_KEY_FILE = "public_key.b64"
MANIFEST_FILE = "manifest.json"
SUMS_FILE = "SHA256SUMS"
README_FILE = "README.txt"

HANDOFF_FILES = (
    RECORDS_FILE, BACKLOG_FILE, ANCHOR_FILE, PUBLIC_KEY_FILE,
    MANIFEST_FILE, SUMS_FILE, README_FILE,
)

# 参与锚点签名的字段（比单扫描锚点多一个 backlog_sha256：把明文快照绑进签名）
HANDOFF_ANCHOR_SIGNED_FIELDS = (
    "scan_id", "chain_path", "first_hash", "head_hash",
    "record_count", "records_root", "backlog_sha256", "updated_at",
)

README_TEXT = """\
WebVuln 离线交接包说明（handoff bundle {bundle_version}）
=========================================================
本包用于跨轮续跑：上一轮审批人离线/工作被中断时，未完成工作已固化为链内
kind=handoff 记录与明文 backlog 快照。任何能读文件或执行校验脚本的 AI Agent /
人都可以从本包核对"上轮做到哪、哪些没批、下一步按什么角色调用什么接口"。

包含文件
--------
records.jsonl        链内全部 handoff 记录（按链顺序，密文形态，不落明文）
backlog.json         导出时的明文交接快照：pending_targets / pending_decisions /
                     interrupted_scans / approved_unexecuted / next_action /
                     resume_policy / handoff_digest / chain_head_hash
evidence.anchor.json 导出时由平台 Ed25519 私钥签署的交接级锚点（绑定记录集合与
                     backlog.json 的 SHA-256）
public_key.b64       验签公钥（base64-DER）
manifest.json        包清单（bundle_type=handoff / 记录数 / 链头 / records_root /
                     backlog_sha256 / 文件列表）
SHA256SUMS           其余文件的 SHA-256（`sha256sum -c SHA256SUMS` 可核对）
README.txt           本说明

离线复核（只需 Python 3.10+ 与 cryptography；不读数据库、不持私钥）
------------------------------------------------------------------
    python verify_bundle.py <本包目录或 .zip>
    # 或：python -m webvuln.verify_bundle <本包目录或 .zip>
输出固定 JSON 字段 valid / head_hash / record_count / anchor_ok /
anchor_signature_ok / errors[]；退出码 0 = 通过，1 = 不通过。

续跑阅读顺序（给下一轮 Agent）
------------------------------
1) 先跑离线校验；valid=true 后才可信，再读 backlog.json；
2) 读 resume_policy：mode=handoff_only —— 禁止 Agent 代替 approver/signer 审批；
3) 逐条按 next_action 行动：
   - pending_targets     → decide_target（approver，POST /api/targets/{id}/approve）
   - pending_decisions   → decide_attack（approver/signer，POST /api/approvals）
   - interrupted_scans   → resume_scan（submitter，POST /api/scans/{id}/resume 或
                            CLI `python -m webvuln.cli resume --scan <id> --user <u>`）
   - approved_unexecuted → resume_scan（沿用已批准决策，不重新审批）
4) 续跑新建子扫描（新 scan_id + parent_scan_id），旧扫描与证据保持不可变；
   已执行过的攻击不重复发送，剩余候选继续。

错误码（errors[].code，含单扫描包的通用错误码）
-----------------------------------------------
BACKLOG_HASH_MISMATCH         backlog.json 的 SHA-256 与锚点 backlog_sha256 不符
                              （交接清单被改：增删待办、改角色、改下一步动作）
RECORD_HASH_MISMATCH          handoff 记录重算哈希不一致（正文/密文被改）
RECORD_JSON_INVALID           记录行不是合法 JSON 或缺字段
ANCHOR_COUNT_MISMATCH         记录数与锚点不符（截断或外部追加）
ANCHOR_RECORDS_ROOT_MISMATCH  记录哈希集合摘要与锚点不符（同长度替换 / 换序）
ANCHOR_HEAD_MISMATCH          链头哈希与锚点不符
ANCHOR_FIRST_HASH_MISMATCH    首条记录哈希与锚点不符
ANCHOR_SCAN_MISMATCH          锚点绑定的 scan_id 与清单不符
ANCHOR_SIGNATURE_INVALID      锚点签名验不过（锚点被改 / 被换私钥重签）
ANCHOR_UNSIGNED               锚点缺少签名
PUBLIC_KEY_INVALID            公钥文件无法解析为 Ed25519 公钥
FILE_HASH_MISMATCH            SHA256SUMS 与实际文件不一致
BUNDLE_INCOMPLETE             缺少必需文件（含 backlog.json）
BUNDLE_PARSE_ERROR            JSON 解析失败

锚点签名口径：对 HANDOFF_ANCHOR_SIGNED_FIELDS 组成的对象做规范 JSON（键排序、
无多余空白、UTF-8）后取 SHA-256，用 Ed25519 私钥对该摘要字节签名；签名为
urlsafe-base64。与单扫描证据包同一口径，只是字段集合多 backlog_sha256。
"""


def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def records_root(hashes: list[str]) -> str:
    return hashlib.sha256("".join(h + "\n" for h in hashes).encode()).hexdigest()


def _write_output(out: Path, files: dict[str, str]) -> None:
    if out.suffix.lower() == ".zip":
        out.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for name in HANDOFF_FILES:
                zf.writestr(name, files[name].encode("utf-8"))
    else:
        out.mkdir(parents=True, exist_ok=True)
        for name in HANDOFF_FILES:
            (out / name).write_text(files[name], encoding="utf-8", newline="\n")


def export_handoff_bundle(
    store,
    signer,
    snapshot: dict,
    out: str | Path,
    *,
    public_key_b64: str,
    app_version: str = "",
) -> dict:
    """导出独立交接包（目录或 `.zip`）。返回导出摘要；只读不改链不写库。"""
    if signer is None or not getattr(signer, "can_sign", False):
        raise ValueError(
            "导出交接包需要配置 Ed25519 签名私钥（WEBVULN_SIGNING_PRIVATE_KEY）："
            "锚点必须带平台签名，离线校验才可信"
        )
    if not str(public_key_b64 or "").strip():
        raise ValueError(
            "导出交接包需要验签公钥（WEBVULN_SIGNING_PUBLIC_KEY）写入 public_key.b64"
        )
    if not isinstance(snapshot, dict) or not snapshot:
        raise ValueError("导出交接包需要交接快照（请先执行 handoff --seal 或传入快照）")

    getter = getattr(store, "export_raw_lines", None)
    if not callable(getter):
        raise TypeError("证据存储未提供 export_raw_lines(scan_id)，无法导出交接包")
    raw_lines = list(getter(HANDOFF_SCAN_ID) or [])
    handoff_lines: list[str] = []
    hashes: list[str] = []
    encrypted = 0
    for index, line in enumerate(raw_lines, start=1):
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"第 {index} 条交接记录不是合法 JSON: {exc}") from exc
        if record.get("kind") != "handoff":
            continue
        digest = str(record.get("hash") or "")
        if not digest:
            raise ValueError(f"第 {index} 条交接记录缺少 hash 字段")
        handoff_lines.append(line)
        hashes.append(digest)
        if record.get("payload_ciphertext"):
            encrypted += 1
    if not handoff_lines:
        raise ValueError(
            "证据链中尚无 handoff 记录：请先执行 handoff --seal"
            "（或 POST /api/approvals/handoff）把当前堆积固化为链内证据"
        )

    first_hash, head_hash = hashes[0], hashes[-1]
    root = records_root(hashes)
    backlog_text = json.dumps(snapshot, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    backlog_sha = _sha256_bytes(backlog_text.encode("utf-8"))
    created_at = _now()

    anchor = {
        "scan_id": HANDOFF_SCAN_ID,
        "chain_path": f"handoff:{HANDOFF_SCAN_ID}",
        "first_hash": first_hash,
        "head_hash": head_hash,
        "record_count": len(handoff_lines),
        "records_root": root,
        "backlog_sha256": backlog_sha,
        "updated_at": created_at,
    }
    payload = {field: anchor.get(field) for field in HANDOFF_ANCHOR_SIGNED_FIELDS}
    signed = signer.sign_payload(payload)
    anchor["signature"] = signed["signature"]
    anchor["signature_key_id"] = signed["key_id"]
    anchor["signed_payload_hash"] = signed["payload_hash"]

    files: dict[str, str] = {}
    files[RECORDS_FILE] = "\n".join(handoff_lines) + "\n"
    files[BACKLOG_FILE] = backlog_text
    files[ANCHOR_FILE] = json.dumps(anchor, ensure_ascii=False, indent=2) + "\n"
    files[PUBLIC_KEY_FILE] = str(public_key_b64).strip() + "\n"

    manifest = {
        "bundle_version": HANDOFF_BUNDLE_VERSION,
        "bundle_type": "handoff",
        "scan_id": HANDOFF_SCAN_ID,
        "created_at": created_at,
        "app_version": app_version or str(getattr(store, "app_version", "") or ""),
        "record_count": len(handoff_lines),
        "encrypted_records": encrypted,
        "plaintext_records": len(handoff_lines) - encrypted,
        "first_hash": first_hash,
        "head_hash": head_hash,
        "records_root": root,
        "backlog_sha256": backlog_sha,
        "backlog_summary": {
            "pending_count": snapshot.get("pending_count", 0),
            "handoff_digest": snapshot.get("handoff_digest", ""),
            "evidence_verified": bool(snapshot.get("evidence_verified")),
        },
        "anchor": {
            "file": ANCHOR_FILE,
            "scope": "handoff",
            "signed_fields": list(HANDOFF_ANCHOR_SIGNED_FIELDS),
            "signature_key_id": signed["key_id"],
            "note": "导出时由平台 Ed25519 签名密钥对交接记录摘要与 backlog.json 摘要签署；私钥不入包",
        },
        "public_key_file": PUBLIC_KEY_FILE,
        "files": list(HANDOFF_FILES),
        "verify": {
            "module": "python -m webvuln.verify_bundle <path>",
            "standalone_script": "python verify_bundle.py <path>",
            "dependencies": ["python-stdlib", "cryptography"],
            "exit_code": {"valid": 0, "invalid": 1},
        },
    }
    files[MANIFEST_FILE] = json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"
    # 说明正文含接口路径里的花括号（如 /api/scans/{id}/resume），不能用 str.format
    files[README_FILE] = README_TEXT.replace("{bundle_version}", HANDOFF_BUNDLE_VERSION)
    files[SUMS_FILE] = "".join(
        f"{_sha256_bytes(files[name].encode('utf-8'))}  {name}\n"
        for name in (RECORDS_FILE, BACKLOG_FILE, ANCHOR_FILE, PUBLIC_KEY_FILE,
                     MANIFEST_FILE, README_FILE)
    )

    out_path = Path(out)
    _write_output(out_path, files)
    return {
        "out": str(out_path),
        "kind": "zip" if out_path.suffix.lower() == ".zip" else "dir",
        "bundle_type": "handoff",
        "scan_id": HANDOFF_SCAN_ID,
        "files": list(HANDOFF_FILES),
        "record_count": len(handoff_lines),
        "encrypted_records": encrypted,
        "first_hash": first_hash,
        "head_hash": head_hash,
        "records_root": root,
        "backlog_sha256": backlog_sha,
        "pending_count": snapshot.get("pending_count", 0),
        "handoff_digest": snapshot.get("handoff_digest", ""),
        "anchor_signature_key_id": signed["key_id"],
    }
