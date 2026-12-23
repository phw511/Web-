"""自包含证据包导出（v1.1.11 / CR-2026-002 CR-02）。

## 为什么需要它

`/api/evidence/verify` 要登录，`verify-evidence` 要经组合根读 SQLite 与配置。
评委或对方拿到导出的证据目录后，没法在不装平台、不碰数据库、不持签名私钥的
条件下回答两个问题：**这份证据有没有被改过 / 抄过**。本模块把单次扫描的证据
记录连同锚点、公钥、清单与使用说明打成一个自包含包，配合
`webvuln/verify_bundle.py`（只依赖标准库 + cryptography 的只读校验器）离线核对。

## 包内 7 个条目

| 文件 | 内容 |
|---|---|
| `records.jsonl` | 该扫描的全部证据记录，按链顺序；**保持密文形态**，不解密不落明文 |
| `evidence.anchor.json` | 导出时由平台 Ed25519 签名密钥对本扫描子链摘要签署的锚点 |
| `public_key.b64` | 验签公钥（base64-DER，与平台 `WEBVULN_SIGNING_PUBLIC_KEY` 同口径） |
| `manifest.json` | 包清单：扫描号、记录数、链头、records_root、文件列表、应用版本 |
| `evaluation-ref.json` | 该扫描最近一次真值集评测的引用（无则 `available=false`） |
| `SHA256SUMS` | 其余文件的 SHA-256（`<hex>  <文件名>`，sha256sum -c 兼容） |
| `README.txt` | 三步离线复核说明与篡改错误码表 |

私钥与证据主密钥**绝不入包**；导出只读：不改证据链、不写数据库。

## 锚点为什么是"导出时重签"的扫描级锚点

链上的 `evidence.anchor.json` 是**全局**锚点（整条链的链头 + 总记录数）。单次扫描
记录在全局链里可能被其他扫描隔开（例如中危审批后恢复执行），无法仅凭子集重放
到全局链头。所以导出时对本扫描子链单独签一个锚点：绑定 `scan_id`、记录数、
`first_hash`、`head_hash` 与 `records_root = sha256(逐条 hash 换行拼接)`——
任何一条记录被改、被删、被换序、被同长度替换，root 或计数都对不上；锚点被换、
被改、被换私钥重签，验签或绑定检查都会失败。锚点签名的可信根是随包公钥
（`public_key.b64` 与平台公布值一致即可建立信任）。
"""
from __future__ import annotations

import hashlib
import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

BUNDLE_VERSION = "1.0"
RECORDS_FILE = "records.jsonl"
ANCHOR_FILE = "evidence.anchor.json"
PUBLIC_KEY_FILE = "public_key.b64"
MANIFEST_FILE = "manifest.json"
EVALUATION_FILE = "evaluation-ref.json"
SUMS_FILE = "SHA256SUMS"
README_FILE = "README.txt"

# 参与锚点签名的字段（顺序即写入文件的键顺序，验签按同一集合取值）
ANCHOR_SIGNED_FIELDS = (
    "scan_id", "chain_path", "first_hash", "head_hash",
    "record_count", "records_root", "updated_at",
)

# 与 evidence/store.py 的哈希口径保持一致：空值字段"旧记录没有"，不计入哈希
EMPTY_FIELDS = (
    "app_version", "payload_ciphertext", "payload_nonce",
    "wrapped_key", "wrapped_key_nonce", "encryption_key_id",
)

BUNDLE_FILES = (
    RECORDS_FILE, ANCHOR_FILE, PUBLIC_KEY_FILE, MANIFEST_FILE,
    EVALUATION_FILE, SUMS_FILE, README_FILE,
)

README_TEXT = """\
WebVuln 证据包离线复核说明（bundle {bundle_version}）
=====================================================
本包为单次扫描的自包含证据包。records.jsonl 保持密文形态（平台未导出私钥与
证据主密钥，无法也不应在包内解密）；verify_bundle 只做链校验与锚点验签。

包含文件
--------
records.jsonl        该扫描的证据记录（按链顺序，密文）
evidence.anchor.json 导出时由平台 Ed25519 签名密钥签署的扫描级锚点
public_key.b64       验签公钥（base64-DER）
manifest.json        包清单（扫描号 / 记录数 / 链头 / records_root / 文件列表）
evaluation-ref.json  真值集评测引用（无评测记录时 available=false）
SHA256SUMS           其余文件的 SHA-256（`sha256sum -c SHA256SUMS` 可核对）
README.txt           本说明

三步离线复核（只需 Python 3.10+ 与 cryptography，不需要安装平台、不读数据库、
不需要任何私钥）
------------------------------------------------------------------------------
1) 取得校验器：webvuln/verify_bundle.py（单个文件，无平台其它依赖）；
   或已安装平台包/仓库时直接使用 `python -m webvuln.verify_bundle <路径>`。
2) 运行（<路径> 为本目录或本 zip 包）：
       python verify_bundle.py <路径>
       # 或：python -m webvuln.verify_bundle <路径>
3) 看输出：固定 JSON 字段 valid / head_hash / record_count / anchor_ok /
   anchor_signature_ok / errors[]；退出码 0 = 通过，1 = 不通过。

也可先核对文件哈希（可选，不是信任根）：
       Linux/macOS：sha256sum -c SHA256SUMS
       Windows PowerShell：Get-FileHash <文件> -Algorithm SHA256

错误码（errors[].code）
-----------------------
RECORD_HASH_MISMATCH          某条记录重算哈希与记录内 hash 不一致（payload/正文被改）
RECORD_JSON_INVALID           记录行不是合法 JSON 或缺字段
ANCHOR_COUNT_MISMATCH         记录数与锚点不符（尾部被删除或外部追加 → 截断）
ANCHOR_RECORDS_ROOT_MISMATCH  记录哈希集合摘要与锚点不符（记录被同长度替换 / 换序）
ANCHOR_HEAD_MISMATCH          链头哈希与锚点不符
ANCHOR_FIRST_HASH_MISMATCH    首条记录哈希与锚点不符
ANCHOR_SCAN_MISMATCH          锚点绑定的 scan_id 与清单不符（锚点被换成别的包的）
ANCHOR_SIGNATURE_INVALID      锚点签名验不过（锚点被改 / 被换私钥重签）
ANCHOR_UNSIGNED               锚点缺少签名
PUBLIC_KEY_INVALID            公钥文件无法解析为 Ed25519 公钥
FILE_HASH_MISMATCH            SHA256SUMS 与实际文件不一致（文件被改动）
BUNDLE_INCOMPLETE             缺少必需文件
BUNDLE_PARSE_ERROR            JSON 解析失败

锚点签名口径：对 ANCHOR_SIGNED_FIELDS 组成的对象做规范 JSON（键排序、无多余空白、
UTF-8）后取 SHA-256，用 Ed25519 私钥对该摘要字节签名；签名为 urlsafe-base64。
"""


def canonical(obj: Any) -> str:
    """规范 JSON：键排序 + 无多余空白（与 store.canonical 同口径）。"""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def record_hash(record: dict) -> str:
    """按 store 的口径重算一条记录的哈希（record 为磁盘上的完整 JSON 对象）。"""
    body = dict(record)
    body.pop("hash", None)
    if body.get("payload_ciphertext"):
        body["payload"] = {}
    for field in EMPTY_FIELDS:
        if not body.get(field):
            body.pop(field, None)
    return hashlib.sha256(
        (str(body.get("prev_hash", "")) + "|" + canonical(body)).encode()
    ).hexdigest()


def records_root(hashes: list[str]) -> str:
    """记录哈希集合摘要：逐条 hash 换行拼接后的 SHA-256。"""
    return hashlib.sha256("".join(h + "\n" for h in hashes).encode()).hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _anchor_payload(anchor: dict) -> dict:
    return {field: anchor.get(field) for field in ANCHOR_SIGNED_FIELDS}


def _read_raw_lines(store, scan_id: str) -> list[str]:
    getter = getattr(store, "export_raw_lines", None)
    if not callable(getter):
        raise TypeError("证据存储未提供 export_raw_lines(scan_id)，无法导出证据包")
    return list(getter(scan_id) or [])


def _write_output(out: Path, files: dict[str, str]) -> None:
    """把内存里的文件写到目录或 zip（zip 内为根级平铺，无子目录）。"""
    if out.suffix.lower() == ".zip":
        out.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for name in BUNDLE_FILES:
                zf.writestr(name, files[name].encode("utf-8"))
    else:
        out.mkdir(parents=True, exist_ok=True)
        for name in BUNDLE_FILES:
            (out / name).write_text(files[name], encoding="utf-8", newline="\n")


def export_scan_bundle(
    store,
    signer,
    scan_id: str,
    out: str | Path,
    *,
    public_key_b64: str,
    evaluation: Optional[dict] = None,
    app_version: str = "",
) -> dict:
    """导出单次扫描的自包含证据包（目录或 `.zip`）。返回导出摘要。

    - `store`：`FileEvidenceStore`（只用其 `export_raw_lines(scan_id)`）；
    - `signer`：`ConclusionSigner`，必须 `can_sign`（锚点需要 Ed25519 签名）；
    - 导出只读，不改链、不写库；私钥与主密钥不入包。
    """
    scan_id = str(scan_id or "").strip()
    if not scan_id:
        raise ValueError("export 需要 --scan <scan_id>")
    if signer is None or not getattr(signer, "can_sign", False):
        raise ValueError(
            "导出证据包需要配置 Ed25519 签名私钥（WEBVULN_SIGNING_PRIVATE_KEY）："
            "锚点必须带平台签名，离线校验才可信"
        )
    if not str(public_key_b64 or "").strip():
        raise ValueError(
            "导出证据包需要验签公钥（WEBVULN_SIGNING_PUBLIC_KEY）写入 public_key.b64"
        )

    lines = _read_raw_lines(store, scan_id)
    if not lines:
        raise ValueError(f"扫描 {scan_id} 没有任何证据记录，无法导出")

    records: list[dict] = []
    hashes: list[str] = []
    encrypted = 0
    for index, line in enumerate(lines, start=1):
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"第 {index} 条证据记录不是合法 JSON: {exc}") from exc
        h = str(record.get("hash") or "")
        if not h:
            raise ValueError(f"第 {index} 条证据记录缺少 hash 字段")
        records.append(record)
        hashes.append(h)
        if record.get("payload_ciphertext"):
            encrypted += 1

    first_hash, head_hash = hashes[0], hashes[-1]
    root = records_root(hashes)
    created_at = _now()

    anchor = {
        "scan_id": scan_id,
        "chain_path": f"scan:{scan_id}",
        "first_hash": first_hash,
        "head_hash": head_hash,
        "record_count": len(records),
        "records_root": root,
        "updated_at": created_at,
    }
    signed = signer.sign_payload(_anchor_payload(anchor))
    anchor["signature"] = signed["signature"]
    anchor["signature_key_id"] = signed["key_id"]
    anchor["signed_payload_hash"] = signed["payload_hash"]

    evaluation_ref = {
        "scan_id": scan_id,
        "available": False,
        "source": "evaluation_runs",
        "note": "该扫描没有真值集评测记录（或未提供评测服务）",
    }
    if isinstance(evaluation, dict):
        evaluation_ref = {
            "scan_id": scan_id,
            "available": True,
            "source": "evaluation_runs",
            "run_id": evaluation.get("id", ""),
            "benchmark": evaluation.get("benchmark", ""),
            "created_at": evaluation.get("created_at", ""),
            "metrics": evaluation.get("metrics") or {},
        }

    files: dict[str, str] = {}
    files[RECORDS_FILE] = "\n".join(lines) + "\n"
    files[ANCHOR_FILE] = json.dumps(anchor, ensure_ascii=False, indent=2) + "\n"
    files[PUBLIC_KEY_FILE] = str(public_key_b64).strip() + "\n"
    files[EVALUATION_FILE] = json.dumps(evaluation_ref, ensure_ascii=False, indent=2) + "\n"

    manifest = {
        "bundle_version": BUNDLE_VERSION,
        "scan_id": scan_id,
        "created_at": created_at,
        "app_version": app_version or str(getattr(store, "app_version", "") or ""),
        "record_count": len(records),
        "encrypted_records": encrypted,
        "plaintext_records": len(records) - encrypted,
        "payload_state": ("ciphertext" if encrypted == len(records)
                          else ("mixed" if encrypted else "plaintext")),
        "first_hash": first_hash,
        "head_hash": head_hash,
        "records_root": root,
        "anchor": {
            "file": ANCHOR_FILE,
            "scope": "scan",
            "signed_fields": list(ANCHOR_SIGNED_FIELDS),
            "signature_key_id": signed["key_id"],
            "note": "导出时由平台 Ed25519 签名密钥对扫描子链摘要签署；私钥不入包",
        },
        "public_key_file": PUBLIC_KEY_FILE,
        "files": list(BUNDLE_FILES),
        "verify": {
            "module": "python -m webvuln.verify_bundle <path>",
            "standalone_script": "python verify_bundle.py <path>",
            "dependencies": ["python-stdlib", "cryptography"],
            "exit_code": {"valid": 0, "invalid": 1},
        },
    }
    files[MANIFEST_FILE] = json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"
    files[README_FILE] = README_TEXT.format(bundle_version=BUNDLE_VERSION)

    sums = "".join(
        f"{_sha256_bytes(files[name].encode('utf-8'))}  {name}\n"
        for name in (RECORDS_FILE, ANCHOR_FILE, PUBLIC_KEY_FILE,
                     MANIFEST_FILE, EVALUATION_FILE, README_FILE)
    )
    files[SUMS_FILE] = sums

    out_path = Path(out)
    _write_output(out_path, files)
    return {
        "out": str(out_path),
        "kind": "zip" if out_path.suffix.lower() == ".zip" else "dir",
        "scan_id": scan_id,
        "files": list(BUNDLE_FILES),
        "record_count": len(records),
        "encrypted_records": encrypted,
        "first_hash": first_hash,
        "head_hash": head_hash,
        "records_root": root,
        "anchor_signature_key_id": signed["key_id"],
        "evaluation_available": bool(evaluation_ref.get("available")),
    }