"""证据包离线独立校验入口（v1.1.11 / CR-2026-002 CR-02）。

用法:
    python -m webvuln.verify_bundle <证据包目录或 .zip>
    python webvuln/verify_bundle.py <证据包目录或 .zip>      # 单文件即可运行

约束（与平台其余代码刻意隔离）：
- 只依赖 Python 标准库 + `cryptography`；**不导入 webvuln 任何其它模块**；
- 不读 SQLite、不读配置/环境变量、不读签名私钥、不启动 FastAPI；
- 只读：不修改证据包内任何文件。

输出（stdout，固定 JSON）:
    {"valid": bool, "head_hash": str, "record_count": int,
     "anchor_ok": bool, "anchor_signature_ok": bool, "errors": [{"code","message"}, ...]}
退出码：0 通过 / 1 不通过。

篡改可区分错误码（详见 evidence/bundle.py 的 README 文本）：
- RECORD_HASH_MISMATCH           payload/正文被改（重算哈希不一致）
- ANCHOR_COUNT_MISMATCH          尾部截断（记录数与锚点不符）
- ANCHOR_RECORDS_ROOT_MISMATCH   记录被同长度替换/换序（哈希集合摘要不符）
- ANCHOR_SCAN_MISMATCH           锚点被换成别的包的（签名有效但绑定不同扫描）
- ANCHOR_SIGNATURE_INVALID       锚点被改或换私钥重签（验签失败）
以及 FILE_HASH_MISMATCH / BUNDLE_INCOMPLETE / ANCHOR_UNSIGNED / PUBLIC_KEY_INVALID 等。
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
import zipfile
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

REQUIRED_FILES = (
    "records.jsonl", "evidence.anchor.json", "public_key.b64",
    "manifest.json", "SHA256SUMS",
)
SUMMED_FILES = (
    "records.jsonl", "evidence.anchor.json", "public_key.b64",
    "manifest.json", "evaluation-ref.json", "README.txt", "backlog.json",
)
ANCHOR_FIELDS = (
    "scan_id", "chain_path", "first_hash", "head_hash",
    "record_count", "records_root", "updated_at",
)
# v1.1.13：独立交接包（bundle_type=handoff）的锚点额外签署明文快照摘要；
# 单扫描包的字段集合与校验口径保持不变（既有包仍逐字通过）。
HANDOFF_ANCHOR_FIELDS = ANCHOR_FIELDS + ("backlog_sha256",)
EMPTY_FIELDS = (
    "app_version", "payload_ciphertext", "payload_nonce",
    "wrapped_key", "wrapped_key_nonce", "encryption_key_id",
)


def _canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _compute_record_hash(record: dict) -> str:
    body = dict(record)
    body.pop("hash", None)
    if body.get("payload_ciphertext"):
        body["payload"] = {}
    for field in EMPTY_FIELDS:
        if not body.get(field):
            body.pop(field, None)
    return hashlib.sha256(
        (str(body.get("prev_hash", "")) + "|" + _canonical(body)).encode()
    ).hexdigest()


def _records_root(hashes: list) -> str:
    return hashlib.sha256("".join(h + "\n" for h in hashes).encode()).hexdigest()


def _err(code: str, message: str) -> dict:
    return {"code": code, "message": message}


def _load_files(path: Path) -> tuple[dict, list]:
    """读取包内文件为 name -> bytes；返回 (files, errors)。"""
    files: dict[str, bytes] = {}
    errors: list[dict] = []
    if path.is_dir():
        for name in REQUIRED_FILES + ("evaluation-ref.json", "README.txt", "backlog.json"):
            target = path / name
            if target.is_file():
                files[name] = target.read_bytes()
        for name in REQUIRED_FILES:
            if name not in files:
                errors.append(_err("BUNDLE_INCOMPLETE", f"缺少必需文件：{name}"))
        return files, errors
    if path.is_file() and zipfile.is_zipfile(path):
        try:
            with zipfile.ZipFile(path) as zf:
                raw = {}
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    name = info.filename.replace("\\", "/")
                    raw[name] = zf.read(info.filename)
        except (zipfile.BadZipFile, OSError) as exc:
            return {}, [_err("BUNDLE_PARSE_ERROR", f"zip 包无法读取：{type(exc).__name__}")]
        # 允许 zip 内有单层顶层目录（例如 bundle/records.jsonl）
        if "records.jsonl" not in raw and raw:
            prefixes = {name.split("/", 1)[0] for name in raw if "/" in name}
            if len(prefixes) == 1:
                prefix = next(iter(prefixes)) + "/"
                if all(name.startswith(prefix) for name in raw):
                    raw = {name[len(prefix):]: data for name, data in raw.items()}
        files = {name: data for name, data in raw.items() if "/" not in name}
        for name in REQUIRED_FILES:
            if name not in files:
                errors.append(_err("BUNDLE_INCOMPLETE", f"缺少必需文件：{name}"))
        return files, errors
    return {}, [_err("BUNDLE_INCOMPLETE", f"证据包路径不存在或不是目录/zip：{path}")]


def _parse_sums(text: str) -> dict:
    out: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        digest, name = parts[0].strip().lower(), parts[1].strip().lstrip("*")
        if len(digest) == 64:
            out[name] = digest
    return out


def _load_public_key(data: bytes) -> Ed25519PublicKey:
    text = "".join(data.decode("utf-8", errors="strict").split())
    padded = text + "=" * (-len(text) % 4)
    try:
        der = base64.urlsafe_b64decode(padded.encode())
    except Exception:
        der = base64.b64decode(padded.encode())
    key = serialization.load_der_public_key(der)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("不是 Ed25519 公钥")
    return key


def _verify_anchor_signature(public_key: Ed25519PublicKey, anchor: dict,
                             payload: dict, digest: str) -> bool:
    declared = anchor.get("signed_payload_hash") or ""
    if declared and declared != digest:
        return False
    sig = str(anchor.get("signature") or "")
    if not sig:
        return False
    try:
        raw = base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4))
        public_key.verify(raw, digest.encode())
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def verify_bundle_path(path: str | Path) -> dict:
    """校验证据包，返回固定结构结果（不抛异常，失败写入 errors）。"""
    errors: list[dict] = []
    result = {
        "valid": False,
        "head_hash": "",
        "record_count": 0,
        "anchor_ok": False,
        "anchor_signature_ok": False,
        "errors": errors,
    }
    bundle = Path(path)
    files, load_errors = _load_files(bundle)
    errors.extend(load_errors)
    if any(name not in files for name in REQUIRED_FILES):
        return result

    # ---- 1) SHA256SUMS（文件级完整性，不是信任根；篡改者可重算它） ----
    expected = _parse_sums(files["SHA256SUMS"].decode("utf-8", errors="replace"))
    for name in SUMMED_FILES:
        if name in files and name in expected:
            actual = hashlib.sha256(files[name]).hexdigest()
            if actual != expected[name]:
                errors.append(_err(
                    "FILE_HASH_MISMATCH",
                    f"{name} 实际 SHA-256 {actual[:16]}… 与 SHA256SUMS 记录 "
                    f"{expected[name][:16]}… 不一致：文件被改动",
                ))

    # ---- 2) manifest ----
    manifest: dict = {}
    try:
        parsed = json.loads(files["manifest.json"].decode("utf-8"))
        manifest = parsed if isinstance(parsed, dict) else {}
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        errors.append(_err("BUNDLE_PARSE_ERROR", f"manifest.json 解析失败：{type(exc).__name__}"))

    # v1.1.13：交接包（handoff）需要额外文件与扩展锚点字段；单扫描包口径不变
    is_handoff = bool(
        manifest.get("bundle_type") == "handoff"
        or "backlog.json" in files
        or (manifest.get("anchor") or {}).get("scope") == "handoff"
    )
    backlog_sha = None
    if is_handoff:
        backlog_bytes = files.get("backlog.json")
        if backlog_bytes is None:
            errors.append(_err("BUNDLE_INCOMPLETE", "缺少必需文件：backlog.json"))
        else:
            backlog_sha = hashlib.sha256(backlog_bytes).hexdigest()
    anchor_fields = HANDOFF_ANCHOR_FIELDS if is_handoff else ANCHOR_FIELDS

    # ---- 3) records.jsonl：逐条重算哈希 ----
    record_hashes: list[str] = []
    records_ok = True
    text = files["records.jsonl"].decode("utf-8", errors="replace")
    for index, raw in enumerate(text.splitlines(), start=1):
        if not raw.strip():
            continue
        try:
            record = json.loads(raw)
        except json.JSONDecodeError as exc:
            errors.append(_err("RECORD_JSON_INVALID", f"第 {index} 行不是合法 JSON：{exc}"))
            records_ok = False
            continue
        if not isinstance(record, dict) or not record.get("hash") or "prev_hash" not in record:
            errors.append(_err("RECORD_JSON_INVALID", f"第 {index} 行缺少 hash/prev_hash 字段"))
            records_ok = False
            continue
        recalculated = _compute_record_hash(record)
        if recalculated != str(record["hash"]):
            errors.append(_err(
                "RECORD_HASH_MISMATCH",
                f"第 {index} 条记录（{record.get('id', '?')}）重算哈希 {recalculated[:16]}… "
                f"与记录内 hash {str(record['hash'])[:16]}… 不一致：payload/正文被改",
            ))
            records_ok = False
        record_hashes.append(str(record["hash"]))
    if not record_hashes:
        errors.append(_err("RECORD_JSON_INVALID", "records.jsonl 中没有任何记录"))
        records_ok = False

    count = len(record_hashes)
    first_hash = record_hashes[0] if record_hashes else ""
    head_hash = record_hashes[-1] if record_hashes else ""
    root = _records_root(record_hashes)
    result["record_count"] = count
    result["head_hash"] = head_hash

    # ---- 4) 公钥 ----
    public_key = None
    try:
        public_key = _load_public_key(files["public_key.b64"])
    except Exception as exc:  # noqa: BLE001 - 任何解析失败都归为公钥无效
        errors.append(_err("PUBLIC_KEY_INVALID",
                           f"public_key.b64 无法解析为 Ed25519 公钥：{type(exc).__name__}"))

    # ---- 5) 锚点验签 + 与记录的绑定 ----
    anchor: dict | None = None
    try:
        parsed_anchor = json.loads(files["evidence.anchor.json"].decode("utf-8"))
        if isinstance(parsed_anchor, dict):
            anchor = parsed_anchor
        else:
            raise ValueError("anchor is not object")
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        errors.append(_err("BUNDLE_PARSE_ERROR", f"evidence.anchor.json 解析失败：{type(exc).__name__}"))

    signature_ok = False
    binding_errors: list[dict] = []
    if anchor is not None:
        payload = {field: anchor.get(field) for field in anchor_fields}
        digest = hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()
        if not anchor.get("signature"):
            errors.append(_err("ANCHOR_UNSIGNED", "evidence.anchor.json 缺少 signature 字段"))
        elif public_key is not None:
            if _verify_anchor_signature(public_key, anchor, payload, digest):
                signature_ok = True
            else:
                errors.append(_err(
                    "ANCHOR_SIGNATURE_INVALID",
                    "锚点签名验不过：锚点字段被改、签名被换或由其他私钥重签（与随包公钥不匹配）",
                ))
        if signature_ok:
            anchor_scan = anchor.get("scan_id")
            manifest_scan = manifest.get("scan_id")
            if manifest_scan is not None and anchor_scan != manifest_scan:
                binding_errors.append(_err(
                    "ANCHOR_SCAN_MISMATCH",
                    f"锚点绑定 scan_id={anchor_scan!r} 与 manifest scan_id={manifest_scan!r} "
                    "不一致：锚点可能来自别的证据包",
                ))
            if anchor.get("record_count") != count:
                binding_errors.append(_err(
                    "ANCHOR_COUNT_MISMATCH",
                    f"记录数 {count} 与锚点 record_count={anchor.get('record_count')} 不符："
                    "尾部被删除或外部追加（截断）",
                ))
            if anchor.get("records_root") != root:
                binding_errors.append(_err(
                    "ANCHOR_RECORDS_ROOT_MISMATCH",
                    f"记录哈希集合摘要 {root[:16]}… 与锚点 records_root="
                    f"{str(anchor.get('records_root'))[:16]}… 不符：记录被同长度替换或换序",
                ))
            if anchor.get("head_hash") != head_hash:
                binding_errors.append(_err(
                    "ANCHOR_HEAD_MISMATCH",
                    f"链头哈希 {head_hash[:16]}… 与锚点 head_hash="
                    f"{str(anchor.get('head_hash'))[:16]}… 不符",
                ))
            if anchor.get("first_hash") not in (None, first_hash):
                binding_errors.append(_err(
                    "ANCHOR_FIRST_HASH_MISMATCH",
                    f"首条记录哈希 {first_hash[:16]}… 与锚点 first_hash="
                    f"{str(anchor.get('first_hash'))[:16]}… 不符",
                ))
            if backlog_sha is not None and anchor.get("backlog_sha256") != backlog_sha:
                binding_errors.append(_err(
                    "BACKLOG_HASH_MISMATCH",
                    f"backlog.json 摘要 {backlog_sha[:16]}… 与锚点 backlog_sha256="
                    f"{str(anchor.get('backlog_sha256'))[:16]}… 不符：交接清单被改动"
                    "（增删待办 / 改角色 / 改下一步动作）",
                ))
    errors.extend(binding_errors)

    anchor_ok = bool(signature_ok and not binding_errors)
    result["anchor_signature_ok"] = bool(signature_ok)
    result["anchor_ok"] = anchor_ok
    result["valid"] = bool(records_ok and signature_ok and anchor_ok and not errors)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="verify_bundle",
        description="离线独立校验 WebVuln 证据包（目录或 .zip）：只读、不读库、不持私钥",
    )
    parser.add_argument("path", help="证据包目录或 .zip 路径")
    args = parser.parse_args(argv)
    result = verify_bundle_path(args.path)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("valid") else 1


if __name__ == "__main__":
    sys.exit(main())