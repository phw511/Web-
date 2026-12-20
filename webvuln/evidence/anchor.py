"""证据链锚点：把"链头 + 记录数"存到证据目录**之外**，并签名。

## 为什么必须在目录之外

v1.0.1 的锚点存在同一个 SQLite 库里（`evidence_anchor` 表）。能改写链文件的
攻击者通常也能改写同一个库里的锚点——两边改成一致，`verify()` 就通过。锚点
必须放在"改链的人够不到"的位置才有意义。本模块把它落到证据根目录的**同级**
文件（`evidence/` → `evidence.anchor.json`）。

## 为什么还要签名

独立文件仍可被整体替换。签名把"伪造一份看起来完整的锚点"的成本提到"必须拿到
签名私钥"。没有私钥的攻击者最多让 `verify()` 返回 False（拒绝服务，会被发现），
无法伪造一份自洽的历史。

## 降级行为（必须显式）

没有配置验签公钥时，锚点只做一致性检查，`verify()` 会通过但在报告里标注
"锚点未签名"。这不是静默降级——`manifest()["anchor"]["signed"]` 会给出 False，
评审方看得到。
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Optional

from webvuln.contracts.signing import ConclusionSigner
from webvuln.models.schemas import now_iso

ANCHOR_SUFFIX = ".anchor.json"

# 参与签名的字段。`updated_at` 也签——否则可以改时间戳伪造"锚点一直没变"。
SIGNED_FIELDS = ("chain_path", "head_hash", "record_count", "updated_at")


def default_anchor_path(evidence_root: str | Path) -> Path:
    """证据目录的同级文件：`evidence/` → `evidence.anchor.json`。"""
    root = Path(evidence_root).resolve()
    return root.parent / (root.name + ANCHOR_SUFFIX)


class AnchorStore:
    def __init__(self, path: str | Path, signer: Optional[ConclusionSigner] = None):
        self.path = Path(path)
        self.signer = signer

    # ---- 读 ----
    def read(self) -> Optional[dict]:
        if not self.path.exists():
            return None
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        return data if isinstance(data, dict) else None

    @staticmethod
    def _payload(data: dict) -> dict:
        return {field: data.get(field) for field in SIGNED_FIELDS}

    # ---- 写（原子替换，避免写一半崩溃留下坏锚点） ----
    def write(self, chain_path: str, head_hash: str, count: int) -> dict:
        data = {
            "chain_path": chain_path,
            "head_hash": head_hash,
            "record_count": count,
            "updated_at": now_iso(),
        }
        if self.signer is not None and self.signer.can_sign:
            signed = self.signer.sign_payload(data)
            data["signature"] = signed["signature"]
            data["signature_key_id"] = signed["key_id"]
            data["signed_payload_hash"] = signed["payload_hash"]

        self.path.parent.mkdir(parents=True, exist_ok=True)
        temp = self.path.with_name(self.path.name + ".tmp")
        temp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        self._replace_with_retry(temp, self.path)
        return data

    @staticmethod
    def _replace_with_retry(temp: Path, target: Path, attempts: int = 6) -> None:
        """原子替换，对 Windows 的瞬时占用重试（v1.1.6）。

        `os.replace` 在 Windows 上是 MoveFileEx(REPLACE_EXISTING)，目标文件若被
        杀软/搜索索引器瞬间持有会报 WinError 5（拒绝访问）。这不是代码持有句柄
        （本模块读写全走 with/read_text，不泄漏），重试几十毫秒即可成功；
        重试耗尽仍按原样抛出，绝不降级成"先删后写"——那会破坏原子性。
        """
        for attempt in range(1, attempts + 1):
            try:
                temp.replace(target)
                return
            except PermissionError:
                if attempt == attempts:
                    raise
                time.sleep(0.02 * attempt)

    # ---- 校验 ----
    def signature_ok(self, data: dict) -> tuple[bool, str]:
        """锚点自身的可信度（与"锚点内容是否与链一致"是两件事）。"""
        if not data.get("signature"):
            if self.signer is not None and self.signer.can_verify:
                return False, "锚点缺少签名，无法确认其未被替换"
            return True, "锚点未签名（未配置验签公钥）"
        if self.signer is None or not self.signer.can_verify:
            return False, "锚点已签名但当前环境没有验签公钥，无法确认"
        ok = self.signer.verify_payload(
            self._payload(data), data["signature"], data.get("signed_payload_hash", "")
        )
        return (ok, "锚点签名有效" if ok else "锚点签名无效：锚点已被替换或篡改")

    def check(self, head_hash: str, count: int) -> tuple[bool, str]:
        """锚点与链是否一致。

        锚点缺失**不是**通过：v1.0.1 的"无锚点视为首次运行"是个洞——攻击者
        删掉锚点文件就把系统退回"没有基线"的状态，截断检测直接失效（实测）。
        只有空链才允许没有锚点；链非空却找不到锚点，判为失败，需要运维显式
        调用 `rebuild_anchor()` 重建并留下记录。
        """
        data = self.read()
        if data is None:
            if count == 0:
                return True, "空链，尚无锚点"
            return False, (
                f"锚点缺失：链上有 {count} 条记录，但找不到锚点文件 "
                f"{self.path.name}（可能被删除）。无法确认链未被截断。"
                "如确认是升级或迁移导致，请显式执行 anchor-rebuild 重建基线。"
            )

        signed_ok, signature_note = self.signature_ok(data)
        if not signed_ok:
            return False, signature_note

        if data.get("record_count") != count:
            return False, (
                f"记录数与锚点不符：链上有 {count} 条，锚点记录 {data.get('record_count')} 条"
                "（尾部被删除或外部追加）"
            )
        if data.get("head_hash") != head_hash:
            return False, "链头哈希与锚点不符（尾部记录被替换）"
        return True, signature_note

    def rebuild(self, chain_path: str, head_hash: str, count: int) -> dict:
        """显式重建基线：升级/迁移后由运维执行，不是自动行为。

        自动重建等于给攻击者留了"删锚点再追加"的后门，所以必须是一次
        可审计的显式动作。
        """
        return self.write(chain_path, head_hash, count)
