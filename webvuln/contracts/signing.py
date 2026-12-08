"""结论签名契约：签名算法可替换，但"签什么"必须全项目唯一。

`build_conclusion_payload` 放在契约层而不是实现层，原因是：
应用层与证据层都要用它算同一个待签载荷，若放在 `evidence/signer.py`，
应用层就得 import 具体实现（违反分层），或者各写一份（必然漂移，
表现为"签名看着有，验签永远失败"）。
"""
from __future__ import annotations

from abc import ABC, abstractmethod


class SigningError(Exception):
    pass


def build_conclusion_payload(row: dict, actor: str, note: str,
                             signed_at: str) -> dict:
    """结论的待签载荷：字段顺序无关（签名前会做规范化 JSON）。"""
    return {
        "conclusion_id": row["id"],
        "candidate_id": row["candidate_id"],
        "state": row["state"],
        "evidence_level": row["evidence_level"],
        "decided_by": row["decided_by"],
        "signed_by": actor,
        "signed_at": signed_at,
        "signature_note": note,
    }


class ConclusionSigner(ABC):
    @property
    @abstractmethod
    def can_sign(self): ...

    @property
    @abstractmethod
    def can_verify(self): ...

    @property
    @abstractmethod
    def key_id(self): ...

    @abstractmethod
    def sign_payload(self, payload: dict) -> dict: ...

    @abstractmethod
    def verify_payload(self, payload: dict, signature: str,
                       declared_hash: str = "") -> bool: ...
