"""生成本地部署 / 开发所需的三类密钥，按 `.env` 兼容格式输出。

用法（在仓库根目录）：
    python scripts/gen_keys.py                 # 打印到标准输出
    python scripts/gen_keys.py --out .env      # 以 UTF-8 写入 .env（推荐）

输出四行：
    WEBVULN_JWT_SECRET=...                 令牌签名密钥（64 位十六进制随机串）
    WEBVULN_EVIDENCE_MASTER_KEYS=...       证据主密钥 JSON（{key_id: base64}）
    WEBVULN_SIGNING_PRIVATE_KEY=...        Ed25519 私钥（base64 DER）
    WEBVULN_SIGNING_PUBLIC_KEY=...         Ed25519 公钥（base64 DER）

`.env` 已被 .gitignore 忽略，docker compose 与本地启动都会读取；**不要提交到版本库**。
每次运行都会生成一套新密钥：证据主密钥变了，历史密文证据将无法解密，
生产环境请做好备份与轮换管理。脚本自身只用 ASCII 输出，兼容 PowerShell 重定向。
"""
from __future__ import annotations

import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from webvuln.evidence.keygen import (  # noqa: E402
    generate_evidence_master_key,
    generate_signing_keypair,
)


def render() -> str:
    private_key, public_key = generate_signing_keypair()
    lines = [
        f"WEBVULN_JWT_SECRET={secrets.token_hex(32)}",
        f"WEBVULN_EVIDENCE_MASTER_KEYS={generate_evidence_master_key('v1')}",
        f"WEBVULN_SIGNING_PRIVATE_KEY={private_key}",
        f"WEBVULN_SIGNING_PUBLIC_KEY={public_key}",
    ]
    return "\n".join(lines) + "\n"


def main() -> None:
    args = sys.argv[1:]
    output = render()
    if len(args) == 2 and args[0] == "--out":
        target = Path(args[1])
        # 用 Python 写文件而不是 shell 重定向：PS 5.1 的 `>` 会写成 UTF-16
        target.write_text(output, encoding="utf-8", newline="\n")
        print(f"written {len(output.splitlines())} keys to {target} (do not commit)")
        return
    sys.stdout.write(output)


if __name__ == "__main__":
    main()
