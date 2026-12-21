"""用第三方实际下发的练习清单跑一遍导入→批次授权→扫描面核对（离线，不发包）。

这不是测试用例，而是给实验记录留的一份可复跑证据：拿真文件、真清单，
证明"导入器读得懂对方的东西、批次授权能一次覆盖 8 条、扫描面严格等于登记样本"。
"""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from webvuln.catalog.importer import file_sha256, parse_catalog, verify_checksum_dir
from webvuln.config import Settings
from webvuln.container import Container
from webvuln.evidence.keygen import generate_evidence_master_key, generate_signing_keypair
from webvuln.models.schemas import Role


def main(pack_dir: str) -> int:
    practice = Path(pack_dir) / "practice_public"
    catalog_path = practice / "sample_catalog.json"
    checks = verify_checksum_dir(practice)
    print("练习集目录校验:", json.dumps(checks, ensure_ascii=False))

    bundle = parse_catalog(
        catalog_path.read_text(encoding="utf-8"),
        source_name=catalog_path.name,
        source_sha256=file_sha256(catalog_path),
    )
    print("解析结果:", json.dumps(bundle.summary(), ensure_ascii=False, indent=2))

    tmp = tempfile.mkdtemp(prefix="catalog-demo-")
    c = None
    try:
        private, public = generate_signing_keypair()
        settings = Settings(
            db_path=str(Path(tmp) / "app.db"),
            evidence_dir=str(Path(tmp) / "evidence"),
            jwt_secret="local-only-secret-0123456789abcdef",
            evidence_master_keys_json=generate_evidence_master_key("local"),
            evidence_active_key_id="local",
            signing_private_key=private, signing_public_key=public,
        )
        c = Container(settings)
        c.users.create("sub1", "subpass1", Role.SUBMITTER)
        c.users.create("app1", "apppass1", Role.APPROVER)

        imported = c.catalog.import_catalog("sub1", bundle, {}, allow_private=True)
        print("导入:", json.dumps({
            k: imported[k] for k in
            ("batch_id", "target_url", "sample_count", "auth_required",
             "identity_a", "identity_b", "warnings")
        }, ensure_ascii=False, indent=2))

        # 回环靶场必须在审批时显式放行（内网目标两条门槛都写在授权层）
        approved = c.catalog.approve_batch(
            "app1", imported["batch_id"],
            "第三方公开清单与封存回执核对通过（离线演示）", allow_private=True)
        print("批次授权:", json.dumps(approved, ensure_ascii=False))

        target = c.authorizer.get_target(imported["target_id"])
        endpoints = c.catalog.endpoints_for(target, ["PRAC-001"])
        print("单样本扫描面:", json.dumps(
            [{"url": e.url, "params": sorted(e.params), "source": e.source}
             for e in endpoints], ensure_ascii=False, indent=2))

        bad = c.db.one("SELECT COUNT(*) AS n FROM approvals WHERE batch_id = ?",
                       (imported["batch_id"],))
        print("带批次号的审批记录数:", bad["n"])
    finally:
        if c is not None:
            c.db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
