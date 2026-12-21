"""第三方靶场公开清单的解析与导入。

跨组对照实验的正式样本由第三方维护，交接物只有公开清单
（`sample_catalog.json` + `target_public.yaml`），不含真值、不含靶场源码。
平台侧不能要求实验执行人照着文本手抄 40 条接口——抄错一个参数名，
"漏报"就会被误记成产品缺陷。所以解析、校验、落库都收敛在本模块，
CLI / Web / 测试共用同一份实现。
"""
from webvuln.catalog.importer import (
    ALLOWED_METHODS, CatalogBundle, CatalogError, CatalogSample,
    parse_catalog, parse_credentials, verify_checksum_dir,
)
from webvuln.catalog.service import CatalogService

__all__ = [
    "ALLOWED_METHODS", "CatalogBundle", "CatalogError", "CatalogSample",
    "CatalogService", "parse_catalog", "parse_credentials", "verify_checksum_dir",
]
