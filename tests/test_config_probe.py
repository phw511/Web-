"""config 攻击函数的判据回归：`"="` 不是证据。

v1.0.1 的 bug：`matched` 里含 `"="`，于是任何返回 200 的 HTML 页面都命中
（每个页面都有 `class="x"`）。而 `matched` 直接决定结论是 CONFIRMED，所以
一个完全正常的站点会被打上"配置暴露已复现"的确定结论。

这组测试钉住"什么算敏感文件特征、什么不算"。
"""
from __future__ import annotations

import pytest

from webvuln.attacker.attacks.config_probe import ConfigExposureProbe
from webvuln.detector.config import ConfigExposureDetector
from webvuln.models.schemas import (
    FindingCandidate, HttpSpec, ResponseSnapshot, TargetRegistration,
)


class BodyGateway:
    def __init__(self, body: str, status: int = 200):
        self.body, self.status = body, status

    def send(self, spec):
        return ResponseSnapshot(status_code=self.status, body=self.body)

    def send_attack(self, spec):
        return ResponseSnapshot(status_code=self.status, body=self.body)


def _candidate(url: str) -> FindingCandidate:
    return FindingCandidate(
        id="c", scan_id="s", target_id="t", vuln_type="config", endpoint=url,
        parameter="", claim="x", detector="d", created_at="2026-01-01",
    )


BASE = HttpSpec(method="GET", url="http://x/")

NORMAL_PAGE = (
    "<!doctype html><html><body>"
    "<div class=\"hero\"><a href=\"/about\">About</a></div>"
    "<form action=\"/search\"><input name=\"q\" value=\"\"></form>"
    "</body></html>"
)


@pytest.mark.parametrize("path", ["/index.html", "/", "/about", "/.env", "/.git/HEAD"])
def test_normal_html_page_is_never_config_exposure(path):
    """正常页面里的 `=`、`<`、`/` 都不构成暴露证据。"""
    result = ConfigExposureProbe().execute(
        BodyGateway(NORMAL_PAGE), _candidate(f"http://x{path}"), BASE, "d"
    )
    assert result.matched is False, f"{path} 上的正常 HTML 被判成配置暴露"


def test_git_head_is_exposure():
    result = ConfigExposureProbe().execute(
        BodyGateway("ref: refs/heads/main\n"),
        _candidate("http://x/.git/HEAD"), BASE, "d",
    )
    assert result.matched is True


def test_env_with_real_secrets_is_exposure():
    body = "APP_KEY=base64:abcdef\nDB_PASSWORD=hunter2\nDB_HOST=127.0.0.1\n"
    result = ConfigExposureProbe().execute(
        BodyGateway(body), _candidate("http://x/.env"), BASE, "d"
    )
    assert result.matched is True


def test_env_page_that_is_just_html_is_not_exposure():
    """目标对未知路径返回 200 自定义错误页时，.env 不能被判成泄露。"""
    result = ConfigExposureProbe().execute(
        BodyGateway(NORMAL_PAGE), _candidate("http://x/.env"), BASE, "d"
    )
    assert result.matched is False


def test_404_is_not_exposure():
    result = ConfigExposureProbe().execute(
        BodyGateway("not found", 404), _candidate("http://x/.git/HEAD"), BASE, "d"
    )
    assert result.matched is False


# ------------------------------------------------------------- 检测器一侧
def _target():
    return TargetRegistration(
        id="t", url="http://x", status="approved", scope_paths=["/"],
        allow_private=True, submitted_by="a", submitted_at="2026-01-01",
        approved_by="b",
    )


def test_detector_ignores_200_page_without_signature():
    """每个路径都返回同一张正常 HTML（含大量 `=`）时，一个候选都不该有。"""
    found = ConfigExposureDetector().detect(
        BodyGateway(NORMAL_PAGE), _target(), HttpSpec(method="GET", url="http://x/"), "s"
    )
    assert found == [], f"正常 HTML 页被判成敏感文件暴露：{[c.parameter for c in found]}"


def test_detector_reports_only_the_real_leak():
    class MixedGateway:
        def send(self, spec):
            if spec.url.endswith("/.git/HEAD"):
                return ResponseSnapshot(status_code=200, body="ref: refs/heads/main\n")
            return ResponseSnapshot(status_code=200, body=NORMAL_PAGE)

    found = ConfigExposureDetector().detect(
        MixedGateway(), _target(), HttpSpec(method="GET", url="http://x/"), "s"
    )
    assert [c.parameter for c in found] == ["/.git/HEAD"]
