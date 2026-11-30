from __future__ import annotations

import re

import headless_re_mcp.installer as installer

_GITHUB_RELEASE_PATH = re.compile(r"github\.com/(?P<slug>[^/]+/[^/]+)/releases/download/")


def test_manifest_repository_is_the_current_account() -> None:
    release = installer.load_dependency_release()
    assert release["repository"] == "wfwwq/headless-re-mcp"


def test_download_urls_target_the_manifest_repository() -> None:
    release = installer.load_dependency_release()
    repository = release["repository"]
    urls = [str(url) for url in release["download_urls"]]
    assert len(urls) == 3
    for url in urls:
        match = _GITHUB_RELEASE_PATH.search(url)
        assert match is not None, url
        assert match.group("slug") == repository, url
        assert f"/releases/download/{release['tag']}/{release['asset']}" in url, url


def test_manifest_size_and_digest_are_well_formed() -> None:
    release = installer.load_dependency_release()
    size = release["size"]
    assert isinstance(size, int)
    assert not isinstance(size, bool)
    assert size > 0
    digest = release["sha256"]
    assert isinstance(digest, str)
    assert re.fullmatch(r"[0-9a-f]{64}", digest) is not None
