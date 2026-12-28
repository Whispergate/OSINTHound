"""Platform registry sanity: size, uniqueness, URL templates."""

from __future__ import annotations

from osinthound.platforms import PLATFORMS, get_platform, names


def test_registry_has_at_least_100_platforms():
    assert len(PLATFORMS) >= 100


def test_platform_names_are_unique():
    all_names = names()
    assert len(all_names) == len(set(all_names))


def test_url_templates_carry_the_username_slot():
    for platform in PLATFORMS:
        assert "{u}" in platform["url"], platform["name"]


def test_markers_are_lowercase_for_body_matching():
    for platform in PLATFORMS:
        for marker in platform.get("markers", []):
            assert marker == marker.lower(), platform["name"]


def test_get_platform_lookup():
    assert get_platform("github")["url"] == "https://github.com/{u}"
    assert get_platform("does-not-exist") is None
