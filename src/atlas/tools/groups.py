"""On-demand tool groups (T1 rule 2): rarely used tools offered on request."""
from __future__ import annotations

# slug -> (plain-English label, predicate on tool name)
GROUPS: dict[str, tuple[str, tuple[str, ...], tuple[str, ...]]] = {
    "imessage": ("iMessage messages", ("imessage_",), ()),
    "things": ("Things to-dos", ("things_",), ()),
    "sonos": ("Sonos speakers", ("sonos_",), ()),
    "screen": ("Screen capture", ("peekaboo_",), ("screen_capture",)),
    "security": ("Security scanning", ("security_",), ()),
    "voice": ("Voice recording and speech", ("voice_",), ()),
}


def group_for_tool(name: str) -> str | None:
    for slug, (_label, prefixes, exact) in GROUPS.items():
        if name in exact or any(name.startswith(p) for p in prefixes):
            return slug
    return None


def hidden_groups(settings) -> list[str]:
    try:
        wanted = list(settings.tools.on_demand)
    except Exception:  # noqa: BLE001 - old settings objects in tests
        return []
    return [g for g in wanted if g in GROUPS]


def is_hidden(name: str, settings) -> bool:
    group = group_for_tool(name)
    return group is not None and group in hidden_groups(settings)


def group_label(slug: str) -> str:
    return GROUPS[slug][0]
