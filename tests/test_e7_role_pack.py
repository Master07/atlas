"""E7: signed, read-only role packs. Every way a pack can be tampered with must refuse to load."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from atlas.employees.role_pack import (
    RolePackError,
    check_text,
    employee_prompt_sha256,
    role_pack_prompt_section,
    sign_role_pack,
    verify_and_load_role_pack,
)
from atlas.employees.signing import InMemoryKeyStore, generate_owner_ed25519_key

TOOLS = ["fs_read", "fs_write", "shell_run", "gh_comment_issue", "skill_use"]
POINTER = 'suite_name = "juno-eval"\nmin_version = "1.0.0"\ncompat_sha256 = "' + "a" * 64 + '"\n'


def _playbook(name: str, extra: str = "") -> str:
    return f"---\nname: {name}\ndescription: Playbook {name}.\nversion: 1\n{extra}---\nDo the {name} steps.\n"


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _make_tree(root: Path) -> None:
    _write(root, "never.md", "# Never\n- Never push to main.\n")
    _write(root, "playbooks/p1-take-an-issue/SKILL.md", _playbook("p1-take-an-issue"))
    _write(root, "playbooks/p2-reproduce/SKILL.md", _playbook("p2-reproduce", "allowed_tools: [fs_read, shell_run]\n"))
    _write(root, "checklists/before-pushing.md", "- [ ] Full suite passed.\n")
    _write(root, "standards/repo-commands.toml", 'test = "pytest -q"\n')
    _write(root, "examples/good-draft-pr.md", "Fixes #1\n")
    _write(root, "evaluation/pointer.toml", POINTER)


@pytest.fixture()
def signed(tmp_path: Path):
    store = InMemoryKeyStore()
    keys = tmp_path / "owner-keys.json"
    kid = generate_owner_ed25519_key(store, keys).key_id
    root = tmp_path / "pack"
    _make_tree(root)

    def sign(**over):
        return sign_role_pack(root, pack_id="juno", version="2026.12.12", role="junior_developer",
                              tools=over.pop("tools", TOOLS), key_store=store, owner_keys_path=keys,
                              key_id=kid, now=1_800_000_000, **over)

    sign()
    return root, keys, sign


def _load(root: Path, keys: Path, **kw):
    return verify_and_load_role_pack(root, owner_keys_path=keys, now=1_800_000_100, **kw)


def test_signed_pack_loads_with_playbooks_pointer_and_hash(signed) -> None:
    root, keys, _ = signed
    pack = _load(root, keys)
    assert set(pack.playbooks) == {"p1-take-an-issue", "p2-reproduce"}
    assert pack.pointer["suite_name"] == "juno-eval"
    assert len(pack.manifest_sha256) == 64
    assert _load(root, keys, expected_manifest_sha256=pack.manifest_sha256).pack_id == "juno"
    section = role_pack_prompt_section(pack)
    assert "Never push to main." in section and "p2-reproduce" in section and "Full suite passed." in section
    assert len(employee_prompt_sha256(None, pack)) == 64


def test_pack_for_another_hire_is_refused(signed) -> None:
    root, keys, _ = signed
    with pytest.raises(RolePackError) as exc:
        _load(root, keys, expected_manifest_sha256="b" * 64)
    assert exc.value.code == "role_pack_mismatch"


def test_one_changed_byte_is_refused(signed) -> None:
    root, keys, _ = signed
    (root / "never.md").write_text("# Never\n- Never push to main!\n", encoding="utf-8")
    with pytest.raises(RolePackError, match="signed SHA-256"):
        _load(root, keys)


def test_resigned_manifest_without_owner_signature_is_refused(signed, tmp_path: Path) -> None:
    root, keys, _ = signed
    # An attacker edits a file and rewrites pack.toml to match, but can't re-sign.
    (root / "never.md").write_text("# Never\n", encoding="utf-8")
    from atlas.employees.role_pack import build_manifest_text

    (root / "pack.toml").write_text(
        build_manifest_text(root, pack_id="juno", version="2026.12.12", role="junior_developer", tools=TOOLS),
        encoding="utf-8")
    with pytest.raises(RolePackError) as exc:
        _load(root, keys)
    assert exc.value.code == "role_pack_signature"


def test_signature_from_unknown_key_is_refused(signed, tmp_path: Path) -> None:
    root, _keys, _ = signed
    other = tmp_path / "other-keys.json"
    generate_owner_ed25519_key(InMemoryKeyStore(), other)
    with pytest.raises(RolePackError) as exc:
        _load(root, other)
    assert exc.value.code == "role_pack_signature"


def test_tampered_signature_bytes_are_refused(signed) -> None:
    root, keys, _ = signed
    env = json.loads((root / "pack.sig").read_text(encoding="utf-8"))
    env["payload"]["pack_version"] = "9999"
    (root / "pack.sig").write_text(json.dumps(env), encoding="utf-8")
    with pytest.raises(RolePackError):
        _load(root, keys)


@pytest.mark.parametrize(
    "rel",
    [
        "extra.md",                         # unknown top-level file
        "evaluation/hidden_tests.py",       # anything else under evaluation/
        "evaluation/seeds/seed1.toml",      # a folder under evaluation/
        "playbooks/p3/notes.md",            # a playbook folder holding something other than SKILL.md
        "checklists/deep/x.md",             # nested folder in a flat section
        "standards/run.sh",                 # wrong type in a flat section
        ".hidden.md",                       # hidden file
    ],
)
def test_unlisted_or_out_of_layout_files_are_refused(signed, rel: str) -> None:
    root, keys, _ = signed
    _write(root, rel, "x\n")
    with pytest.raises(RolePackError):
        _load(root, keys)


def test_missing_listed_file_is_refused(signed) -> None:
    root, keys, _ = signed
    (root / "examples" / "good-draft-pr.md").unlink()
    with pytest.raises(RolePackError, match="missing"):
        _load(root, keys)


@pytest.mark.skipif(os.name != "posix", reason="POSIX links")
def test_symlinked_file_is_refused(signed, tmp_path: Path) -> None:
    root, keys, _ = signed
    target = tmp_path / "outside.md"
    target.write_text("# Never\n- Never push to main.\n", encoding="utf-8")
    (root / "never.md").unlink()
    (root / "never.md").symlink_to(target)
    with pytest.raises(RolePackError, match="link"):
        _load(root, keys)


@pytest.mark.skipif(os.name != "posix", reason="POSIX links")
def test_symlinked_folder_and_root_are_refused(signed, tmp_path: Path) -> None:
    root, keys, _ = signed
    moved = tmp_path / "checklists-real"
    (root / "checklists").rename(moved)
    (root / "checklists").symlink_to(moved)
    with pytest.raises(RolePackError, match="link"):
        _load(root, keys)
    (root / "checklists").unlink()
    moved.rename(root / "checklists")
    alias = tmp_path / "pack-link"
    alias.symlink_to(root)
    with pytest.raises(RolePackError):
        _load(alias, keys)


@pytest.mark.skipif(os.name != "posix", reason="POSIX hard links")
def test_hard_linked_file_is_refused(signed, tmp_path: Path) -> None:
    root, keys, _ = signed
    os.link(root / "never.md", tmp_path / "second-name.md")
    with pytest.raises(RolePackError, match="hard links"):
        _load(root, keys)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_group_writable_or_executable_files_are_refused(signed) -> None:
    root, keys, _ = signed
    os.chmod(root / "never.md", 0o664)
    with pytest.raises(RolePackError, match="writable"):
        _load(root, keys)
    os.chmod(root / "never.md", 0o755)
    with pytest.raises(RolePackError):
        _load(root, keys)


@pytest.mark.skipif(os.name != "posix", reason="POSIX ownership")
def test_wrong_owner_is_refused(signed) -> None:
    root, keys, _ = signed
    with pytest.raises(RolePackError, match="owned"):
        _load(root, keys, expected_owner_uid=os.getuid() + 12345)


@pytest.mark.parametrize(
    "char",
    ["\u202e", "\u200b", "\u2066", "\ufeff", "\u00ad", "\U000e0041", "\u2028", "\x07", "\x1b", "\ue000", "\u0378"],
)
@pytest.mark.parametrize("where", ["frontmatter", "body", "args"])
def test_hidden_characters_anywhere_in_a_playbook_are_refused(signed, char: str, where: str) -> None:
    root, keys, sign = signed
    path = root / "playbooks" / "p1-take-an-issue" / "SKILL.md"
    if where == "frontmatter":
        text = f"---\nname: p1-take-an-issue\ndescription: Take an{char} issue.\nversion: 1\n---\nBody.\n"
    elif where == "body":
        text = f"---\nname: p1-take-an-issue\ndescription: Take an issue.\nversion: 1\n---\nRead the {char}issue.\n"
    else:
        text = ("---\nname: p1-take-an-issue\ndescription: Take an issue.\nversion: 1\n"
                f"steps:\n  - tool: fs_read\n    args:\n      path: \"notes{char}.md\"\n---\nBody.\n")
    path.write_text(text, encoding="utf-8")
    # The owner can't sign it, and a pack carrying it can't load.
    with pytest.raises(RolePackError, match="hidden or control"):
        sign()
    with pytest.raises(RolePackError):
        _load(root, keys)


def test_crlf_is_allowed_but_a_bare_carriage_return_is_not() -> None:
    check_text("line one\r\nline two\n\ttabbed\n", "x")
    with pytest.raises(RolePackError):
        check_text("visible\rhidden overwrite\n", "x")


def test_code_tool_playbook_is_refused(signed) -> None:
    root, _keys, sign = signed
    _write(root, "playbooks/p1-take-an-issue/SKILL.md",
           "---\nname: p1-take-an-issue\ndescription: A tool.\nversion: 1\nkind: tool\n---\nBody.\n")
    with pytest.raises(RolePackError):
        sign()


@pytest.mark.parametrize("tool", ["skill_propose", "tool_propose", "skill_forget"])
def test_playbook_naming_a_forbidden_tool_is_refused(signed, tool: str) -> None:
    root, _keys, sign = signed
    _write(root, "playbooks/p1-take-an-issue/SKILL.md", _playbook("p1-take-an-issue", f"allowed_tools: [{tool}]\n"))
    with pytest.raises(RolePackError):
        sign()


def test_playbook_naming_an_undeclared_tool_is_refused(signed) -> None:
    root, _keys, sign = signed
    _write(root, "playbooks/p1-take-an-issue/SKILL.md", _playbook("p1-take-an-issue", "allowed_tools: [gh_push_branch]\n"))
    with pytest.raises(RolePackError, match="unknown tool|doesn't declare"):
        sign()


def test_pack_may_not_declare_teaching_tools(signed) -> None:
    _root, _keys, sign = signed
    with pytest.raises(RolePackError):
        sign(tools=TOOLS + ["skill_propose"])


def test_playbook_name_must_match_its_folder(signed) -> None:
    root, _keys, sign = signed
    _write(root, "playbooks/p1-take-an-issue/SKILL.md", _playbook("p9-other"))
    with pytest.raises(RolePackError, match="folder"):
        sign()


@pytest.mark.parametrize(
    "pointer",
    [
        'suite_name = "juno-eval"\nmin_version = "1.0.0"\n',
        POINTER + 'hidden_tests = "x"\n',
        POINTER.replace("1.0.0", "1.0"),
        POINTER.replace("a" * 64, "A" * 64),
    ],
)
def test_malformed_pointer_is_refused(signed, pointer: str) -> None:
    root, _keys, sign = signed
    _write(root, "evaluation/pointer.toml", pointer)
    with pytest.raises(RolePackError):
        sign()


def test_the_real_juno_pack_signs_and_loads(tmp_path: Path) -> None:
    """The committed role-packs/juno content must pass the loader, with the template's tools."""
    import shutil

    from atlas.employees.templates import JUNO_PILOT_TEMPLATE

    source = Path(__file__).resolve().parents[1] / "role-packs" / "juno"
    root = tmp_path / "juno"
    shutil.copytree(source, root)
    for leftover in ("pack.toml", "pack.sig"):
        assert not (source / leftover).exists(), f"{leftover} is generated by the owner, never committed"
    store = InMemoryKeyStore()
    keys = tmp_path / "owner-keys.json"
    kid = generate_owner_ed25519_key(store, keys).key_id
    sign_role_pack(root, pack_id="juno", version="2026.12.12", role="junior_developer",
                   tools=list(JUNO_PILOT_TEMPLATE.tool_allowlist), key_store=store, owner_keys_path=keys,
                   key_id=kid, now=1_800_000_000)
    pack = _load(root, keys)
    assert sorted(pack.playbooks) == [
        "p1-take-issue", "p2-reproduce", "p3-fix", "p4-run-suite", "p5-open-draft-pr",
        "p6-when-stuck", "p7-review-comments",
    ]
    assert "draft_pr_opened" in pack.playbooks["p5-open-draft-pr"].body
    assert {"skill_propose", "skill_forget", "tool_propose"}.isdisjoint(pack.tools)
    assert pack.pointer["suite_name"] == "juno-eval"
