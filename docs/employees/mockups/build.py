#!/usr/bin/env python3
"""Build each "<Employee> at Work" mockup page from the shared cockpit and one persona file.

    python3 docs/employees/mockups/build.py          # builds every persona in src/personas/
"""
import html
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE / "src"
PLACEHOLDER_RE = re.compile(r"__(CSS|ENGINE|DATA|TITLE)__")
CLOSE_SCRIPT_RE = re.compile(r"</script", re.IGNORECASE)


def escape_inline_script(js: str) -> str:
    """Prevent any </script sequence inside inlined JS from closing the <script> element."""
    return CLOSE_SCRIPT_RE.sub(r"<\/script", js)


def extract_title(data: str, fallback: str) -> str:
    """Extract the title from a leading '// title: ...' comment, or use fallback."""
    first_line = data.splitlines()[0] if data.splitlines() else ""
    if first_line.startswith("// title:"):
        title = first_line.removeprefix("// title:").strip()
        if title:
            return title
    return fallback


def main() -> None:
    page = (SRC / "page.html").read_text(encoding="utf-8")
    css = (SRC / "cockpit.css").read_text(encoding="utf-8")
    engine = escape_inline_script((SRC / "cockpit.js").read_text(encoding="utf-8"))

    for persona in sorted((SRC / "personas").glob("*.js")):
        data = persona.read_text(encoding="utf-8")
        raw_title = extract_title(data, f"{persona.stem.title()} at Work")
        replacements = {
            "CSS": css,
            "ENGINE": engine,
            "DATA": escape_inline_script(data),
            "TITLE": html.escape(raw_title, quote=True),
        }
        out = PLACEHOLDER_RE.sub(lambda m: replacements[m.group(1)], page)
        target = HERE / f"{persona.stem}.html"
        target.write_text(out, encoding="utf-8")
        print(f"built {target.relative_to(HERE)}")


if __name__ == "__main__":
    main()
