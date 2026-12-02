#!/usr/bin/env python3
"""Build each "<Employee> at Work" mockup page from the shared cockpit and one persona file.

    python3 docs/employees/mockups/build.py          # builds every persona in src/personas/
"""
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE / "src"


def main() -> None:
    page = (SRC / "page.html").read_text()
    css = (SRC / "cockpit.css").read_text()
    engine = (SRC / "cockpit.js").read_text()
    for persona in sorted((SRC / "personas").glob("*.js")):
        data = persona.read_text()
        title = data.split("\n", 1)[0].removeprefix("// title:").strip()
        out = (page.replace("__CSS__", css).replace("__ENGINE__", engine)
               .replace("__DATA__", data).replace("__TITLE__", title))
        target = HERE / f"{persona.stem}.html"
        target.write_text(out)
        print(f"built {target.relative_to(HERE)}")


if __name__ == "__main__":
    main()
