"""Read only the research guide bundled with this Belljar distribution."""

from importlib.resources import files


def research_guide() -> str:
    return files("belljar_web").joinpath("skills", "belljar-research", "SKILL.md").read_text(encoding="utf-8")
