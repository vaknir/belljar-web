"""The research guide bundled with this Belljar distribution."""

from importlib.resources import files

# The guide as the server's own instructions carry it. Every request repeats those and a client may cut a long text, so this is the
# part the tool descriptions and the replies do not already say. SKILL.md stays the complete, stand-alone one.
SHORT_GUIDE = (
    "Check every requested fact, then get the missing ones in one follow-up on the same snapshot. A miss, a failed read or partial "
    "or clipped text does not prove absence. In cards, | separates page fragments: do not infer a field's role from its position. "
    "If results are still loading, wait once for a relevant label. Cite sources and flag uncertainty."
)


def research_guide() -> str:
    return files("belljar_web").joinpath("skills", "belljar-research", "SKILL.md").read_text(encoding="utf-8")
