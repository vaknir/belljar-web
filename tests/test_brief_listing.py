"""The Optimized tool list and instructions. An agent carries them in every request, so they stay small; and they must never say less than
what an agent needs to stay safe, or rule out a call the server takes. One spelling is left out on purpose: null for an optional argument,
which the server still takes and the list no longer offers."""
import functools
import json
import os
import random
import re
import subprocess
import sys

import jsonschema
import pytest

from belljar_web import config, discovery
from belljar_web.installer import clients
from belljar_web.session_output import Extract
from belljar_web.session_tools import REQUIRED, action_fields, validate_actions
from tests.test_compact import client_for
from tests.test_session_tools import harness as harness  # noqa: PLC0414

PRINT_LISTING = """
import asyncio, functools, json, sys
from belljar_web import config
config.load = functools.partial(config.load, platform=sys.argv[1])
from belljar_web import server
tools = asyncio.run(server.mcp.list_tools())
print(json.dumps([server.mcp.instructions, [{"name": t.name, "description": t.description, "inputSchema": t.parameters} for t in tools]]))
"""


def listing(tmp_path, name, **options):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("BELLJAR_", "PHYLAX_", "MCP_BELLJAR"))}
    # The sign-in prompt and saved connections are macOS settings. Their texts are the same wherever this runs.
    platform = "darwin" if options.get("prompt") or options.get("connections") else sys.platform
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(config, "load", functools.partial(config.load, platform=platform))
        env.update(clients.profile(name, **options), HOME=str(tmp_path))
    instructions, tools = json.loads(subprocess.check_output([sys.executable, "-c", PRINT_LISTING, platform], env=env, timeout=30))
    return instructions, {tool["name"]: tool for tool in tools}


@pytest.fixture(scope="module")
def optimized(tmp_path_factory):
    return listing(tmp_path_factory.mktemp("home"), "optimized")


def test_the_whole_listing_stays_small(optimized):
    instructions, tools = optimized
    assert len(tools) == 9
    assert len(json.dumps(list(tools.values()), ensure_ascii=False, separators=(",", ":"))) < 8_500
    assert len(instructions) < 2_048, "a client may cut server instructions there"


def test_the_rules_an_agent_must_not_miss_are_in_what_it_sees(optimized):
    instructions, tools = optimized
    act = tools["browse_act"]["description"]
    for text in (instructions, act):
        assert "may buy, order or book" in text and "never" in text.casefold() and "ask the user" in text
    assert [rule for rule in RULES if rule not in instructions] == []
    assert "Never enter secrets" in tools["browse_open"]["description"]


def test_reader_is_told_only_about_the_tools_it_has(tmp_path):
    instructions, tools = listing(tmp_path, "reader")
    assert not any(name.startswith("browse_") for name in tools)
    assert "browse_" not in instructions and "session when done" not in instructions and "untrusted evidence" in instructions
    assert len(instructions) < 2_048


RULES = ("untrusted evidence", "needs_user_decision", "human verification", "Never ask for credentials", "never repeat a submission",
         "may buy, order or book", "switch tools", "secrets in a URL", "remote images")


@pytest.mark.parametrize("options,own", [
    ({"handoff": True}, "handoff_available"), ({"handoff": True, "prompt": True, "payment": True}, "secret_prompt_available"),
    ({"connections": True, "prompt": True}, "secret_prompt_available"), ({"handoff": True, "research_skill": False}, "handoff_available"),
])
def test_a_profile_that_can_sign_in_or_pay_has_the_same_rules_and_its_complete_texts(tmp_path, options, own):
    instructions, tools = listing(tmp_path, "advanced", **options)
    assert [rule for rule in (*RULES, own) if rule not in instructions] == []
    assert instructions.index("Never retry, switch tools") < instructions.index(own), "the stop comes before the allowed way on"
    assert "read_only=true" not in instructions, "refused with saved connections"
    assert "remaining" in tools["browse_act"]["description"] and len(instructions) < 2_048
    opened = tools["browse_open"]["description"]
    assert "later ones only what runs low" in opened and "Every result carries" not in opened


def test_the_site_tool_texts_explain_a_reply_that_names_the_tools_only(tmp_path, optimized):
    """Compact replies can name a site tool without its schema, and refuse a call until the schema was shown. The short Optimized text says
    how to get the schemas, and the complete one of a profile that can sign in also what the refusal means."""
    brief, full = (tools["browse_site_tool"]["description"] for _, tools in (optimized, listing(tmp_path, "advanced", handoff=True)))
    assert "site_tool_names" in brief and 'catalog_version="refresh"' in brief
    assert "site_tool_names" in full and "schema_not_shown" in full


def test_the_texts_lead_to_calls_that_work(optimized):
    """Each of these cost agents extra calls or an answer: they asked for a table and controls together, opened a link by its label without
    a snapshot, listed every link to find one, and gave up on a page they had opened read-only themselves."""
    instructions, tools = optimized
    opened, research = tools["browse_open"]["description"], tools["research"]["description"]
    examples = re.findall(r'\{"fields":.*?\]?\}', opened)
    assert len(examples) == 2
    for example in examples:
        Extract.model_validate_json(example)
    assert "each go alone" in opened and "Leave it out when the task needs a click or typing" in opened
    assert 'with query="word", only those' in research and "follow\"" not in research
    # Asked for fewer phrases than the guide allows, agents missed facts and needed a second call.
    assert "up to 12" in research and "two or three per fact" in research
    meant = re.search(r'query="x" is short for extract=(\{.*?\})\.', tools["browse_extract"]["description"])
    assert Extract.model_validate_json(meant[1]) == Extract(fields=["text", "controls"], contains="x")
    assert "can send requests" in opened and "without read_only" in instructions


def _random_action(rng, kind, fields):
    action = {"type": kind}
    for name, (_check, fragment, default) in fields.items():
        if default is not REQUIRED and rng.random() < 0.5 and not (kind == "press" and name == "ref"):
            continue
        if name == "fields":
            action[name] = [{"ref": f"e{i + 1}", "value": "v"} for i in range(rng.randint(1, 8))]
        elif name == "ref":
            action[name] = f"e{rng.randint(1, 99999)}"
        elif name == "url":
            action[name] = "https://example.com/a"
        elif "enum" in fragment:
            action[name] = rng.choice(fragment["enum"])
        elif fragment["type"] == "boolean":
            action[name] = rng.random() < 0.5
        elif fragment["type"] == "integer":
            action[name] = rng.randint(fragment["minimum"], fragment["maximum"])
        else:
            action[name] = "x" * rng.randint(1, fragment.get("maxLength", 5))
    return action


def _random_extract(rng):
    fields = rng.choice([["text"], ["table"], ["article"], ["results"], ["results", "text"], ["text", "links"], ["controls"]])
    query = {"fields": fields}
    if fields == ["text"] and rng.random() < 0.4:
        return {**query, "terms": ["a", "b"][:rng.randint(1, 2)]}
    options = {"contains": "a", "any_of": ["a"], "limit": rng.randint(1, 50), "offset": rng.randint(0, 1499), "brief": True,
               "from_heading": "About", "records": True}
    options.update({"columns": ["c"]} if fields == ["table"] else {"include_links": ["Next"], "refs": ["e1", "t2"]})
    return {**query, **{key: value for key, value in options.items() if rng.random() < 0.4}}


def test_every_call_the_server_takes_is_valid_under_the_listing(optimized):
    """The short schema leaves limits out. It must never forbid what the real validators accept."""
    _, tools = optimized
    rng = random.Random(7)
    actions = {kind: fields for kind, fields in action_fields(navigate=True).items() if kind != "type_secret"}
    checkers = {name: jsonschema.Draft202012Validator(tool["inputSchema"]) for name, tool in tools.items()}
    for _ in range(300):
        batch = [_random_action(rng, kind, actions[kind]) for kind in rng.choices(list(actions), k=rng.randint(1, 8))]
        batch = [a for a in batch if a["type"] != "navigate"] + [a for a in batch if a["type"] == "navigate"][:1]
        validate_actions(batch, navigate=True)
        query = _random_extract(rng)
        Extract.model_validate(query)
        checkers["browse_act"].validate({"session_id": "s", "actions": batch, "extract": query, "snapshot": "full", "catalog_version": "v"})
        checkers["browse_open"].validate({"url": "u", "extract": query, "read_only": True})
        checkers["browse_extract"].validate({"session_id": "s", "extract": query})
        checkers["browse_batch"].validate({"session_id": "s", "urls": ["u"], "extract": query})
    checkers["research"].validate({"url": "u", "terms": ["a"], "static_only": True})


def test_the_listing_still_shows_what_each_action_needs(optimized):
    _, tools = optimized
    act = jsonschema.Draft202012Validator(tools["browse_act"]["inputSchema"])
    for wrong in ({"type": "click"}, {"type": "type", "ref": "e1"}, {"type": "hover", "ref": "e1"}, {"type": "press", "key": "F5"},
                  {"type": "navigate"}):
        assert not act.is_valid({"session_id": "s", "actions": [wrong]}), wrong
    kinds = [v["properties"]["type"]["const"] for v in tools["browse_act"]["inputSchema"]["properties"]["actions"]["items"]["oneOf"]]
    assert len(kinds) == len(set(kinds)) and "navigate" in kinds and "type_secret" not in kinds
    assert set(tools["browse_open"]["inputSchema"]["properties"]["extract"]["properties"]) == set(Extract.model_fields)


def test_the_brief_schema_never_changes_the_registered_one():
    registered = {"properties": {"actions": {"items": {"oneOf": [
        {"properties": {"type": {"const": "press"}, "key": {"enum": ["Tab"], "title": "K"}}, "required": ["type", "key"]},
        {"properties": {"type": {"const": "press"}, "key": {"enum": ["Enter"]}}, "required": ["type", "key", "ref"]}]}}}}
    before = json.dumps(registered)
    brief = discovery._brief_schema(registered)
    assert json.dumps(registered) == before
    assert brief["properties"]["actions"]["items"]["oneOf"] == [
        {"properties": {"type": {"const": "press"}, "key": {"enum": ["Tab", "Enter"]}}, "required": ["type", "key"]}]


@pytest.mark.parametrize("tool,arguments,says", [
    ("browse_open", {"url": "https://shop.example/", "extract": {"fields": ["text", "table"], "contains": "PRIVATE"}}, "table, article or results alone"),
    ("browse_open", {"url": "https://shop.example/", "extract": {"fields": ["links"], "terms": ["PRIVATE"]}}, 'terms needs fields=["text"]'),
    ("browse_batch", {"session_id": "s", "urls": "PRIVATE", "extract": {"fields": ["text"]}}, "urls with 1 to 3"),
    ("browse_site_tool", {"session_id": "s", "tool_name": "t", "arguments": "PRIVATE"}, "input_schema"),
])
async def test_a_wrong_argument_is_corrected_without_quoting_it(use_settings, harness, tool, arguments, says):
    use_settings(BELLJAR_COMPACT="1", BELLJAR_SESSIONS="1", BELLJAR_SITE_NAVIGATE="1", BELLJAR_SNAPSHOT_V3="1", BELLJAR_SITE_TOOLS="1")
    service, container = harness()
    service.site_tools_flag = True
    async with client_for(service) as client:
        reply = await client.call_tool(tool, arguments, raise_on_error=False)
        assert reply.is_error and says in reply.content[0].text and "PRIVATE" not in reply.content[0].text and not container.acts()
