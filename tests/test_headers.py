from belljar_web.headers import USER_AGENT, request_headers


def test_static_fetches_send_the_built_in_user_agent():
    assert request_headers()["User-Agent"] == USER_AGENT


def test_the_user_agent_cannot_inject_headers():
    assert 1 <= len(USER_AGENT) <= 512 and all(32 <= ord(c) <= 126 for c in USER_AGENT)
