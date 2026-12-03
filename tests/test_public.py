"""Public contract tests for the DOM clobbering sanitiser."""

from __future__ import annotations

import pytest

from domguard import (
    add_element,
    begin_render,
    collect_names,
    create_policy,
    detect_clobber,
    parse_fragment,
    render_document,
    sanitize_fragment,
)

POLICY = create_policy()


def test_public_policy_and_parsing() -> None:
    policy = create_policy()
    assert policy["tags"][0] == "a"
    assert policy["reserved"][0] == "body"
    assert policy["max_length"] == 4096
    tree = parse_fragment('<div id="panel" class="card"><span></span></div>')
    assert tree["tag"] == "#root"
    assert tree["children"][0]["tag"] == "div"
    assert tree["children"][0]["attrs"] == {"id": "panel", "class": "card"}
    assert tree["children"][0]["children"][0]["tag"] == "span"
    assert parse_fragment("<br>")["children"][0]["tag"] == "br"
    assert parse_fragment("<DIV ID='x'></DIV>")["children"][0]["attrs"] == {"id": "x"}
    for bad in (
        "text",
        "<div>",
        "<div></span>",
        '<div id=x></div>',
        "<div id='a' id='b'></div>",
        '<div id="a"><span></span>',
    ):
        with pytest.raises(ValueError):
            parse_fragment(bad)
    with pytest.raises(ValueError):
        create_policy([])
    with pytest.raises(ValueError):
        create_policy(["DIV"])
    with pytest.raises(ValueError):
        create_policy(["div"], max_length=0)


def test_public_canonical_rendering() -> None:
    assert sanitize_fragment(POLICY, '<div id="panel" class="card"><span></span></div>') == (
        '<div class="card" id="panel"><span></span></div>'
    )
    assert sanitize_fragment(POLICY, '<a name="ref" href="https://example.com/x" id="link"></a>') == (
        '<a href="https://example.com/x" id="link" name="ref"></a>'
    )
    assert sanitize_fragment(POLICY, '<img alt="i" src="https://x.example/i.png"><br>') == (
        '<img alt="i" src="https://x.example/i.png"><br>'
    )
    assert sanitize_fragment(POLICY, "<p></p>") == "<p></p>"
    assert sanitize_fragment(POLICY, '<div class="a&amp;b"></div>') == (
        '<div class="a&amp;amp;b"></div>'
    )
    with pytest.raises(ValueError):
        sanitize_fragment(POLICY, "<table></table>")
    with pytest.raises(ValueError):
        sanitize_fragment(POLICY, '<div style="color:red"></div>')
    with pytest.raises(ValueError):
        sanitize_fragment(POLICY, '<div onclick="x()"></div>')
    with pytest.raises(ValueError):
        sanitize_fragment(POLICY, '<div id="bad id"></div>')


def test_public_clobbering_removal() -> None:
    assert sanitize_fragment(POLICY, '<div id="location"></div>') == "<div></div>"
    assert sanitize_fragment(POLICY, '<form name="cookie"></form>') == "<form></form>"
    assert sanitize_fragment(POLICY, '<div id="panel"></div>') == '<div id="panel"></div>'
    tree = parse_fragment('<div id="location"></div><form name="forms"></form>')
    assert detect_clobber(tree) == ["forms", "location"]
    assert collect_names(tree) == [
        ("div", "id", "location"),
        ("form", "name", "forms"),
    ]
    assert sanitize_fragment(POLICY, '<div id="a"></div><span id="a"></span>') == (
        '<div id="a"></div><span></span>'
    )
    with pytest.raises(ValueError):
        sanitize_fragment(POLICY, '<div name="x"></div>')
    with pytest.raises(ValueError):
        sanitize_fragment(POLICY, '<label for="bad id"></label>')


def test_public_forms_and_urls() -> None:
    assert sanitize_fragment(POLICY, '<form name="search"></form>') == '<form name="search"></form>'
    with pytest.raises(ValueError):
        sanitize_fragment(POLICY, '<form><div><form></form></div></form>')
    assert sanitize_fragment(POLICY, '<a href="https://example.com/x"></a>') == (
        '<a href="https://example.com/x"></a>'
    )
    for bad in (
        '<a href="http://example.com/x"></a>',
        '<a href="javascript:alert(1)"></a>',
        '<a href="//example.com/x"></a>',
        '<img src="data:image/png;base64,AAAA">',
    ):
        with pytest.raises(ValueError):
            sanitize_fragment(POLICY, bad)
    assert sanitize_fragment(POLICY, '<input name="agree" type="checkbox" value="yes">') == (
        '<input name="agree" type="checkbox" value="yes">'
    )
    with pytest.raises(ValueError):
        sanitize_fragment(POLICY, '<input type="file">')


def test_public_document_session() -> None:
    state = begin_render(POLICY)
    assert state["phase"] == "opened"
    with pytest.raises(ValueError):
        render_document(state)
    state = add_element(state, '<div id="a"></div>')
    state = add_element(state, '<span id="a"></span>')
    assert state["phase"] == "collecting"
    rendered = render_document(state)
    assert rendered["phase"] == "rendered"
    assert rendered["html"] == '<div id="a"></div>\n<span></span>'
    with pytest.raises(ValueError):
        add_element(rendered, "<p></p>")
    with pytest.raises(ValueError):
        render_document(rendered)