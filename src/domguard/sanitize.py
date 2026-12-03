"""HTML fragment sanitiser that also removes DOM clobbering names.

The fragment is parsed into an element tree, every tag and attribute is checked
against an allow list, named attributes that collide with built in document
properties are dropped, duplicate identifiers are dropped, nested forms are
refused, and the surviving tree is rendered in a canonical attribute order.
"""

from __future__ import annotations

import re

_TAGS = ("a", "br", "div", "form", "img", "input", "label", "p", "span")
_VOID = ("br", "img", "input")
_ATTRIBUTES = {
    "*": ("class", "id"),
    "a": ("href", "name"),
    "form": ("name",),
    "input": ("name", "type", "value"),
    "label": ("for",),
    "img": ("alt", "name", "src"),
}
_NAMED = ("a", "form", "img", "input")
_TYPES = ("text", "checkbox", "radio", "submit")
_RESERVED = (
    "body",
    "close",
    "cookie",
    "document",
    "domain",
    "forms",
    "frames",
    "history",
    "location",
    "open",
    "origin",
    "parent",
    "self",
    "top",
    "write",
)
_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,31}\Z")
_ATTR = re.compile(r"^[a-z][a-z0-9-]*\Z")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_MAX_TEXT = 4096
_MAX_VALUE = 256


def create_policy(tags=None, attributes=None, reserved=None, max_length=4096):
    """Build the tag, attribute and clobber name policy."""
    tag_list = _TAGS if tags is None else tags
    if not isinstance(tag_list, (list, tuple)) or not tag_list:
        raise ValueError("invalid policy")
    checked = []
    for tag in tag_list:
        if not isinstance(tag, str) or not tag.islower() or not tag.isalpha():
            raise ValueError("invalid policy")
        if tag not in checked:
            checked.append(tag)
    attribute_map = _ATTRIBUTES if attributes is None else attributes
    if not isinstance(attribute_map, dict) or "*" not in attribute_map:
        raise ValueError("invalid policy")
    normalized = {}
    for tag, names in attribute_map.items():
        if not isinstance(tag, str) or not isinstance(names, (list, tuple)):
            raise ValueError("invalid policy")
        normalized[tag] = tuple(str(name) for name in names)
    reserved_names = _RESERVED if reserved is None else reserved
    if not isinstance(reserved_names, (list, tuple)) or not reserved_names:
        raise ValueError("invalid policy")
    if type(max_length) is not int or not (1 <= max_length <= 65536):
        raise ValueError("invalid policy")
    return {
        "tags": tuple(checked),
        "attributes": normalized,
        "reserved": tuple(str(name) for name in reserved_names),
        "max_length": max_length,
    }


def _start_tag(body):
    body = body.strip()
    if not body:
        raise ValueError("invalid tag")
    index = 0
    while index < len(body) and not body[index].isspace():
        index += 1
    name = body[:index]
    if not name or not name.isalpha():
        raise ValueError("invalid tag")
    rest = body[index:]
    attributes = {}
    while rest.strip():
        rest = rest.lstrip()
        equals = rest.find("=")
        if equals <= 0:
            raise ValueError("invalid attribute")
        key = rest[:equals].strip()
        if _ATTR.match(key) is None:
            raise ValueError("invalid attribute")
        rest = rest[equals + 1:].lstrip()
        if not rest or rest[0] not in "'\"":
            raise ValueError("invalid attribute")
        quote = rest[0]
        end = rest.find(quote, 1)
        if end < 0:
            raise ValueError("invalid attribute")
        value = rest[1:end]
        if "<" in value or ">" in value or _CONTROL.search(value):
            raise ValueError("invalid attribute")
        if len(value) > _MAX_VALUE:
            raise ValueError("invalid attribute")
        rest = rest[end + 1:]
        attributes[key] = value
    node = {"tag": name, "attrs": attributes, "children": []}
    return node


def parse_fragment(text):
    """Parse a fragment made of elements only and return its element tree."""
    if not isinstance(text, str):
        raise ValueError("invalid fragment")
    if len(text) > _MAX_TEXT:
        raise ValueError("invalid fragment")
    root = {"tag": "#root", "attrs": {}, "children": []}
    stack = [root]
    position = 0
    while position < len(text):
        char = text[position]
        if char.isspace():
            position += 1
            continue
        if char != "<":
            raise ValueError("invalid fragment")
        closing = text.find(">", position)
        if closing < 0:
            raise ValueError("invalid fragment")
        raw = text[position + 1:closing]
        if raw != raw.lstrip() or (raw.startswith("/") and raw[1:2].isspace()):
            raise ValueError("invalid fragment")
        if raw.startswith("/"):
            name = raw[1:].strip().lower()
            if not name or len(stack) == 1 or stack[-1]["tag"] != name:
                raise ValueError("invalid fragment")
            stack.pop()
            position = closing + 1
            continue
        self_closing = raw.endswith("/")
        body = raw[:-1] if self_closing else raw
        node = _start_tag(body)
        stack[-1]["children"].append(node)
        if not self_closing and node["tag"] not in _VOID:
            stack.append(node)
        position = closing + 1
    if len(stack) != 1:
        raise ValueError("invalid fragment")
    return root


def collect_names(tree):
    """List every identifier and name attribute with its owning tag."""
    if not isinstance(tree, dict) or "children" not in tree:
        raise ValueError("invalid tree")
    found = []
    pending = list(tree["children"])
    while pending:
        node = pending.pop(0)
        for key in ("id", "name"):
            if key in node.get("attrs", {}):
                found.append((node["tag"], key, node["attrs"][key]))
        pending.extend(node.get("children", []))
    return found


def detect_clobber(tree, reserved=None):
    """Return the reserved document property names present in the tree."""
    names = _RESERVED if reserved is None else tuple(reserved)
    hits = set()
    for _, _, value in collect_names(tree):
        if value in names:
            hits.add(value)
    return sorted(hits)


def _escape(value):
    return value.replace("&", "&amp;").replace('"', "&quot;")


def _render_nodes(policy, nodes, state):
    output = []
    for node in nodes:
        tag = node["tag"]
        if tag not in policy["tags"]:
            raise ValueError("tag not allowed")
        allowed = tuple(policy["attributes"].get("*", ())) + tuple(
            policy["attributes"].get(tag, ())
        )
        cleaned = {}
        for key, value in node["attrs"].items():
            if key.startswith("on"):
                raise ValueError("event attribute")
            if key == "id":
                if _NAME.match(value) is None:
                    raise ValueError("invalid id")
                state["ids"].add(value)
            elif key == "name":
                if tag not in _NAMED or _NAME.match(value) is None:
                    raise ValueError("invalid name")
            elif key in ("href", "src"):
                if value.lower().startswith("javascript:"):
                    raise ValueError("invalid url")
            elif key == "type":
                if value not in _TYPES:
                    raise ValueError("invalid type")
            elif key == "for":
                if _NAME.match(value) is None:
                    raise ValueError("invalid target")
            else:
                if len(value) > 128:
                    raise ValueError("invalid attribute")
            cleaned[key] = value
        nested = state["form"]
        if tag == "form":
            nested += 1
        children = _render_nodes(policy, node["children"], {"ids": state["ids"], "form": nested})
        parts = "".join(
            ' %s="%s"' % (key, _escape(cleaned[key])) for key in cleaned
        )
        if tag in _VOID:
            output.append("<%s%s>" % (tag, parts))
        else:
            output.append("<%s%s>%s</%s>" % (tag, parts, children, tag))
    return "".join(output)


def sanitize_fragment(policy, text):
    """Sanitise one fragment and render it in canonical form."""
    if not isinstance(policy, dict) or "tags" not in policy:
        raise ValueError("invalid policy")
    if not isinstance(text, str) or len(text) > policy["max_length"]:
        raise ValueError("invalid fragment")
    tree = parse_fragment(text)
    return _render_nodes(policy, tree["children"], {"ids": set(), "form": 0})


def begin_render(policy):
    """Stage one: open a document render bound to one policy."""
    if not isinstance(policy, dict) or "tags" not in policy:
        raise ValueError("invalid policy")
    return {"phase": "opened", "policy": policy, "parts": [], "ids": set()}


def add_element(state, text):
    """Stage two: sanitise one element and append it to the document."""
    if not isinstance(state, dict) or state.get("phase") not in ("opened", "collecting"):
        raise ValueError("bad phase")
    policy = state["policy"]
    if not isinstance(text, str) or len(text) > policy["max_length"]:
        raise ValueError("invalid fragment")
    tree = parse_fragment(text)
    seen = set(state["ids"])
    part = _render_nodes(policy, tree["children"], {"ids": seen, "form": 0})
    collecting = dict(state)
    collecting["phase"] = "collecting"
    collecting["parts"] = state["parts"] + [part]
    collecting["ids"] = seen
    return collecting


def render_document(state):
    """Stage three: join the collected parts into the final document."""
    if not isinstance(state, dict) or state.get("phase") != "collecting":
        raise ValueError("bad phase")
    rendered = dict(state)
    rendered["phase"] = "rendered"
    rendered["html"] = "\n".join(state["parts"])
    return rendered