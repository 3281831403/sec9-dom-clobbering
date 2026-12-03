"""HTML fragment sanitiser that also removes DOM clobbering names.

The fragment is parsed with a strict element-only grammar, every tag and
attribute is checked against a two-level allow list (the global ``*`` level
plus a per-tag level), event attributes and unregistered attributes are
refused, identifier/name values are validated, clobbering names that collide
with document built-in properties are dropped (the owning element is kept),
duplicate identifiers keep only the first occurrence, nested forms are
refused at any depth, and the surviving tree is rendered in canonical
attribute order.

Every violation raises :class:`ValueError`.  Rendering is atomic: a failure
anywhere rejects the whole fragment or document stage.
"""

from __future__ import annotations

import re

#: Tags accepted by the default policy, in canonical order.
_TAGS = ("a", "br", "div", "form", "img", "input", "label", "p", "span")

#: The only elements allowed to appear without a closing tag.
_VOID = frozenset(("br", "img", "input"))

#: Two-level attribute allow list: ``"*"`` is global, the rest per tag.
_ATTRIBUTES = {
    "*": ("class", "id"),
    "a": ("href", "name"),
    "form": ("name",),
    "input": ("name", "type", "value"),
    "label": ("for",),
    "img": ("alt", "name", "src"),
}

#: Tags on which the ``name`` attribute is permitted.
_NAMED_TAGS = frozenset(("a", "form", "img", "input"))

#: Allowed ``type`` values for an ``<input>``.
_INPUT_TYPES = frozenset(("text", "checkbox", "radio", "submit"))

#: Document/window built-in property names that an ``id`` or ``name`` value
#: could shadow.  Exactly fifteen names, compared case sensitively against
#: the identifier/name value.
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

#: Identifiers and names: an ASCII letter first, then letters, digits,
#: underscores or hyphens; at most 32 characters in total.
_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,31}\Z")

#: Syntactic grammar for an attribute name (checked after case folding).
_ATTR_NAME_RE = re.compile(r"^[a-z][a-z0-9-]*\Z")

#: Control characters are never allowed inside an attribute value.
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

#: Hard cap on fragment text length (characters).
_MAX_FRAGMENT = 4096


def create_policy(tags=None, attributes=None, reserved=None, max_length=4096):
    """Build and validate the tag, attribute and clobber-name policy.

    ``tags`` must be a non-empty list/tuple of lowercase ASCII tag names.
    ``attributes`` maps tag names (``"*"`` for the global level) to sequences
    of allowed attribute names; names are folded to lower case because the
    grammar is case insensitive.  ``reserved`` names are compared exactly as
    given.
    """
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
    normalized_attributes = {}
    for tag, names in attribute_map.items():
        if not isinstance(tag, str) or not isinstance(names, (list, tuple)):
            raise ValueError("invalid policy")
        normalized_attributes[tag.lower()] = tuple(
            str(name).lower() for name in names
        )

    reserved_names = _RESERVED if reserved is None else reserved
    if not isinstance(reserved_names, (list, tuple)) or not reserved_names:
        raise ValueError("invalid policy")

    # ``type(x) is int`` also rejects ``bool`` (an ``int`` subclass).
    if type(max_length) is not int or not (1 <= max_length <= 65536):
        raise ValueError("invalid policy")

    return {
        "tags": tuple(checked),
        "attributes": normalized_attributes,
        "reserved": tuple(str(name) for name in reserved_names),
        "max_length": max_length,
    }


def _parse_start_tag(raw):
    """Parse the inside of a start tag (the text between ``<`` and ``>``).

    Returns ``(node, self_closing)``.  ``node`` is ``{"tag", "attrs",
    "children"}`` with lower-case tag and attribute names.  Raises
    :class:`ValueError` on any syntax violation.
    """
    self_closing = False
    stripped = raw.rstrip()
    if stripped.endswith("/"):
        # A trailing slash marks an explicitly self-closed tag; drop it so
        # attribute scanning never sees it.
        self_closing = True
        raw = stripped[:-1]

    body = raw.strip()
    if not body:
        raise ValueError("invalid tag")

    index = 0
    while index < len(body) and not body[index].isspace():
        index += 1
    tag = body[:index].lower()
    # Tag names are letters only; case is folded away.
    if not tag or not tag.isalpha():
        raise ValueError("invalid tag")

    rest = body[index:]
    attrs = {}
    pos = 0
    length = len(rest)

    def skip_whitespace():
        nonlocal pos
        while pos < length and rest[pos].isspace():
            pos += 1

    while True:
        skip_whitespace()
        if pos >= length:
            break

        # The name runs up to ``=`` or whitespace.
        name_start = pos
        while pos < length and rest[pos] != "=" and not rest[pos].isspace():
            pos += 1
        key = rest[name_start:pos].lower()
        if _ATTR_NAME_RE.match(key) is None:
            raise ValueError("invalid attribute name")

        skip_whitespace()
        if pos >= length or rest[pos] != "=":
            raise ValueError("invalid attribute")
        pos += 1  # consume '='

        skip_whitespace()
        if pos >= length or rest[pos] not in ("'", '"'):
            raise ValueError("attribute value must be quoted")
        quote = rest[pos]
        pos += 1

        value_start = pos
        while pos < length and rest[pos] != quote:
            pos += 1
        if pos >= length:
            raise ValueError("unterminated attribute value")
        value = rest[value_start:pos]
        pos += 1  # consume the closing quote

        if "<" in value or ">" in value or _CONTROL_RE.search(value):
            raise ValueError("invalid attribute value")

        # Folding makes ``id`` and ``ID`` the same name; a repeat is illegal.
        if key in attrs:
            raise ValueError("duplicate attribute")
        attrs[key] = value

        # A quote immediately followed by another attribute name
        # (``id="a"class="b"``) is malformed: a separator is required.
        if pos < length and not rest[pos].isspace():
            raise ValueError("invalid attribute separator")

    return {"tag": tag, "attrs": attrs, "children": []}, self_closing


def parse_fragment(text):
    """Parse an element-only fragment into a tree.

    The root is ``{"tag": "#root", "attrs": {}, "children": [...]}`` and
    every element node has the same shape, with lower-case tag/attribute
    names.  Only elements and whitespace between them are accepted.
    """
    if not isinstance(text, str):
        raise ValueError("invalid fragment")
    if len(text) > _MAX_FRAGMENT:
        raise ValueError("invalid fragment")

    root = {"tag": "#root", "attrs": {}, "children": []}
    stack = [root]
    position = 0
    length = len(text)

    while position < length:
        char = text[position]
        if char.isspace():
            position += 1
            continue
        if char != "<":
            # Bare text, whether at the root or inside an element, is
            # rejected: this grammar carries elements only.
            raise ValueError("invalid fragment")

        closing = text.find(">", position + 1)
        if closing < 0:
            raise ValueError("invalid fragment: missing '>'")
        raw = text[position + 1 : closing]

        if raw.startswith("/"):
            # Closing tag.  ``</ div>`` and mismatches are invalid.
            name = raw[1:].strip().lower()
            if (
                raw[1:2].isspace()
                or not name
                or len(stack) == 1
                or stack[-1]["tag"] != name
            ):
                raise ValueError("invalid fragment: mismatched closing tag")
            stack.pop()
            position = closing + 1
            continue

        if raw[:1].isspace():
            # ``< div>``: whitespace between '<' and the tag name.
            raise ValueError("invalid fragment")

        node, self_closing = _parse_start_tag(raw)

        # The only elements allowed to be empty are br, img and input;
        # an explicit self-closing slash on any other tag is invalid.
        if self_closing and node["tag"] not in _VOID:
            raise ValueError(
                "invalid fragment: only br, img, input may be empty"
            )

        stack[-1]["children"].append(node)
        if not self_closing and node["tag"] not in _VOID:
            stack.append(node)
        position = closing + 1

    if len(stack) != 1:
        raise ValueError("invalid fragment: unclosed tag")
    return root


def collect_names(tree):
    """Return ``(tag, attr, value)`` for every ``id``/``name`` in document order."""
    if not isinstance(tree, dict) or not isinstance(tree.get("children"), list):
        raise ValueError("invalid tree")
    found = []

    def walk(node):
        attrs = node.get("attrs", {})
        for key in ("id", "name"):
            if key in attrs:
                found.append((node.get("tag"), key, attrs[key]))
        for child in node.get("children", []):
            walk(child)

    for child in tree["children"]:
        walk(child)
    return found


def detect_clobber(tree, reserved=None):
    """Return the reserved document-property names present in ``tree``, sorted."""
    names = _RESERVED if reserved is None else tuple(reserved)
    hits = set()
    for _, _, value in collect_names(tree):
        if value in names:
            hits.add(value)
    return sorted(hits)


def _escape(value):
    """Escape the characters special inside a double-quoted attribute value."""
    return value.replace("&", "&amp;").replace('"', "&quot;")


def _allowed_attributes(policy, tag):
    """The folded global-plus-tag attribute whitelist for ``tag``."""
    attribute_map = policy["attributes"]
    allowed = {str(name).lower() for name in attribute_map.get("*", ())}
    allowed.update(str(name).lower() for name in attribute_map.get(tag, ()))
    # Tolerate a hand-built policy whose keys were not folded.
    for key, names in attribute_map.items():
        if str(key).lower() == tag:
            allowed.update(str(name).lower() for name in names)
    return allowed


def _render_nodes(policy, nodes, state):
    """Validate and render ``nodes``; record kept ids in ``state["ids"]``."""
    reserved = tuple(policy.get("reserved", _RESERVED))
    seen_ids = state["ids"]
    form_depth = state["form"]
    output = []

    for node in nodes:
        tag = node["tag"]
        if tag not in policy["tags"]:
            raise ValueError("tag not allowed")

        allowed = _allowed_attributes(policy, tag)
        cleaned = {}

        for key, value in node["attrs"].items():
            # Event handlers are banned unconditionally (names are folded).
            if key.startswith("on"):
                raise ValueError("event attribute is not allowed")
            # Two-level whitelist: anything unregistered is rejected.
            if key not in allowed:
                raise ValueError("attribute not allowed")

            if key == "id":
                if _NAME_RE.match(value) is None:
                    raise ValueError("invalid identifier")
                # Clobbering hit: drop the attribute but keep the element.
                if value in reserved:
                    continue
                # Duplicate identifier in the document: keep the first.
                if value in seen_ids:
                    continue
                seen_ids.add(value)

            elif key == "name":
                if tag not in _NAMED_TAGS or _NAME_RE.match(value) is None:
                    raise ValueError("invalid name")
                if value in reserved:
                    continue

            elif key in ("href", "src"):
                # Links and images accept https only; scheme is
                # case insensitive.
                if not value.lower().startswith("https://"):
                    raise ValueError("only https URLs are allowed")

            elif key == "type":
                if value not in _INPUT_TYPES:
                    raise ValueError("invalid input type")

            elif key == "for":
                if _NAME_RE.match(value) is None:
                    raise ValueError("invalid label target")

            # Other registered attributes (class, alt, value, ...) are kept
            # verbatim and escaped at render time.
            cleaned[key] = value

        # Forms may never be nested, at any depth.
        child_form_depth = form_depth
        if tag == "form":
            if form_depth > 0:
                raise ValueError("nested form is not allowed")
            child_form_depth = form_depth + 1

        children_html = _render_nodes(
            policy,
            node.get("children", []),
            {"ids": seen_ids, "form": child_form_depth},
        )

        if cleaned:
            attr_html = "".join(
                ' %s="%s"' % (key, _escape(cleaned[key]))
                for key in sorted(cleaned)
            )
        else:
            attr_html = ""

        if tag in _VOID:
            # Void elements render without a closing tag.
            output.append("<%s%s>" % (tag, attr_html))
        else:
            output.append(
                "<%s%s>%s</%s>" % (tag, attr_html, children_html, tag)
            )

    return "".join(output)


def sanitize_fragment(policy, text):
    """Sanitise one fragment and return its canonical rendering."""
    if not isinstance(policy, dict) or "tags" not in policy:
        raise ValueError("invalid policy")
    max_length = policy.get("max_length", _MAX_FRAGMENT)
    if not isinstance(text, str) or len(text) > max_length:
        raise ValueError("invalid fragment")

    tree = parse_fragment(text)
    return _render_nodes(policy, tree["children"], {"ids": set(), "form": 0})


def begin_render(policy):
    """Stage one: open a document render bound to one policy."""
    if not isinstance(policy, dict) or "tags" not in policy:
        raise ValueError("invalid policy")
    return {"phase": "opened", "policy": policy, "parts": [], "ids": set()}


def add_element(state, text):
    """Stage two: fully sanitise one element fragment and append it.

    Returns a new collecting state.  The accumulated id set is copied before
    rendering, so a failure leaves the previous state untouched (atomic
    batch semantics).
    """
    if not isinstance(state, dict) or state.get("phase") not in (
        "opened",
        "collecting",
    ):
        raise ValueError("bad phase")
    policy = state["policy"]
    max_length = policy.get("max_length", _MAX_FRAGMENT)
    if not isinstance(text, str) or len(text) > max_length:
        raise ValueError("invalid fragment")

    tree = parse_fragment(text)
    seen_ids = set(state["ids"])
    part = _render_nodes(policy, tree["children"], {"ids": seen_ids, "form": 0})

    next_state = dict(state)
    next_state["phase"] = "collecting"
    next_state["parts"] = state["parts"] + [part]
    next_state["ids"] = seen_ids
    return next_state


def render_document(state):
    """Stage three: join the collected parts into the final document."""
    if not isinstance(state, dict) or state.get("phase") != "collecting":
        raise ValueError("bad phase")
    rendered = dict(state)
    rendered["phase"] = "rendered"
    rendered["html"] = "\n".join(state["parts"])
    return rendered
