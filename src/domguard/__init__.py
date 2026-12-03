"""HTML fragment sanitiser with DOM clobbering removal."""

from .sanitize import (
    add_element,
    begin_render,
    collect_names,
    create_policy,
    detect_clobber,
    parse_fragment,
    render_document,
    sanitize_fragment,
)

__all__ = [
    "add_element",
    "begin_render",
    "collect_names",
    "create_policy",
    "detect_clobber",
    "parse_fragment",
    "render_document",
    "sanitize_fragment",
]