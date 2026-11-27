#!/usr/bin/env python3
"""Filter installation-owned Nginx virtual hosts against a component profile.

This is a pure renderer. It does not alter files or reload an ingress. Apply
the result only after independently updating *each* ingress node and proving
that the running Nginx process actually loaded that exact configuration.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys


HOST_COMPONENT = {
    "@AUTHENTIK_HOST@": "authentik",
    "@OPENWEBUI_HOST@": "openwebui",
    "@PORTAINER_HOST@": "portainer",
    "@AGENTGATEWAY_HOST@": "agentgateway",
    "@GITEA_HOST@": "gitea",
    "@OPENCLAW_HOST@": "openclaw",
    "@CODER_HOST@": "coder",
}
SERVER = re.compile(r"(?m)^[ \t]*server[ \t]*\{")
SERVER_NAME = re.compile(r"(?m)^[ \t]*server_name[ \t\r\n]+([^;]+);")


def block_end(text: str, opening: int) -> int:
    depth, quote, comment, escape = 0, "", False, False
    for pos in range(opening, len(text)):
        c = text[pos]
        if comment:
            if c == "\n":
                comment = False
            continue
        if escape:
            escape = False
            continue
        if c == "\\":
            escape = True
            continue
        if quote:
            if c == quote:
                quote = ""
            continue
        if c in "\"'":
            quote = c
        elif c == "#":
            comment = True
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return pos + 1
            if depth < 0:
                break
    raise ValueError("unterminated Nginx server block")


def render(text: str, enabled: set[str]) -> str:
    unknown = enabled - set(HOST_COMPONENT.values())
    if unknown:
        raise ValueError("unknown routed component: " + ", ".join(sorted(unknown)))
    output, cursor, managed = [], 0, False
    for match in SERVER.finditer(text):
        if match.start() < cursor:
            continue
        output.append(text[cursor:match.start()])
        end = block_end(text, match.end() - 1)
        block = text[match.start():end]
        names = list(SERVER_NAME.finditer(block))
        if len(names) > 1:
            raise ValueError("multiple server_name directives in one server block")
        if not names:
            output.append(block)
        else:
            directive = names[0]
            tokens = directive.group(1).split()
            if not tokens or any(token != "_" and token not in HOST_COMPONENT for token in tokens):
                raise ValueError("unknown or empty virtual-host name")
            managed = managed or any(token in HOST_COMPONENT for token in tokens)
            kept = [token for token in tokens if token not in HOST_COMPONENT or HOST_COMPONENT[token] in enabled]
            if kept:
                if kept == tokens:
                    output.append(block)
                else:
                    output.append(block[:directive.start(1)] + " ".join(kept) + block[directive.end(1):])
        cursor = end
    output.append(text[cursor:])
    if not managed:
        raise ValueError("no managed virtual hosts found; use the unrendered component template")
    return "".join(output)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("template", type=Path)
    parser.add_argument("--enabled", action="append", default=[], choices=sorted(set(HOST_COMPONENT.values())))
    args = parser.parse_args()
    if len(set(args.enabled)) != len(args.enabled):
        parser.error("duplicate enabled component")
    try:
        result = render(args.template.read_text(encoding="utf-8"), set(args.enabled))
    except (OSError, UnicodeError, ValueError) as exc:
        print(f"nginx profile: {exc}", file=sys.stderr)
        return 1
    sys.stdout.write(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
