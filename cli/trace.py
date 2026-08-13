"""Verbose, instructor-paced trace output for the CLI demo.

Every network request/response and every decoded token is printed via the
`emit`/`request`/`response` helpers below, in the "-> / <-" style used by
the internal CreatorCraft CIMD client. `phase()` prints a section header
and, unless auto-paced, waits for Enter before returning -- this is what
lets an instructor drive a live walkthrough at their own pace rather than
having the whole flow scroll past in under a second.
"""
import json
import sys
import textwrap

_PAUSE = True


def set_paced(paced: bool) -> None:
    global _PAUSE
    _PAUSE = paced


def phase(title: str) -> None:
    print()
    print("=" * 72)
    print(f"  {title}")
    print("=" * 72)
    if _PAUSE:
        input("  (press Enter to continue) ")


def emit(message: str) -> None:
    print(message)


def request(method: str, url: str, **details) -> None:
    print(f"  -> {method} {url}")
    for key, value in details.items():
        print(f"     {key}: {value}")


def response(status, **details) -> None:
    print(f"  <- {status}")
    for key, value in details.items():
        print(f"     {key}: {value}")


def json_block(label: str, data) -> None:
    print(f"  {label}:")
    pretty = json.dumps(data, indent=2)
    print(textwrap.indent(pretty, "    "))


def error(message: str) -> None:
    print(f"  !! {message}", file=sys.stderr)
