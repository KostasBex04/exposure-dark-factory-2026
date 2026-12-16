import re
from functools import lru_cache


NAMES = ("plain", "wren", "heron", "crane")
NUMBER = r"(?:0|[1-9][0-9]{0,8})"
TRIPLE = rf"{NUMBER}\.{NUMBER}\.{NUMBER}"
IDENTIFIERS = r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*"
PLAIN = re.compile(TRIPLE)
WREN = re.compile(rf"({TRIPLE})(?:-({IDENTIFIERS}))?(?:\+{IDENTIFIERS})?")
HERON = re.compile(
    rf"(?:({NUMBER})!)?({NUMBER}(?:\.{NUMBER}){{0,4}})(?:(a|b|rc|\.post|\.dev)({NUMBER}))?"
)
HERON_SUFFIX = {".dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, ".post": 5}
CRANE = re.compile(rf"(?:({NUMBER}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
CRANE_RUNS = re.compile(r"([^0-9]*)([0-9]*)")
CRANE_EMPTY = ((1,), 0)


def package_key(record):
    return record.get("ecosystem", "plain"), record["package"]


def package_fields(package):
    ecosystem, name = package
    return {"ecosystem": ecosystem, "package": name}


def crane_part(text):
    runs = []
    for characters, digits in CRANE_RUNS.findall(text):
        if len(digits) > 9:
            raise ValueError
        ordering = tuple(
            0 if char == "~" else 255 if char == "." else 256 if char == "+" else ord(char)
            for char in characters
        )
        runs.append(((*ordering, 1), int(digits or "0")))
    # Missing runs compare as empty text and zero. The length cap bounds the
    # number of alternating runs, including the final empty run.
    return tuple(runs) + (CRANE_EMPTY,) * (34 - len(runs))


@lru_cache(maxsize=16384)
def version_key(ecosystem, value):
    if type(value) is not str or len(value) > 64:
        raise ValueError
    if ecosystem == "plain" and PLAIN.fullmatch(value):
        return tuple(map(int, value.split(".")))

    if ecosystem == "wren" and (match := WREN.fullmatch(value)):
        base, pre = match.groups()
        identifiers = []
        if pre is not None:
            for part in pre.split("."):
                if part.isascii() and part.isdigit():
                    if not re.fullmatch(NUMBER, part):
                        raise ValueError
                    identifiers.append((1, int(part)))
                else:
                    identifiers.append((0, part))
        return tuple(map(int, base.split("."))), pre is None, tuple(identifiers)

    if ecosystem == "heron" and (match := HERON.fullmatch(value)):
        epoch, release, kind, suffix = match.groups()
        components = tuple(map(int, release.split(".")))
        return int(epoch or "0"), components + (0,) * (5 - len(components)), HERON_SUFFIX[kind], int(suffix or "0")

    if ecosystem == "crane" and (match := CRANE.fullmatch(value)):
        epoch, upstream, revision = match.groups()
        return int(epoch or "0"), crane_part(upstream), crane_part(revision or "0")

    raise ValueError
