import re
from dataclasses import dataclass
from urllib.parse import parse_qsl

from ecosystems import NAMES
from validation import ID, integer, matches, require


@dataclass(frozen=True)
class Route:
    operation: str
    roles: tuple
    resource: str | None = None
    resource_type: str | None = None


STATIC = {
    ("POST", "/releases"): Route("release", ("feed",)),
    ("POST", "/yanks"): Route("yank", ("feed",)),
    ("POST", "/advisories"): Route("advisory", ("feed",)),
    ("POST", "/tokens"): Route("token", ("ops",)),
    ("POST", "/plans"): Route("plan", ("ops",)),
    ("POST", "/freezes"): Route("freeze", ("ops", "team")),
    ("POST", "/acceptances"): Route("acceptance", ("ops", "team")),
    ("GET", "/exposures"): Route("exposures", ("ops", "team")),
    ("GET", "/summary"): Route("summary", ("ops",)),
}
RESOURCE = {
    "POST": (
        (re.compile(r"/advisories/([^/]+)/exploited"), "exploit", ("feed",), "advisory"),
        (re.compile(r"/advisories/([^/]+)/amendments"), "amendment", ("feed",), "advisory"),
        (re.compile(r"/advisories/([^/]+)/withdrawal"), "withdrawal", ("feed",), "advisory"),
        (re.compile(r"/deployments/([^/]+)/scans"), "scan", ("scanner",), "deployment"),
        (re.compile(r"/deployments/([^/]+)/changes"), "change", ("ops",), "deployment"),
    ),
    "GET": (
        (re.compile(r"/advisories/([^/]+)"), "get_advisory", ("ops",), "advisory"),
        (re.compile(r"/deployments/([^/]+)"), "get_deployment", ("ops", "team"), "deployment"),
    ),
}


def route_for(method, path):
    static = STATIC.get((method, path))
    if static is not None:
        return static
    for pattern, operation, roles, resource_type in RESOURCE.get(method, ()):
        match = pattern.fullmatch(path)
        if match:
            return Route(operation, roles, match[1], resource_type)
    return None


def resource_exists(state, route, caller):
    if route.resource_type == "advisory":
        return route.resource in state.advisories
    if route.resource_type == "deployment":
        return state.visible(route.resource, caller)
    return True


def exposure_query(query):
    return parse_qsl(query, keep_blank_values=True)


def exposure_page(pairs):
    query = dict(pairs)
    require(len(pairs) == len(query) and query.keys() <=
            {"deployment_id", "limit", "after", "ecosystem", "as_of", "known"})
    ecosystem = query.get("ecosystem")
    require(ecosystem is None or ecosystem in NAMES)
    after = ("", "")
    if "after" in query:
        after = tuple(query["after"].split("/"))
        require(len(after) == 2 and all(matches(value, ID) for value in after))
    limit = 100
    if "limit" in query:
        require(re.fullmatch(r"[0-9]+", query["limit"]) is not None)
        limit = int(query["limit"])
        integer(limit, 1, 500)
    return after, limit, ecosystem


def history_day(pairs, state):
    values = [value for name, value in pairs if name == "as_of"]
    if not values:
        return state.day
    require(len(values) == 1 and re.fullmatch(r"[0-9]+", values[0]) is not None)
    day = int(values[0])
    integer(day, state.history_floor, state.day)
    return day


def knowledge_cutoff(pairs, state, day):
    values = [value for name, value in pairs if name == "known"]
    if not values:
        return None
    require(len(values) == 1 and any(name == "as_of" for name, _ in pairs)
            and re.fullmatch(r"[0-9]+", values[0]) is not None)
    known = int(values[0])
    integer(known, max(day, state.migration_floor), state.day)
    return state.knowledge_cutoff(known)
