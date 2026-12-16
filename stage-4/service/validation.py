import json
import re
import sys

from ecosystems import NAMES, package_key, version_key


# The contract puts no upper bound on a day and requires exact arithmetic.
sys.set_int_max_str_digits(0)

ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")

ERRORS = {
    "validation_failed": (422, "The request does not match the endpoint's schema."),
    "unauthenticated": (401, "A recognized bearer token is required."),
    "forbidden": (403, "The caller cannot use this endpoint."),
    "not_found": (404, "The requested resource was not found."),
    "stale_time": (409, "The day precedes the highest accepted day."),
    "idempotency_key_reuse": (409, "The key was used with a different request."),
    "token_taken": (409, "This token has already been used."),
    "already_released": (409, "This version of the package is already released."),
    "already_yanked": (409, "This version of the package is already yanked."),
    "already_exists": (409, "The advisory ID is already in use."),
    "already_exploited": (409, "The advisory is already flagged as exploited."),
    "withdrawn": (409, "The advisory has been withdrawn."),
    "before_publication": (409, "Exploitation cannot precede publication."),
    "not_exposed": (409, "The deployment has no open exposure to this advisory."),
    "unknown_release": (409, "The reported package version has not been released."),
    "already_planned": (409, "A plan already exists for this day."),
    "internal_error": (500, "The service could not complete the request."),
}


class Invalid(ValueError):
    pass


def require(condition):
    if not condition:
        raise Invalid


def error(code):
    status, message = ERRORS[code]
    return status, {"error": {"code": code, "message": message}}


def unique_fields(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def reject_constant(_value):
    raise Invalid


def decode(raw):
    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=unique_fields,
            parse_float=reject_constant,
            parse_constant=reject_constant,
        )
    except (ValueError, RecursionError) as exc:
        raise Invalid from exc


def encode(body):
    return json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def fields(body, required, optional=()):
    require(type(body) is dict)
    actual = body.keys()
    require(actual >= set(required) and actual <= set(required) | set(optional))


def integer(value, minimum, maximum=None):
    require(type(value) is int and value >= minimum and (maximum is None or value <= maximum))


def matches(value, pattern):
    return type(value) is str and pattern.fullmatch(value) is not None


def identifier(value):
    require(matches(value, ID))


def token(value):
    require(type(value) is str and bool(value))


def key(value):
    require(type(value) is str and 1 <= len(value) <= 200)


def version(ecosystem, value):
    require(type(value) is str)
    try:
        return version_key(ecosystem, value)
    except ValueError as exc:
        raise Invalid from exc


def windows(value):
    require(type(value) is list and 1 <= len(value) <= 7)
    for window in value:
        integer(window, 0, 6)
    require(len(set(value)) == len(value))


def reset(body):
    fields(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    tokens = set()
    for name in ("feed_token", "scanner_token", "ops_token"):
        token(body[name])
        tokens.add(body[name])
    require(len(tokens) == 3)
    teams = set()
    require(type(body["teams"]) is list)
    for team in body["teams"]:
        fields(team, ("team_id", "token"))
        team_id, value = team["team_id"], team["token"]
        identifier(team_id)
        token(value)
        require(team_id not in teams and value not in tokens)
        teams.add(team_id)
        tokens.add(value)

    deployments = set()
    require(type(body["deployments"]) is list)
    for deployment in body["deployments"]:
        fields(deployment, ("deployment_id", "team_id", "criticality", "windows"))
        deployment_id, team_id = deployment["deployment_id"], deployment["team_id"]
        identifier(deployment_id)
        identifier(team_id)
        require(deployment_id not in deployments and team_id in teams)
        integer(deployment["criticality"], 1, 5)
        windows(deployment["windows"])
        deployments.add(deployment_id)


def package(body):
    ecosystem = body.get("ecosystem", "plain")
    require(ecosystem in NAMES)
    require(matches(body["package"], PACKAGE))
    return ecosystem


def released_version(body):
    version(package(body), body["version"])


def interval(ecosystem, value):
    fields(value, ("introduced", "fixed"))
    lower = None if value["introduced"] is None else version(ecosystem, value["introduced"])
    upper = None if value["fixed"] is None else version(ecosystem, value["fixed"])
    require(lower is None or upper is None or lower < upper)


def release(body):
    ecosystem = package(body)
    version(ecosystem, body["version"])
    requirements = body.get("requires", [])
    require(type(requirements) is list and len(requirements) <= 10)
    names = {body["package"]}
    for requirement in requirements:
        fields(requirement, ("package", "range"))
        name = requirement["package"]
        require(matches(name, PACKAGE) and name not in names)
        interval(ecosystem, requirement["range"])
        names.add(name)


def advisory(body):
    identifier(body["advisory_id"])
    ecosystem = package(body)
    integer(body["severity"], 0, 100)
    integer(body["likelihood"], 0, 1000)
    advisory_ranges(ecosystem, body["ranges"])


def advisory_ranges(ecosystem, ranges):
    require(type(ranges) is list and 1 <= len(ranges) <= 10)
    for bounds in ranges:
        interval(ecosystem, bounds)


def amendment(body, ecosystem):
    require(len(body) >= 2)
    if "ranges" in body:
        advisory_ranges(ecosystem, body["ranges"])
    if "severity" in body:
        integer(body["severity"], 0, 100)


def exploit(body):
    if "since" in body:
        integer(body["since"], 0, body["day"])


def scan(body):
    require(type(body["packages"]) is list)
    packages = set()
    for item in body["packages"]:
        fields(item, ("package", "version"), ("ecosystem",))
        released_version(item)
        key = package_key(item)
        require(key not in packages)
        packages.add(key)


def change(body):
    require(len(body) >= 2)
    if "windows" in body:
        windows(body["windows"])
    if "criticality" in body:
        integer(body["criticality"], 1, 5)


def token_change(body):
    require(("team_id" in body) != ("role" in body))
    if "team_id" in body:
        identifier(body["team_id"])
    else:
        require(body["role"] in ("feed", "scanner"))
    token(body["token"])


def plan(body):
    integer(body["slots"], 0, 1000)


def freeze(body):
    identifier(body["deployment_id"])
    integer(body["from"], body["day"])
    integer(body["until"], body["from"])


def acceptance(body):
    identifier(body["deployment_id"])
    identifier(body["advisory_id"])
    integer(body["until"], body["day"])


MUTATIONS = {
    "release": (("package", "version"), ("ecosystem", "requires"), release),
    "yank": (("package", "version"), ("ecosystem",), released_version),
    "advisory": (("advisory_id", "package", "ranges", "severity", "likelihood"), ("ecosystem",), advisory),
    "exploit": ((), ("since",), exploit),
    "amendment": ((), ("ranges", "severity"), None),
    "withdrawal": ((), (), None),
    "scan": (("packages",), (), scan),
    "change": ((), ("criticality", "windows"), change),
    "token": (("token",), ("team_id", "role"), token_change),
    "plan": (("slots",), (), plan),
    "freeze": (("deployment_id", "from", "until"), (), freeze),
    "acceptance": (("deployment_id", "advisory_id", "until"), (), acceptance),
}


def mutation(operation, body, ecosystem=None):
    required, optional, validate = MUTATIONS[operation]
    fields(body, ("day", *required), optional)
    integer(body["day"], 0)
    if operation == "amendment":
        amendment(body, ecosystem)
    elif validate is not None:
        validate(body)
