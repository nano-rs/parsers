#!/usr/bin/env python3
"""OCSF-level checks for one emitted event. Driven by scripts/validate-ocsf.sh.

This is the JSON half of the OCSF gate; the bash driver owns discovery, running
`vector vrl`, and the report format. Two subcommands:

    wrap  <sample-file>
        Print the `{"message": <raw>}` event to feed `vector vrl`. A sample may
        be the raw log line, an already-wrapped {"message": ...} object, or a
        JSON record (which gets wrapped as its own raw line).

    check --parser <parser.yaml> --event <emitted.json> [--label NAME]
        Run the tree-wide consistency rules against ONE emitted event, and —
        when nano's OCSF contract validator is available — the official OCSF
        schema check too. Prints `FAIL …` / `WARN …` lines; exit 1 on any FAIL.

Why the emitted event and never a row read back from the lake: a stored row has
been through column promotion and null-stripping, and validating one produces
dozens of bogus "required attribute missing" errors.
"""

import argparse
import functools
import gzip
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
DEFAULT_OCSF_VERSION = "1.9.0"
CLASS_CATALOGS = {
    "1.9.0": HERE / "ocsf-1.9.0-classes.json",
    "1.10.0": HERE / "ocsf-1.10.0-classes.json",
}
# nano's embedded OCSF contracts (classes + objects + attribute types), verbatim
# copies of nanosiem `nanosiem-core/src/schema/ocsf_contracts/ocsf-<ver>-contract.json.gz`.
# Rule 5 walks emitted paths against the contract matching the parser's ocsf_version.
OCSF_CONTRACTS = {
    "1.9.0": HERE / "ocsf-1.9.0-contract.json.gz",
    "1.10.0": HERE / "ocsf-1.10.0-contract.json.gz",
}
# Backwards-compatible module constants for callers importing these directly.
CLASS_CATALOG = CLASS_CATALOGS[DEFAULT_OCSF_VERSION]
OCSF_CONTRACT = OCSF_CONTRACTS[DEFAULT_OCSF_VERSION]

# nano's OCSF contract validator. Not vendored — it is a nano build artifact, so
# the schema gate runs wherever it is available and is reported as SKIPPED where
# it is not. The static rules below always run.
VALIDATOR_ENV = "OCSF_VALIDATOR"


def load_yaml(path):
    import yaml

    return yaml.safe_load(pathlib.Path(path).read_text())


def find_validator():
    explicit = os.environ.get(VALIDATOR_ENV)
    if explicit and pathlib.Path(explicit).is_file():
        return explicit
    found = shutil.which("ocsf_event_validate")
    return found


def read_event(path):
    """Parse the emitted event.

    `vector vrl --print-object` leaves raw control characters (TAB in particular)
    inside strings, so a Windows PrivilegeList or any multi-line raw_data makes
    the output technically invalid JSON. That is a printer artifact, not a parser
    defect, so parse leniently and re-serialize before handing anything on.
    """
    raw = pathlib.Path(path).read_text()
    # `--print-object` renders timestamps as VRL literals t'…', not JSON.
    # Only a real timestamp literal: a bare `t'` also matches prose such as
    # "the host's ..." inside a string, and rewriting that corrupted the JSON
    # (four moat_edr samples crashed this checker, NAN-3680).
    raw = re.sub(r"(?<![\w\\])t'(\d{4}-\d{2}-\d{2}T[^']*)'", r'"\1"', raw)
    return json.loads(raw, strict=False)


def leaf_paths(obj, prefix=""):
    """Every leaf path in the event, with array indices collapsed to the parent."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            child = f"{prefix}.{key}" if prefix else key
            yield from leaf_paths(value, child)
    elif isinstance(obj, list):
        if not obj:
            yield prefix
        for item in obj:
            if isinstance(item, (dict, list)):
                yield from leaf_paths(item, prefix)
            else:
                yield prefix
    else:
        yield prefix


def _resolve_ocsf_version(version):
    v = str(version or "").strip()
    return v if v in OCSF_CONTRACTS else DEFAULT_OCSF_VERSION


@functools.lru_cache(maxsize=4)
def ocsf_contract(version=DEFAULT_OCSF_VERSION):
    path = OCSF_CONTRACTS[_resolve_ocsf_version(version)]
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        return json.load(handle)


@functools.lru_cache(maxsize=4)
def class_catalog(version=DEFAULT_OCSF_VERSION):
    path = CLASS_CATALOGS[_resolve_ocsf_version(version)]
    return json.loads(path.read_text(encoding="utf-8"))


def _free_form(attribute):
    """`json_t` and the untyped `object` carry producer-defined keys."""
    return attribute.get("type") == "json_t" or (
        attribute.get("type") == "object_t" and attribute.get("object_type") in (None, "object")
    )


def noncanonical_paths(event, class_uid, ocsf_version=DEFAULT_OCSF_VERSION):
    """Written paths that are not canonical OCSF attributes of the event's class.

    nano/spool and ClickHouse OCSF both store canonical OCSF paths and refuse
    non-canonical paths outside `unmapped.*` ("Unknown canonical OCSF field").

    The walk starts at the class's attributes and follows each object reference,
    so recursive objects (`process.parent_process.parent_process...`) cost
    O(depth). Profile binding is not checked here; gate 2 owns it. An unknown
    class (rule 4 already fails it) falls back to the attributes of every class.
    """
    contract = ocsf_contract(ocsf_version)
    objects = contract["objects"]
    classes = [c for c in contract["classes"].values() if c.get("uid") == class_uid]
    if not classes:
        classes = list(contract["classes"].values())
    top = {}
    for cls in classes:
        top.update(cls["attributes"])

    found = set()

    def walk(value, attributes, path):
        if not isinstance(value, dict):
            return
        for key, child in value.items():
            child_path = f"{path}.{key}" if path else key
            attribute = attributes.get(key)
            if attribute is None:
                found.update(leaf_paths(child, child_path))
                continue
            if _free_form(attribute) or attribute.get("type") != "object_t":
                continue
            nested = objects.get(attribute["object_type"], {}).get("attributes", {})
            items = child if isinstance(child, list) else [child]
            for item in items:
                walk(item, nested, child_path)

    walk({k: v for k, v in event.items() if k != "unmapped"}, top, "")
    return sorted(found)


def check(args):
    parser_doc = load_yaml(args.parser)
    event = read_event(args.event)
    label = args.label or pathlib.Path(args.event).name

    fails, warns = [], []

    # ---- rule 1: metadata.version matches the parser's declared ocsf_version,
    # and the declared ocsf_version is a supported contract version.
    want_version = str(parser_doc.get("ocsf_version") or "").strip()
    got_version = str(((event.get("metadata") or {}).get("version")) or "")
    if not want_version:
        fails.append("parser.yaml has no `ocsf_version` key — cannot pin metadata.version")
    else:
        if want_version not in OCSF_CONTRACTS:
            supported = ", ".join(sorted(OCSF_CONTRACTS))
            fails.append(
                f"unsupported ocsf_version {want_version!r} (supported: {supported})"
            )
        if got_version != want_version:
            fails.append(
                f"metadata.version is {got_version!r}, parser declares ocsf_version {want_version!r}"
            )

    # ---- rule 2: type_uid == class_uid * 100 + activity_id
    class_uid = event.get("class_uid")
    activity_id = event.get("activity_id")
    type_uid = event.get("type_uid")
    if isinstance(class_uid, int) and isinstance(activity_id, int) and isinstance(type_uid, int):
        expect = class_uid * 100 + activity_id
        if type_uid != expect:
            fails.append(
                f"type_uid {type_uid} != class_uid*100+activity_id ({class_uid}*100+{activity_id}={expect})"
            )
    else:
        fails.append("class_uid / activity_id / type_uid must all be present integers")

    # ---- rule 3: no UDM leakage in the emitted event
    if "udm" in event:
        fails.append("event carries a `udm` object — OCSF parsers must not emit `.udm.*`")
    if "source_type" in event:
        fails.append("event carries `source_type` — use metadata.log_source instead")

    # ---- rule 4: class_uid is a real, non-deprecated OCSF class
    catalog = class_catalog(want_version)
    classes = catalog["classes"]
    if isinstance(class_uid, int):
        entry = classes.get(str(class_uid))
        if entry is None:
            fails.append(f"class_uid {class_uid} is not an OCSF {catalog['ocsf_version']} class")
        elif entry.get("deprecated"):
            fails.append(
                f"class_uid {class_uid} ({entry.get('caption')}) is DEPRECATED in OCSF "
                f"{catalog['ocsf_version']} — pick its replacement "
                "(3001/3005 -> 3007 User Management, 3001 group edits -> 3006 Group Management)"
            )

    # ---- rule 5: every written path is a canonical OCSF attribute of the
    # event's class, or sits under unmapped.*.
    noncanonical = noncanonical_paths(event, class_uid, ocsf_version=want_version)
    if noncanonical:
        warns.append(
            f"written outside OCSF {catalog['ocsf_version']} and not under unmapped.* (search refuses these): "
            + ", ".join(noncanonical)
        )

    # ---- gate 2: the official OCSF contract, when the validator is present
    validator = find_validator()
    schema_state = "SKIPPED"
    if validator:
        proc = subprocess.run(
            [validator],
            input=json.dumps(event),
            capture_output=True,
            text=True,
        )
        lines = [ln for ln in proc.stdout.strip().splitlines() if ln.strip()]
        if not lines:
            fails.append(f"OCSF validator produced no verdict: {proc.stderr.strip()[:200]}")
        else:
            verdict = json.loads(lines[0])
            if verdict.get("parse_error"):
                fails.append(f"validator could not parse the event: {verdict['parse_error'][:200]}")
            else:
                validation = verdict["validation"]
                if validation["valid"]:
                    schema_state = "OK"
                else:
                    schema_state = "INVALID"
                    for err in validation["errors"][:8]:
                        fails.append(
                            f"OCSF {validation['schema_version']}: {err['code']} "
                            f"{err['attribute_path']} — {err['message'][:110]}"
                        )

    for line in fails:
        print(f"      FAIL {label}: {line}")
    for line in warns:
        print(f"      WARN {label}: {line}")
    if not fails:
        print(
            f"      OK   {label}: class_uid={class_uid} activity_id={activity_id} "
            f"type_uid={type_uid} schema={schema_state}"
        )
    return 1 if fails else 0


def source_checks(args):
    """Static rules that hold even for a parser that has no samples yet."""
    path = pathlib.Path(args.parser)
    doc = load_yaml(path)
    vrl = doc.get("parser_vrl") or doc.get("normalize_vrl") or ""
    fails, warns = [], []

    name = str(doc.get("name") or "")
    if not name.endswith("_ocsf"):
        warns.append(f"name {name!r} does not end in `_ocsf`")
    want_version = str(doc.get("ocsf_version") or "").strip()
    if not want_version:
        fails.append("missing `ocsf_version` key (the OCSF version this parser emits)")
    elif want_version not in OCSF_CONTRACTS:
        supported = ", ".join(sorted(OCSF_CONTRACTS))
        fails.append(
            f"unsupported `ocsf_version` {want_version!r} (supported: {supported})"
        )

    # Comments legitimately talk about `.udm.*`; assignments must not exist.
    body = "\n".join(ln for ln in vrl.splitlines() if not ln.strip().startswith("#"))
    for match in re.finditer(r"\.udm\b[^\n]*", body):
        fails.append(f"assigns/reads `.udm.*`: {match.group(0).strip()[:90]}")
    for match in re.finditer(r'(^|[^\w.])\.source_type\b|"source_type"\s*:', body, re.M):
        snippet = body[match.start() : match.start() + 80].strip().splitlines()[0]
        fails.append(f"writes `source_type` (use metadata.log_source): {snippet[:90]}")

    # type_uid == class_uid * 100 + activity_id, wherever all three are literal.
    catalog = class_catalog(doc.get("ocsf_version"))
    classes = catalog["classes"]
    # `"type_uid": 400200 + activity_id` is the correct idiom for a computed
    # uid — only a bare literal (nothing arithmetic after it) is checkable here.
    lit = lambda field: {
        int(m) for m in re.findall(field + r'"?\s*[:=]\s*(\d+)(?!\s*[\d.+*-])', body)
    }
    class_literals = lit("class_uid")
    activity_literals = lit("activity_id")
    # A parser may legitimately assign `"class_uid": class_uid` from a variable
    # it computed above — the Base Event fallback in the syslog-shaped parsers
    # does exactly that. There is then no literal to correlate against, and
    # demanding one fails a correct parser: linux_journald, routeros and zeek
    # all emit class_uid=0 / activity_id=99 / type_uid=99, which the real
    # validator accepts. Only correlate when the parser actually states its
    # class_uid literally; the per-event rule above already checks the
    # arithmetic on emitted output, which is the authoritative test.
    # A parser may assign `"class_uid": class_uid` from a variable it computed
    # above (the Base Event fallback in the syslog-shaped parsers does exactly
    # that) while still using literals on its other branches. When any such
    # dynamic assignment exists, a type_uid literal cannot be correlated
    # statically — demanding it fails correct parsers: linux_journald, routeros
    # and zeek all emit class_uid=0 / activity_id=99 / type_uid=99, which the
    # real validator accepts. The per-event rule above already checks the
    # arithmetic on emitted output, which is the authoritative test.
    dynamic_class = re.search(r'"class_uid"\s*:\s*[A-Za-z_]', body) is not None
    if class_literals and not dynamic_class:
        for literal in sorted(lit("type_uid")):
            cls, act = literal // 100, literal % 100
            if cls not in class_literals or act not in activity_literals:
                fails.append(
                    f"literal type_uid {literal} has no matching class_uid {cls} + activity_id {act} "
                    "in this parser"
                )

    for literal in sorted(class_literals):
        entry = classes.get(str(literal))
        if entry is None:
            fails.append(f"literal class_uid {literal} is not an OCSF {catalog['ocsf_version']} class")
        elif entry.get("deprecated"):
            fails.append(
                f"literal class_uid {literal} ({entry.get('caption')}) is DEPRECATED in OCSF "
                f"{catalog['ocsf_version']}"
            )

    for line in fails:
        print(f"    FAIL source: {line}")
    for line in warns:
        print(f"    WARN source: {line}")
    return 1 if fails else 0


def wrap(args):
    raw = pathlib.Path(args.sample).read_text().strip()
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict) and "message" in parsed:
            print(json.dumps(parsed))
            return 0
    except json.JSONDecodeError:
        pass
    print(json.dumps({"message": raw}))
    return 0



def inline_events(samples):
    """(index, event) for each inline sample: the event `vector vrl` runs on.

    An inline `raw` is the raw log line (validate-vrl.sh feeds it as
    `{"message": raw}`), so it is fed wrapped, even when it is JSON with its
    own top-level `message` (`wrap` would take that for a wrapper and hand the
    parser that value, not the line). `envelope: true` says the `raw` IS the
    event (a JSON object with a `message` key): it tests what a parser does
    with a non-string `.message` (null, a number, a pre-decoded object), which
    only this gate can feed. validate-vrl.sh still feeds it as a line.
    """
    for index, sample in enumerate(samples):
        raw = sample.get("raw") if isinstance(sample, dict) else sample
        if raw is None:
            continue
        line = raw if isinstance(raw, str) else json.dumps(raw)
        if isinstance(sample, dict) and sample.get("envelope") is True:
            event = json.loads(line)
            if not isinstance(event, dict) or "message" not in event:
                raise ValueError(f"inline sample {index}: `envelope: true` needs a JSON object with a `message` key")
            yield index, event
        else:
            yield index, {"message": line}


def envelope_problems(samples):
    """Inline samples whose intent is ambiguous: a `raw` that is exactly
    `{"message": <non-string>}` reads like an envelope case, but is fed as a
    line unless it says `envelope: true` (or `envelope: false` to mean the
    line). Silently feeding such a sample as a line hid every non-string
    `.message` branch from the gates (parsers#99 review P2-1)."""
    problems = []
    for index, sample in enumerate(samples):
        if not isinstance(sample, dict) or "envelope" in sample:
            continue
        raw = sample.get("raw")
        try:
            obj = json.loads(raw) if isinstance(raw, str) else raw
        except (TypeError, json.JSONDecodeError):
            continue
        if isinstance(obj, dict) and list(obj) == ["message"] and not isinstance(obj["message"], str):
            problems.append(f"inline sample {index}: raw {str(raw)[:60]!r} is a bare non-string `message`; "
                            "say `envelope: true` (feed it as the event) or `envelope: false` (feed it as a line)")
    return problems


def extract_inline(args) -> int:
    """Write a parser's inline `samples:` block out as individual .json files,
    each the event to run (see inline_events), already wrapped for `wrap`.

    `validate-vrl.sh` reads inline samples; this gate reads a sidecar
    `samples/` directory. Both are legitimate coverage, so rather than force
    one convention on 64 existing parsers, normalize the inline form into the
    shape this gate already understands.
    """
    import yaml

    doc = yaml.safe_load(pathlib.Path(args.parser).read_text()) or {}
    samples = doc.get("samples") or []
    if not samples:
        return 1
    problems = envelope_problems(samples)
    if problems:
        for problem in problems:
            print(f"FAIL {args.parser}: {problem}", file=sys.stderr)
        return 2
    out = pathlib.Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    written = 0
    try:
        for index, event in inline_events(samples):
            (out / f"inline_{index:03d}.json").write_text(json.dumps(event))
            written += 1
    except (ValueError, json.JSONDecodeError) as error:
        # Exit 2, never 1 (which validate-ocsf.sh reads as "no inline samples").
        print(f"FAIL {args.parser}: {error}", file=sys.stderr)
        return 2
    return 0 if written else 1

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_wrap = sub.add_parser("wrap")
    p_wrap.add_argument("sample")
    p_wrap.set_defaults(func=wrap)

    p_check = sub.add_parser("check")
    p_check.add_argument("--parser", required=True)
    p_check.add_argument("--event", required=True)
    p_check.add_argument("--label")
    p_check.set_defaults(func=check)

    p_source = sub.add_parser("source")
    p_source.add_argument("--parser", required=True)
    p_source.set_defaults(func=source_checks)

    # Normalizes a parser's inline `samples:` block into the sidecar shape this
    # gate reads, so both conventions in the tree get real OCSF validation.
    p_inline = sub.add_parser("extract-inline")
    p_inline.add_argument("parser")
    p_inline.add_argument("out_dir")
    p_inline.set_defaults(func=extract_inline)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
