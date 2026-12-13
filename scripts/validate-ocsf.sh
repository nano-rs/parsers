#!/usr/bin/env bash
# Validate the OCSF parser tree (parsers-ocsf/).
#
# Companion to validate-vrl.sh, not a replacement. validate-vrl.sh proves a
# parser COMPILES and does not abort; this proves the record it emits is a
# legal, queryable OCSF event for the OCSF version the parser declares.
#
# Two gates per sample:
#   Gate 1  VRL — `vector vrl` compiles AND RUNS the program on the sample.
#                 A program that compiles but aborts on real input drops every
#                 event it touches; that is a hard failure here.
#   Gate 2  OCSF — the EMITTED event is checked against nano's OCSF contract
#                 (when the validator binary is available) plus the tree-wide
#                 consistency rules below, which always run.
#
# Tree-wide consistency rules (scripts/ocsf_event_checks.py):
#   - metadata.version equals the parser's own `ocsf_version` key
#   - type_uid == class_uid * 100 + activity_id
#   - the parser never writes `.udm.*` or `source_type`
#   - class_uid is a real, NON-DEPRECATED class in that OCSF version
#     (1.9 deprecated 3001 Account Change and 3005 User Access Management in
#      favour of 3007 User Management / 3006 Group Management)
#   - every path written is a canonical OCSF attribute of the event's class
#     (for the parser's declared OCSF version: 1.9.0 or 1.10.0) or sits under
#     `unmapped.*`; anything else is reported, because nano search refuses
#     non-canonical paths
#   - nano/etch Gate 1 VRL safety (scripts/validate_etch_safety.py): no blocked
#     stdlib calls and no `abort` statements so parsers load cleanly in nano/spool
#
# Samples live BESIDE the parser:  parsers-ocsf/<source>/samples/*.json
# Each file is a raw log line, or a {"message": "<raw line>"} wrapper. Cover
# every branch — one sample per event type the source emits. A parser with no
# samples is reported as UNVALIDATED rather than failing the run, so a tree that
# is still being filled in stays checkable.
#
# Usage:
#   scripts/validate-ocsf.sh                          # whole parsers-ocsf/ tree
#   scripts/validate-ocsf.sh <file-with-parser-paths> # like validate-vrl.sh
#   scripts/validate-ocsf.sh parsers-ocsf/apache/parser.yaml [...]
#
# The OCSF contract binary is a nano build artifact and is not vendored here.
# Point OCSF_VALIDATOR at it (or put `ocsf_event_validate` on PATH) to run
# gate 2's schema half. In CI (or with OCSF_VALIDATOR_REQUIRED=1) a missing
# validator FAILS the gate (NAN-3680). Locally the pinned binary is fetched
# (scripts/fetch-ocsf-validator.sh, cached) and run, in a linux/amd64 container
# when the host is not linux x86_64; only when that cannot work (no token, no
# Docker) is the schema half SKIPPED, loudly.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHECKS="$REPO_ROOT/scripts/ocsf_event_checks.py"

FAIL=0
PASS=0
UNVALIDATED=0
UNVALIDATED_NAMES=""
UNQUERYABLE=0

# One private scratch directory per run, removed on any exit. The per-parser
# files live inside it under fixed names. `mktemp` is never given a template
# with a suffix after the X's (e.g. /tmp/ocsf_vrl_XXXXXXXXXX.vrl): BSD mktemp
# (macOS) does not fill in such a template, so it created that literal path and
# the second parser of a run died with "File exists", and two concurrent runs
# shared the same file. A plain `mktemp -d` template works on GNU and BSD.
WORK="$(mktemp -d "${TMPDIR:-/tmp}/validate_ocsf.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

# ---- work out which parsers to check -------------------------------------
PARSERS=()
if [ "$#" -eq 0 ]; then
    while IFS= read -r line; do PARSERS+=("$line"); done < <(
        find "$REPO_ROOT/parsers-ocsf" -name parser.yaml | sort
    )
elif [ "$#" -eq 1 ] && [ -f "$1" ] && [ "$(basename "$1")" != "parser.yaml" ]; then
    # A file listing parser paths, one per line — same contract as validate-vrl.sh
    while IFS= read -r line; do
        [ -z "$line" ] && continue
        [ ! -f "$line" ] && continue
        case "$line" in parsers-ocsf/*|*/parsers-ocsf/*) PARSERS+=("$line") ;; esac
    done < "$1"
else
    # A parser directory means its parser.yaml. A path that is neither FAILS:
    # skipping it silently made a run that checked nothing report a pass.
    for arg in "$@"; do
        if [ -d "$arg" ] && [ -f "$arg/parser.yaml" ]; then
            PARSERS+=("$arg/parser.yaml")
        elif [ -f "$arg" ]; then
            PARSERS+=("$arg")
        else
            echo "ERROR: $arg is not a parser.yaml or a parser directory." >&2
            exit 1
        fi
    done
fi

if [ "${#PARSERS[@]}" -eq 0 ]; then
    echo "No parsers-ocsf/ parsers to validate."
    exit 0
fi

# Locally, fetch the pinned validator instead of skipping gate 2 (a local pass
# with it skipped hid schema failures CI then caught). The token is
# OCSF_VALIDATOR_TOKEN or, when gh is logged in, gh's own. The binary is linux
# x86_64: on any other host it runs in a throwaway linux/amd64 container (no
# network, the binary mounted read-only) kept for this run only.
# OCSF_VALIDATOR_AUTO=0 turns this off.
VALIDATOR_BASE_IMAGE="debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc"
if ! { [ -n "${OCSF_VALIDATOR:-}" ] && [ -x "${OCSF_VALIDATOR}" ]; } && ! command -v ocsf_event_validate >/dev/null 2>&1 \
    && [ -z "${CI:-}" ] && [ "${OCSF_VALIDATOR_AUTO:-1}" != "0" ]; then
    want_sha=$(sed -n 's/^sha256=//p' "$REPO_ROOT/scripts/ocsf-validator.lock")
    cache="${XDG_CACHE_HOME:-$HOME/.cache}/nano-parsers/ocsf-validator-${want_sha:0:12}"
    if [ ! -x "$cache/ocsf_event_validate" ]; then
        token="${OCSF_VALIDATOR_TOKEN:-$(gh auth token 2>/dev/null || true)}"
        OCSF_VALIDATOR_TOKEN="$token" bash "$REPO_ROOT/scripts/fetch-ocsf-validator.sh" "$cache" >/dev/null 2>"$WORK/fetch.err" \
            || echo "OCSF contract validator: fetch failed ($(head -1 "$WORK/fetch.err"))"
    fi
    if [ -x "$cache/ocsf_event_validate" ]; then
        if [ "$(uname -sm)" = "Linux x86_64" ]; then
            export OCSF_VALIDATOR="$cache/ocsf_event_validate"
        elif docker info >/dev/null 2>&1; then
            vname="ocsf-validate-$$"
            if docker run -d --rm --name "$vname" --platform linux/amd64 --network none \
                -v "$cache:/v:ro" "$VALIDATOR_BASE_IMAGE" sleep 86400 >/dev/null 2>"$WORK/docker.err"; then
                trap 'docker rm -f "$vname" >/dev/null 2>&1; rm -rf "$WORK"' EXIT
                printf '#!/bin/sh\nexec docker exec -i %s /v/ocsf_event_validate "$@"\n' "$vname" > "$WORK/ocsf_event_validate"
                chmod +x "$WORK/ocsf_event_validate"
                export OCSF_VALIDATOR="$WORK/ocsf_event_validate"
            else
                echo "OCSF contract validator: container failed ($(head -1 "$WORK/docker.err"))"
            fi
        fi
    fi
fi

if { [ -n "${OCSF_VALIDATOR:-}" ] && [ -x "${OCSF_VALIDATOR}" ]; } || command -v ocsf_event_validate >/dev/null 2>&1; then
    echo "OCSF contract validator: available (gate 2 schema check ENABLED)"
elif [ "${OCSF_VALIDATOR_SKIP_REASON:-}" = "fork" ]; then
    # A fork PR cannot read the private validator secret. Its gate 2 schema half
    # is skipped, loudly, and the merge to main/ocsf-1.9 re-runs it with the
    # secret (validate-parsers.yml `push`), so nothing lands unchecked.
    echo "OCSF contract validator: SKIPPED (fork) — fork PRs cannot read the pinned"
    echo "validator; the post-merge run on main/ocsf-1.9 enforces it."
    if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
        echo "⚠️ Gate 2 OCSF schema check: skipped (fork). Enforced on the post-merge run." >> "$GITHUB_STEP_SUMMARY"
    fi
elif [ -n "${CI:-}" ] || [ "${OCSF_VALIDATOR_REQUIRED:-}" = "1" ]; then
    # NAN-3680: without the schema half, a parser can emit rows nano's lake
    # refuses (azure_monitor 1.0.0 lost every unregistered-device sign-in).
    # CI must never pass gate 2 with it skipped.
    echo "ERROR: OCSF contract validator not found (OCSF_VALIDATOR unset or not executable)." >&2
    echo "Gate 2's schema half is mandatory in CI: it is the same check nano's lake" >&2
    echo "enforces, and a parser that fails it loses rows silently. See" >&2
    echo "scripts/fetch-ocsf-validator.sh." >&2
    exit 1
else
    echo "WARNING: OCSF contract validator not found — gate 2's schema half is SKIPPED."
    echo "Rows that fail it are REFUSED by nano's lake. Set OCSF_VALIDATOR (see"
    echo "scripts/fetch-ocsf-validator.sh) before trusting a local pass. CI requires it."
fi
echo ""

for parser_file in "${PARSERS[@]}"; do
    [ -f "$parser_file" ] || continue
    parser_dir="$(dirname "$parser_file")"
    parser_name=$(yq '.name' "$parser_file")
    ocsf_version=$(yq '.ocsf_version // "unset"' "$parser_file")

    echo "─────────────────────────────────────────"
    echo "Validating: $parser_name ($parser_file)  ocsf_version=$ocsf_version"
    echo "─────────────────────────────────────────"

    parser_failed=0

    # ---- static source rules (run even with zero samples) ----
    if ! python3 "$CHECKS" source --parser "$parser_file"; then
        parser_failed=1
    fi

    vrl_program=$(yq '.parser_vrl' "$parser_file")
    if [ -z "$vrl_program" ] || [ "$vrl_program" = "null" ]; then
        echo "    FAIL source: no parser_vrl field"
        FAIL=$((FAIL + 1))
        continue
    fi
    vrl_file="$WORK/program.vrl"
    printf '%s\n' "$vrl_program" > "$vrl_file"
    if ! python3 "$REPO_ROOT/scripts/validate_etch_safety.py" --vrl-file "$vrl_file"; then
        parser_failed=1
    fi

    # ---- samples ----
    # Two conventions exist in this tree and BOTH are real coverage:
    #   sidecar : parsers-ocsf/<source>/samples/*.json
    #   inline  : a `samples:` block in parser.yaml (what validate-vrl.sh reads)
    # Reading only the sidecar form left 50 of 64 parsers OCSF-unvalidated while
    # they were in fact sample-covered — the gate reported a coverage gap that
    # did not exist, and missed schema errors in the parsers it skipped.
    samples=()
    if [ -d "$parser_dir/samples" ]; then
        while IFS= read -r s; do samples+=("$s"); done < <(
            find "$parser_dir/samples" -name '*.json' | sort
        )
    fi
    # Inline samples are validated too, always: a sidecar file must never take
    # a parser's inline corpus out of the gate.
    inline_dir="$WORK/inline"
    rm -rf "$inline_dir"
    mkdir "$inline_dir"
    # Exit 1 = no inline samples. Anything else (an ambiguous or malformed
    # `envelope` sample) fails the parser: dropping its inline corpus quietly
    # would take it out of the gate.
    inline_rc=0
    python3 "$CHECKS" extract-inline "$parser_file" "$inline_dir" 2>"$WORK/inline.err" || inline_rc=$?
    if [ "$inline_rc" -eq 0 ]; then
        while IFS= read -r s; do samples+=("$s"); done < <(
            find "$inline_dir" -name '*.json' | sort
        )
    elif [ "$inline_rc" -ne 1 ]; then
        echo "    FAIL inline samples: $(head -3 "$WORK/inline.err")"
        parser_failed=1
    fi

    if [ "${#samples[@]}" -eq 0 ]; then
        echo "    UNVALIDATED: no samples — add parsers-ocsf/$(basename "$parser_dir")/samples/*.json or a samples: block"
        UNVALIDATED=$((UNVALIDATED + 1))
        UNVALIDATED_NAMES="${UNVALIDATED_NAMES}${parser_name} "
        if [ "$parser_failed" -eq 1 ]; then FAIL=$((FAIL + 1)); fi
        continue
    fi

    for sample in "${samples[@]}"; do
        label="$(basename "$sample")"
        event_file="$WORK/event.json"
        python3 "$CHECKS" wrap "$sample" > "$event_file"

        out_file="$WORK/out.json"
        # `vector vrl` exits 0 even when the program aborts at runtime, so the
        # exit code is not the signal — an aborted run emits no object at all.
        if ! vector vrl --input "$event_file" --program "$vrl_file" 2>/dev/null \
             | grep -v "INFO vector" | tail -1 > "$out_file"; then
            :
        fi
        if [ ! -s "$out_file" ] || ! head -c1 "$out_file" | grep -q '{'; then
            echo "      FAIL $label: [VRL] program aborted or emitted no object — the parser would DROP this event"
            vector vrl --input "$event_file" --program "$vrl_file" 2>&1 \
                | grep -v "INFO vector" | grep -v '^\s*$' | head -3 | sed 's/^/             /'
            parser_failed=1
        else
            # The checker's own exit status matters: `|| true` here once hid a
            # JSONDecodeError traceback on four moat_edr samples while the
            # parser still reported PASS (NAN-3680). A crash is an unchecked
            # sample, so it fails the parser.
            check_rc=0
            check_out=$(python3 "$CHECKS" check --parser "$parser_file" --event "$out_file" --label "$label" 2>&1) || check_rc=$?
            echo "$check_out"
            if echo "$check_out" | grep -q "FAIL "; then parser_failed=1; fi
            if [ "$check_rc" -ne 0 ] && ! echo "$check_out" | grep -q "FAIL "; then
                echo "      FAIL $label: [checker] exited $check_rc without a verdict — the sample was NOT validated"
                parser_failed=1
            fi
            if echo "$check_out" | grep -qE "WARN .*written outside OCSF [0-9]+\.[0-9]+"; then
                UNQUERYABLE=$((UNQUERYABLE + 1))
            fi
        fi
    done

    if [ "$parser_failed" -eq 1 ]; then
        FAIL=$((FAIL + 1))
        echo "    RESULT: FAIL (${#samples[@]} sample(s))"
    else
        PASS=$((PASS + 1))
        echo "    RESULT: PASS (${#samples[@]} sample(s))"
    fi
done

echo ""
echo "═══════════════════════════════════════"
echo "Results: $PASS passed, $FAIL failed, $UNVALIDATED unvalidated (no samples)"
echo "Samples writing non-canonical paths outside unmapped.*: $UNQUERYABLE"
echo "═══════════════════════════════════════"

# A parser with no samples is not "fine" — it is unproven. Name them so the gap
# stays visible rather than reading as coverage.
if [ "$UNVALIDATED" -gt 0 ]; then
    echo ""
    echo "$UNVALIDATED parser(s) have no samples/ and were only source-checked:"
    echo "  $UNVALIDATED_NAMES" | fold -s -w 76 | sed 's/^/  /'
    echo "  These are NOT verified to emit a valid OCSF event."
fi

if [ "$FAIL" -gt 0 ]; then
    echo ""
    echo "Blocking merge — fix the OCSF errors above."
    exit 1
fi

echo ""
echo "All OCSF parsers valid. Clear to merge."
exit 0
