#!/usr/bin/env bash
# Run the dependent-corpus A/B parity harness (Ruby lane vs native lane).
# Requires a copy of each dependent repository and a lutaml checkout:
#   LUTAML_RUBY_LIB=/path/to/lutaml/lib \
#   LUTAML_RS_LIB=/path/to/lutaml-rs-extension/lib \
#   DEPENDENT_ROOT=/path/to/repos \
#   runners/corpora/run_ab.sh
set -u
here="$(cd "$(dirname "$0")/../.." && pwd)"
deps="${DEPENDENT_ROOT:-/Users/mulgogi/src}"
load=()
[ -n "${LUTAML_RUBY_LIB:-}" ] && load+=("-I${LUTAML_RUBY_LIB}")
[ -n "${LUTAML_RS_LIB:-}" ] && load+=("-I${LUTAML_RS_LIB}")

repo_for() {
  case "$1" in
    xmi) echo "${deps}/lutaml/xmi" ;;
    sts) echo "${deps}/mn/sts-ruby" ;;
    mml) echo "${deps}/plurimath/mml" ;;
    niso) echo "${deps}/mn/niso-jats" ;;
    unitsml) echo "${deps}/unitsml/unitsml-ruby" ;;
    expressir) echo "${deps}/lutaml/expressir" ;;
    glossarist) echo "${deps}/glossarist/glossarist-ruby" ;;
    ammitto) echo "${deps}/ammitto/ammitto" ;;
  esac
}
mode_for() {
  case "$1" in niso|ammitto) echo plain ;; *) echo bundle ;; esac
}
mkdir -p "${AB_OUT_DIR:-/tmp/lutaml-ab-results}"
outdir="${AB_OUT_DIR:-/tmp/lutaml-ab-results}"
status=0
for corpus in xmi sts mml niso unitsml expressir glossarist ammitto; do
  repo=$(repo_for "$corpus")
  mode=$(mode_for "$corpus")
  for lane in ruby native; do
    out="${outdir}/${corpus}-${lane}.json"
    err="${outdir}/${corpus}-${lane}.err"
    if [ "$mode" = bundle ]; then
      (cd "$repo" && AB_CORPUS="$corpus" AB_REPO="$repo" AB_LANE="$lane" \
        bundle exec ruby "${load[@]}" "$here/runners/corpora/ab_parity.rb") \
        > "$out" 2> "$err"
    else
      (cd "$repo" && AB_CORPUS="$corpus" AB_REPO="$repo" AB_LANE="$lane" \
        ruby "${load[@]}" "$here/runners/corpora/ab_parity.rb") \
        > "$out" 2> "$err"
    fi
    if [ ! -s "$out" ]; then
      echo "${corpus} ${lane}: FAILED $(tail -1 "$err")" >&2
      status=1
    fi
  done
  if python3 - "$outdir" "$corpus" <<'PY'
import json, sys
outdir, corpus = sys.argv[1], sys.argv[2]
ruby = json.load(open(f"{outdir}/{corpus}-ruby.json"))
native = json.load(open(f"{outdir}/{corpus}-native.json"))
raise SystemExit(0 if ruby["results"] == native["results"] else 1)
PY
  then echo "${corpus}: PASS"; else echo "${corpus}: MISMATCH" >&2; status=1; fi
done
exit "$status"
