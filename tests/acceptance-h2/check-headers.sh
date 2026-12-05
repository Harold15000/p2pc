#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# AC-H2-11: does a deployed web app send the security headers of H2 spec §9.5? It fetches / and /index.html, and every
# PATH given, from URL with curl, and checks each answer:
#   - Content-Security-Policy: exactly the directives of §9.5, each with exactly its sources; connect-src is 'self'
#     followed by at least one relay origin, each as https://… and as wss://…, among them every --relay;
#   - X-Content-Type-Options, Referrer-Policy, Permissions-Policy, Cross-Origin-Opener-Policy and
#     Strict-Transport-Security: exactly the values of §9.5;
#   - each header sent once, on a 2xx answer (a redirect is not followed: pass the URL it points to).
#
# Usage: tests/acceptance-h2/check-headers.sh [--relay ORIGIN]... URL [PATH]...
#   URL       the web app's origin, such as https://app.example.org (http only for a local copy)
#   PATH      another path to check, starting with /, such as /pair
#   --relay   a relay origin this build must allow, such as https://relay.example.org (repeatable)
#
# Exit: 0 when every path sends every header; 1 when one does not; 2 for a usage error or a path that cannot be
# fetched. curl follows HTTPS_PROXY and NO_PROXY as usual.
set -euo pipefail

usage() {
  echo "usage: $0 [--relay ORIGIN]... URL [PATH]..." >&2
  echo "  $1" >&2
  exit 2
}

relays=()
url=""
paths=("/" "/index.html")
while [[ $# -gt 0 ]]; do
  case "$1" in
    --relay)
      [[ $# -ge 2 && -n "$2" ]] || usage "--relay needs an origin"
      [[ "$2" =~ ^https://[^/[:space:]]+/?$ ]] || usage "--relay $2: an https origin, with no path"
      relays+=("${2%/}")
      shift 2
      ;;
    -h | --help)
      sed -n '3,19p' "$0"
      exit 0
      ;;
    -*)
      usage "unknown option $1"
      ;;
    *)
      if [[ -z "$url" ]]; then
        [[ "$1" =~ ^https?://[^/[:space:]]+/?$ ]] || usage "$1: an http(s) origin, with no path"
        url="${1%/}"
      else
        [[ "$1" == /* ]] || usage "$1: a path starts with /"
        paths+=("$1")
      fi
      shift
      ;;
  esac
done
[[ -n "$url" ]] || usage "the web app's URL is missing"
command -v curl > /dev/null || usage "curl is not installed"

dump="$(mktemp)"
trap 'rm -f "$dump"' EXIT

# One value per line for each time header $1 (any case) is in the dump $2.
values_of() {
  awk -v want="$1" '
    { sub(/\r$/, "") }
    NR == 1 { next }
    {
      i = index($0, ":")
      if (i == 0) next
      if (tolower(substr($0, 1, i - 1)) != tolower(want)) next
      v = substr($0, i + 1)
      gsub(/^[ \t]+|[ \t]+$/, "", v)
      print v
    }
  ' "$2"
}

# The problems of the Content-Security-Policy $1, one per line, given the relays in $2 (separated by spaces).
csp_problems() {
  awk -v csp="$1" -v relays="$2" '
    BEGIN {
      order = "default-src script-src style-src img-src media-src font-src manifest-src worker-src frame-ancestors base-uri form-action require-trusted-types-for trusted-types"
      want["default-src"] = "'"'none'"'"
      want["script-src"] = "'"'self' 'wasm-unsafe-eval'"'"
      want["style-src"] = "'"'self'"'"
      want["img-src"] = "'"'self'"' data: blob:"
      want["media-src"] = "'"'self'"' blob:"
      want["font-src"] = "'"'self'"'"
      want["manifest-src"] = "'"'self'"'"
      want["worker-src"] = "'"'self'"'"
      want["frame-ancestors"] = "'"'none'"'"
      want["base-uri"] = "'"'none'"'"
      want["form-action"] = "'"'none'"'"
      want["require-trusted-types-for"] = "'"'script'"'"
      want["trusted-types"] = "'"'none'"'"
      n = split(csp, parts, ";")
      for (i = 1; i <= n; i++) {
        d = parts[i]
        gsub(/^[ \t]+|[ \t]+$/, "", d)
        gsub(/[ \t]+/, " ", d)
        if (d == "") continue
        sp = index(d, " ")
        name = tolower(sp ? substr(d, 1, sp - 1) : d)
        src = sp ? substr(d, sp + 1) : ""
        if (name in got) { print "the CSP has " name " twice"; continue }
        got[name] = src
        names[++count] = name
      }
      k = split(order, wanted, " ")
      for (i = 1; i <= k; i++) {
        name = wanted[i]
        if (!(name in got)) print "the CSP has no " name
        else if (got[name] != want[name]) print "the CSP'"'"'s " name " is \"" got[name] "\", not \"" want[name] "\""
      }
      for (i = 1; i <= count; i++) {
        name = names[i]
        if (!(name in want) && name != "connect-src") print "the CSP has a directive that §9.5 does not list: " name
      }
      if (!("connect-src" in got)) { print "the CSP has no connect-src"; exit }
      m = split(got["connect-src"], t, " ")
      if (t[1] != "'"'self'"'") print "the CSP'"'"'s connect-src does not start with '"'self'"'"
      relay_count = 0
      for (j = 2; j <= m; j++) {
        if (t[j] ~ /^https:\/\/[^\/]+$/) { https[substr(t[j], 9)] = 1; relay_count++ }
        else if (t[j] ~ /^wss:\/\/[^\/]+$/) { wss[substr(t[j], 7)] = 1; relay_count++ }
        else print "the CSP'"'"'s connect-src allows " t[j] ", which is no relay origin (https://… or wss://…)"
      }
      if (relay_count == 0) print "the CSP'"'"'s connect-src allows no relay origin: a build lists its relays there"
      for (h in https) if (!(h in wss)) print "the CSP'"'"'s connect-src has https://" h " without wss://" h
      for (h in wss) if (!(h in https)) print "the CSP'"'"'s connect-src has wss://" h " without https://" h
      r = split(relays, rel, " ")
      for (j = 1; j <= r; j++) {
        h = rel[j]
        sub(/^https:\/\//, "", h)
        if (!(h in https) || !(h in wss)) print "the CSP'"'"'s connect-src does not allow the relay https://" h " (as https:// and as wss://)"
      }
    }
  '
}

expected_value() {
  case "$1" in
    X-Content-Type-Options) echo "nosniff" ;;
    Referrer-Policy) echo "no-referrer" ;;
    Permissions-Policy) echo "camera=(self), microphone=(self), geolocation=(), payment=(), usb=()" ;;
    Cross-Origin-Opener-Policy) echo "same-origin" ;;
    Strict-Transport-Security) echo "max-age=31536000" ;;
  esac
}

failed=0
for path in "${paths[@]}"; do
  if ! answer="$(curl -sS --proto '=http,https' --max-time 20 -o /dev/null -D "$dump" \
    -w '%{http_code} %{redirect_url}' "$url$path")"; then
    echo "cannot fetch $url$path" >&2
    exit 2
  fi
  code="${answer%% *}"
  problems=()
  if [[ "$code" =~ ^3 ]]; then
    problems+=("HTTP $code, a redirect to ${answer#* }: pass the URL it points to")
  elif [[ ! "$code" =~ ^2 ]]; then
    problems+=("HTTP $code, not a 2xx answer")
  fi
  mapfile -t csp < <(values_of Content-Security-Policy "$dump")
  if [[ ${#csp[@]} -eq 0 ]]; then
    problems+=("no Content-Security-Policy header")
  elif [[ ${#csp[@]} -gt 1 ]]; then
    problems+=("Content-Security-Policy is sent more than once")
  else
    mapfile -t found < <(csp_problems "${csp[0]}" "${relays[*]:-}")
    problems+=("${found[@]}")
  fi
  for name in X-Content-Type-Options Referrer-Policy Permissions-Policy Cross-Origin-Opener-Policy \
    Strict-Transport-Security; do
    want="$(expected_value "$name")"
    mapfile -t got < <(values_of "$name" "$dump")
    if [[ ${#got[@]} -eq 0 ]]; then
      problems+=("no $name header")
    elif [[ ${#got[@]} -gt 1 ]]; then
      problems+=("$name is sent more than once")
    elif [[ "${got[0]}" != "$want" ]]; then
      problems+=("$name is \"${got[0]}\", not \"$want\"")
    fi
  done
  if [[ ${#problems[@]} -eq 0 ]]; then
    echo "ok   $path: the headers of H2 §9.5"
  else
    failed=1
    for problem in "${problems[@]}"; do
      echo "FAIL $path: $problem"
    done
  fi
done
if [[ $failed -ne 0 ]]; then
  echo "$url does not send the headers of H2 §9.5 on every path" >&2
  exit 1
fi
echo "$url sends the headers of H2 §9.5 on ${#paths[@]} paths"
