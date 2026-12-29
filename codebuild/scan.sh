#!/bin/sh
# The Tracefox scan, as a client's own AWS CodeBuild project runs it (decision 0072).
#
# This file is the source. It is published, unchanged, to the public repository tracefox-io/scan-workflow, and a
# client's buildspec fetches it by its address at a commit of that repository. Nothing in this repository runs it.
#
# It is the GitHub workflow (.github/workflows/scan.yml) and the GitLab file (gitlab/scan.yml) for CodeBuild: the
# same three scanners at the same digests, the same rules, the same upload and the same verdict. Where they say
# the same thing they say it in the same words, and tests/unit/scan-codebuild.test.ts fails if they drift apart.
#
# What it does:
#   scans   runs Gitleaks, Trivy and Semgrep over the checked-out commit and uploads their reports to the portal,
#           authenticated by a token AWS signs for the build's own role. No API key is stored anywhere.
#   asks    asks the portal for this commit's verdict and fails unless the answer is, exactly, "pass". It asks
#           even when the scan failed, so the reason a build is failed is always the portal's verdict, in words.
#
# What is different here, and why. AWS signs which account the build ran in. It does not know which repository the
# build read, or which commit. So this script says those itself, as tags on its token request, and the portal files
# the repository under the account AWS proved. The commit and the branch are the build's own word.
#
# Rules this file keeps, each checked by tests/unit/scan-codebuild.test.ts:
#   - Every image is pinned by digest, and the rules are fetched at the commit the client pinned.
#   - Nothing is installed when the build runs. jq and curl each run from their own pinned image, the way the
#     scanners do, so the build image needs only a shell, git, Docker and the AWS command line.
#   - No client code runs here: no install, no build. The scanners read files; they execute nothing.
#   - Gitleaks runs with --redact, so a secret's value never leaves the client's build (decision 0018).
#   - The raw reports live only in a temporary folder, are never printed, never kept as an artifact, and are
#     deleted when the script ends, pass or fail. What is sent is cut down first: no source line leaves the build.
#   - The token is never on a command line and never printed.
#   - The verdict fails closed: an unreachable portal, an unreadable answer or anything but "pass" fails the build.
#
# It needs a build project with privileged mode on, so it can start containers, and a role that may ask AWS for a
# token (sts:GetWebIdentityToken and sts:TagGetWebIdentityToken) in an account where outbound identity federation
# is switched on. Without either, the build fails and says so. It never reports a scan it did not do.
#
# Settings, each an environment variable the buildspec sets:
#   TRACEFOX_PORTAL_URL   the portal address Tracefox gave, starting with https://
#   TRACEFOX_REF          the commit of tracefox-io/scan-workflow this file was fetched at
#   TRACEFOX_REPOSITORY   the name the repository has in the portal
#   TRACEFOX_BRANCH       optional: the branch being built, for a build AWS does not tell the branch of
set -eu

GITLEAKS_IMAGE="ghcr.io/gitleaks/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f" # v8.30.1
TRIVY_IMAGE="ghcr.io/aquasecurity/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36" # 0.77.0
SEMGREP_IMAGE="semgrep/semgrep@sha256:b68f9b68483955b85042dac7b4533757779625a02dcf91e470da4c2df1b430be" # 1.145.0
JQ_IMAGE="ghcr.io/jqlang/jq@sha256:4f34c6d23f4b1372ac789752cc955dc67c2ae177eb1b5860b75cdc5091ce6f91" # 1.8.1
CURL_IMAGE="curlimages/curl@sha256:935d9100e9ba842cdb060de42472c7ca90cfe9a7c96e4dacb55e79e560b3ff40" # 8.17.0
# The directory the rules are mounted at inside the engine. The engine prefixes every rule id it reports with this
# name, and the portal strips exactly this prefix (SCAN_RULES_MOUNT). The same as on GitHub.
RULES_MOUNT="tracefox-rules"
# The audience the portal checks the token for (SCAN_OIDC_AUDIENCE). Not a secret.
AUDIENCE="tracefox-portal-scan"

PORTAL_URL="${TRACEFOX_PORTAL_URL:-}"
TRACEFOX_REF="${TRACEFOX_REF:-}"
case "$PORTAL_URL" in
  https://*) ;;
  *) echo "ERROR: TRACEFOX_PORTAL_URL must start with https://, so the token is never sent in the clear."; exit 1 ;;
esac
case "$TRACEFOX_REF" in
  *[!0-9a-f]*|"") echo "ERROR: TRACEFOX_REF must be a full commit of tracefox-io/scan-workflow."; exit 1 ;;
esac
[ "${#TRACEFOX_REF}" -eq 40 ] || { echo "ERROR: TRACEFOX_REF must be a full commit of tracefox-io/scan-workflow."; exit 1; }
REPOSITORY="${TRACEFOX_REPOSITORY:-}"
case "$REPOSITORY" in
  ""|[!A-Za-z0-9_]*|*[!A-Za-z0-9_.-]*)
    echo "ERROR: TRACEFOX_REPOSITORY must be the name this repository has in the Tracefox portal."; exit 1 ;;
esac
SRC="${CODEBUILD_SRC_DIR:-}"
if [ -z "$SRC" ] || [ ! -d "$SRC" ]; then
  echo "ERROR: CODEBUILD_SRC_DIR is not a folder. This script runs in an AWS CodeBuild build."; exit 1
fi
cd "$SRC"

# Outside the checked-out source, never inside it, so nothing here is scanned or counted as the repository's.
WORK=$(mktemp -d "${TMPDIR:-/tmp}/tracefox.XXXXXX")
chmod 700 "$WORK"
trap 'rm -rf "$WORK"' EXIT
me="$(id -u):$(id -g)"

# jq and curl, each from its own pinned image. They see the temporary folder and nothing else of the build.
jq() { docker run --rm -i --network none --user "$me" -v "$WORK:$WORK" "$JQ_IMAGE" "$@"; }
curl() { docker run --rm --user "$me" -v "$WORK:$WORK" "$CURL_IMAGE" "$@"; }

# The commit. AWS gives it for a source it fetched itself. Where it does not, git is asked.
commit="${CODEBUILD_RESOLVED_SOURCE_VERSION:-}"
case "$commit" in
  *[!0-9a-f]*|"") commit=$(git rev-parse HEAD 2> /dev/null || true) ;;
esac

# The branch, as a git ref. A build a pull request started is filed under the pull request, never under a branch,
# so one from a branch called "main" cannot read as the main branch itself (decision 0052). What started the build
# is asked first, so a branch written in the buildspec never overrides it. A build nobody can name the branch of
# is filed under a ref no branch can have: it is scanned and judged, and settles nothing.
branch_ref() {
  case "${CODEBUILD_WEBHOOK_TRIGGER:-}" in
    pr/*) echo "refs/pull/${CODEBUILD_WEBHOOK_TRIGGER#pr/}"; return ;;
    branch/*) echo "refs/heads/${CODEBUILD_WEBHOOK_TRIGGER#branch/}"; return ;;
    tag/*) echo "refs/tags/${CODEBUILD_WEBHOOK_TRIGGER#tag/}"; return ;;
  esac
  case "${CODEBUILD_SOURCE_VERSION:-}" in
    pr/*) echo "refs/pull/${CODEBUILD_SOURCE_VERSION#pr/}"; return ;;
    refs/heads/*|refs/tags/*) echo "$CODEBUILD_SOURCE_VERSION"; return ;;
  esac
  if [ -n "${TRACEFOX_BRANCH:-}" ]; then echo "refs/heads/${TRACEFOX_BRANCH#refs/heads/}"; return; fi
  echo "refs/codebuild/unknown"
}
ref=$(branch_ref)
# Only what AWS takes as a tag's value and the portal takes as a ref.
case "$ref" in
  *[!A-Za-z0-9._/-]*) ref="refs/codebuild/unnamed" ;;
esac
[ "${#ref}" -le 200 ] || ref="refs/codebuild/unnamed"

# The token, asked for once, when it is first needed, so it is still good after a long scan. It goes to curl in a
# file only the build can read, so it is on no command line and in no log. AWS writes into it, signed, the account
# the build ran in, and copies in the five tags, which are this build's own word.
auth() {
  [ -f "$WORK/auth" ] && return 0
  case "$commit" in
    *[!0-9a-f]*|"") echo "ERROR: The commit being built could not be read, so no token was asked for."; return 1 ;;
  esac
  if ! token=$(aws sts get-web-identity-token --audience "$AUDIENCE" --signing-algorithm ES384 \
       --duration-seconds 900 --query WebIdentityToken --output text \
       --tags "Key=repository,Value=$REPOSITORY" "Key=commit,Value=$commit" "Key=ref,Value=$ref" \
              "Key=build,Value=${CODEBUILD_BUILD_ID:-}" "Key=number,Value=${CODEBUILD_BUILD_NUMBER:-}" \
              2> "$WORK/aws.err"); then
    echo "ERROR: AWS did not give this build a token. It said:"
    head -n 3 "$WORK/aws.err" || true
    echo "The build's role needs sts:GetWebIdentityToken and sts:TagGetWebIdentityToken, and the account needs"
    echo "outbound identity federation switched on (aws iam enable-outbound-web-identity-federation)."
    return 1
  fi
  case "$token" in
    ""|None|*[!A-Za-z0-9._-]*) echo "ERROR: AWS gave no token this script can read."; return 1 ;;
  esac
  (umask 077 && printf 'Authorization: Bearer %s\n' "$token" > "$WORK/auth")
  token=""
}

scan() {
  # A build that cannot start containers, or whose containers cannot see its folders, would scan nothing and
  # call it clean. So it is tried first, and the scan stops if a container cannot read what the build wrote.
  echo ok > "$WORK/seen"
  if ! docker run --rm --network none --user "$me" -v "$WORK:/out:ro" --entrypoint cat "$CURL_IMAGE" /out/seen \
       > /dev/null 2>&1; then
    echo "ERROR: this build cannot start a container that sees its files, so nothing was scanned."
    echo "The Tracefox scan needs privileged mode switched on in the build project's environment."
    return 1
  fi

  # The code-scanning rules, from this file's own repository at the very commit the client pinned, so the
  # rules and this file can never be a version apart. If they do not arrive, the code scanner reports
  # failed below. It never reports a clean scan it did not do.
  rules_dir="$WORK/src/scan-workflow-$TRACEFOX_REF/rules"
  mkdir -p "$WORK/src"
  if curl -fsSL --retry 3 --max-time 120 -o "$WORK/rules.tgz" \
       "https://codeload.github.com/tracefox-io/scan-workflow/tar.gz/$TRACEFOX_REF"; then
    tar -xzf "$WORK/rules.tgz" -C "$WORK/src" "scan-workflow-$TRACEFOX_REF/rules" 2> /dev/null || true
  fi
  rm -f "$WORK/rules.tgz"

  # What each tool looks at, as a digest (decision 0021). See the GitHub workflow for why each part is in it.
  file_digest() { if [ -f "$1" ]; then sha256sum "$1" | cut -c1-64; else echo none; fi; }
  scope() { LC_ALL=C sort | sha256sum | cut -c1-40; }
  gitleaks_scope=$(printf '%s\n' \
    "tool=gitleaks" "mode=dir" "target=." \
    "config=$(file_digest .gitleaks.toml)" "ignore=$(file_digest .gitleaksignore)" | scope)
  trivy_scope=$(printf '%s\n' \
    "tool=trivy" "mode=fs" "target=." "scanners=vuln,misconfig" \
    "config=$(file_digest trivy.yaml)" "ignore=$(file_digest .trivyignore)" \
    "ignore-yaml=$(file_digest .trivyignore.yaml)" | scope)
  if [ -d "$rules_dir" ]; then
    rules_digest=$(find "$rules_dir" -type f -name '*.yml' -exec sha256sum {} + \
      | awk '{print $1}' | LC_ALL=C sort | sha256sum | cut -c1-40)
    rules_count=$(find "$rules_dir" -type f -name '*.yml' | wc -l | tr -d ' ')
  else
    rules_digest=""
    rules_count=0
  fi
  semgrep_scope=$(printf '%s\n' \
    "tool=semgrep" "mode=scan" "target=." "rules=$rules_digest" "count=$rules_count" \
    "config=$(file_digest .semgrepignore)" | scope)

  # What kinds of thing this repository holds, from the names of its tracked files (decision 0028).
  # Names only. No file is opened, nothing is parsed and nothing is run. Never fatal: if this cannot run,
  # the upload says nothing about what the repository holds.
  detected="" languages="" names=failed
  if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  names=$(git ls-files -z | tr '\0' '\n' | awk '
    function base(p) { n = split(p, a, "/"); return a[n] }
    function add(name, endings,  i, x, k) {
      k = split(endings, x, " "); for (i = 1; i <= k; i++) lang[x[i]] = name
    }
    BEGIN {
      add("c", "c h"); add("cpp", "cc cpp cxx hpp"); add("csharp", "cs"); add("dart", "dart")
      add("elixir", "ex exs"); add("go", "go"); add("java", "java"); add("javascript", "js jsx mjs cjs")
      add("kotlin", "kt"); add("lua", "lua"); add("perl", "pl pm"); add("php", "php"); add("python", "py")
      add("ruby", "rb"); add("rust", "rs"); add("scala", "scala"); add("svelte", "svelte")
      add("swift", "swift"); add("typescript", "ts tsx"); add("vue", "vue")
      add("clojure", "clj cljs"); add("groovy", "groovy")
      add("haskell", "hs"); add("objectivec", "m mm"); add("solidity", "sol")
    }
    {
      f = base($0); lf = tolower(f); lp = tolower($0)
      if (lf ~ /^dockerfile(\..*)?$/ || lf ~ /\.dockerfile$/ || lf == "containerfile" \
          || lf ~ /^docker-compose(\..*)?\.ya?ml$/) c["container"] = 1
      if (lp ~ /\.tf$/ || lp ~ /\.tfvars$/ || lp ~ /\.tf\.json$/ || lp ~ /\.bicep$/ \
          || lf == "cdk.json" || lf == "serverless.yml" || lf == "serverless.yaml") c["iac"] = 1
      if (lf == "package-lock.json" || lf == "pnpm-lock.yaml" || lf == "yarn.lock" \
          || lf == "requirements.txt" || lf == "poetry.lock" || lf == "pipfile.lock" \
          || lf == "go.sum" || lf == "gemfile.lock" || lf == "cargo.lock" \
          || lf == "composer.lock" || lf == "pom.xml" || lf ~ /^build\.gradle(\.kts)?$/ \
          || lf ~ /\.csproj$/ || lf == "packages.lock.json") c["library"] = 1
      # The languages, so the portal can say which of them the code rules do not cover (decision 0041).
      n = split(lf, e, "."); if (n > 1 && e[n] in lang) { c["code"] = 1; l[lang[e[n]]] = 1 }
    }
    END { for (k in c) print "kind", k; for (k in l) print "language", k }
  ') || names=failed
  fi
  list() { printf '%s\n' "$names" | awk -v want="$1" '$1 == want { print $2 }' | LC_ALL=C sort | jq -R . | jq -s -c .; }
  if [ "$names" != failed ]; then
    detected=$(list kind) || detected=""
    languages=$(list language) || languages=""
  fi

  # Gitleaks. dir mode reads the files at this commit, not the history, so removing a secret lets a
  # re-scan close the finding. --redact keeps the value on this runner. No network: it needs none.
  if docker run --rm --network none --user "$me" \
       -v "$SRC:/repo:ro" -v "$WORK:/out" -w /repo \
       "$GITLEAKS_IMAGE" dir . --redact --exit-code 0 --no-banner --log-level error \
       --report-format sarif --report-path /out/gitleaks.sarif \
     && jq -e '.runs | type == "array"' "$WORK/gitleaks.sarif" > /dev/null 2>&1; then
    gitleaks_outcome=completed
  else
    rm -f "$WORK/gitleaks.sarif"
    echo "WARNING: Gitleaks did not complete, so this commit will not count as scanned."
    gitleaks_outcome=failed
  fi

  # Trivy. Library flaws and misconfigurations (decision 0029). Its own secret scanner stays off: secrets
  # are Gitleaks' job, and Trivy's report would carry the value unredacted. --skip-check-update uses the
  # rules built into the pinned image. Network is still needed for the vulnerability database.
  warn() { echo "WARNING: $1"; }
  # A pom.xml names files kept elsewhere, and Trivy fetches them from Maven Central (decision 0073). What went
  # wrong with that is only in its debug log, and the project's own modules only in its JSON, so both are kept
  # in the work folder and the SARIF is made from the JSON. Neither is printed or sent.
  central="https://repo.maven.apache.org/"
  mirror="https://maven-central.storage-download.googleapis.com/"
  trivy_fs() {
    rm -f "$WORK/trivy.json"
    docker run --rm --user "$me" "$@" \
      -v "$SRC:/repo:ro" -v "$WORK:/out" -w /repo \
      "$TRIVY_IMAGE" fs . --scanners vuln,misconfig --skip-check-update --cache-dir /tmp/trivy --debug \
      --format json --list-all-pkgs --output /out/trivy.json 2> "$WORK/trivy.log" > /dev/null \
    && jq -e '.SchemaVersion' "$WORK/trivy.json" > /dev/null 2>&1
  }
  # Maven Central would not answer. "Not found" is an answer; a refusal, an error or no reply is not, and Trivy
  # carries on after most of those as if the file did not matter.
  unanswered() {
    grep -q '429 Too Many Requests' "$WORK/trivy.log" \
    || awk -v a="url=\"$central" -v b="url=\"$mirror" '
         /Failed to fetch/ && !/statusCode=404/ && (index($0, a) || index($0, b)) { found = 1 }
         END { exit !found }' "$WORK/trivy.log"
  }
  trivy_outcome=failed maven_incomplete=""
  if trivy_fs; then trivy_outcome=completed; fi
  if unanswered; then
    # Again from the start, with Google's public copy of Maven Central in its place. Never --offline-scan: it
    # finishes, and leaves out most of a Java project's libraries without a word.
    echo "Maven Central did not answer for every file, so the scan is running again with a mirror of it."
    mkdir -p "$WORK/maven/.m2"
    printf '%s' "<settings><mirrors><mirror><id>google-maven-central</id><mirrorOf>central</mirrorOf><url>${mirror}maven2/</url></mirror></mirrors></settings>" \
      > "$WORK/maven/.m2/settings.xml"
    trivy_outcome=failed
    if trivy_fs -e HOME=/maven -v "$WORK/maven:/maven:ro"; then trivy_outcome=completed; fi
    if unanswered; then
      trivy_outcome=failed
      warn "Trivy could not read this Java project's libraries: Maven Central and its mirror did not answer. Nothing is wrong with your change. Wait 30 minutes, then re-run this job."
    fi
  fi
  if [ "$trivy_outcome" = completed ]; then
    docker run --rm --network none --user "$me" -v "$WORK:/out" \
      "$TRIVY_IMAGE" convert --quiet --format sarif --output /out/trivy.sarif /out/trivy.json \
    && jq -e '.runs | type == "array"' "$WORK/trivy.sarif" > /dev/null 2>&1 || trivy_outcome=failed
  fi
  if [ "$trivy_outcome" = completed ]; then
    # The Maven files nobody has, less the project's own modules, which are not published anywhere. A parent in
    # the client's private repository is the usual one. Names without versions, so a new version of one is not
    # new ground.
    jq -r '.Results[]? | select(.Type == "pom") | .Packages[]?
      | select(.Relationship == "root" or .Relationship == "workspace") | .Name' "$WORK/trivy.json" \
      | LC_ALL=C sort -u > "$WORK/maven-own"
    {
      grep -oE '[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+:[^ ]* was not found in local' "$WORK/trivy.log" \
        | cut -d: -f1,2 || true
      sed -nE 's/.*Dependency version cannot be determined\..*GroupID="([A-Za-z0-9_.-]+)" ArtifactID="([A-Za-z0-9_.-]+)".*/\1:\2/p' "$WORK/trivy.log"
    } | LC_ALL=C sort -u | LC_ALL=C comm -23 - "$WORK/maven-own" > "$WORK/maven-missing"
    maven_incomplete=false
    if [ -s "$WORK/maven-missing" ]; then
      maven_incomplete=true
      # Different ground (decision 0021): a flaw this run is silent about may sit behind a file it never saw.
      trivy_scope=$({ echo "$trivy_scope"; cat "$WORK/maven-missing"; } | sha256sum | cut -c1-40)
      warn "Some Maven files could not be found, so some Java libraries were not checked. Your Tracefox report says so. The first 20:"
      head -n 20 "$WORK/maven-missing" | sed 's/^/  /'
    fi
  else
    rm -f "$WORK/trivy.sarif"
    warn "Trivy did not complete, so this commit will not count as scanned."
  fi

  # Semgrep, with rules Tracefox vendored under MIT and Apache 2.0 (decision 0030). --network none: this
  # engine needs no network, and with none it cannot reach Semgrep's registry even by accident.
  # --metrics=off for the same reason. HOME=/tmp because the engine writes a settings folder in its home.
  if [ "${rules_count:-0}" -lt 1 ]; then
    echo "WARNING: The Tracefox rules were not fetched, so the code was not scanned."
    semgrep_outcome=failed
  elif docker run --rm --network none --user "$me" -e HOME=/tmp \
       -v "$SRC:/repo:ro" \
       -v "$rules_dir:/$RULES_MOUNT:ro" \
       -v "$WORK:/out" -w /repo \
       "$SEMGREP_IMAGE" semgrep scan --config "/$RULES_MOUNT" \
       --sarif --output /out/semgrep.sarif --metrics=off --quiet --no-git-ignore \
       . \
     && jq -e '.runs | type == "array"' "$WORK/semgrep.sarif" > /dev/null 2>&1; then
    semgrep_outcome=completed
  else
    rm -f "$WORK/semgrep.sarif"
    echo "WARNING: Semgrep did not complete, so this commit will not count as scanned for code."
    semgrep_outcome=failed
  fi

  # One report per tool. A tool that did not complete says so and sends no document: that is what lets
  # the portal tell "nothing found" from "nobody looked". Only the fields the portal reads are sent
  # (decision 0039): no source line, and of a result's own message one line of Trivy's (decision 0049).
  slim='def present: with_entries(select(.value != null));
    def fixed_in: (.message.text // "") | split("\n") | map(select(startswith("Fixed Version: "))) | first;
    {version, runs: [.runs[] | (.tool.driver.name == "Trivy") as $trivy | (reduce .results[]? as $r ({}; .[$r.ruleId // ""] = true)) as $used | {
      tool: {driver: (.tool.driver | {name, version, semanticVersion, rules: [.rules[]? | select($used[.id]) | {
        id, name, helpUri,
        defaultConfiguration: ({level: .defaultConfiguration.level} | present),
        properties: ((.properties // {}) | {tags, "security-severity", cvssv3_baseScore} | present)
      } | present]} | present)},
      results: [.results[]? | {ruleId, level,
        message: (if $trivy then (fixed_in | if . then {text: .} else null end) else null end),
        locations: [.locations[0]? | values | {
        physicalLocation: {
          artifactLocation: ({uri: .physicalLocation.artifactLocation.uri} | present),
          region: ({startLine: .physicalLocation.region.startLine} | present)
        },
        message: ({text: .message.text} | present)
      }]} | present]
    }]}'
  report() {
    if [ "$2" = completed ]; then
      jq -c --arg tool "$1" --arg scope "$3" \
        "$slim"' | {tool: $tool, outcome: "completed", scopeDigest: $scope, sarif: .}' "$WORK/$1.sarif"
    else
      jq -n --arg tool "$1" '{tool: $tool, outcome: "failed"}'
    fi
  }
  # detected and languages are left out entirely when detection could not run, rather than sent as [].
  {
    report gitleaks "${gitleaks_outcome:-failed}" "$gitleaks_scope"
    report semgrep "${semgrep_outcome:-failed}" "$semgrep_scope"
    report trivy "${trivy_outcome:-failed}" "$trivy_scope"
  } | jq -c -s --argjson detected "${detected:-null}" --argjson languages "${languages:-null}" \
    --argjson maven "${maven_incomplete:-null}" \
    '{version: 1, reports: .} + ({detected: $detected, languages: $languages, mavenIncomplete: $maven} | with_entries(select(.value != null)))' \
    > "$WORK/upload.json"

  if ! auth; then
    return 1
  fi

  # Retrying is safe: the portal keys an upload on this build, so a repeat is recorded as a duplicate.
  code=$(curl -sS --retry 3 --max-time 60 -o "$WORK/response.json" -w '%{http_code}' -X POST \
    -H "@$WORK/auth" -H "Content-Type: application/json" \
    --data-binary "@$WORK/upload.json" "${PORTAL_URL%/}/api/ingest/v1/scan") || code=000
  case "$code" in
    200|202) echo "Uploaded to Tracefox: $(jq -c '{status, counts}' "$WORK/response.json" 2>/dev/null || echo ok)" ;;
    *)
      echo "ERROR: Tracefox did not accept the upload (HTTP $code). This commit will be reported as not scanned."
      jq -r '.error // empty' "$WORK/response.json" 2>/dev/null || true
      return 1 ;;
  esac
}

verdict() {
  # Fails closed. The only way out with success is an HTTP 200 whose status is exactly "pass".
  answer="$WORK/verdict.json"
  if ! auth; then
    echo "ERROR: No token from AWS, so Tracefox cannot be asked. Failing closed."
    return 1
  fi
  code=$(curl -sS --retry 3 --max-time 30 -o "$answer" -w '%{http_code}' \
    -H "@$WORK/auth" "${PORTAL_URL%/}/api/gate/v1/scan") || code=000
  status=$(jq -r 'if (.status | type) == "string" then .status else "" end' "$answer" 2>/dev/null || true)
  message=$(jq -r '.message // .error // empty' "$answer" 2>/dev/null || true)

  # The message names rule ids and file paths from the repository. It is printed as text, never run.
  printf '%s\n' "${message:-Tracefox gave no readable answer.}"

  if [ "$code" = 200 ] && [ "$status" = pass ]; then
    return 0
  fi
  if [ "$code" = 000 ]; then
    echo "ERROR: Tracefox could not be reached, so this commit cannot be shown to be safe. Failing closed."
  else
    echo "ERROR: Tracefox security check did not pass (HTTP $code, verdict '${status:-none}')."
  fi
  return 1
}

# The scan may fail and the verdict is still asked for: a commit nobody scanned is answered "not scanned",
# in the portal's own words. Only the verdict decides whether the build passes.
scan || echo "The scan did not finish. Asking Tracefox for the verdict all the same."
# The reports are deleted before anything else can go wrong. What is left is the token and the answer.
rm -rf "$WORK/src" "$WORK"/*.sarif "$WORK"/trivy.* "$WORK"/maven* "$WORK/upload.json" "$WORK/response.json"
verdict
