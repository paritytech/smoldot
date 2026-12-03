#!/usr/bin/env bash
# Checks the prdoc of a PR without checking out the PR's code. With COMMENT=true, it also
# creates, updates or deletes the PR comment that explains how to fix a failure, and exits
# with 0 when the check fails: the failure is reported by check-prdoc.yml.
#
# Env: GH_TOKEN, REPO, PR_NUMBER, HEAD_REPO, HEAD_REF, HEAD_SHA, SKIP (true|false),
# COMMENT (true|false)
set -euo pipefail

MARKER='<!-- prdoc-check -->'
SCRIPTS="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPTS/../.." && pwd)"
PRDOC="prdoc/pr_$PR_NUMBER.prdoc"
WORK="$(mktemp -d)"

errors=()
missing=false
release=false

# A release PR deletes the prdoc files it turns into its CHANGELOG section. Files still
# there came from PRs merged into `main` after that, and were merged into this branch.
# The other checks don't apply to it, with or without the `no-changelog` label.
if [[ "$HEAD_REF" == release/* && "$HEAD_REPO" == "$REPO" ]]; then
    release=true
    SKIP=true
    version="X.Y.Z"
    [[ "$HEAD_REF" =~ ^release/npm-smoldot-v([0-9]+\.[0-9]+\.[0-9]+)$ ]] && version="${BASH_REMATCH[1]}"
    if ! left="$(gh api "repos/$REPO/contents/prdoc?ref=$HEAD_SHA" \
            --jq '.[] | select(.type == "file") | .name | select(test("^[^.].*\\.prdoc$"))')"; then
        errors+=("Could not list \`prdoc/\` of this PR through the GitHub API. Re-run the check.")
    elif [ -n "$left" ]; then
        files="$(printf '%s\n' "$left" | tr -c 'a-zA-Z0-9._\n-' '?' | sed 's|.*|`prdoc/&`|' | paste -sd, - | sed 's/,/, /g')"
        errors+=("This release PR still has prdoc files: $files. They come from PRs merged into \`main\` after the CHANGELOG section was written. Run this command, which adds them to the \`## $version\` section and deletes them, then commit and push:"$'\n\n  ```sh\n  '"python3 .github/scripts/prdoc.py release $version"$'\n  ```')
    fi
fi

# The PR's files are listed as `<status> <path>`. A rename also lists its old path as
# `removed`. Control characters in names become `?`, so one name can't span two lines.
if [ "$SKIP" != "true" ] && [ -z "$HEAD_REPO" ]; then
    errors+=("The repository of this PR's branch was deleted, so its files can't be read. Push the branch again from an existing fork.")
elif [ "$SKIP" != "true" ] && ! gh api --paginate "repos/$REPO/pulls/$PR_NUMBER/files" \
        --jq '.[] | "\(.status) \(.filename | gsub("[[:cntrl:]]"; "?"))",
            (select(.status == "renamed") | "removed \(.previous_filename | gsub("[[:cntrl:]]"; "?"))")' \
        > "$WORK/files"; then
    errors+=("Could not list the files of this PR through the GitHub API. Re-run the check.")
elif [ "$SKIP" != "true" ]; then
    # Whole line `<any status> wasm-node/CHANGELOG.md`.
    if grep -qx '[a-z]* wasm-node/CHANGELOG.md' "$WORK/files"; then
        errors+=("This PR edits \`wasm-node/CHANGELOG.md\`. Revert that change and put the entry in a prdoc file instead.")
    fi

    # `<status> prdoc/<name>.prdoc` directly in `prdoc/`. The name can't start with `.` or `/`,
    # which skips `prdoc/.template.prdoc` and files in subdirectories.
    grep -E '^[a-z]+ prdoc/[^./][^/]*\.prdoc$' "$WORK/files" > "$WORK/prdocs" || true
    # At least one prdoc is new in this PR. A `modified` one alone is an edit of an old entry.
    if ! grep -qE '^(added|renamed|copied) ' "$WORK/prdocs"; then
        missing=true
        errors+=("This PR adds no \`prdoc/<name>.prdoc\` file.")
    fi

    mkdir "$WORK/prdoc"
    while read -r status file; do
        name="${file#prdoc/}"
        # `$file` comes from the PR and goes into the PR comment: keep only safe characters.
        shown="$(printf '%s' "$file" | tr -c 'a-zA-Z0-9._/-' '?')"
        # Prdoc files on `main` belong to merged PRs. Release PRs delete them but skip this check.
        if [ "$status" = removed ]; then
            errors+=("\`$shown\` is deleted or renamed by this PR. It holds the changelog entry of another PR; restore it.")
            continue
        fi
        # Same rule as FILE_NAME in prdoc.py.
        if [[ ! "$name" =~ ^[a-z0-9][a-z0-9._-]*\.prdoc$ ]]; then
            errors+=("\`$shown\`: file name must match \`[a-z0-9][a-z0-9._-]*.prdoc\`.")
            continue
        fi
        # `pr_<N>.prdoc`, BASH_REMATCH[1] is N. At release, `pr_<N>.prdoc` is credited to PR N. Editing one already on `main` is allowed.
        if [[ "$status" != modified && "$name" =~ ^pr_([0-9]+)\.prdoc$ ]] && [ "${BASH_REMATCH[1]}" != "$PR_NUMBER" ]; then
            errors+=("\`$file\`: the name says PR #${BASH_REMATCH[1]}, but this is PR #$PR_NUMBER. Rename it to \`pr_$PR_NUMBER.prdoc\` or use a name without a number.")
            continue
        fi
        if ! gh api -H 'Accept: application/vnd.github.raw' \
            "repos/$HEAD_REPO/contents/$file?ref=$HEAD_SHA" > "$WORK/$file"; then
            errors+=("Could not download \`$file\` from \`$HEAD_REPO\` through the GitHub API. Re-run the check.")
            continue
        fi
        # The error is shown in a `~~~~` block: drop the temp dir from paths and any `~`.
        if ! python3 "$SCRIPTS/prdoc.py" check "$WORK/$file" 2> "$WORK/check.err" > /dev/null; then
            errors+=("\`$file\` is invalid:"$'\n\n~~~~\n'"$(sed "s|$WORK/||" "$WORK/check.err" | tr -d '~')"$'\n~~~~')
        fi
    done < "$WORK/prdocs"
fi

for e in "${errors[@]}"; do
    echo "::error::${e%%$'\n'*}"
done

existing=""
if [ "$COMMENT" = true ] && ! existing="$(gh api --paginate "repos/$REPO/issues/$PR_NUMBER/comments" \
    --jq ".[] | select(.user.login == \"github-actions[bot]\" and (.body | startswith(\"$MARKER\"))) | .id")"; then
    echo "::warning::Could not list the PR comments, the PR comment is not updated."
    exit 0
fi
existing="${existing%%$'\n'*}"

if [ ${#errors[@]} -eq 0 ]; then
    if [ -n "$existing" ] && ! gh api -X DELETE "repos/$REPO/issues/comments/$existing" > /dev/null; then
        echo "::warning::Could not delete the old PR comment."
    fi
    echo "prdoc check passed"
    exit 0
fi

{
    echo "$MARKER"
    if [ "$release" = true ]; then
        echo "### Release changelog out of date"
    else
        echo "### Changelog entry needed"
        echo
        echo "Changes to \`wasm-node/CHANGELOG.md\` are written at release time from \`prdoc/<name>.prdoc\` files added by each PR, so that PRs don't conflict on it. See [\`prdoc/README.md\`](https://github.com/$REPO/blob/main/prdoc/README.md)."
    fi
    echo
    for e in "${errors[@]}"; do
        echo "- $e"
    done
    echo
    if [ "$missing" = true ]; then
        url="$(python3 - "$ROOT/prdoc/.template.prdoc" <<'EOF'
import os, sys, urllib.parse
template = "".join(l for l in open(sys.argv[1]) if not l.startswith("#"))
q = urllib.parse.urlencode({"filename": f"prdoc/pr_{os.environ['PR_NUMBER']}.prdoc", "value": template}, quote_via=urllib.parse.quote)
head_ref = urllib.parse.quote(os.environ["HEAD_REF"])
print(f"https://github.com/{os.environ['HEAD_REPO']}/new/{head_ref}?{q}")
EOF
)"
        echo "[Create \`$PRDOC\` from the template]($url), then edit the description. Any other name works too, for example the branch name."
        echo
    fi
    [ "$release" = true ] || echo "If this PR has no user-visible change (refactor, tests, CI, docs), a maintainer can add the \`no-changelog\` label instead."
} > "$WORK/comment.md"

cat "$WORK/comment.md" >> "${GITHUB_STEP_SUMMARY:-/dev/null}"

if [ "$COMMENT" != true ]; then
    exit 1
elif [ -n "$existing" ]; then
    gh api -X PATCH "repos/$REPO/issues/comments/$existing" -F "body=@$WORK/comment.md" > /dev/null \
        || echo "::warning::Could not update the PR comment."
else
    gh api -X POST "repos/$REPO/issues/$PR_NUMBER/comments" -F "body=@$WORK/comment.md" > /dev/null \
        || echo "::warning::Could not post the PR comment."
fi
