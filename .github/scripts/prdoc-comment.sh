#!/usr/bin/env bash
# Finds the open PR whose head is the commit check-prdoc ran on, then runs check-prdoc.sh
# on it with COMMENT=true. The PR's details come from the API, not from the check-prdoc run.
#
# Env: GH_TOKEN, REPO, HEAD_OWNER, HEAD_BRANCH, HEAD_SHA
set -euo pipefail

if [[ ! "$HEAD_SHA" =~ ^[0-9a-f]{40}$ ]]; then
    echo "::error::Unexpected head commit."
    exit 1
fi

pr="$(gh api -X GET "repos/$REPO/pulls" -f state=open -f "head=$HEAD_OWNER:$HEAD_BRANCH" \
    --jq "[.[] | select(.head.sha == \"$HEAD_SHA\")] | first // empty")"
if [ -z "$pr" ]; then
    echo "No open PR has this head commit, it was probably pushed to again. Nothing to do."
    exit 0
fi

PR_NUMBER="$(jq -r '.number' <<< "$pr")"
HEAD_REPO="$(jq -r '.head.repo.full_name // ""' <<< "$pr")"
HEAD_REF="$(jq -r '.head.ref' <<< "$pr")"
SKIP="$(jq -r 'any(.labels[]; .name == "no-changelog") or .user.login == "dependabot[bot]"' <<< "$pr")"
COMMENT=true
export PR_NUMBER HEAD_REPO HEAD_REF SKIP COMMENT
exec "$(dirname "$0")/check-prdoc.sh"
