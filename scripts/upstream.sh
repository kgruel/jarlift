#!/usr/bin/env bash
# DESC: Report what changed in yt-dlp's cookies.py since the last review (--reviewed <commit> records one)
source "$(dirname "$0")/lib/dev.sh"

UPSTREAM="yt-dlp/yt-dlp"
FILE="yt_dlp/cookies.py"
REVIEWED="$PROJECT_ROOT/scripts/ytdlp-cookies-reviewed"
LABEL="ytdlp-cookies"
MAX_DIFF_BYTES=50000 # an issue holds 65536 characters

is_commit() { [[ "$1" =~ ^[0-9a-f]{40}$ ]]; }

file_at() { gh api "repos/$UPSTREAM/contents/$FILE?ref=$1" -H "Accept: application/vnd.github.raw"; }

# The commit subjects are in a code block, so a name or number in one notifies nobody.
report() {
    local old="$1" new="$2" diff="$3"
    cat <<END
yt-dlp changed \`$FILE\` since jarlift last reviewed it.
[Compare on GitHub](https://github.com/$UPSTREAM/compare/$old...$new)

~~~~text
$(gh api "repos/$UPSTREAM/commits?path=$FILE&per_page=100" \
        --jq ".[:(map(.sha) | index(\"$old\"))][] | \"\\(.sha[0:8]) \\(.commit.committer.date[0:10]) \\(.commit.message | split(\"\\n\")[0])\"")
~~~~

1. Read the diff. What matters to jarlift: store paths, keyring names and commands, key derivation, how a
   value is decrypted, the SQL and its columns, the unit of an expiry, and Safari's format. Windows,
   containers, and the parsing of cookie strings do not.
2. Change jarlift if it needs it. Before a release, run \`./dev live\` against a real browser.
3. Run \`./dev upstream --reviewed $new\`, and close this issue with the commit.

~~~~diff
$(head -c "$MAX_DIFF_BYTES" "$diff" | iconv -c -f UTF-8 -t UTF-8)
~~~~
END
    if [ "$(wc -c < "$diff")" -gt "$MAX_DIFF_BYTES" ]; then
        echo "The diff is cut short. The link above has all of it."
    fi
}

# One open issue at a time: a second change updates it, and the comment is what notifies.
open_issue() {
    local title="$1" body="$2" repo="$GITHUB_REPOSITORY" open number
    open="$(gh issue list -R "$repo" --label "$LABEL" --state open --json number,title --jq '.[] | "\(.number) \(.title)"')"
    open="${open%%$'\n'*}"
    number="${open%% *}"
    if [ -z "$open" ]; then
        gh label create "$LABEL" -R "$repo" --force --description "yt-dlp changed its cookie module"
        gh issue create -R "$repo" --title "$title" --body-file "$body" --label "$LABEL" --assignee "${repo%%/*}"
    elif [ "${open#* }" = "$title" ]; then
        echo "already reported in #$number"
    else
        gh issue edit "$number" -R "$repo" --title "$title" --body-file "$body"
        gh issue comment "$number" -R "$repo" --body "It changed again. The description now covers everything since the last review."
    fi
}

main() {
    local old new
    if [ "${1:-}" = "--reviewed" ]; then
        is_commit "${2:-}" || { echo "usage: ./dev upstream --reviewed <the full commit the report names>" >&2; exit 2; }
        echo "$2" > "$REVIEWED"
        echo "recorded $2"
        return
    fi
    old="$(cat "$REVIEWED")"
    new="$(gh api "repos/$UPSTREAM/commits?path=$FILE&per_page=1" --jq '.[0].sha')"
    is_commit "$new" || { echo "GitHub gave no commit for $FILE" >&2; exit 1; }

    WORK="$(mktemp -d)"
    trap 'rm -rf "$WORK"' EXIT
    file_at "$old" > "$WORK/reviewed.py"
    file_at "$new" > "$WORK/current.py"
    if cmp -s "$WORK/reviewed.py" "$WORK/current.py"; then
        echo "yt-dlp's cookies.py is as reviewed (${old:0:8})"
        return
    fi
    (cd "$WORK" && diff -u reviewed.py current.py > changes.diff) || [ $? -eq 1 ]
    report "$old" "$new" "$WORK/changes.diff" > "$WORK/report.md"
    if [ "${1:-}" = "--issue" ]; then
        open_issue "yt-dlp changed cookies.py (${new:0:8})" "$WORK/report.md"
    else
        cat "$WORK/report.md"
    fi
}

main "$@"
