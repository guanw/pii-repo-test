import base64
import json
import os
import sys
from pathlib import Path

from auditor import PatternJudge, commit_sources, details_markdown, diff_sources, pr_sources, status_description
from dispatch import PENDING, REPO, SUCCESS, payload_for, request, set_status

SYNTHETIC_KEY = b"local-demo-allowlist-key"


def run(mode):
    api = os.environ["GITHUB_API_URL"]
    token = os.environ["GITHUB_TOKEN"]
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
    kind = os.environ["GITHUB_EVENT_NAME"]
    payload = payload_for(event, kind, os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"])
    if payload is None:
        return
    sha = payload["sha"]
    if mode == "dispatch":
        set_status(api, token, sha, "pending", PENDING, payload["run_url"])
        print(json.dumps(payload))
        return
    if kind != "pull_request":
        raise ValueError("Merge-group membership is not available in this sandbox")

    prefix = f"{api}/repos/{REPO}"
    number, = payload["pr_numbers"]
    pr_url = f"{prefix}/pulls/{number}"
    pr = request(pr_url, token)
    if pr["draft"] or pr["head"]["sha"] != sha:
        return
    sources = pr_sources(pr)
    files = request(f"{pr_url}/files?per_page=100", token)
    commits = request(f"{pr_url}/commits?per_page=100", token)
    if len(files) != pr["changed_files"] or len(commits) != pr["commits"]:
        raise ValueError("Incomplete candidate")
    for index, file in enumerate(files, 1):
        sources.extend(diff_sources(file, index))
    for row in commits:
        sources.extend(commit_sources(row))
    allowlist = request(f"{prefix}/contents/.pii-allowlist?ref={payload['base_sha']}", token)
    trusted = base64.b64decode(allowlist["content"]).decode()
    findings = PatternJudge(SYNTHETIC_KEY, synthetic=True).find(sources, trusted)
    latest = request(pr_url, token)
    if (latest["draft"] or latest["head"]["sha"] != sha
            or latest["body"] != pr["body"] or latest["title"] != pr["title"]):
        return
    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as summary:
        summary.write(details_markdown(findings))
    description = status_description(findings) if findings else SUCCESS
    set_status(api, token, sha, "failure" if findings else "success", description, payload["run_url"])


if __name__ == "__main__":
    try:
        run(sys.argv[1])
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        raise SystemExit("Audit did not complete; no passing status was published") from None
