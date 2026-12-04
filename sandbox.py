import base64
import json
import os
import sys
from pathlib import Path

from auditor import PatternJudge
from dispatch import FAILURE, PENDING, REPO, SUCCESS, payload_for, request, set_status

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
        set_status(api, token, sha, "pending", PENDING)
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
    texts = [pr["title"], pr["body"] or ""]
    files = request(f"{pr_url}/files?per_page=100", token)
    commits = request(f"{pr_url}/commits?per_page=100", token)
    if len(files) != pr["changed_files"] or len(commits) != pr["commits"]:
        raise ValueError("Incomplete candidate")
    for file in files:
        texts.extend((file["filename"], file["patch"]))
    for row in commits:
        commit = row["commit"]
        texts.extend((commit["message"], commit["author"]["email"], commit["committer"]["email"]))
    allowlist = request(f"{prefix}/contents/.pii-allowlist?ref={payload['base_sha']}", token)
    trusted = base64.b64decode(allowlist["content"]).decode()
    findings = PatternJudge(SYNTHETIC_KEY, synthetic=True).find(texts, trusted)
    latest = request(pr_url, token)
    if (latest["draft"] or latest["head"]["sha"] != sha
            or latest["body"] != pr["body"] or latest["title"] != pr["title"]):
        return
    set_status(api, token, sha, "failure" if findings else "success", FAILURE if findings else SUCCESS)


if __name__ == "__main__":
    try:
        run(sys.argv[1])
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        raise SystemExit("Audit did not complete; no passing status was published") from None
