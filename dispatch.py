import json
import os
import re
from pathlib import Path
from urllib.request import HTTPRedirectHandler, Request, build_opener

REPO = "guanw/pii-repo-test"
CONTEXT = "pii-audit"
PENDING = "PII check pending"
SUCCESS = "PII check passed"
ACTIONS = {"opened", "reopened", "synchronize", "ready_for_review", "edited"}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request(url, token, data=None):
    req = Request(url, data=json.dumps(data).encode() if data is not None else None,
                  headers={"Authorization": f"Bearer {token}",
                           "Content-Type": "application/json",
                           "Accept": "application/vnd.github+json"})
    with build_opener(NoRedirect()).open(req, timeout=10) as response:
        result = response.read(2_000_001)
        if len(result) > 2_000_000:
            raise ValueError("Response too large")
        return json.loads(result) if result else None


def valid_sha(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value) is not None


def identifier(value):
    if not re.fullmatch(r"[1-9][0-9]{0,19}", str(value)):
        raise ValueError("Invalid identifier")
    return int(value)


def payload_for(event, kind, run_id, attempt):
    if event["repository"]["full_name"] != REPO:
        return None
    if kind == "merge_group" and event["action"] == "checks_requested":
        group = event["merge_group"]
        if group["base_ref"] != "refs/heads/main":
            return None
        sha, base_sha, numbers = group["head_sha"], group["base_sha"], []
    elif kind == "pull_request" and event["action"] in ACTIONS:
        pr = event["pull_request"]
        if (pr["draft"] is not False or pr["base"]["ref"] != "main"
                or pr["head"]["repo"]["full_name"] != REPO):
            return None
        sha, base_sha = pr["head"]["sha"], pr["base"]["sha"]
        numbers = [identifier(pr["number"])]
    else:
        return None
    if not valid_sha(sha) or not valid_sha(base_sha):
        raise ValueError("Invalid object ID")
    run_id, attempt = identifier(run_id), identifier(attempt)
    return {"repo": REPO, "event_kind": kind, "sha": sha, "base_sha": base_sha,
            "pr_numbers": numbers, "run_id": run_id, "attempt": attempt,
            "run_url": f"https://github.com/{REPO}/actions/runs/{run_id}"}


def set_status(api, token, sha, state, description, target_url=None):
    data = {"context": CONTEXT, "state": state, "description": description}
    if target_url:
        data["target_url"] = target_url
    return request(f"{api}/repos/{REPO}/statuses/{sha}", token, data)


def dispatch(event, kind, run_id, attempt, api, token, webhook, secret):
    payload = payload_for(event, kind, run_id, attempt)
    if payload is None:
        return False
    set_status(api, token, payload["sha"], "pending", PENDING)
    request(webhook, secret, payload)
    return True


def main():
    try:
        event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
        dispatch(event, os.environ["GITHUB_EVENT_NAME"], os.environ["GITHUB_RUN_ID"],
                 os.environ["GITHUB_RUN_ATTEMPT"], os.environ["GITHUB_API_URL"],
                 os.environ["GITHUB_TOKEN"], os.environ["DEVIN_PII_WEBHOOK_URL"],
                 os.environ["DEVIN_PII_WEBHOOK_SECRET"])
    except (OSError, TypeError, ValueError, KeyError):
        raise SystemExit("PII audit dispatch failed") from None


if __name__ == "__main__":
    main()
