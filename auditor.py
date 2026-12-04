import hashlib
import hmac
import json
import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Protocol

from dispatch import REPO, identifier, request, valid_sha

WORK = {"wandb.com", "coreweave.com", "users.noreply.github.com", "noreply.github.com"}
EXAMPLE = {"example.com", "example.org", "example.net"}
PATTERNS = {
    "email": r"\b[\w.+-]+@[\w.-]+\.[a-zA-Z]{2,}\b",
    "phone": r"(?<!\d)(?:\+1[ -]?)?(?:\(\d{3}\)|\d{3})[ -]\d{3}[ -]\d{4}(?!\d)",
    "government-id": r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)",
    "payment-card": r"(?<![\w-])\d(?:[ -]?\d){12,18}(?!\d)",
    "birth-date": r'(?i)\b(?:dob|date of birth)["\s]*[:=]\s*"?([0-9-]{8,10})',
    "street-address": r"(?i)\b\d{1,5} (?:[a-z]+ ){1,4}(?:street|avenue|road|lane|drive)\b",
    "credential-shaped": r"\b(?:gh[pousr]_|github_pat_|sk_live_)[a-zA-Z0-9_]{12,}\b",
    "credential-entropy": r'(?i)\b(?:api[_ -]?key|password|access[_ -]?token)["\s]*[:=]\s*"?([a-z0-9+/_=-]{24,128})',
}
PATTERNS = {rule: re.compile(pattern) for rule, pattern in PATTERNS.items()}
CUSTOMER = re.compile(r'(?i)\b(?:customer_name|customer_org|customer_entity|customer_email)"\s*:\s*"([^"\n]+)"')
PLACEHOLDER = re.compile(r"(?i)\b(?:placeholder|example fixture|fake example)\b")
TEST_CARD = "4111111111111111"


@dataclass(frozen=True)
class Finding:
    category: str
    masked_hint: str | None = None


class Judge(Protocol):
    def find(self, texts: list[str], allowlist: str) -> list[Finding]: ...


def digits(value):
    return "".join(char for char in value if char.isascii() and char.isdigit())


def luhn(value):
    nums = [int(char) for char in digits(value)][::-1]
    return 13 <= len(nums) <= 19 and len(set(nums)) > 1 and sum(
        (n * 2 - 9 if n > 4 else n * 2) if i % 2 else n for i, n in enumerate(nums)
    ) % 10 == 0


def fingerprint(key, rule, value):
    value = value.strip()
    if rule == "email":
        local, domain = value.rsplit("@", 1)
        value = f"{local}@{domain.lower()}"
    elif rule in {"phone", "payment-card"}:
        value = digits(value)
    return hmac.new(key, f"{rule}\0{value}".encode(), hashlib.sha256).hexdigest()


class PatternJudge:
    def __init__(self, key, *, synthetic=False):
        self.key = key
        self.synthetic = synthetic

    def find(self, texts, allowlist):
        accepted = {tuple(line.split()) for line in allowlist.splitlines()
                    if re.fullmatch(r"[a-z-]+ [a-f0-9]{64}", line)}
        findings = {}
        for text in texts:
            for line in text.splitlines():
                candidates = [(rule, m.group(1) if m.lastindex else m.group())
                              for rule, pattern in PATTERNS.items() for m in pattern.finditer(line)]
                candidates.extend(("customer-data", m.group(1)) for m in CUSTOMER.finditer(line))
                for rule, value in candidates:
                    if rule == "email":
                        domain = value.rsplit("@", 1)[1].lower()
                        if domain in WORK or (domain in EXAMPLE and (
                            not self.synthetic or PLACEHOLDER.search(line)
                        )):
                            continue
                    if rule == "phone" and re.search(r"555[ -]01\d{2}$", value) and not self.synthetic:
                        continue
                    if rule == "government-id" and not self.synthetic and (
                        value.startswith(("000-", "666-", "9")) or value[4:6] == "00"
                    ):
                        continue
                    if rule == "payment-card" and (
                        not luhn(value) or (digits(value) == TEST_CARD and not self.synthetic)
                    ):
                        continue
                    if rule == "credential-entropy" and -sum(
                        p * math.log2(p) for n in Counter(value).values() if (p := n / len(value))
                    ) < 4.1:
                        continue
                    if self.key and (rule, fingerprint(self.key, rule, value)) in accepted:
                        continue
                    findings[rule] = Finding(rule)
        return list(findings.values())


def audit(payload, api, token, judge):
    kind, sha, base = payload["event_kind"], payload["sha"], payload["base_sha"]
    if payload["repo"] != REPO or not valid_sha(sha) or not valid_sha(base):
        raise ValueError("Invalid target")
    prefix = f"{api}/repos/{REPO}"
    if kind == "merge_group":
        group = request(f"{prefix}/mock-merge-groups/{sha}", token)
        if group["base_sha"] != base or group["active"] is not True:
            raise ValueError("Stale or unknown merge group")
        members = group["members"]
        if not members:
            raise ValueError("No verified group members")
    elif kind == "pull_request":
        number, = payload["pr_numbers"]
        members = {str(identifier(number)): sha}
    else:
        raise ValueError("Unsupported event")
    texts = []
    for number, member_head in members.items():
        pr_url = f"{prefix}/pulls/{identifier(number)}"
        pr = request(pr_url, token)
        if pr["draft"] is not False or pr["head"]["sha"] != member_head:
            raise ValueError("Draft or stale PR")
        texts.extend((pr["title"], pr["body"] or ""))
        if kind == "pull_request":
            files = request(f"{pr_url}/files", token)
            if len(files) != pr["changed_files"]:
                raise ValueError("Incomplete file data")
            for file in files:
                texts.extend((file["filename"], file["patch"]))
        commits = request(f"{pr_url}/commits", token)
        if len(commits) != pr["commits"]:
            raise ValueError("Incomplete commit data")
        for row in commits:
            commit = row["commit"]
            texts.extend((commit["message"], commit["author"]["email"], commit["committer"]["email"]))
    if kind == "merge_group":
        compare = request(f"{prefix}/compare/{base}...{sha}", token)
        if compare["complete"] is not True:
            raise ValueError("Incomplete candidate diff")
        for file in compare["files"]:
            texts.extend((file["filename"], file["patch"]))
    result = judge.find(texts, request(f"{prefix}/contents/.pii-allowlist?ref=main", token)["text"])
    for number, member_head in members.items():
        pr = request(f"{prefix}/pulls/{identifier(number)}", token)
        if pr["draft"] is not False or pr["head"]["sha"] != member_head:
            raise ValueError("Draft or stale PR")
    return result, sorted(int(n) for n in members)


def private_alert(sha, findings, members):
    return json.dumps({
        "links": [f"https://github.com/{REPO}/pull/{number}" for number in members],
        "candidate_sha": sha,
        "findings": [{"category": f.category, "masked_hint": f.masked_hint} for f in findings],
        "recommendation": "Remove the sensitive data, amend affected commits if needed, and retry.",
    })
