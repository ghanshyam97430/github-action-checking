
import os
import re
import sys
import json
import base64
import urllib.request
import urllib.error
from urllib.parse import quote

API = "https://api.github.com"
TOKEN = os.environ.get("GH_AUDIT_TOKEN")

if not TOKEN:
    print("ERROR: GH_AUDIT_TOKEN is missing.")
    sys.exit(1)

HEADERS = {
    "Authorization": f"Bearer {TOKEN}",
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
    "User-Agent": "ReadOnly-GitHub-Security-Auditor",
}

findings = []
scanned_repos = 0
scanned_files = 0
failed_repos = 0


def api_get(path):
    # Only request GitHub API endpoints.
    if not path.startswith("/"):
        raise ValueError("Invalid API path")

    req = urllib.request.Request(
        API + path,
        headers=HEADERS,
        method="GET"
    )

    with urllib.request.urlopen(req, timeout=30) as response:
        return json.loads(response.read())


def report(repo, file, line, severity, category, message):
    findings.append({
        "repo": repo,
        "file": file,
        "line": line,
        "severity": severity,
        "category": category,
        "message": message
    })


def inspect_workflow(repo, path, content):
    global scanned_files
    scanned_files += 1

    lines = content.splitlines()

    # 1. Explicit permissions
    if not re.search(r"(?m)^permissions\s*:", content):
        report(
            repo, path, 1, "MEDIUM", "Permissions",
            "No workflow-level permissions block found."
        )

    if re.search(r"(?m)^\s*permissions\s*:\s*write-all\b", content):
        report(
            repo, path, 1, "HIGH", "Permissions",
            "Broad write-all permissions detected."
        )

    # 2. Third-party Actions SHA pinning
    for number, line in enumerate(lines, 1):
        match = re.search(r"^\s*uses:\s*([^\s#]+)", line)

        if not match:
            continue

        action = match.group(1)

        if action.startswith(("./", "docker://")):
            continue

        if "@" not in action:
            continue

        revision = action.rsplit("@", 1)[1]

        if not re.fullmatch(r"[a-fA-F0-9]{40}", revision):
            report(
                repo, path, number, "MEDIUM", "Actions",
                "Action is not pinned to a full commit SHA."
            )

    # 3. Detect dangerous expressions inside run blocks
    index = 0

    while index < len(lines):
        line = lines[index]

        match = re.match(r"^(\s*)run\s*:\s*(.*)$", line)

        if not match:
            index += 1
            continue

        indent = len(match.group(1))
        run_lines = []

        if match.group(2).strip():
            run_lines.append((index + 1, match.group(2)))

        index += 1

        while index < len(lines):
            current = lines[index]

            if current.strip():
                current_indent = len(current) - len(current.lstrip())

                if current_indent <= indent:
                    break

            run_lines.append((index + 1, current))
            index += 1

        for number, run_line in run_lines:
            if "${{" in run_line:
                report(
                    repo, path, number, "HIGH", "Injection",
                    "GitHub expression appears inside a run script. "
                    "Review for unsafe interpolation."
                )

            if re.search(r"\beval\b", run_line):
                report(
                    repo, path, number, "HIGH", "Injection",
                    "Potential unsafe eval usage in shell script."
                )

    # 4. Pull request security
    if re.search(r"(?m)^\s*pull_request_target\s*:", content):
        report(
            repo, path, 1, "HIGH", "Pull Request",
            "Privileged pull_request_target trigger requires review."
        )

        if re.search(
            r"github\.event\.pull_request\.(head\.(sha|ref))",
            content
        ):
            report(
                repo, path, 1, "HIGH", "Pull Request",
                "PR head reference used in privileged workflow. "
                "Review untrusted checkout and execution paths."
            )

    # 5. Potential hardcoded credentials
    secret_patterns = [
        r"\bgh[pousr]_[A-Za-z0-9]{20,}\b",
        r"\bgithub_pat_[A-Za-z0-9_]{20,}\b",
        r"\bAKIA[0-9A-Z]{16}\b",
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
        r"(?i)\b(?:password|api_key|access_token)\s*[:=]\s*['\"][^'\"]{8,}['\"]"
    ]

    for number, line in enumerate(lines, 1):
        for pattern in secret_patterns:
            if re.search(pattern, line):
                report(
                    repo, path, number, "HIGH", "Secrets",
                    "Potential hardcoded credential detected. "
                    "Value intentionally omitted."
                )
                break


def get_file_content(repo, path, branch):
    encoded_path = quote(path, safe="/")
    encoded_branch = quote(branch, safe="")

    data = api_get(
        f"/repos/{repo}/contents/{encoded_path}"
        f"?ref={encoded_branch}"
    )

    if data.get("type") != "file":
        return None

    if data.get("encoding") != "base64":
        return None

    raw = base64.b64decode(data["content"], validate=True)
    return raw.decode("utf-8", errors="replace")


def audit_repository(repo_data):
    global scanned_repos, failed_repos

    repo = repo_data["full_name"]
    branch = repo_data.get("default_branch")

    if not branch:
        return

    scanned_repos += 1

    try:
        files = api_get(
            f"/repos/{repo}/contents/.github/workflows"
        )

        if not isinstance(files, list):
            return

        for item in files:
            name = item.get("name", "")

            if (
                item.get("type") != "file"
                or not name.endswith((".yml", ".yaml"))
            ):
                continue

            path = ".github/workflows/" + name

            try:
                content = get_file_content(repo, path, branch)

                if content is not None:
                    inspect_workflow(repo, path, content)

            except Exception:
                report(
                    repo, path, 0, "INFO", "Coverage",
                    "Could not inspect workflow file."
                )

    except urllib.error.HTTPError as error:
        failed_repos += 1

        # Do not print API response bodies or credentials.
        report(
            repo, ".github/workflows/", 0, "INFO", "Coverage",
            f"Repository inspection unavailable (HTTP {error.code})."
        )

    except Exception:
        failed_repos += 1


def main():
    page = 1

    while True:
        try:
            repos = api_get(
                "/user/repos?visibility=all"
                "&affiliation=owner,collaborator,organization_member"
                "&per_page=100"
                f"&page={page}"
            )
        
        except urllib.error.HTTPError as error:
            print(
                f"GitHub API HTTP Error: {error.code}"
            )

            if error.code == 401:
                print("Token invalid, expired, or revoked.")
            elif error.code == 403:
                print(
                    "Permission denied, organization approval "
                    "required, or API rate limit reached."
                )
            elif error.code == 404:
                print("API endpoint or resource not found.")
            else:
                print("Check GitHub API access and token permissions.")

            sys.exit(1)

        except urllib.error.URLError:
            print("Network error: GitHub API could not be reached.")
            sys.exit(1)

        except Exception as error:
            print("Unexpected error:", type(error).__name__)
            sys.exit(1)


        if not repos:
            break

        for repo in repos:
            audit_repository(repo)

        if len(repos) < 100:
            break

        page += 1

    print("\n===== SECURITY AUDIT SUMMARY =====")
    print(f"Repositories scanned: {scanned_repos}")
    print(f"Workflow files scanned: {scanned_files}")
    print(f"Repositories unavailable: {failed_repos}")
    print(f"Total findings: {len(findings)}")

    counts = {
        "HIGH": 0,
        "MEDIUM": 0,
        "INFO": 0
    }

    for item in findings:
        counts[item["severity"]] += 1

    print(f"HIGH: {counts['HIGH']}")
    print(f"MEDIUM: {counts['MEDIUM']}")
    print(f"INFO: {counts['INFO']}")

    summary = os.environ.get("GITHUB_STEP_SUMMARY")

    if summary:
        with open(summary, "a", encoding="utf-8") as output:
            output.write("# GitHub Security Audit\n\n")
            output.write(f"- Repositories scanned: {scanned_repos}\n")
            output.write(f"- Workflow files scanned: {scanned_files}\n")
            output.write(f"- Unavailable repositories: {failed_repos}\n")
            output.write(f"- Total findings: {len(findings)}\n\n")

            output.write("## Severity Summary\n\n")
            for severity, count in counts.items():
                output.write(f"- {severity}: {count}\n")

            output.write("\n## Findings\n\n")

            for item in findings:
                output.write(
                    f"- **{item['severity']}** | "
                    f"{item['category']} | "
                    f"`{item['repo']}` | "
                    f"`{item['file']}:{item['line']}` | "
                    f"{item['message']}\n"
                )

    print("\nAudit completed. No repository files were modified.")


if __name__ == "__main__":
    main()
