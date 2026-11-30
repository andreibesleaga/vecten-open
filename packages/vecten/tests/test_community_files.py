import re
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[3]
FORMS = REPO / ".github" / "ISSUE_TEMPLATE"


def test_community_files_exist():
    for name in ("CODE_OF_CONDUCT.md", "SECURITY.md", "CHANGELOG.md", "CONTRIBUTING.md"):
        assert (REPO / name).is_file(), name
    assert (REPO / ".github" / "pull_request_template.md").is_file()


def test_issue_forms_parse():
    for name in ("bug.yml", "feature.yml"):
        form = yaml.safe_load((FORMS / name).read_text())
        assert form["name"] and form["description"], name
        assert isinstance(form["body"], list) and form["body"], name
    config = yaml.safe_load((FORMS / "config.yml").read_text())
    assert config["blank_issues_enabled"] is False
    assert any("discussions" in link["url"] for link in config["contact_links"])


def test_code_of_conduct_names_a_contact():
    assert "@m-puchala" in (REPO / "CODE_OF_CONDUCT.md").read_text()


def test_changelog_has_the_first_release():
    assert "## [0.1.0]" in (REPO / "CHANGELOG.md").read_text()


def test_ci_declares_read_only_permissions():
    workflow = yaml.safe_load((REPO / ".github" / "workflows" / "ci.yml").read_text())
    assert workflow["permissions"] == {"contents": "read"}


def test_ci_type_checks_everything_with_no_baseline():
    workflow = yaml.safe_load((REPO / ".github" / "workflows" / "ci.yml").read_text())
    runs = [step.get("run", "") for step in workflow["jobs"]["lint"]["steps"]]
    assert "uv run ty check" in runs
    assert not any("baseline" in run for run in runs)
    assert not (REPO / ".ty-baseline.json").exists()


def _ci_jobs():
    return yaml.safe_load((REPO / ".github" / "workflows" / "ci.yml").read_text())["jobs"]


def _runs(job):
    return "\n".join(step.get("run", "") for step in job["steps"])


def test_ci_requires_the_secrets_scan_and_the_dependency_audit():
    assert {"secrets", "audit"} <= set(_ci_jobs()["required"]["needs"])


def test_the_secrets_scan_runs_a_checksum_verified_gitleaks_over_the_change_only():
    job = _ci_jobs()["secrets"]
    (install,) = [s for s in job["steps"] if "GITLEAKS_SHA256" in s.get("env", {})]
    assert re.fullmatch(r"[0-9a-f]{64}", install["env"]["GITLEAKS_SHA256"])
    assert re.fullmatch(r"\d+\.\d+\.\d+", install["env"]["GITLEAKS_VERSION"])
    assert "sha256sum --check --strict" in install["run"]
    runs = _runs(job)
    assert '--log-opts="$base..$GITHUB_SHA"' in runs
    assert "--redact" in runs
    (checkout,) = [s for s in job["steps"] if "actions/checkout@" in s.get("uses", "")]
    assert checkout["with"] == {"fetch-depth": 0, "persist-credentials": False}


def test_the_dependency_audit_reads_the_lock_with_a_pinned_uv():
    job = _ci_jobs()["audit"]
    (setup,) = [s for s in job["steps"] if "astral-sh/setup-uv@" in s.get("uses", "")]
    assert re.fullmatch(r"\d+\.\d+\.\d+", setup["with"]["version"])
    assert "uv audit --locked --preview-features audit-command" in _runs(job)


def test_codeql_analyses_python_and_the_workflows_with_pinned_actions():
    text = (REPO / ".github" / "workflows" / "codeql.yml").read_text()
    workflow = yaml.safe_load(text)
    assert workflow["permissions"] == {"contents": "read"}
    (job,) = workflow["jobs"].values()
    assert job["permissions"] == {"contents": "read", "security-events": "write"}
    assert job["strategy"]["matrix"]["language"] == ["python", "actions"]
    uses = re.findall(r"uses: (\S+)", text)
    assert uses and all(re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", u) for u in uses)
    assert {"pull_request", "push", "schedule"} <= set(workflow[True])
