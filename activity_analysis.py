import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
POLICY_FILE = BASE_DIR / "data" / "user_policy.json"
EVENTS_FILE = BASE_DIR / "data" / "cloudtrail_events.json"
RESULTS_FILE = BASE_DIR / "audit_results.json"
REPORT_FILE = BASE_DIR / "audit_report.md"


def get_allowed_actions(policy):
    """Return the Action entries in Allow statements (keeps wildcards intact)."""
    actions = []
    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    for statement in statements:
        if statement.get("Effect") == "Allow":
            value = statement.get("Action", [])
            actions.extend(value if isinstance(value, list) else [value])
    return sorted(set(actions))


def action_is_allowed(action, allowed_actions):
    """Simple IAM-style wildcard matching for this project's simulated actions."""
    import fnmatch
    return any(fnmatch.fnmatchcase(action.lower(), pattern.lower()) for pattern in allowed_actions)


def main():
    with POLICY_FILE.open(encoding="utf-8") as f:
        user_data = json.load(f)
    with EVENTS_FILE.open(encoding="utf-8") as f:
        events = json.load(f)

    username = user_data["user"]
    successful_events = [
        event for event in events
        if event.get("userName") == username and event.get("eventStatus") == "Success"
    ]
    used_actions = sorted({
        f"{event['eventSource'].split('.')[0]}:{event['eventName']}"
        for event in successful_events
    })
    allowed_actions = get_allowed_actions(user_data["policy"])
    covered_actions = [a for a in used_actions if action_is_allowed(a, allowed_actions)]
    not_covered_actions = [a for a in used_actions if not action_is_allowed(a, allowed_actions)]

    # The logs show observed actions, not every permission the user may need.
    # Therefore these are candidate permissions for a least-privilege policy,
    # subject to confirmation by the project team/owner.
    broad_policy = any("*" in action for action in allowed_actions)
    results = {
        "user": username,
        "role": user_data.get("role"),
        "total_events": len(events),
        "user_events": sum(1 for e in events if e.get("userName") == username),
        "successful_events": len(successful_events),
        "used_permissions": used_actions,
        "current_allowed_actions": allowed_actions,
        "used_permissions_covered_by_current_policy": covered_actions,
        "used_permissions_not_covered_by_current_policy": not_covered_actions,
        "broad_permissions_detected": broad_policy,
        "excessive_permissions_finding": (
            "The current policy uses a wildcard action and is broader than the permissions observed in the supplied logs."
            if broad_policy else "No wildcard action was detected in the supplied Allow statements."
        ),
        "recommended_permissions_for_review": used_actions,
        "limitation": "CloudTrail logs show activity during the recorded period only. An action not seen in these logs is not automatically proven unnecessary. Confirm business requirements before removing permissions."
    }

    RESULTS_FILE.write_text(json.dumps(results, indent=2), encoding="utf-8")

    lines = [
        "# IAM Activity Analysis & Audit", "",
        f"- **User:** {username}",
        f"- **Role:** {user_data.get('role', 'N/A')}",
        f"- **Total supplied events:** {len(events)}",
        f"- **Successful events for this user:** {len(successful_events)}", "",
        "## Permissions observed in successful activity", ""
    ]
    lines += [f"- `{a}`" for a in used_actions] or ["- None"]
    lines += ["", "## Current policy permissions", ""]
    lines += [f"- `{a}`" for a in allowed_actions] or ["- None"]
    lines += ["", "## Comparison", "", f"- Observed permissions covered by current policy: **{len(covered_actions)}**"]
    lines += [f"- Observed permissions not covered by current policy: **{len(not_covered_actions)}**"]
    if not_covered_actions:
        lines += [f"  - `{a}`" for a in not_covered_actions]
    lines += ["", "## Audit finding", "", results["excessive_permissions_finding"], ""]
    lines += ["Candidate permissions to consider for the least-privilege policy (after confirming requirements):", ""]
    lines += [f"- `{a}`" for a in used_actions] or ["- None"]
    lines += ["", "> **Important limitation:** Absence from the supplied CloudTrail logs does not prove a permission is unnecessary. The log period and business requirements must be considered before removing access.", ""]
    REPORT_FILE.write_text("\n".join(lines), encoding="utf-8")

    print("===== IAM ACTIVITY ANALYSIS & AUDIT =====")
    print("User:", username)
    print("Total events:", len(events))
    print("Successful user events:", len(successful_events))
    print("Current allowed actions:", ", ".join(allowed_actions))
    print("Observed permissions:")
    for action in used_actions:
        print("-", action)
    print("Covered by current policy:", len(covered_actions))
    print("Not covered by current policy:", len(not_covered_actions))
    print("Broad wildcard permission detected:", broad_policy)
    print("\nCreated:", RESULTS_FILE.name, "and", REPORT_FILE.name)


if __name__ == "__main__":
    main()
