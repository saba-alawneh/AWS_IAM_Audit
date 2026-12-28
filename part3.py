import json
from pathlib import Path

folder = Path(__file__).resolve().parent

with open(folder / "audit_results.json", "r") as file:
    audit = json.load(file)

permissions = audit["recommended_permissions_for_review"]

print("User:", audit["user"])
print("Required permissions:", permissions)



new_policy = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": permissions,
            "Resource": "*"
        }
    ]
}

with open(folder / "least_privilege_policy.json", "w") as file:
    json.dump(new_policy, file, indent=4)

print("New policy created successfully!")


from fnmatch import fnmatchcase

old_actions = audit["current_allowed_actions"]
new_actions = new_policy["Statement"][0]["Action"]

test_actions = permissions + [
    "ec2:RunInstances",
    "ec2:TerminateInstances",
    "ec2:DeleteVolume"
]

print("\n=== Before and After Testing ===")

for action in test_actions:
    before = any(fnmatchcase(action, p) for p in old_actions)
    after = any(fnmatchcase(action, p) for p in new_actions)

    print(action, "| Before:", before, "| After:", after)

results = []

for action in test_actions:
    before = any(fnmatchcase(action, p) for p in old_actions)
    after = any(fnmatchcase(action, p) for p in new_actions)

    results.append({
        "action": action,
        "before": before,
        "after": after
    })

with open(folder / "test_results.json", "w") as file:
    json.dump(results, file, indent=4)

print("\nTest results saved successfully!")

report = [
    "# Part 3 - Least Privilege & Testing",
    "",
    "User: " + audit["user"],
    "",
    "## Before and After Comparison",
    "",
    "| Permission | Before | After |",
    "|---|---|---|"
]

for item in results:
    before = "Allowed" if item["before"] else "Denied"
    after = "Allowed" if item["after"] else "Denied"

    report.append(f"| {item['action']} | {before} | {after} |")

report.append("\nTesting was performed locally using Python.")

(folder / "part3_report.md").write_text(
    "\n".join(report), encoding="utf-8"
)

print("Part 3 report created successfully!")



