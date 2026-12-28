
import json

# Read the user's current IAM policy
with open("user_policy.json", "r", encoding="utf-8") as file:
    user_data = json.load(file)

# Read simulated CloudTrail events
with open("cloudtrail_events.json", "r", encoding="utf-8") as file:
    events = json.load(file)

# Extract successful actions for our test user
required_actions = set()

for event in events:
    if (
        event["userName"] == user_data["user"]
        and event["eventStatus"] == "Success"
    ):
        action = event["eventSource"].split(".")[0]
        action = action + ":" + event["eventName"]
        required_actions.add(action)

# Display analysis results
print("===== AWS IAM SECURITY AUDIT =====")

print("User:", user_data["user"])

print("\nCurrent Permissions:")
print("ec2:*")

print("\nRequired Permissions:")

for action in sorted(required_actions):
    print("-", action)

print("\nTotal Required Permissions:", len(required_actions))
