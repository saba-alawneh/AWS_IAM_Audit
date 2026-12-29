
import json
from pathlib import Path

# Project data folder
DATA_DIR = Path(__file__).resolve().parent / "data"

POLICY_FILE = DATA_DIR / "user_policy.json"
EVENTS_FILE = DATA_DIR / "cloudtrail_events.json"


def validate_policy():
    with open(POLICY_FILE, "r", encoding="utf-8") as file:
        user_data = json.load(file)

    assert user_data["user"] == "TestUser"
    assert "policy" in user_data

    policy = user_data["policy"]
    assert "Statement" in policy

    print("User:", user_data["user"])
    print("Role:", user_data["role"])
    print("Policy loaded successfully.")

    return user_data


def validate_events():
    with open(EVENTS_FILE, "r", encoding="utf-8") as file:
        events = json.load(file)

    assert isinstance(events, list)
    assert len(events) > 0

    for event in events:
        assert "eventSource" in event
        assert "eventName" in event
        assert "userName" in event
        assert "eventStatus" in event

    successful_events = [
        event for event in events
        if event["eventStatus"] == "Success"
    ]

    print("Total events:", len(events))
    print("Successful events:", len(successful_events))
    print("CloudTrail data validated successfully.")


if __name__ == "__main__":
    print("===== IAM DATA VALIDATION =====")

    validate_policy()
    validate_events()

    print("\nAll data files are valid!")
