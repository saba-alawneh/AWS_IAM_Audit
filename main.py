

from validate_data import validate_policy, validate_events
from activity_analysis import main as run_analysis


def main():
    print("\n===== AWS IAM AUDIT PROJECT =====")

    print("\nStarting Part 1...")
    validate_policy()
    validate_events()

    print("\nStarting Part 2...")
    run_analysis()

    print("\nStarting Part 3...")
    import part3

    print("\n===== PROJECT COMPLETED =====")


if __name__ == "__main__":
    main()



