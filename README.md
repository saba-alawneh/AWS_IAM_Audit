# AWS IAM Audit

## Project Overview
AWS IAM Audit is a cybersecurity project focused on AWS Identity and Access Management (IAM).

The project aims to demonstrate the implementation of IAM permissions and access control based on the Principle of Least Privilege.

## Project Objectives
- Understand AWS IAM concepts.
- Manage users and permissions.
- Apply restricted access policies.
- Demonstrate secure access control.

## Technologies Used
- Python
- AWS IAM Concepts
- JSON Policies
  
#### Team Members
1. Saba Ahmad
2. Leen Ayman
3. Tahani Jamal


## Project Type
University Cybersecurity Project

## Run the project
Run these commands from the project folder:

```bash
python validate_data.py
python activity_analysis.py
```

The activity analysis generates `audit_results.json` and `audit_report.md`.
The audit identifies permissions observed in the supplied successful activity logs and compares them with the current IAM Allow actions.

**Audit limitation:** permissions absent from the supplied logs are not automatically proven unnecessary. Confirm the observation period and business requirements before removing permissions.
