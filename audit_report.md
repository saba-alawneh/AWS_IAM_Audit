# IAM Activity Analysis & Audit

- **User:** TestUser
- **Role:** EC2 Administrator
- **Total supplied events:** 4
- **Successful events for this user:** 4

## Permissions observed in successful activity

- `ec2:DescribeInstances`
- `ec2:DescribeTags`
- `ec2:DescribeVolumes`

## Current policy permissions

- `ec2:*`

## Comparison

- Observed permissions covered by current policy: **3**
- Observed permissions not covered by current policy: **0**

## Audit finding

The current policy uses a wildcard action and is broader than the permissions observed in the supplied logs.

Candidate permissions to consider for the least-privilege policy (after confirming requirements):

- `ec2:DescribeInstances`
- `ec2:DescribeTags`
- `ec2:DescribeVolumes`

> **Important limitation:** Absence from the supplied CloudTrail logs does not prove a permission is unnecessary. The log period and business requirements must be considered before removing access.
