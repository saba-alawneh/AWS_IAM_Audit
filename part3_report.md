# Part 3 - Least Privilege & Testing

User: TestUser

## Before and After Comparison

| Permission | Before | After |
|---|---|---|
| ec2:DescribeInstances | Allowed | Allowed |
| ec2:DescribeTags | Allowed | Allowed |
| ec2:DescribeVolumes | Allowed | Allowed |
| ec2:RunInstances | Allowed | Denied |
| ec2:TerminateInstances | Allowed | Denied |
| ec2:DeleteVolume | Allowed | Denied |

Testing was performed locally using Python.