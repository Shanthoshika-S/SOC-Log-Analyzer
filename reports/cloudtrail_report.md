# AWS CloudTrail Security Report

## Summary
- Events processed: 5
- Security alerts: 5

## Event Distribution

- ConsoleLogin: 1
- CreateAccessKey: 1
- AttachUserPolicy: 1
- AuthorizeSecurityGroupIngress: 1
- StopLogging: 1

## Security Alerts

### MEDIUM: ConsoleLogin
- Description: Failed AWS console login
- User: admin
- Source IP: 203.0.113.50

### HIGH: CreateAccessKey
- Description: New AWS access key created
- User: admin
- Source IP: 203.0.113.50

### HIGH: AttachUserPolicy
- Description: IAM user policy modified
- User: admin
- Source IP: 203.0.113.50

### HIGH: AuthorizeSecurityGroupIngress
- Description: Security group ingress rule modified
- User: admin
- Source IP: 203.0.113.50

### CRITICAL: StopLogging
- Description: CloudTrail logging stopped
- User: admin
- Source IP: 203.0.113.50


## Investigation Recommendations

- Verify the identity responsible for the activity.
- Review related CloudTrail events.
- Investigate unfamiliar source IP addresses.
- Review IAM permissions and access changes.
- Verify that CloudTrail logging remains enabled.

## Disclaimer

Automated alerts require analyst verification.
Sample events may be synthetic and do not represent
real AWS production activity.