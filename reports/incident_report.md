# SOC Security Incident Report

## Summary
- Events processed: 10
- Failed logins: 7
- Successful logins: 3
- Detection threshold: 5

## Suspicious IP Addresses

### 203.0.113.50
- Failed attempts: 4
- Targeted usernames: admin, root
- First observed: Nov 12 09:02:15
- Last observed: Nov 12 09:02:30
- Assessment: Below alert threshold

### 198.51.100.25
- Failed attempts: 3
- Targeted usernames: alice
- First observed: Nov 12 09:02:35
- Last observed: Nov 12 09:04:15
- Assessment: Below alert threshold

## Security Alerts

- No suspicious login activity detected.

## Recommended Actions

- Investigate suspicious source IP addresses.
- Review authentication activity for targeted accounts.
- Check whether suspicious login attempts succeeded.
- Consider rate limiting and account protection controls.

## Important Note

Automated alerts are indicators, not proof of an attack.
The supplied sample logs are synthetic.