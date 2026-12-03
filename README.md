# Cloud Security Monitoring Platform

A self-contained, browser-based security monitoring platform that identifies suspicious activities across cloud infrastructure. Analyze AWS CloudTrail logs and other cloud audit data in real-time with automated threat detection, severity scoring, and actionable remediation recommendations.

## Features

✅ **AWS CloudTrail Log Ingestion** - Direct import of CloudTrail JSON exports and CSV files  
✅ **Unusual Login Detection** - Identifies impossible travel, new locations, and brute force attempts  
✅ **Suspicious IAM Policy Changes** - Detects privilege escalation and unauthorized access modifications  
✅ **Unexpected Resource Creation** - Flags burst deployments and anomalous infrastructure changes  
✅ **Publicly Exposed Storage Detection** - Finds S3 buckets and storage with public access  
✅ **Security Alerts & Severity Scoring** - Instant notifications with risk assessment (Critical/High/Medium/Low)  
✅ **Incident Timelines** - Chronological event correlation showing related activities  
✅ **Remediation Recommendations** - Context-specific guidance for each detected threat  

## Quick Start

Open `index.html` in a modern browser. No installation, build steps, or external dependencies required.

1. **Import audit logs** - Upload CloudTrail JSON or audit CSV files
2. **Review alerts** - See security findings organized by severity
3. **Inspect incidents** - Click alerts to view timelines and correlations
4. **Apply recommendations** - Follow remediation steps for each threat

## Supported Input Formats

- **CloudTrail JSON** - Native AWS exports containing a `Records` array
- **CSV Audit Logs** - Azure Activity Logs, GCP Audit Logs, or normalized formats
- **Multi-cloud** - AWS, Azure, GCP, and generic cloud audit data

## How It Works

The platform uses local threat detection rules to identify:
- Unusual login patterns (impossible travel, new locations, brute force)
- Suspicious IAM changes (privilege escalation, policy modifications)
- Unexpected resource creation (deployment bursts, anomalies)
- Publicly exposed storage (S3, Azure Blob, GCP buckets)
- Audit tampering and security log weakening
- High-volume API activity and data exfiltration patterns

Each finding includes severity classification and step-by-step remediation guidance. All processing happens locally—no data is uploaded or persisted.
