# 🚀 Quick Start Guide - Cloud Security Monitoring Platform

## Overview

The **Cloud Security Monitoring Platform** is a browser-based security analysis tool that identifies suspicious activities across your cloud infrastructure. It analyzes AWS CloudTrail logs and other cloud audit data to detect threats, assess risk, and provide remediation guidance.

**Key Capabilities:**
- 🔍 **Threat Detection** - Identifies unusual logins, IAM changes, public exposure, and more
- 📊 **Risk Scoring** - Rates each incident on a 0-100 scale (Critical/High/Medium/Low)
- 🛠️ **Remediation Steps** - Specific guidance for responding to each threat type
- ⏱️ **Incident Timelines** - Chronological view of related events showing attack narrative
- ☁️ **Multi-Cloud** - Supports AWS CloudTrail, Azure Activity Logs, GCP Audit Logs

---

## 🎬 Getting Started (2 minutes)

### Step 1: Open the Platform
```
Open: index.html in your browser (Chrome, Firefox, Safari, Edge)
No installation or authentication required
All processing happens locally in your browser
```

### Step 2: Import Audit Logs
```
1. Click "Import audit logs" button
2. Select one of the sample CSV files:
   • sample-cloudtrail-audit.csv (AWS threats)
   • sample-azure-audit.csv (Azure threats)
   • sample-generic-audit.csv (Generic threats)
3. Wait for analysis to complete (usually < 1 second)
```

### Step 3: Review Threats
```
You'll see alerts automatically grouped by severity:

🔴 CRITICAL (80-100)
  • Requires immediate investigation
  • Likely active attack or breach
  • Demands urgent response

🟠 HIGH (60-79)
  • Serious security concern
  • Should investigate within 1 hour
  • Review remediation steps

🟡 MEDIUM (40-59)
  • Potential security issue
  • Review and assess impact
  • Monitor for escalation

🟢 LOW (0-39)
  • Minor concern
  • May be false positive
  • Track for patterns
```

### Step 4: Investigate an Alert
```
1. Click any alert or event in the list
2. See full incident details:
   - Event information
   - Detected anomalies
   - Risk score and severity
   - Activity timeline of related events

3. Review remediation steps:
   - Specific guidance for this threat
   - Step-by-step response actions
   - Prevention recommendations
```

### Step 5: Understand the Timeline
```
Each incident shows related events that tell the story of an attack.

Example timeline from suspicious IAM changes:
  14:32 - Login from new location (Singapore)
  14:35 - ListUsers command executed
  14:38 - GetUser for admin account
  14:40 - New access key created
  14:42 - Admin policy attached
  → This shows classic account compromise pattern
```

---

## 📋 What Gets Detected?

### Authentication & Login Issues
- **Impossible Travel** - Login from two locations in impossible timeframe
- **New Location** - First login from unfamiliar geographic area
- **Brute Force** - Multiple failed login attempts (5+ in 15 min)
- **Off-hours Access** - Unusual login times outside normal patterns

### IAM & Permissions
- **Privilege Escalation** - 5+ permission changes within 1 hour
- **Root Account Access** - Any activity using root credentials
- **Suspicious Policies** - Admin policy attached to unexpected accounts

### Resources & Infrastructure
- **Resource Burst** - 10+ resources created rapidly (< 5 minutes)
- **Unusual Resources** - Resource types unexpected for this account

### Data & Storage
- **Data Exfiltration** - High-volume data access or downloads
- **Public Storage** - S3/Azure/GCP buckets exposed publicly
- **Public Networks** - Security groups opened to internet (0.0.0.0/0)

### Audit & Compliance
- **Audit Log Tampering** - Logging disabled or logs deleted
- **API Anomalies** - Unusual or suspicious API activity
- **Credential Access** - Unauthorized access to secrets/keys

---

## 🛠️ Using Remediation Recommendations

Each detected threat includes specific remediation steps.

**Example: S3 Bucket Made Public**
```
1. IMMEDIATELY check if bucket contains sensitive data
2. Review bucket ACL and block public access block settings
3. Apply 'Block All Public Access' setting immediately
4. Modify bucket policy to remove public principals
5. Review CloudTrail logs for who accessed the bucket
6. If sensitive data was exposed, consider it compromised
7. Scan bucket contents for PII/sensitive data exposure
8. Enable versioning and MFA delete protection
```

**How to Use:**
1. Read the IMMEDIATE steps first (marked with 🔴 or "URGENT")
2. Take action to prevent further damage
3. Then work through investigation steps
4. Finally implement preventive controls

---

## 📂 Sample Files Explained

### sample-cloudtrail-audit.csv
AWS threat patterns including:
- Impossible travel login attempts
- Privilege escalation through IAM changes
- S3 bucket exposed to public
- Access key creation and usage
- CloudTrail log disabling

**Use Case:** Test AWS threat detection

### sample-azure-audit.csv
Azure security patterns including:
- New location logins
- Role assignment changes
- Storage container public access
- Policy modifications
- MFA bypass attempts

**Use Case:** Test Azure threat detection

### sample-generic-audit.csv
Generic normalized cloud events including:
- Multi-cloud threat patterns
- Role-based access changes
- Resource creation bursts
- Data access anomalies
- Configuration modifications

**Use Case:** Test with generic cloud audit logs

---

## 💡 Tips & Tricks

### For Testing
- Import one sample file at a time
- Each import adds events (can import multiple files)
- Risk scores and anomalies recalculated on each import
- Try different files to see various threat patterns

### For Production Use
1. Export CloudTrail logs from AWS CloudTrail console
   - Go to CloudTrail → Trails → Trail → Download logs
   - Or enable S3 delivery for continuous exports

2. Import logs regularly
   - Daily for routine monitoring
   - Hourly for high-risk environments
   - Immediately for incident response

3. Export alerts for integration
   - Copy alert details to your SIEM
   - Create tickets in your ticketing system
   - Share timelines with incident response team

### Optimization Tips
- Import logs by time range (avoid 100K+ events at once)
- Clear browser cache if performance degrades
- Use Firefox or Chrome for best performance
- Mobile viewing supported (responsive design)
  • Activity timeline
  • Related events
```

---

## 📊 Understanding the Dashboard

### Metrics Panel

| Metric | What it means |
|--------|---------------|
| **Detections Found** | Total alerts triggered by ML models |
| **Events Analyzed** | Number of audit events imported |
| **Critical Alerts** | Highest severity threats (80-100 risk) |
| **High-Risk Identities** | Users/services with critical/high alerts |

### Alert Severity

| Severity | Risk Score | Action |
|----------|-----------|--------|
| 🔴 **Critical** | 80-100 | Investigate immediately |
| 🟠 **High** | 60-79 | Investigate within 1 hour |
| 🟡 **Medium** | 40-59 | Monitor and investigate |
| 🔵 **Low** | 0-39 | Routine audit event |

---

## 🤖 ML Features Explained

### 1. Unusual Login Activity
Detects impossible travel, new locations, unusual times, and brute force attacks.

**Example Alert:**
```
Login from Tokyo within 1 hour of login from New York
Risk Score: 85/100
Action: Review for account compromise
```

### 2. Suspicious IAM Changes
Detects privilege escalation, root activity, and policy changes.

**Example Alert:**
```
5 IAM changes in 1 hour by admin user
Risk Score: 95/100
Action: Verify authorization
```

### 3. Unexpected Resource Creation
Detects rapid provisioning, unusual resource types, and infrastructure attacks.

**Example Alert:**
```
15 resources created in 5 minutes
Risk Score: 80/100
Action: Review deployment
```

### 4. Unusual API Activity
Detects data exfiltration patterns, sensitive API access, and service anomalies.

**Example Alert:**
```
75 API calls in 5 minutes - data exfiltration
Risk Score: 85/100
Action: Isolate identity
```

### 5. Cloud Audit Log Analysis
Detects tampering, logging disabled, and configuration changes.

**Example Alert:**
```
CloudTrail logging stopped
Risk Score: 100/100
Action: Critical - Restore logging immediately
```

---

## 🔍 Investigating an Incident

### Quick Investigation Workflow

```
1. Click on an alert in the dashboard
   ↓
2. View Risk Score (0-100)
   ↓
3. Check "Detected Anomalies" section
   ↓
4. Review Activity Timeline showing:
   - Related events (same user/IP)
   - Chronological order
   - Event outcomes
   ↓
5. Examine Event Details:
   - Identity
   - Source IP / Location
   - Resource accessed
   - Timestamp
   ↓
6. Take action based on risk level
```

### Example Investigation

**Alert:** Privilege Escalation  
**Risk:** 95/100 (Critical)

**Timeline shows:**
```
09:15 - ConsoleLogin (Success)
09:16 - CreateAccessKey (Success)  ← New credential
09:18 - AttachUserPolicy (Success) ← Elevated permissions
09:22 - CreateRole (Success)        ← New role created
```

**Investigation Steps:**
1. ✓ Verify login from approved location
2. ✓ Check if access key creation was authorized
3. ✓ Confirm policy attachment matches business need
4. ✓ Review who else has access to this role

---

## 📁 Sample Data Files

### Try with sample data:

```
1. sample-cloudtrail-audit.csv
   Contains: AWS-style threat patterns
   Threats: Access key creation, public buckets, 
            unusual logins, IAM changes

2. sample-azure-audit.csv
   Contains: Azure-style threat patterns
   Threats: Unusual sign-ins, permission changes,
            storage access, app registration

3. sample-generic-audit.csv
   Contains: Generic normalized patterns
   Threats: Brute force, data export, log deletion,
            monitoring disabled
```

---

## ⚙️ Dashboard Navigation

### Top Navigation Buttons
```
📂 Import audit logs     - Upload your audit files
⚡ Detection Rules       - View all 8 ML rules
```

### Sidebar Navigation
```
◫ Overview             - Dashboard with top threats
◎ Incidents            - All detected incidents
⌁ Audit log            - All imported events
⌘ Detection rules      - See how ML works
```

### Filtering & Search
```
Search box        - Find events by name, identity, IP
Severity filter   - All / Critical / High / Medium / Low
```

---

## 🔐 Key Facts

✅ **Local Analysis**: All processing happens in your browser  
✅ **No Cloud Upload**: Events never leave your computer  
✅ **Real-time**: Instant threat detection  
✅ **Offline**: Works without internet  
✅ **Privacy**: Your data stays private  

---

## 💡 Tips & Tricks

### Tip 1: Search Everything
```
In the search box, you can find:
- Event names (ConsoleLogin, CreateAccessKey)
- Identities (admin, service-account)
- IP addresses
- Resource names
- Risk scores
```

### Tip 2: Understand Risk Scores
```
Each event gets a score (0-100):
- Event type severity
- Failed operations
- External IP sources
- Unusual locations
- ML anomaly detection
```

### Tip 3: Use Timeline for Investigation
```
When viewing an incident:
1. See all related events
2. Check if activities form a pattern
3. Spot correlated threats
4. Build investigation timeline
```

### Tip 4: Monitor Detection Rules
```
8 ML-powered rules protect you:
1. Impossible Travel
2. Privilege Escalation
3. Resource Creation Burst
4. Data Exfiltration Pattern
5. Audit Log Tampering
6. Brute Force Attack
7. Public Access Exposure
8. Credential Access
```

---

## 🚨 Common Threats & Responses

### Threat: Impossible Travel
```
Detected: Login from different countries in short time
Risk: HIGH
Response: Verify identity, check for account compromise
```

### Threat: Privilege Escalation
```
Detected: Multiple IAM/policy changes in 1 hour
Risk: CRITICAL
Response: Check authorization, audit all changes
```

### Threat: Data Exfiltration
```
Detected: 50+ API calls in 5 minutes
Risk: HIGH
Response: Isolate identity, check data access
```

### Threat: Audit Tampering
```
Detected: CloudTrail or logging disabled
Risk: CRITICAL
Response: Restore logging immediately, investigate why
```

---

## 📚 Learn More

### Full Documentation
See: **ML-FEATURES.md** for comprehensive details on:
- Anomaly detection algorithms
- Risk scoring methodology
- Detection rule details
- Sample threat scenarios
- Configuration options

### Original README
See: **README.md** for platform overview and architecture

---

## 🎯 Next Steps

1. **Import sample data** to see ML in action
2. **Review detected threats** to understand patterns
3. **Click incidents** to explore timelines
4. **Check Detection Rules** to learn all patterns
5. **Upload your own logs** when ready

---

## ❓ FAQ

**Q: How are risk scores calculated?**  
A: Based on event type, outcome, source IP, location, and ML anomaly detection.

**Q: Can I adjust alert sensitivity?**  
A: Yes! Edit thresholds in `app.js` and `ml-threat-detection.js`.

**Q: Does this work offline?**  
A: Yes! All processing happens in your browser. No cloud connection needed.

**Q: Can I use my own audit logs?**  
A: Yes! The platform supports:
- AWS CloudTrail JSON
- Azure Activity Logs CSV
- Normalized CSV format with standard columns

**Q: How many events can it analyze?**  
A: Thousands! ML engines scale with your data.

**Q: Is my data secure?**  
A: Completely! Your data never leaves your computer.

---

**Happy threat hunting! 🔍🛡️**
