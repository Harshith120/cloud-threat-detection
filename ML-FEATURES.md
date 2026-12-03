# Sentinel Cloud Threat Detection - ML-Powered Features

## Overview

Sentinel now includes advanced machine learning models that analyze cloud audit logs in real-time to detect and block suspicious activity instantly. The platform combines behavioral analytics, anomaly detection, and threat intelligence.

---

## 🤖 Machine Learning Components

### 1. **Anomaly Detection Engine**

The `AnomalyDetector` class establishes behavioral baselines and detects deviations from normal patterns.

#### Baseline Establishment
- **Login Patterns**: Tracks user locations, login times, and success rates
- **API Patterns**: Monitors normal API call frequency and resource types
- **IAM Changes**: Records typical identity management activity
- **Resource Creation**: Tracks resource types and creation frequency
- **Location Access**: Maps expected geographic access patterns

#### Real-time Detection Capabilities

#### A. Unusual Login Activity Detection

```javascript
detectUnusualLogin(event, allEvents)
```

**Detects:**
- **Impossible Travel**: Login from different countries within impossible timeframe
- **New Location**: First login from a new geographic location
- **Unusual Time**: Login at hours outside normal pattern
- **Multiple Failed Attempts**: Brute force attacks (5+ failures in 15 minutes)

**Example Alert:**
```
Type: IMPOSSIBLE_TRAVEL
Severity: High
Message: Login from Tokyo within 1 hour of login from New York
Risk Score: 85/100
```

#### B. Suspicious IAM Changes Detection

```javascript
detectSuspiciousIAM(event, allEvents)
```

**Detects:**
- **IAM Burst**: 5+ IAM changes in 1 hour (privilege escalation)
- **Privilege Escalation**: Policy attachments and permission grants
- **Root Account Activity**: Any IAM operations by root user
- **Credential Creation**: Access key and login profile creation

**Example Alert:**
```
Type: PRIVILEGE_ESCALATION
Severity: Critical
Message: Policy attachment detected - potential privilege escalation
Risk Score: 90/100
```

#### C. Unexpected Resource Creation Detection

```javascript
detectResourceCreation(event, allEvents)
```

**Detects:**
- **Resource Creation Burst**: 10+ resources created in 5 minutes
- **Unusual Resource Type**: First time creating a resource type
- **Rapid Deployment**: Anomalous resource provisioning patterns

**Example Alert:**
```
Type: RESOURCE_CREATION_BURST
Severity: High
Message: 15 resources created in 5 minutes - potential infrastructure attack
Risk Score: 80/100
```

#### D. Unusual API Activity Detection

```javascript
detectUnusualAPI(event, allEvents)
```

**Detects:**
- **API Burst**: 50+ API calls in 5 minutes (data exfiltration)
- **Sensitive API Access**: Secret retrieval, credential listing, decryption
- **Service Anomalies**: Service accounts accessing admin/user APIs
- **Data Access Patterns**: Unusual data retrieval operations

**Example Alert:**
```
Type: API_BURST
Severity: High
Message: 75 API calls in 5 minutes - potential data exfiltration
Risk Score: 85/100
```

---

### 2. **Risk Scoring System**

Each event is assigned a risk score (0-100) based on multiple factors:

```javascript
calculateRiskScore(event, allEvents)
```

**Risk Factors:**
- Event type severity (delete: +20, policy: +15, root: +25, stoplogging: +50)
- Failed operations (+10)
- External source IP (+15)
- Non-US location (+15)
- Anomaly detection results (weighted 30-50%)

**Risk Thresholds:**
- **80-100**: Critical - Requires immediate investigation
- **60-79**: High - Investigate soon
- **40-59**: Medium - Monitor and investigate
- **0-39**: Low - Standard audit event

---

### 3. **Rule Engine**

The `RuleEngine` class contains 8 ML-powered detection rules:

| Rule ID | Name | Severity | Category |
|---------|------|----------|----------|
| rule-login-velocity | Impossible Travel | High | Identity |
| rule-iam-privilege-escalation | Privilege Escalation | Critical | IAM |
| rule-resource-creation-burst | Resource Creation Burst | High | Resources |
| rule-api-data-exfiltration | Data Exfiltration Pattern | Critical | API activity |
| rule-audit-tampering | Audit Log Tampering | Critical | Audit |
| rule-brute-force | Brute Force Attack | High | Identity |
| rule-public-exposure | Public Access Exposure | High | Network |
| rule-credential-access | Credential Access | Medium | API activity |

---

### 4. **Real-time Alert System**

The `AlertSystem` class manages threat alerts and incidents:

```javascript
class AlertSystem {
  subscribe(callback)        // Subscribe to real-time alerts
  createAlert(type, severity, message, event, riskScore)
  getAlerts(filter)         // Query alerts with filtering
  createIncident(title, alerts, events)
  buildTimeline(events)     // Create incident timeline
  getIncidents(filter)      // Query incidents
}
```

**Alert Lifecycle:**
1. Event imported → Risk scoring
2. Anomalies detected → Alerts created
3. Real-time notification sent
4. User reviews in dashboard
5. Incident correlation

---

## 📊 Detection Patterns

### Transaction Pattern Analysis

The ML engine learns transaction patterns for each identity:

```
Normal Pattern for user@example.com:
- Login times: 9 AM - 6 PM UTC (business hours)
- Locations: US-only
- API calls: 10-50 per hour
- Resource types: S3, EC2, IAM
- Success rate: 95%+

Alert triggers when:
✗ Login from unknown country at 3 AM
✗ 200+ API calls in 10 minutes
✗ Creating 20 new VMs
✗ Accessing 500+ secrets in 1 hour
```

---

## 🚨 Cloud Audit Log Analysis

Analyzes patterns across multiple cloud providers:

```javascript
analyzeAuditPatterns(events)
```

**Patterns Detected:**
- Audit logging disabled/modified
- Log deletion or tampering
- Configuration changes (security groups, policies)
- Access control changes

**Multi-Cloud Support:**
- AWS CloudTrail
- Azure Activity Logs
- Google Cloud Audit Logs
- Normalized CSV format

---

## 📈 Real-time Alerts & Incident Timelines

### Alert Notifications

**Instant notifications for:**
- Critical events (Red banner notification)
- High-risk activities (Orange notification)
- Anomaly detections (Blue notification)

### Incident Timeline

Each incident displays a visual timeline showing:

```
⏱ Activity Timeline
├─ 09:15 - ConsoleLogin (Success) ✓
├─ 09:16 - CreateAccessKey (Success) ⚠️
├─ 09:18 - AttachUserPolicy (Success) 🚨
├─ 09:22 - GetSecretValue (Success) ⚠️
└─ 09:35 - ListAccessKeys (Success) ⚠️
```

**Timeline Features:**
- Related events grouped by identity/IP
- Chronological ordering
- Event outcome indicators
- Risk score visualization
- Click to view full event details

---

## 🎯 Key Features Integrated

### ✅ Unusual Login Activity
- Impossible travel detection
- New location alerts
- Unusual time-of-day logins
- Failed login tracking
- Geographic velocity checks

### ✅ Suspicious IAM Changes
- Privilege escalation detection
- Root account activity monitoring
- Policy attachment tracking
- Role trust modification detection
- Credential creation alerts

### ✅ Unexpected Resource Creation
- Rapid resource provisioning detection
- Unusual resource type creation
- Burst activity identification
- Infrastructure attack detection

### ✅ Unusual API Activity
- High-volume API call detection
- Sensitive API access tracking
- Data exfiltration patterns
- Service account anomalies
- Credential/secret access alerts

### ✅ Cloud Audit Log Analysis
- Multi-provider support (AWS, Azure, GCP)
- Audit logging tampering detection
- Log deletion monitoring
- Configuration change tracking

### ✅ Real-time Alerts
- Instant notifications
- Alert aggregation
- Incident correlation
- Severity-based routing
- Alert history/tracking

### ✅ Incident Timelines
- Visual event correlation
- Related activity grouping
- Temporal analysis
- Risk progression tracking
- Investigation workflows

---

## 📋 How to Use

### 1. Import Audit Logs

```
Click "Import audit logs"
↓
Select CloudTrail JSON, Azure CSV, or normalized format
↓
Platform analyzes with ML models
↓
Real-time alerts for threats
```

### 2. Review Detections

**Overview Tab:**
- Top threats with risk scores
- Real-time alerts
- Critical incidents

**Incidents Tab:**
- All detected incidents
- Grouped by severity
- Filter by type/status

**Audit Log Tab:**
- All imported events
- Risk scoring per event
- Anomaly indicators

**Detection Rules Tab:**
- View all 8 ML rules
- Rule descriptions
- Trigger conditions

### 3. Investigate Incidents

```
Click on any alert/event
↓
View risk score (0-100)
↓
See detected anomalies
↓
Review event timeline
↓
Check related activities
↓
Take action
```

---

## 🔧 Configuration

### Risk Score Thresholds

Edit in app.js:
```javascript
// Critical: 80-100
// High: 60-79
// Medium: 40-59
// Low: 0-39
```

### Detection Sensitivity

Adjust anomaly thresholds:
```javascript
// API burst threshold (default: 50 calls in 5 min)
if (recentCalls >= 50)

// IAM burst threshold (default: 5 changes in 1 hour)
if (recentIAMChanges >= 5)

// Resource creation threshold (default: 10 in 5 min)
if (recentCreations >= 10)
```

### Baseline Window

Default baseline established from all imported events. Adjust:
```javascript
anomalyDetector.establishBaseline(events)
```

---

## 📊 Sample Detections

### Example 1: Impossible Travel

```
Event: ConsoleLogin from Tokyo at 09:15 UTC
Previous: ConsoleLogin from New York at 08:45 UTC
Time gap: 30 minutes
Distance: 10,852 km
Alert: IMPOSSIBLE_TRAVEL
Severity: High
Risk Score: 85/100
```

### Example 2: Privilege Escalation

```
Event: AttachUserPolicy for admin-user
Timeline (1 hour):
  - CreateAccessKey (admin-user)
  - AttachUserPolicy (admin-user)
  - PutRolePolicy (admin-user)
  - CreateUser (admin-user)
  - AttachUserPolicy (admin-user)
Alert: IAM_BURST
Severity: Critical
Risk Score: 95/100
```

### Example 3: Data Exfiltration

```
Event: GetSecretValue
Timeline (5 minutes):
  - GetSecretValue (service-account) ×15
  - Decrypt (service-account) ×20
  - GetParameter (service-account) ×18
  - Export (service-account) ×12
Alert: API_BURST
Severity: High
Risk Score: 85/100
```

---

## 🔐 Security Notes

- **Local-first analysis**: All data processed in browser
- **No cloud transmission**: Events analyzed locally
- **Baseline established from your data**: ML models trained on your activity
- **No external dependencies**: Runs completely offline
- **Real-time processing**: Instant threat detection

---

## 📝 Supported Input Formats

### AWS CloudTrail JSON
```json
{
  "Records": [
    {
      "eventTime": "2024-12-03T10:00:00Z",
      "eventName": "ConsoleLogin",
      "userIdentity": {
        "type": "IAMUser",
        "principalId": "AIDAI...",
        "arn": "arn:aws:iam::123456789012:user/admin"
      },
      "sourceIPAddress": "203.0.113.45",
      "eventSource": "iam.amazonaws.com",
      "awsRegion": "us-east-1"
    }
  ]
}
```

### Azure Activity Logs CSV
```csv
eventTime,OperationName,CallerIpAddress,TargetResources,ResultDescription,Identity
2024-12-03T10:00:00Z,Create user,203.0.113.50,/subscriptions/abc123/...,Success,admin@contoso.com
```

### Normalized CSV
```csv
timestamp,eventName,username,sourceIP,resource,action,result
2024-12-03T10:00:00Z,ConsoleLogin,admin,203.0.113.45,auth,login,success
```

---

## 🚀 Next Steps

1. **Upload your audit logs** using the Import button
2. **Review detected threats** in the overview
3. **Click incidents** to see detailed timelines
4. **Check Detection Rules** to understand all patterns
5. **Investigate** using the correlation and timeline features

---

For issues or feature requests, review the Detection Rules page for all available threat patterns.
