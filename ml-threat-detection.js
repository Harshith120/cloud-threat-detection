// Machine Learning & Advanced Threat Detection System

class AnomalyDetector {
  constructor() {
    this.baselines = {
      loginPatterns: new Map(),
      apiPatterns: new Map(),
      iamChanges: new Map(),
      resourceCreation: new Map(),
      locationAccess: new Map()
    };
    this.alerts = [];
    this.incidents = [];
  }

  // Establish behavioral baseline from events
  establishBaseline(events) {
    events.forEach(event => {
      const eventName = String(event.eventName || "").toLowerCase();
      const identity = event.identity || "unknown";
      
      if (eventName.includes("login") || eventName.includes("signin")) {
        if (!this.baselines.loginPatterns.has(identity)) {
          this.baselines.loginPatterns.set(identity, {
            locations: new Set(),
            times: [],
            successRate: 0,
            failureCount: 0,
            hourlyPattern: {}
          });
        }
        const baseline = this.baselines.loginPatterns.get(identity);
        baseline.locations.add(event.location || "unknown");
        const hour = new Date(event.time).getHours();
        baseline.hourlyPattern[hour] = (baseline.hourlyPattern[hour] || 0) + 1;
      }
      
      if (!eventName.includes("login")) {
        if (!this.baselines.apiPatterns.has(identity)) {
          this.baselines.apiPatterns.set(identity, {
            eventTypes: new Set(),
            callsPerHour: 0,
            resources: new Set(),
            average: 0
          });
        }
        const baseline = this.baselines.apiPatterns.get(identity);
        baseline.eventTypes.add(eventName);
        baseline.resources.add(event.resource || "unknown");
      }
    });
  }

  // Detect unusual login activity
  detectUnusualLogin(event, allEvents) {
    const eventName = String(event.eventName || "").toLowerCase();
    if (!(eventName.includes("login") || eventName.includes("signin"))) return [];
    
    const alerts = [];
    const identity = event.identity;
    const baseline = this.baselines.loginPatterns.get(identity);
    
    if (!baseline) return alerts;

    // Check for impossible travel (location change in short time)
    const recentLogins = allEvents
      .filter(e => {
        const name = String(e.eventName || "").toLowerCase();
        return (name.includes("login") || name.includes("signin")) && 
               e.identity === identity && 
               new Date(e.time) > new Date(event.time) - 60*60*1000;
      })
      .sort((a, b) => new Date(a.time) - new Date(b.time));
    
    if (recentLogins.length >= 2) {
      const loc1 = recentLogins[recentLogins.length - 2].location;
      const loc2 = event.location;
      if (loc1 && loc2 && loc1 !== loc2) {
        alerts.push({
          type: "IMPOSSIBLE_TRAVEL",
          severity: "High",
          message: `Login from ${loc2} within 1 hour of login from ${loc1}`,
          riskScore: 85
        });
      }
    }

    // Check for new location
    if (event.location && !baseline.locations.has(event.location)) {
      alerts.push({
        type: "NEW_LOCATION",
        severity: "Medium",
        message: `First login from ${event.location}`,
        riskScore: 60
      });
    }

    // Check for unusual time
    const hour = new Date(event.time).getHours();
    const pattern = baseline.hourlyPattern[hour] || 0;
    if (pattern === 0) {
      alerts.push({
        type: "UNUSUAL_TIME",
        severity: "Low",
        message: `Login at unusual hour (${hour}:00)`,
        riskScore: 35
      });
    }

    return alerts;
  }

  // Detect suspicious IAM changes
  detectSuspiciousIAM(event, allEvents) {
    const eventName = String(event.eventName || "").toLowerCase();
    const iamActions = ["createaccesskey", "attachuserpolicy", "putuserpolicy", 
                        "createrole", "createuser", "deleteuser", "updateassumerolepolicy"];
    
    if (!iamActions.some(action => eventName.includes(action))) return [];

    const alerts = [];
    const identity = event.identity;
    const hour = 60*60*1000;
    
    // Count IAM changes in last hour
    const recentIAMChanges = allEvents.filter(e => {
      const name = String(e.eventName || "").toLowerCase();
      return iamActions.some(action => name.includes(action)) &&
             e.identity === identity &&
             new Date(e.time) > new Date(event.time) - hour;
    }).length;

    if (recentIAMChanges >= 5) {
      alerts.push({
        type: "IAM_BURST",
        severity: "Critical",
        message: `${recentIAMChanges} IAM changes in 1 hour by ${identity}`,
        riskScore: 95
      });
    }

    // Check for privilege escalation patterns
    if (eventName.includes("attachuserpolicy") || eventName.includes("putuserpolicy")) {
      alerts.push({
        type: "PRIVILEGE_ESCALATION",
        severity: "Critical",
        message: `Policy attachment detected - potential privilege escalation`,
        riskScore: 90
      });
    }

    // Root account activity
    if (identity.includes("root")) {
      alerts.push({
        type: "ROOT_ACTIVITY",
        severity: "High",
        message: `Root account performing IAM changes`,
        riskScore: 85
      });
    }

    return alerts;
  }

  // Detect resource creation anomalies
  detectResourceCreation(event, allEvents) {
    const eventName = String(event.eventName || "").toLowerCase();
    const createActions = ["^create", "^run", "^launch"];
    
    if (!createActions.some(action => new RegExp(action).test(eventName))) return [];

    const alerts = [];
    const identity = event.identity;
    const fiveMin = 5*60*1000;
    
    // Count resource creation in last 5 minutes
    const recentCreations = allEvents.filter(e => {
      const name = String(e.eventName || "").toLowerCase();
      return createActions.some(action => new RegExp(action).test(name)) &&
             e.identity === identity &&
             new Date(e.time) > new Date(event.time) - fiveMin;
    }).length;

    if (recentCreations >= 10) {
      alerts.push({
        type: "RESOURCE_CREATION_BURST",
        severity: "High",
        message: `${recentCreations} resources created in 5 minutes`,
        riskScore: 80
      });
    }

    // Unusual resource type
    if (eventName.includes("instance") || eventName.includes("instance")) {
      const baseline = this.baselines.resourceCreation.get(identity);
      if (baseline && !baseline.has(eventName)) {
        alerts.push({
          type: "UNUSUAL_RESOURCE_TYPE",
          severity: "Medium",
          message: `First time creating this resource type: ${event.eventName}`,
          riskScore: 55
        });
      }
    }

    return alerts;
  }

  // Detect unusual API activity
  detectUnusualAPI(event, allEvents) {
    const eventName = String(event.eventName || "").toLowerCase();
    if (eventName.includes("login")) return [];

    const alerts = [];
    const identity = event.identity;
    const fiveMin = 5*60*1000;
    
    // High-volume API calls
    const recentCalls = allEvents.filter(e => {
      const name = String(e.eventName || "").toLowerCase();
      return !name.includes("login") &&
             e.identity === identity &&
             new Date(e.time) > new Date(event.time) - fiveMin;
    }).length;

    if (recentCalls >= 50) {
      alerts.push({
        type: "API_BURST",
        severity: "High",
        message: `${recentCalls} API calls in 5 minutes - potential data exfiltration`,
        riskScore: 85
      });
    }

    // Sensitive API calls
    const sensitiveAPIs = ["getsecretvalue", "decrypt", "getparameter", 
                          "listaccesskeys", "getuser", "getloginprofile"];
    if (sensitiveAPIs.some(api => eventName.includes(api))) {
      alerts.push({
        type: "SENSITIVE_API_ACCESS",
        severity: "Medium",
        message: `Sensitive API accessed: ${event.eventName}`,
        riskScore: 65
      });
    }

    // Service principal accessing user data
    if ((identity.includes("service") || identity.includes("bot")) && 
        (eventName.includes("list") || eventName.includes("get"))) {
      alerts.push({
        type: "UNUSUAL_SERVICE_ACCESS",
        severity: "Medium",
        message: `Service account accessing user/admin APIs`,
        riskScore: 60
      });
    }

    return alerts;
  }

  // Analyze audit log patterns
  analyzeAuditPatterns(events) {
    const patterns = {
      auditDisabled: [],
      logDeletion: [],
      configChanges: [],
      accessChanges: []
    };

    events.forEach(event => {
      const name = String(event.eventName || "").toLowerCase();
      
      if (name.includes("stoplogging") || name.includes("deletetrail")) {
        patterns.auditDisabled.push(event);
      }
      if (name.includes("delete") && (name.includes("log") || name.includes("trail"))) {
        patterns.logDeletion.push(event);
      }
      if (name.includes("update") || name.includes("modify")) {
        patterns.configChanges.push(event);
      }
      if (name.includes("attach") || name.includes("policy") || name.includes("grant")) {
        patterns.accessChanges.push(event);
      }
    });

    return patterns;
  }

  // Generate risk score for event
  calculateRiskScore(event, allEvents) {
    let score = 0;
    const eventName = String(event.eventName || "").toLowerCase();
    
    // Event type risk
    if (eventName.includes("delete")) score += 20;
    if (eventName.includes("policy")) score += 15;
    if (eventName.includes("root")) score += 25;
    if (eventName.includes("stoplogging")) score += 50;
    if (eventName.includes("root") && eventName.includes("login")) score += 40;
    
    // Outcome risk
    if (String(event.outcome || "").toLowerCase().includes("fail")) score += 10;
    
    // Source IP risk (external = higher)
    if (!event.sourceIp?.startsWith("10.") && !event.sourceIp?.startsWith("172.") && 
        !event.sourceIp?.startsWith("192.")) {
      score += 15;
    }
    
    // Location risk (non-US = higher)
    if (event.location && !/\b(us|united states|canada|internal)\b/i.test(event.location)) {
      score += 15;
    }

    // Anomaly detection
    const loginAlerts = this.detectUnusualLogin(event, allEvents);
    const iamAlerts = this.detectSuspiciousIAM(event, allEvents);
    const apiAlerts = this.detectUnusualAPI(event, allEvents);
    
    loginAlerts.forEach(a => score += a.riskScore * 0.3);
    iamAlerts.forEach(a => score += a.riskScore * 0.5);
    apiAlerts.forEach(a => score += a.riskScore * 0.3);

    return Math.min(100, Math.round(score));
  }

  // Detect publicly exposed storage
  detectPublicStorage(event, allEvents) {
    const eventName = String(event.eventName || "").toLowerCase();
    const resource = String(event.resource || "").toLowerCase();
    const alerts = [];

    // Check for S3 public access
    if (eventName.includes("putbucketacl") || eventName.includes("putobjectacl") || eventName.includes("putbucketpolicy")) {
      if (resource.includes("public") || event.requestParameters?.acl?.includes("public")) {
        alerts.push({
          type: "PUBLIC_S3_EXPOSURE",
          severity: "Critical",
          message: `S3 bucket made publicly accessible: ${resource}`,
          riskScore: 95
        });
      }
    }

    // Check for public IP/security group changes
    if (eventName.includes("authorizeecuritygroupingress")) {
      if (event.requestParameters?.cidrIp === "0.0.0.0/0" || event.requestParameters?.sourceSecurityGroupId?.includes("*")) {
        alerts.push({
          type: "PUBLIC_NETWORK_EXPOSURE",
          severity: "High",
          message: `Security group opened to public (0.0.0.0/0): ${resource}`,
          riskScore: 85
        });
      }
    }

    // Check for public Azure Blob/Storage
    if (eventName.includes("setblobcontainerpolicy") || eventName.includes("setcontaineracl")) {
      if (event.requestParameters?.access?.toLowerCase().includes("public")) {
        alerts.push({
          type: "PUBLIC_STORAGE_EXPOSURE",
          severity: "Critical",
          message: `Azure storage container made publicly accessible: ${resource}`,
          riskScore: 95
        });
      }
    }

    // Check for public GCP buckets
    if (eventName.includes("setbucketiam") || eventName.includes("createbucket")) {
      if (event.requestParameters?.bindings?.some(b => b.members?.includes("allUsers"))) {
        alerts.push({
          type: "PUBLIC_GCP_EXPOSURE",
          severity: "Critical",
          message: `GCP bucket exposed to allUsers: ${resource}`,
          riskScore: 95
        });
      }
    }

    return alerts;
  }

  // Generate incident from related events
  createIncident(centerEvent, relatedEvents) {
    const riskScore = this.calculateRiskScore(centerEvent, relatedEvents);
    
    return {
      id: `incident-${Date.now()}`,
      title: centerEvent.eventName || "Security Event",
      severity: riskScore >= 80 ? "Critical" : riskScore >= 60 ? "High" : riskScore >= 40 ? "Medium" : "Low",
      riskScore: riskScore,
      startTime: centerEvent.time,
      identity: centerEvent.identity,
      sourceIp: centerEvent.sourceIp,
      location: centerEvent.location,
      events: [centerEvent, ...relatedEvents],
      status: "open",
      createdAt: new Date().toISOString()
    };
  }
}

// Rule Engine for detection
class RuleEngine {
  constructor() {
    this.rules = [
      {
        id: "rule-login-velocity",
        name: "Impossible Travel",
        description: "Login from different locations in impossible time",
        category: "Identity",
        severity: "High"
      },
      {
        id: "rule-iam-privilege-escalation",
        name: "Privilege Escalation",
        description: "Multiple policy attachments or permission grants",
        category: "IAM",
        severity: "Critical"
      },
      {
        id: "rule-resource-creation-burst",
        name: "Resource Creation Burst",
        description: "Unusual number of resources created rapidly",
        category: "Resources",
        severity: "High"
      },
      {
        id: "rule-api-data-exfiltration",
        name: "Data Exfiltration Pattern",
        description: "High volume of data access or download APIs",
        category: "API activity",
        severity: "Critical"
      },
      {
        id: "rule-audit-tampering",
        name: "Audit Log Tampering",
        description: "Logging disabled or logs deleted",
        category: "Audit",
        severity: "Critical"
      },
      {
        id: "rule-brute-force",
        name: "Brute Force Attack",
        description: "Multiple failed login attempts",
        category: "Identity",
        severity: "High"
      },
      {
        id: "rule-public-exposure",
        name: "Public Access Exposure",
        description: "Resources exposed to public internet",
        category: "Network",
        severity: "High"
      },
      {
        id: "rule-credential-access",
        name: "Credential Access",
        description: "Accessing secrets, keys, or credentials",
        category: "API activity",
        severity: "Medium"
      },
      {
        id: "rule-public-storage",
        name: "Public Storage Exposure",
        description: "S3, Azure Blob, or GCP buckets exposed publicly",
        category: "Storage",
        severity: "Critical"
      }
    ];
  }

  getRules() {
    return this.rules;
  }

  evaluateRule(rule, event, allEvents) {
    const eventName = String(event.eventName || "").toLowerCase();
    
    switch(rule.id) {
      case "rule-login-velocity":
        return String(event.eventName || "").toLowerCase().includes("login");
      case "rule-iam-privilege-escalation":
        return /attachuserpolicy|putrolepolicy|createrole/i.test(eventName);
      case "rule-resource-creation-burst":
        return /^create|^run/i.test(eventName);
      case "rule-api-data-exfiltration":
        return /getsecretvalue|decrypt|list|export/i.test(eventName);
      case "rule-audit-tampering":
        return /stoplogging|deletetrail|update.*logging/i.test(eventName);
      case "rule-brute-force":
        return String(event.outcome || "").toLowerCase().includes("fail");
      case "rule-public-exposure":
        return /public|0\.0\.0\.0/i.test(event.resource || "");
      case "rule-credential-access":
        return /getsecretvalue|getparameter|decrypt|listaccesskeys/i.test(eventName);
      case "rule-public-storage":
        return /putbucketacl|putobjectacl|putbucketpolicy|setblobcontainerpolicy|setbucketiam|public/i.test(eventName) ||
               /public|0\.0\.0\.0/i.test(event.requestParameters?.cidrIp || event.requestParameters?.acl || "");
      default:
        return false;
    }
  }
}

// Real-time Alert System
class AlertSystem {
  constructor() {
    this.alerts = [];
    this.incidents = [];
    this.listeners = [];
  }

  subscribe(callback) {
    this.listeners.push(callback);
  }

  notify(alert) {
    this.alerts.push(alert);
    this.listeners.forEach(cb => cb(alert));
  }

  createAlert(type, severity, message, event, riskScore) {
    const alert = {
      id: `alert-${Date.now()}`,
      type: type,
      severity: severity,
      message: message,
      event: event,
      riskScore: riskScore,
      createdAt: new Date().toISOString(),
      status: "open"
    };
    this.notify(alert);
    return alert;
  }

  getAlerts(filter = {}) {
    return this.alerts.filter(alert => {
      if (filter.severity && alert.severity !== filter.severity) return false;
      if (filter.status && alert.status !== filter.status) return false;
      if (filter.type && alert.type !== filter.type) return false;
      return true;
    });
  }

  createIncident(title, alerts, events) {
    const incident = {
      id: `incident-${Date.now()}`,
      title: title,
      alerts: alerts,
      events: events,
      severity: alerts.length > 0 ? alerts[0].severity : "Medium",
      createdAt: new Date().toISOString(),
      status: "open",
      timeline: this.buildTimeline(events)
    };
    this.incidents.push(incident);
    return incident;
  }

  buildTimeline(events) {
    return events
      .sort((a, b) => new Date(a.time) - new Date(b.time))
      .map(event => ({
        time: event.time,
        event: event.eventName,
        identity: event.identity,
        result: event.outcome,
        details: event
      }));
  }

  getIncidents(filter = {}) {
    return this.incidents.filter(incident => {
      if (filter.severity && incident.severity !== filter.severity) return false;
      if (filter.status && incident.status !== filter.status) return false;
      return true;
    });
  }
}

// Remediation Engine with actionable recommendations
class RemediationEngine {
  constructor() {
    this.remediations = {
      IMPOSSIBLE_TRAVEL: {
        title: "Impossible Travel Detected",
        severity: "High",
        steps: [
          "1. Review the sign-in activity and confirm the locations",
          "2. Contact the user to verify if they traveled between locations",
          "3. If unauthorized, force password reset for the user account",
          "4. Enable conditional access policy to block impossible travel scenarios",
          "5. Review recent activity from that account for other suspicious actions"
        ]
      },
      NEW_LOCATION: {
        title: "New Geographic Location Detected",
        severity: "Medium",
        steps: [
          "1. Verify the new location is legitimate (business travel, relocation, etc.)",
          "2. If confirmed, add to trusted locations for future logins",
          "3. If unauthorized, follow remediation for account compromise",
          "4. Update access controls to restrict services from new untrusted locations",
          "5. Monitor this identity for additional suspicious activity"
        ]
      },
      PRIVILEGE_ESCALATION: {
        title: "Privilege Escalation Detected",
        severity: "Critical",
        steps: [
          "1. IMMEDIATELY review all IAM policy changes made by this principal",
          "2. Identify which policies were attached and to which resources/roles",
          "3. If unauthorized, remove all suspicious policy attachments",
          "4. Revoke temporary credentials issued to this principal",
          "5. Audit all actions performed with elevated privileges",
          "6. Investigate the source of compromise (phishing, malware, leaked credentials)",
          "7. Enforce MFA and reduce standing privileges for this principal"
        ]
      },
      RESOURCE_CREATION_BURST: {
        title: "Unusual Resource Creation Activity",
        severity: "High",
        steps: [
          "1. Review all resources created in the burst period",
          "2. Verify each resource is legitimate and authorized",
          "3. Check if resources are properly tagged and in correct accounts",
          "4. If unauthorized, delete all suspicious resources immediately",
          "5. Review the principal's access key creation events",
          "6. Implement auto-scaling controls to prevent cost surprises",
          "7. Set up CloudTrail alerts for rapid resource creation patterns"
        ]
      },
      DATA_EXFILTRATION: {
        title: "Data Exfiltration Pattern Detected",
        severity: "Critical",
        steps: [
          "1. IMMEDIATELY check if data was successfully downloaded",
          "2. Review what data was accessed and by which principal",
          "3. If confirmed, consider data as potentially compromised",
          "4. Notify affected users and prepare incident response",
          "5. Revoke credentials for the compromised principal",
          "6. Implement data loss prevention (DLP) policies",
          "7. Enable S3 Object Lock or versioning for critical data",
          "8. Add encryption for sensitive data"
        ]
      },
      AUDIT_TAMPERING: {
        title: "Audit Log Tampering Detected",
        severity: "Critical",
        steps: [
          "1. CRITICAL: Threat actor attempted to hide their activities",
          "2. Preserve all audit logs before they can be deleted",
          "3. Check cloud provider's centralized logging (S3, Azure Monitor, etc.)",
          "4. Review logs from one hour before tampering detection",
          "5. Identify all actions attempted to be hidden",
          "6. Force re-enable logging immediately",
          "7. Alert security team and incident response",
          "8. Begin full forensic investigation"
        ]
      },
      BRUTE_FORCE: {
        title: "Brute Force Attack Detected",
        severity: "High",
        steps: [
          "1. Immediately block the source IP address at firewall/WAF level",
          "2. Reset password for the targeted user account",
          "3. Enable MFA if not already enabled",
          "4. Force re-authentication for all active sessions",
          "5. Check if brute force was successful by reviewing successful logins",
          "6. If successful, follow account compromise procedures",
          "7. Implement account lockout policy (after 5 failed attempts)",
          "8. Enable monitoring for similar patterns from other IPs"
        ]
      },
      PUBLIC_EXPOSURE: {
        title: "Public Access Exposure Detected",
        severity: "High",
        steps: [
          "1. IMMEDIATELY identify which resources are publicly accessible",
          "2. Review security group/firewall rules allowing public access",
          "3. Determine if public access was intentional",
          "4. If unintended, restrict access to specific IP ranges",
          "5. Remove any default security groups or unrestricted rules",
          "6. For web apps, ensure only ports 80/443 are public",
          "7. Place database/admin ports behind VPN or bastion hosts",
          "8. Implement network segmentation and least-privilege access"
        ]
      },
      CREDENTIAL_ACCESS: {
        title: "Sensitive Credential Access Detected",
        severity: "Medium",
        steps: [
          "1. Review which credentials were accessed",
          "2. Determine if the principal should have access to these secrets",
          "3. If unauthorized, consider credentials compromised",
          "4. Rotate all accessed credentials immediately",
          "5. Review what these credentials were used for after access",
          "6. Implement secret rotation policy for all sensitive credentials",
          "7. Use separate credentials for different applications/environments",
          "8. Audit all access to secrets vault/parameter store"
        ]
      },
      PUBLIC_S3_EXPOSURE: {
        title: "S3 Bucket Exposed to Public",
        severity: "Critical",
        steps: [
          "1. IMMEDIATELY check if the bucket contains sensitive data",
          "2. Review bucket ACL and block public access block settings",
          "3. Apply 'Block All Public Access' setting immediately",
          "4. Modify bucket policy to remove public principals",
          "5. Review CloudTrail logs for who accessed the bucket",
          "6. If sensitive data was exposed, consider it compromised",
          "7. Scan bucket contents for PII/sensitive data exposure",
          "8. Enable versioning and MFA delete protection"
        ]
      },
      PUBLIC_NETWORK_EXPOSURE: {
        title: "Network Security Group Exposed to Public",
        severity: "High",
        steps: [
          "1. Identify which security group was modified",
          "2. Review what port and protocol was opened to 0.0.0.0/0",
          "3. Determine if this was intentional (web server) or accidental",
          "4. If unintended, remove the rule and restrict to specific IPs",
          "5. For web servers, only ports 80/443 should be public",
          "6. Database and management ports must not be public",
          "7. Implement principle of least privilege for all ingress rules",
          "8. Audit who can modify security groups (use IAM policy)"
        ]
      },
      PUBLIC_STORAGE_EXPOSURE: {
        title: "Cloud Storage Container Exposed to Public",
        severity: "Critical",
        steps: [
          "1. IMMEDIATELY change access level from public to private",
          "2. Review what data is stored in this container",
          "3. Check if sensitive data was exposed (PII, keys, passwords)",
          "4. Review access logs for public downloads",
          "5. If sensitive data was accessed, start breach notification process",
          "6. Set default to private for all new containers",
          "7. Implement access reviews for all storage containers",
          "8. Enable encryption at rest for all containers"
        ]
      },
      PUBLIC_GCP_EXPOSURE: {
        title: "GCP Bucket Exposed to All Users",
        severity: "Critical",
        steps: [
          "1. IMMEDIATELY remove allUsers from bucket IAM policy",
          "2. Set bucket visibility to private",
          "3. Use Cloud Audit Logs to review who accessed the bucket",
          "4. If data was accessed, follow data breach procedures",
          "5. Update bucket lifecycle to delete sensitive objects",
          "6. Enable Bucket Lock to prevent premature deletion",
          "7. Use VPC Service Controls to restrict access",
          "8. Implement separation of duties for bucket access"
        ]
      }
    };
  }

  getRemediation(threatType) {
    return this.remediations[threatType] || {
      title: "Security Incident Detected",
      severity: "Medium",
      steps: [
        "1. Review the incident details and affected resources",
        "2. Assess the business impact of this threat",
        "3. Follow your organization's incident response procedures",
        "4. Document all investigation findings",
        "5. Implement preventive controls for similar incidents"
      ]
    };
  }

  getAllRemediations() {
    return this.remediations;
  }
}

// Export for use in main app
window.AnomalyDetector = AnomalyDetector;
window.RuleEngine = RuleEngine;
window.AlertSystem = AlertSystem;
window.RemediationEngine = RemediationEngine;
