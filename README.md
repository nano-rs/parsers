# nano Community Parsers

A collection of VRL parsers for nano log source ingestion. Every parser emits
canonical [OCSF](https://schema.ocsf.io) records (`1.9.0` / `1.10.0`) compatible
with both **`nano/spool`** (v2.6+ native Rust + `nano/etch` engine) and
ClickHouse OCSF deployments.

## Branches

| Branch | Content | For |
|--------|---------|-----|
| `main` | OCSF parsers (`parsers-ocsf/`) and ClickHouse/Vector enrichment normalizers (`enrichments/`) | nano v2 (`nano/spool` and ClickHouse OCSF) |
| `legacy/clickhouse` | Archive: the legacy UDM parsers (`parsers/`) plus older OCSF parsers | Older installs still on the legacy UDM schema |
| `ocsf-1.9` | Frozen copy of the OCSF 1.9 parsers | Installs that still pin it; it receives no new parsers, use `main` |

All parsers in `parsers-ocsf/` pass `nano/etch` Gate 1 safety checks (zero
blocked stdlib calls, zero `abort` statements) so they compile and hot-swap
cleanly in `nano/spool` (`< 1 ms` `ArcSwap`). On `nano/spool` (v2.6+), identity
and IP context enrichments are handled natively in Rust; the `enrichments/`
tree stays on `main` for ClickHouse/Vector deployments.

Legacy UDM installs should point their parser repository at `legacy/clickhouse`
until migrating to OCSF. That branch is an archive and is not updated.

## Available Parsers

### Endpoint

| Parser | Source type | Vendor | Format | Description |
|--------|-------------|--------|--------|-------------|
| [CrowdStrike Falcon](parsers-ocsf/crowdstrike_falcon) | `crowdstrike_falcon` | CrowdStrike | JSON (FDR + Streaming API) | 25+ event types: ProcessRollup2, NetworkConnect, DnsRequest, FileWrite, UserLogon, DetectionSummary, and more |
| [SentinelOne](parsers-ocsf/sentinelone) | `sentinelone` | SentinelOne | JSON | Threats, activity logs, Deep Visibility (process, network, DNS, file, registry) |
| [VMware Carbon Black](parsers-ocsf/carbon_black) | `carbon_black` | VMware | JSON | CB Analytics alerts, watchlist hits, process events with MITRE TTPs |
| [Microsoft Defender EDR](parsers-ocsf/defender_edr) | `defender_edr` | Microsoft | JSON | Process creation, network connections, file events, logon activities |
| [Microsoft Defender XDR](parsers-ocsf/defender_xdr) | `defender_xdr` | Microsoft | JSON (Graph security API + streaming API) | Alerts (alerts_v2) and incidents as findings with evidence, MITRE techniques and classification; AlertInfo / AlertEvidence rows |
| [Microsoft Sysmon](parsers-ocsf/windows_sysmon) | `windows_sysmon` | Microsoft | JSON (Vector/Winlogbeat/NXLog) | Process, network, file, registry, DNS events from Sysmon |
| [Microsoft Sysmon (XML)](parsers-ocsf/sysmon_xml) | `windows_sysmon` | Microsoft | Native XML | All 29 Sysmon event IDs with hash splitting and MITRE extraction |
| [Microsoft Sysmon for Linux (XML)](parsers-ocsf/sysmon_linux_xml) | `linux_sysmon` | Microsoft | Native XML | Sysmon for Linux: process, network, file events with MITRE extraction |
| [Windows Event Log](parsers-ocsf/windows_event) | `windows_event` | Microsoft | Winlogbeat/NXLog JSON | 24+ EventIDs: logon, process, service, Kerberos, account mgmt |
| [Windows Event Log (XML)](parsers-ocsf/windows_event_xml) | `windows_event` | Microsoft | Native XML | 30+ EventIDs parsed from raw Windows Event XML |
| [Windows Event Log (Text)](parsers-ocsf/windows_event_text) | `windows_event` | Microsoft | Rendered text | Splunk UF / wevtutil format with section-aware body parsing |
| [Linux auditd](parsers-ocsf/linux_auditd) | `linux_auditd` | Linux | key=value | SYSCALL, EXECVE, PATH, USER_AUTH, USER_LOGIN, AVC (SELinux), NETFILTER |
| [Falco](parsers-ocsf/falco) | `falco` | The Falco Project | JSON (json_output, Falcosidekick) | Runtime security alerts as Detection Finding: rule, priority, MITRE tags, process / file / container evidence, Kubernetes pod and k8s_audit caller |
| [osquery](parsers-ocsf/osquery) | `osquery` | osquery | JSON (results + status logs) | Differential / snapshot results by query: processes, process_events, listening_ports, logged_in_users, file_events (FIM); other queries kept as Base Event with columns; status log |
| [systemd-journald](parsers-ocsf/linux_journald) | `linux_journald` | systemd | JSON (journalctl -o json) | Priority, facility, unit, originating process, transport; sshd, sudo and netfilter sub-parsing |
| [LimaCharlie EDR](parsers-ocsf/limacharlie) | `limacharlie` | LimaCharlie | JSON | Sensor telemetry: process, network, DNS, file, module, registry, auth, detections |
| [Moat](parsers-ocsf/moat_edr) | `moat_edr` | Omarchy | JSON (NDJSON envelope) | Supply-chain sensor: alerts with correlation chains and AI triage, alert updates, package-install receipts, shipper heartbeat, plus the opt-in process / network / file telemetry classes. OCSF only |
| [macOS Unified Log](parsers-ocsf/macos_unified_log) | `macos_unified_log` | Apple | JSON (`log show --style ndjson`) | sshd, sudo, loginwindow, opendirectoryd and authd authentication; TCC permission changes; Gatekeeper / XProtect rejections and malware verdicts; every other entry kept as Base Event |
| [Fail2ban](parsers-ocsf/fail2ban) | `fail2ban` | Fail2ban | fail2ban.log / syslog / journal | Ban, Reban, Restore Ban, already banned, Unban and Found as Detection Findings keyed on jail and address; server and jail lines kept |
| [Wazuh](parsers-ocsf/wazuh) | `wazuh` | Wazuh | JSON (alerts.json) | Rule level, groups, MITRE, agent, decoder and decoded data as Detection Finding; syscheck / FIM file alerts (added, modified, deleted, whodata) as File System Activity. OCSF only |

### Network & Firewall

| Parser | Source type | Vendor | Format | Description |
|--------|-------------|--------|--------|-------------|
| [Palo Alto PAN-OS](parsers-ocsf/palo_alto) | `palo_alto` | Palo Alto Networks | CSV syslog | TRAFFIC, THREAT, SYSTEM, CONFIG, USERID, GlobalProtect, HIP, AUTH |
| [Fortinet FortiGate](parsers-ocsf/fortinet) | `fortinet` | Fortinet | key=value syslog | Traffic, UTM (webfilter, app-ctrl, DNS, IPS, virus), event |
| [Cisco ASA](parsers-ocsf/cisco_asa) | `cisco_asa` | Cisco | Syslog message codes | 30+ message IDs: connections, ACL, NAT, VPN, IPS, auth |
| [Cisco Secure Firewall Threat Defense](parsers-ocsf/cisco_ftd) | `cisco_ftd` | Cisco | Syslog message codes | Firepower 430001-430005 intrusion, connection, file and malware events; ASA-style connection, ACL, AAA and VPN codes under %FTD |
| [Check Point](parsers-ocsf/checkpoint) | `checkpoint` | Check Point | RFC 5424 + LEA | Firewall rules, NAT, VPN, threat prevention, system |
| [Sophos Firewall](parsers-ocsf/sophos) | `sophos` | Sophos | key=value syslog | Firewall, content filtering, AV, ATP, IDP, anti-spam, WAF |
| [Juniper SRX](parsers-ocsf/juniper_srx) | `juniper_srx` | Juniper | RFC 5424 structured data | RT_FLOW sessions, RT_IDP attacks, RT_UTM events |
| [Cisco Meraki](parsers-ocsf/meraki) | `meraki` | Cisco | Syslog | MX firewall flows, IDS alerts, URL filtering, wireless, VPN |
| [MikroTik RouterOS](parsers-ocsf/routeros) | `routeros` | MikroTik | RFC 3164 syslog | DNS queries/answers, user login/logout/failure, firewall flows, DHCP leases |
| [pfSense / OPNsense](parsers-ocsf/pfsense) | `pfsense` | Netgate / Deciso | RFC 3164 / 5424 syslog | filterlog CSV (IPv4/IPv6, TCP/UDP/ICMP, pass/block), unbound DNS, dhcpd leases, OpenVPN user auth |
| [Cisco IOS / IOS-XE](parsers-ocsf/cisco_ios) | `cisco_ios` | Cisco | Syslog %FACILITY-SEV-MNEMONIC | SEC_LOGIN / SSH / AAA logins, CONFIG_I and archive-logged commands, ACL logs (IPv4, IPv6, FMANFP, IOS-XR), interface up/down |
| [Juniper Junos](parsers-ocsf/juniper_junos) | `juniper_junos` | Juniper | BSD syslog / RFC 5424 structured data | UI_LOGIN / UI_AUTH / UI_LOGOUT, login failures, UI_COMMIT and CLI commands, SNMP link traps. General device logs; SRX flow logs use `juniper_srx` |
| [SonicWall](parsers-ocsf/sonicwall) | `sonicwall` | SonicWall | key=value syslog | Connections, IPS detection, content filtering, user auth |
| [Zscaler ZIA](parsers-ocsf/zscaler_zia) | `zscaler_zia` | Zscaler | JSON envelope | Web, firewall, DNS, tunnel, DLP, audit log types |
| [Zscaler ZPA](parsers-ocsf/zscaler_zpa) | `zscaler_zpa` | Zscaler | JSON (LSS) | Private Access user activity (Network Activity, policy denies), user status and App Connector status (Authentication) |
| [Broadcom ProxySG](parsers-ocsf/broadcom_proxy) | `broadcom_proxy` | Broadcom | ELFF space-delimited | Web proxy access logs with URL reconstruction |
| [Cloudflare](parsers-ocsf/cloudflare) | `cloudflare` | Cloudflare | JSON (Logpush) | HTTP requests, firewall events, DNS logs with WAF/bot scoring |
| [Cloudflare Zero Trust](parsers-ocsf/cloudflare_zero_trust) | `cloudflare_zero_trust` | Cloudflare | JSON (Logpush) | Gateway DNS, Gateway HTTP, Gateway Network, Access requests |
| [Cloudflare Account Audit Logs](parsers-ocsf/cf_audit) | `cf_audit` | Cloudflare | JSON (v1 audit_logs API) | Dashboard / API logins as Authentication; API tokens, DNS records, rulesets, members and every other account change as API Activity with actor, IP and target |
| [Cloudflare Workers Trace Events](parsers-ocsf/cloudflare_workers_trace) | `cloudflare_workers_trace` | Cloudflare | JSON (Logpush workers_trace_events) | One record per Worker invocation as API Activity: script, version, outcome, CPU / wall time, exceptions, fetch URL and status |
| [Cisco Umbrella](parsers-ocsf/cisco_umbrella) | `cisco_umbrella` | Cisco | CSV | DNS and proxy logs with domain categorization and identity |
| [Infoblox DHCP](parsers-ocsf/infoblox_dhcp) | `infoblox_dhcp` | Infoblox | Syslog | DISCOVER, OFFER, REQUEST, ACK, RELEASE, NAK, INFORM |
| [Windows DNS Server](parsers-ocsf/windows_dns) | `windows_dns` | Microsoft | Debug log text / Analytical ETW JSON (Winlogbeat, NXLog) | Queries, responses and recursion (ETW 256-262, debug PACKET lines) with rcode, flags, opcode and transaction id; audit events as Base Event |
| [ISC BIND](parsers-ocsf/bind_dns) | `bind_dns` | ISC | Syslog / file channel | Query log, ACL and zone transfer denials, RPZ rewrites, other named categories |
| [Conduit MITM Proxy](parsers-ocsf/conduit_proxy) | `conduit_proxy` | Conduit | JSON | HTTP/HTTPS requests with TLS interception status, threat scoring, DLP |
| [AWS Network Firewall](parsers-ocsf/aws_network_firewall) | `aws_network_firewall` | Amazon | JSON (Suricata EVE `event`) | Alert logs as Detection Finding (allowed / blocked / rejected, rule, 5-tuple, HTTP / TLS evidence), netflow logs as Network Activity, TLS engine revocation / SNI errors |
| [Envoy / Istio](parsers-ocsf/envoy) | `envoy` | Envoy Proxy | Text (Envoy / Istio default) / JSON | Access logs: HTTP requests with response flags and code details, Istio upstream cluster and direction, mTLS peer principals, TCP proxy connections and RBAC denials |

### Network Security Monitoring

| Parser | Source type | Vendor | Format | Description |
|--------|-------------|--------|--------|-------------|
| [Zeek](parsers-ocsf/zeek) | `zeek` | Zeek Project | JSON | 24 log types: conn, dns, http, ssl, files, notice, smtp, ssh, rdp, intel, weird, and more |
| [Suricata](parsers-ocsf/suricata) | `suricata` | OISF | EVE JSON | 24 event types: alert, flow, dns, http, tls, fileinfo, smtp, ssh, anomaly, and more |

### Cloud

| Parser | Source type | Vendor | Format | Description |
|--------|-------------|--------|--------|-------------|
| [AWS CloudTrail](parsers-ocsf/aws_cloudtrail) | `aws_cloudtrail` | Amazon | JSON | API calls, user identity, resources, error tracking |
| [AWS VPC Flow Logs](parsers-ocsf/aws_vpc_flow) | `aws_vpc_flow` | Amazon | Space-delimited / JSON | VPC network flow logs v2-v5 with protocol mapping |
| [AWS Route 53 Resolver](parsers-ocsf/aws_route53_resolver) | `aws_route53_resolver` | Amazon | JSON | Resolver query logs as DNS Activity: query, answers, rcode, source instance / endpoint, DNS Firewall verdicts |
| [AWS GuardDuty](parsers-ocsf/aws_guardduty) | `aws_guardduty` | Amazon | JSON | Threat findings: network, IAM, S3, malware detections |
| [AWS Security Hub](parsers-ocsf/aws_security_hub) | `aws_security_hub` | Amazon | JSON (ASFF, EventBridge envelope) | Findings from Security Hub controls, GuardDuty, Inspector, Macie and Config as Detection, Vulnerability or Compliance Finding |
| [AWS WAF](parsers-ocsf/aws_waf) | `aws_waf` | Amazon | JSON | WAF v2 access logs: rule matches, rate limiting, bot control |
| [AWS ALB Access Logs](parsers-ocsf/aws_alb) | `aws_alb` | Amazon | Space-delimited | Application Load Balancer request logs with routing details |
| [AWS S3 Access Logs](parsers-ocsf/aws_s3_access) | `aws_s3_access` | Amazon | Space-delimited | S3 server access logs: bucket operations, requester identity |
| [Amazon CloudFront](parsers-ocsf/aws_cloudfront) | `aws_cloudfront` | Amazon | Tab-separated W3C / JSON | Standard (legacy) access logs, real-time logs and standard logging v2 JSON as HTTP Activity: viewer, edge, cache result, TLS, geo-blocked requests |
| [Azure Activity Log](parsers-ocsf/azure_activity) | `azure_activity` | Microsoft | JSON | Operations, status, caller identity, resources |
| [Azure Sign-in Logs](parsers-ocsf/azure_signin) | `azure_signin` | Microsoft | JSON | Entra ID sign-ins: interactive, non-interactive, service principal |
| [Microsoft Entra ID Audit Logs](parsers-ocsf/entra_audit) | `entra_audit` | Microsoft | JSON (diagnostic settings + Graph directoryAudits) | User, group and directory role changes, MFA security info registration, app consent and permission grants, credential adds. OCSF only |
| [Azure Monitor diagnostic export](parsers-ocsf/azure_monitor) | `azure_monitor` | Microsoft | JSON (Diagnostic Settings → Event Hubs / storage) | One lane for a mixed hub, dispatched on `category`: Activity Log (all 8 categories; Defender for Cloud alerts as Detection Finding), Entra ID sign-ins (interactive, non-interactive, service principal, managed identity) and Entra ID audit (user / group / role management). Unknown categories kept whole as Base Event. OCSF only |
| [Azure Firewall](parsers-ocsf/azure_firewall) | `azure_firewall` | Microsoft | JSON | Network rules, application rules, threat intel, DNS proxy |
| [Azure NSG / VNet Flow Logs](parsers-ocsf/azure_nsg_flow) | `azure_nsg_flow` | Microsoft | JSON (NSG v1/v2, VNet v4/v5 flowTuples) | Allow / deny flows with rule, direction, state and byte / packet counters |
| [Microsoft Defender for Cloud](parsers-ocsf/defender_for_cloud) | `defender_for_cloud` | Microsoft | JSON (continuous export / Event Hubs, REST API, Logic App) | Security alerts as Detection Finding with ATT&CK and entities; assessments, sub-assessments and regulatory compliance as Compliance Finding |
| [GCP Audit Log](parsers-ocsf/gcp_audit) | `gcp_audit` | Google | JSON | IAM changes, API calls, resource operations, authorization |
| [GCP VPC Flow Logs](parsers-ocsf/gcp_vpc_flow) | `gcp_vpc_flow` | Google | JSON (Cloud Logging LogEntry) | VPC flows (logName `vpc_flows` only): 5-tuple, bytes / packets, VM, VPC, subnet, geo and ASN per side |
| [Kubernetes Audit](parsers-ocsf/kubernetes_audit) | `kubernetes_audit` | CNCF | JSON | API server audit: resource operations, RBAC, user identity |
| [Microsoft 365](parsers-ocsf/microsoft_365) | `microsoft_365` | Microsoft | JSON | Exchange, SharePoint, Azure AD, DLP, Teams audit events |
| [Google Workspace Audit](parsers-ocsf/google_workspace) | `gws_login` | Google | JSON | Admin SDK Reports: login, admin console, OAuth token, Drive activity |
| [Wiz](parsers-ocsf/wiz) | `wiz` | Wiz | JSON (API + webhooks) | Issues and Detections / Threats as Detection Finding, vulnerability findings as Vulnerability Finding, cloud configuration findings as Compliance Finding. OCSF only |
| [AWS CloudWatch Logs (generic)](parsers-ocsf/aws_cloudwatch_logs) | `aws_cloudwatch_logs` | Amazon | JSON (subscription / Firehose envelope, per-event) / export lines | Any log group: each inner message becomes a Base Event with log group, account and event id; JSON messages pass through. Multi-event envelopes must be split upstream. OCSF only |
| [Google Cloud Logging (generic)](parsers-ocsf/gcp_logging) | `gcp_logging` | Google | JSON LogEntry (Pub/Sub, push wrapper, sink) | Any log: textPayload / jsonPayload as Base Event, httpRequest as HTTP Activity, project / location on cloud; audit logs belong on gcp_audit. OCSF only |

### Security & IAM

| Parser | Source type | Vendor | Format | Description |
|--------|-------------|--------|--------|-------------|
| [Okta](parsers-ocsf/okta) | `okta` | Okta | JSON | System Log API: auth, MFA, user lifecycle, group, policy events |
| [Duo Security](parsers-ocsf/duo) | `duo` | Cisco | JSON | Authentication, admin actions, MFA with device/geo context |
| [Cisco ISE](parsers-ocsf/cisco_ise) | `cisco_ise` | Cisco | Syslog key=value | RADIUS and TACACS+ authentication passed/failed, RADIUS and TACACS+ accounting, TACACS+ command accounting, posture |
| [Auth0](parsers-ocsf/auth0) | `auth0` | Okta | JSON | 20+ event types: login, signup, MFA, token exchange, management API |
| [PingOne](parsers-ocsf/pingone) | `pingone` | Ping Identity | JSON | Platform audit activities: access allowed / denied, password and OTP checks, sessions, user, password, role and MFA device changes, groups, configuration API activity |
| [JumpCloud](parsers-ocsf/jumpcloud) | `jumpcloud` | JumpCloud | JSON | Directory Insights: console, SSO, RADIUS, LDAP and system logins, user / admin lifecycle, lockout, password and TOTP events, groups, admin API activity |
| [OneLogin](parsers-ocsf/onelogin) | `onelogin` | OneLogin | JSON | Events API: 82 event_type_ids mapped (logins, failures, MFA, logouts, user lifecycle, password, role and privilege changes); other ids kept as Base Event |
| [1Password](parsers-ocsf/onepassword) | `onepassword` | 1Password | JSON | Sign-in attempts, item usage, vault access events |
| [CyberArk PAM](parsers-ocsf/cyberark) | `cyberark` | CyberArk | CEF syslog | Vault audit, PSM sessions, privileged access events |
| [PingFederate](parsers-ocsf/pingfederate) | `pingfederate` | Ping Identity | Pipe-delimited audit.log (documented 15-field pattern) / CEF | Security audit log: SSO, SLO, OAuth, AUTHN_ATTEMPT and session events as Authentication with protocol, partner connection and tracking id |
| [Keycloak](parsers-ocsf/keycloak) | `keycloak` | Keycloak | JSON / jboss-logging text | User events (LOGIN, LOGIN_ERROR, CODE_TO_TOKEN, ...) and admin events (users, roles, groups, clients) from the REST API, event listeners or the server log |
| [Netskope](parsers-ocsf/netskope) | `netskope` | Netskope | JSON | CASB/SSE: app activity, alerts, DLP, network events |
| [F5 BIG-IP ASM](parsers-ocsf/f5_waf) | `f5_waf` | F5 | JSON | Web application firewall: attacks, violations, security events |
| [HashiCorp Vault](parsers-ocsf/hashicorp_vault) | `hashicorp_vault` | HashiCorp | JSON (audit device) | Request / response audit entries as API Activity, login paths as Authentication; HMAC values kept as written. OCSF only |
| [Teleport](parsers-ocsf/teleport) | `teleport` | Teleport | JSON (audit log) | Logins and session start / end, exec and session commands, scp / sftp, user and access-request changes, role changes, cert and API events. OCSF only |

### Vulnerability Management

| Parser | Source type | Vendor | Format | Description |
|--------|-------------|--------|--------|-------------|
| [Qualys](parsers-ocsf/qualys) | `qualys` | Qualys | JSON | Host detections, knowledge base, WAS findings, compliance |
| [Rapid7 InsightVM](parsers-ocsf/rapid7_insightvm) | `rapid7_insightvm` | Rapid7 | JSON | Vulnerability findings, asset data, remediation events |
| [Tenable](parsers-ocsf/tenable) | `tenable` | Tenable | JSON | Vulnerability Management export, Security Center analysis and Nessus API findings as Vulnerability Finding: CVEs, CVSS v2 / v3 / v4, plugin, asset, port, state (open, reopened, fixed). OCSF only |

### Email Security

| Parser | Source type | Vendor | Format | Description |
|--------|-------------|--------|--------|-------------|
| [Proofpoint](parsers-ocsf/proofpoint) | `proofpoint` | Proofpoint | JSON | Message delivery, TAP threat alerts, spam/phishing verdicts |
| [Mimecast](parsers-ocsf/mimecast) | `mimecast` | Mimecast | JSON | Receipt, URL protection, attachment protection events |

### SaaS Audit

| Parser | Source type | Vendor | Format | Description |
|--------|-------------|--------|--------|-------------|
| [GitHub Audit](parsers-ocsf/github_audit) | `github_audit` | GitHub | JSON | Organization and enterprise audit events |
| [GitHub Webhooks](parsers-ocsf/github_webhook) | `github_webhook` | GitHub | JSON (webhook body as signed; relay envelope also accepted) | Org webhooks for orgs without Enterprise Cloud: membership and teams (Group Management), secret / code scanning and Dependabot alerts (Detection Finding), workflow runs (Application Lifecycle), repositories, deploy keys, branch protection, pushes (API Activity) |
| [Stripe Events](parsers-ocsf/stripe_events) | `stripe_events` | Stripe | JSON (Event object) | Radar early fraud warnings, disputes and reviews as Detection Finding; subscriptions, checkout, charges and every other object change as API Activity |
| [Sentry Webhooks](parsers-ocsf/sentry_webhook) | `sentry_webhook` | Sentry | JSON (webhook body as signed; relay envelope also accepted) | Issues, issue alerts and metric alerts as Detection Finding; integration installs / uninstalls as API Activity |
| [Doppler Webhooks](parsers-ocsf/doppler_webhook) | `doppler_webhook` | Doppler | JSON (project webhook) | Config secret changes (names added, removed, updated; never values) as API Activity on the config, project and workplace |
| [Doppler Activity Logs](parsers-ocsf/doppler_activity) | `doppler_activity` | Doppler | JSON (GET /v3/logs records) | Workplace activity (secret changes, service tokens, ...) with the user who acted, as API Activity on the config and project |
| [Slack Audit](parsers-ocsf/slack_audit) | `slack_audit` | Salesforce | JSON | Enterprise Grid audit: login, file, channel, app events |
| [Slack Access Logs](parsers-ocsf/slack_access) | `slack_access_log` | Salesforce | JSON | Workspace sign-in records from team.accessLogs |
| [GitLab Audit Events](parsers-ocsf/gitlab_audit) | `gitlab_audit` | GitLab | JSON (streaming, REST API, audit_json.log) | Sign-ins and failures, user lifecycle, 2FA, personal access tokens, group / project membership, project and git activity |
| [Atlassian Organization Audit](parsers-ocsf/atlassian_audit) | `atlassian_audit` | Atlassian | JSON (Organizations REST API events) | Admin, Jira, Confluence and Bitbucket audit: logins, admin impersonation, API tokens, invites, groups, settings, apps |
| [Salesforce Event Monitoring](parsers-ocsf/salesforce_event_monitoring) | `salesforce_event_monitoring` | Salesforce | EventLogFile CSV (header-driven) or JSON, Real-Time Event Monitoring JSON | Login, LoginAs, Logout, API, Apex, Report / ReportExport, LoginEvent, ApiEvent (SOQL), ReportEvent, LightningUriEvent |
| [Snowflake](parsers-ocsf/snowflake) | `snowflake` | Snowflake | JSON (ACCOUNT_USAGE rows) | LOGIN_HISTORY, QUERY_HISTORY with full SQL text, ACCESS_HISTORY including user DDL |
| [Zoom](parsers-ocsf/zoom) | `zoom` | Zoom | JSON (report API, webhooks) | Sign-in / sign-out activity, admin operation logs, user, meeting and recording webhooks |

### Application

| Parser | Source type | Vendor | Format | Description |
|--------|-------------|--------|--------|-------------|
| [Apache HTTP Server](parsers-ocsf/apache) | `apache_access` | Apache | Combined/common log | Client IP, method, status, bytes, user agent, referrer |
| [Nginx](parsers-ocsf/nginx) | `nginx` | Nginx | Combined / JSON / error | Access and error logs with upstream and proxy support |
| [Microsoft IIS](parsers-ocsf/iis) | `iis` | Microsoft | W3C extended log | Default and extended field sets, `#Fields`-driven JSON wrapper, NXLog / App Service named keys |
| [HAProxy](parsers-ocsf/haproxy) | `haproxy` | HAProxy Technologies | Default / tcplog / httplog / httpslog / error | HTTP mode as HTTP Activity, TCP mode and connection errors as Network Activity; timers, termination state, frontend/backend/server. OCSF only |
| [Traefik](parsers-ocsf/traefik) | `traefik` | Traefik Labs | CLF / genericCLF / JSON access, JSON / logfmt app log | Access logs as HTTP Activity with router, service, TLS and trace; application log as Base Event. OCSF only |
| [Caddy](parsers-ocsf/caddy) | `caddy` | Caddy | JSON (zap) | Access and request error logs as HTTP Activity with decoded TLS; server logs as Base Event. OCSF only |
| [Squid Proxy](parsers-ocsf/squid_proxy) | `squid_proxy` | Squid Project | Access log | Cache hit/miss, URL extraction, HTTP metadata |
| [MongoDB](parsers-ocsf/mongodb) | `mongodb` | MongoDB | JSON (4.4+ structured log, auditLog) | Authentication success and failure, connections, slow queries, start and shutdown, audit authCheck denials, collection and user changes |
| [Elasticsearch / OpenSearch](parsers-ocsf/elasticsearch) | `elasticsearch` | Elastic / OpenSearch | JSON (server, audit, slow log) | Security audit (authentication, access granted / denied, run-as, IP filter, user changes), OpenSearch audit categories, search and indexing slow logs, node start / stop and errors |
| [Apache Kafka](parsers-ocsf/kafka) | `kafka` | Apache | log4j text | Authorizer denials (`Principal = User:x is Denied ...`), SASL / SSL authentication failures and successes, broker lifecycle and errors |
| [nano Platform API](parsers-ocsf/nano-platform-api) | `nano-platform-api` | nano | JSON (pino) | nano platform API logs: level mapping, request/response context |
| [nano Operational Logs](parsers-ocsf/nano_operational) | `nano_operational` | nano | JSON (tracing) | nano service operational + tracing logs (api, jobs, search) |

### Generic

| Parser | Source type | Vendor | Format | Description |
|--------|-------------|--------|--------|-------------|
| [Generic JSON](parsers-ocsf/json_generic) | `json_generic` | - | JSON | Auto-detects common field names for timestamps, IPs, users, actions |
| [Generic Syslog](parsers-ocsf/syslog) | `syslog` | IETF | RFC 3164 / 5424 | Facility/severity decode, app-specific sub-parsing (sshd, sudo, iptables) |

## OCSF parsers

Every directory under [`parsers-ocsf/`](parsers-ocsf) is one parser. The folder
name is load-bearing: nano's repo sync resolves the parser tree as the
hardcoded `parsers-ocsf/` path, so do not rename it or nest a version under it
(`parsers-ocsf-1.9/` or `parsers-ocsf/1.9/` would never be found, or would be
imported several times over).

Each parser records its OCSF version in its own YAML:

```yaml
ocsf_version: "1.9.0"
```

so the version is self-evident in the file and machine-checkable. The validator
asserts `metadata.version` against this key rather than a hardcoded constant.

### Sample corpus

Samples live **beside the parser**. This is the convention for the OCSF tree:

```
parsers-ocsf/<source>/
├── parser.yaml
└── samples/
    ├── 4624_logon_success.json
    ├── 4688_process_creation.json
    └── malformed.json
```

- One file per branch of the parser, named after the branch it exercises
  (each EventID, each CloudTrail shape, each log type), plus one malformed line,
  because a parser that aborts on garbage drops the whole batch.
- A file is either the raw log line, or a `{"message": "<raw line>"}` wrapper.
  Use the wrapper whenever the raw line is itself JSON containing a `message` key.
- These are the inputs `scripts/validate-ocsf.sh` runs. A parser with no `samples/`
  is reported as UNVALIDATED (it is unproven, not fine).

An inline `samples:` block inside `parser.yaml` (exercised by
`scripts/validate-vrl.sh`) is still honoured, but OCSF parsers use the sidecar
directory because their raw lines (Windows XML, nested
cloud JSON) are far too large to read inline.

### Validating the OCSF tree

```bash
# whole tree
scripts/validate-ocsf.sh

# one parser, or a file listing changed parser paths (same contract as validate-vrl.sh)
scripts/validate-ocsf.sh parsers-ocsf/windows_event_xml/parser.yaml
```

Two gates per sample:

1. **VRL**: `vector vrl` compiles *and runs* the program. `vector vrl` exits 0
   even when a program aborts at runtime, so the signal is whether an object came
   out at all. An abort is a hard failure: that parser drops every event it touches.
2. **OCSF**: the *emitted* event (never a stored row read back after column
   promotion and null-stripping) is checked against nano's OCSF contract, plus
   these tree-wide consistency rules:
   - `metadata.version` equals the parser's own `ocsf_version`
   - `type_uid == class_uid * 100 + activity_id`
   - the parser never writes `.udm.*` or `source_type` (`metadata.log_source`
     carries the source type in OCSF)
   - `class_uid` is a real, **non-deprecated** class; OCSF 1.9/1.10 deprecated
     Account Change (3001) and User Access Management (3005) in favour of
     User Management (3007) and Group Management (3006)
   - every path written is a canonical OCSF attribute of the event's class, or
     sits under `unmapped.*`. Both `nano/spool` and ClickHouse OCSF store every
     canonical path and refuse non-canonical paths outside `unmapped.*`
     ("Unknown canonical OCSF field"), so any non-canonical path is reported
   - **`nano/etch` Gate 1 VRL safety** (`scripts/validate_etch_safety.py`):
     parsers under `parsers-ocsf/` must not call VRL stdlib functions stripped
     from `nano/spool`'s restricted runtime (`get_env_var`, `get_hostname`,
     `http_request`, `dns_lookup`, `log`, decompression helpers, `assert*`) and
     must not use `abort` (return a fallback Base Event instead of dropping)

The contract check needs nano's `ocsf_event_validate` binary, which is a nano build
artifact and is not vendored here. Point `OCSF_VALIDATOR` at it, or put it on
`PATH`; without it that half reports SKIPPED and every rule above still runs.

The reference data the script checks against lives next to it:

- `scripts/ocsf-1.9.0-classes.json` and `scripts/ocsf-1.10.0-classes.json`:
  every class uid, caption and `@deprecated` flag, regenerated from
  `https://schema.ocsf.io/api/<version>/classes`
- `scripts/ocsf-1.9.0-contract.json.gz` and `scripts/ocsf-1.10.0-contract.json.gz`:
  nano's embedded OCSF contracts (classes, objects, attribute types), copied
  verbatim from nanosiem `nanosiem-core/src/schema/ocsf_contracts/`; rule 5 walks
  the contract matching each parser's declared `ocsf_version`

CI runs both `scripts/validate-vrl.sh` and `scripts/validate-ocsf.sh` over the whole
repository on every PR (`.github/workflows/validate-parsers.yml`).

### Load budget

A parser must also load **fast**. An install's deploy waits 45 s for Vector to
acknowledge a config reload, and a reload recompiles every deployed parser, so
one slow parser rolls back deploys everywhere. `scripts/check-compile-budget.sh`
loads every parser in nano's own Vector build (the image installs run) on one CPU
and fails any parser over the budget:

```bash
scripts/check-compile-budget.sh                          # whole repository
scripts/check-compile-budget.sh <file-with-parser-paths> # like validate-vrl.sh
```

The budget (15 s per parser, budget v1) and the Vector image are pinned in
`scripts/compile-budget.lock`. nano's content publisher holds every parser to the
same budget before it signs a parsers bundle; a revision with a parser over it is
not published and installs keep the previous bundle. VRL compile time grows
fastest with nested function calls and long `if`/`else if` chains; measure before
and after a large rewrite. CI runs the check on every PR (job "Parser load budget").

### Writing an OCSF parser

- **A parser never masks, redacts or withholds anything.** It converts raw to
  real: map every source field faithfully into OCSF or let it spill to
  `unmapped` as-is, keep `raw_data` as the untouched original line, and keep
  fallback text as-is. Do not drop, hash, trim or replace a value because it
  might hold a credential (a password, token, header, URL query or error
  text). Masking is an opt-in Nano Pipe step, a pipeline concern, never a
  parser concern. Review rejects parser-level redaction.
- Emit the **complete OCSF object on the root** (`. = ocsf`) so every canonical
  path is stored and queryable in `nano/spool` and ClickHouse OCSF.
- **Declare every mapping explicitly.** `field-coverage.yaml` `mappings` lists
  each source key with the OCSF path(s) it is copied to, and each `transforms`
  rule names its target. A source field counts as mapped only when its value is
  at one of its own targets; a value that merely equals some other attribute
  spills to `unmapped`. `python3 scripts/infer_mappings.py parsers-ocsf/<name>`
  writes the declarations by perturbing each source value, and
  `field_coverage_check.py` re-verifies every one the same way.
- **Every `parse_timestamp` names its timezone.** Without one VRL reads a clock
  that has no offset in the Vector host's timezone, so one line gets a
  different time on every host; `field_coverage_check.py` rejects such a call.
  The goal is proper UTC everywhere, even when the log is not: honor an inline
  timezone or offset when the line carries one (validate an inline zone name
  before using it). For a clock without an offset, parse it with
  `timezone: "UTC"`, set `__lc_pending = true` when the parse succeeds, and
  follow it with a marker line `# NAN local clock: <var>` (`<var> noyear` for
  a clock without a year, whose parse uses `__src_year` and retries with
  `__src_leap_year`). `residual_spill.py` expands the marker into the shared
  conversion (`scripts/residual/local_clock.vrl`): the log source's timezone
  setting (`.nano.source_timezone`: an IANA name with its DST rules, or any
  `+HH:MM` offset; UTC if unset, invalid or "local") turns that timestamp into
  real UTC at the site; an ambiguous fall-back time takes its first
  occurrence, a gap time moves forward; a no-year clock takes the nearest
  year (back a year when more than a day ahead, forward when more than 180
  days back). The zone used is recorded in `unmapped.nano_time_assumed_tz`.
  A UTC-by-specification format just uses `timezone: "UTC"` and records
  nothing.
- UDM names do not exist in OCSF. `src_ip` is `src_endpoint.ip`, `user` is
  `actor.user.name` (the actor) or `user.name` (the subject, class-dependent),
  `timestamp` is `time`, `id` is `metadata.uid`, `ext.foo` is `unmapped.foo`.
- **Profile-bound attributes require declaring the profile.** `cloud`, `trace`,
  `device` on the IAM classes and `security_control` are not base attributes of
  every class. If the validator says an attribute "is not defined for this OCSF
  class/profile" and the path is right, the missing piece is almost always
  `metadata.profiles`, e.g. `"profiles": ["host"]`.
- **Mark a fallback branch explicitly.** When the parser cannot read its input
  but still emits a minimal record so the raw body lands, set
  `unmapped.parse_fallback` to a short reason, e.g.
  `. = set!(., ["unmapped", "parse_fallback"], "unparsable input")`. nano counts
  it as a degraded parse in source health (parse success excludes it, and the
  source warns above 2%). Do not rely on `metadata.log_level = "error"` or on
  `class_uid` 0 for this: a log's own severity and a correctly classified Base
  Event both use those. A genuine parse error still goes in
  `unmapped.parse_error` (counted as a failure, not a fallback). (NAN-5264)
- When nothing fits, **Base Event (`class_uid` 0) is the right answer.** It is the
  spec's home for an event with no class; forcing an application log line into a
  security class poisons every class-scoped hunt.

### Declaring the input contract

Every parser says what it reads with comment lines in its `parser_vrl` (nano
NAN-5883). This repository serves every nano install, old and new, so the
declaration is a backward-compatible pair:

- `# nano:input=json` or `# nano:input=text` (v1): every nano version reads
  it, exactly as today.
- `# nano:input-v2=json`, `text` or `json_or_text` (v2): read from nano
  v2.0.36, where it wins over the v1 line. Older versions ignore it.

A v2 line always comes with a v1 line, and never write a bare
`# nano:input=json_or_text`: nano before v2.0.36 reads it as undeclared and
may infer JSON. `json_or_text` means the parser reads JSON records and text
lines; declare it only once the parser tells a record of its source from a
forwarder's wrapper (`{"message": "<line>", ...}`) itself.

From nano v2.0.36, what `.message` holds for each contract:

| Contract | HTTP `/ingest` | HEC string event or `/raw` | HEC object event | OTLP log |
|---|---|---|---|---|
| `json` | the record | the text (1) | the whole record | the body |
| `json_or_text` | the record | the text (1) | the whole record | the body |
| `text` | the record | the text | the record's line (its string `message`, else, with no `message`, its string `line`), or the whole record when it has none (2) | the body |

(1) As before: when the text is not a JSON object and the event carried HEC
indexed `fields`, the parser gets one JSON object of the fields and `message`.
(2) The line needs a Vector build that marks object events
(`%splunk_hec.event_kind`, nano-rs/vector NAN-5891); without it a `text`
parser gets the whole record.

A `text` parser's unread record keys, and HEC indexed `fields`, land under
`unmapped` (never replacing a key the parser set).

Undeclared, nano infers the contract from the parser's first structural
decoder and logs a warning. `scripts/test_input_contract.py` checks every
parser's contract against `scripts/json-input-parsers.txt` (the v1 contract
every install reads), refuses unpaired v2 lines, and compares its port with
nano's own classifier when `NANO_INPUT_CONTRACT` points at it (see
`scripts/input-contract.lock`).

Every JSON-input parser declares `# nano:input=json` (NAN-5902), and the test
fails on one that does not. It also runs each declared parser through nano's
own HEC delivery VRL (copied in `scripts/nano-hec/` by
`scripts/nano_hec_sync.py`) with and without its declaration: every lane but
HEC object events must give the same output, and an HEC object event must
parse as the same record posted to `/ingest` does. To give one parser the
v2.0.35 HEC delivery back, delete its `# nano:input=json` line and add it,
with the reason, to `UNDECLARED_ON_PURPOSE` in that test.

### Sending logs over Splunk HEC

Send each log to nano as an HEC string event (`"event": "<the log, as text>"`),
an HEC object event (`"event": { ... }`), or post it to nano's `/ingest`
endpoint. From nano v2.0.36 an object event keeps every field of the record
(nanosiem NAN-5891) when the parser declares its input contract (see above); a
parser that declares none gets the v2.0.35 delivery (NAN-5902). String events
and `/services/collector/raw` are handled exactly as before.

On nano before v2.0.36, HEC **object** events are a problem for some parsers:
nano removes some fields (such as `timestamp` and `host`) before the parser
runs, and it may hand the parser only the event's `message` field. The event
can then get the wrong time or lose fields. This hits JSON logs that have their
own `timestamp`, `message` or `event` field, and sources that write both JSON
and text lines: Traefik, AWS CloudWatch Logs, Google Cloud Logging (Pub/Sub
push), Atlassian, Salesforce Event Monitoring, Zoom (webhooks), Keycloak,
MySQL (Enterprise Audit), PostgreSQL and Kubernetes container logs. On those
versions, send these sources as HEC string events or to `/ingest`.

## Structure

Each parser lives in its own directory under `parsers-ocsf/` with a `parser.yaml` file containing:

- **name**: Machine-readable identifier (snake_case)
- **display_name**: Human-friendly name
- **version**: Semantic version
- **description**: What this parser does
- **match_values**: The `source_type` that routes to this parser: **one value**

### Naming a source type

One `source_type` per source, and it names *what the log is*, not how it is encoded.
Parsers for different wire formats of the same source therefore share one value:
`windows_sysmon` covers both the JSON and XML Sysmon parsers, and `windows_event`
covers all three Windows Event Log parsers. Pick the parser matching your format and
deploy **exactly one per source type**; deploying two that claim the same value routes
every event down both pipelines and writes it to storage twice.

Genuinely different sources get different values even under one vendor: Sysmon for Linux
is `linux_sysmon`, not `windows_sysmon`.

`match_values` is a list for backward compatibility and because a few collector-backed
parsers still carry per-stream values, but new parsers should declare a single entry.
The value is only a default: it is shown when importing and an operator can change it
to whatever their forwarders already tag with.
- **category**: Log category (endpoint, network, cloud, security, application, generic)
- **vendor**: Vendor/organization name
- **product**: Product name
- **parser_vrl**: The VRL transformation code

## Usage

Import these parsers into nano via **Log Sources > Repositories**. Parsers are imported as draft log sources ready for review and deployment.

## Contributing

1. Create a new directory under `parsers-ocsf/` with your parser name
2. Add a `parser.yaml` following the format above
3. Test your VRL with `vector vrl --program your_parser.vrl --input test.json --print-object`
4. Ensure every field maps to a canonical OCSF path (1.9.0 / 1.10.0) or spills to `unmapped.*` (see [Writing an OCSF parser](#writing-an-ocsf-parser))

