# How human analysts investigate CloudTrail — candidate agent rules (checked 2026-11-02)

> Status: COMPLETE (Q1–Q5), researched 2026-11-02 in ~27 tool calls. Pages were read with WebFetch; several long pages came back **truncated**, which is noted where it matters.
> Scope: analyst-side evidence only (official AWS IR material + practitioner writeups), turned into one-line candidate rules for an LLM agent that judges offline CloudTrail "cases" (principal × time window) and outputs verdict, ATT&CK techniques, evidence event IDs, and an attack-flow narrative.
> Rule IDs `R-xx` are **candidates**, not decisions. Each row names the source(s) behind it. Rules that rely on context an offline case cannot contain are marked "(offline: open question)".
> Not covered (no source fetched this pass): SANS FOR509 public material, Permiso (LUCR-3 search returned nothing usable), Wiz IR writeups, Rhino Security Labs. See Gaps.

## Q1. What official AWS IR materials prescribe for compromised credentials / suspicious API activity

### Takeaway
AWS's own material converges on a fixed pivot order: **identify the credential and its type → pull every call made with that `accessKeyId` in the window → profile source IPs/user agents against known usage → sweep for persistence writes, data-access reads, cross-account `AssumeRole`, and error events**. The 2026 CIRT CloudTrail guide adds field-interpretation rules for `readOnly` (intent), `awsRegion` (evasion), `mfaAuthenticated`/`MFAUsed`, `invokedBy` (service vs. human), `ec2RoleDelivery` (IMDSv1), and warns that session names are attacker-chosen and are not proof of legitimacy.

### Cited Findings

**aws-samples/aws-incident-response-playbooks — `IRP-CredCompromise.md` (playbook v2.0, last reviewed 2026-06-18)**
- Phases: Part 1 Prepare, Part 2 Detect & Analyze, Part 3 Contain, Part 4 Eradicate, Part 4b Recover, Part 5 Post-Incident — [IRP-CredCompromise](https://github.com/aws-samples/aws-incident-response-playbooks/blob/master/playbooks/IRP-CredCompromise.md)
- Detect & Analyze steps (paraphrased): (1) classify the credential — long-term access key vs. console password vs. STS session — and the detection source (GuardDuty, secret scanning, SIEM, user report); (2) review the principal's effective permissions (inline, attached, group-inherited, permission boundaries); (3) review reachable accounts/regions (trust policies, resource policies, SCPs); (4) check whether the credential is still active (`get-access-key-last-used`, credential report); (5) **pivot on `userIdentity.accessKeyId`** to list all API calls made with the key; (6) review source IPs and user agents to separate known corporate usage from unfamiliar sources; (7) find resources created/modified by the principal; (8) console-only fallback: filter Event history by user name, compare IPs against known ranges, check out-of-hours activity from unfamiliar IPs — [IRP-CredCompromise](https://github.com/aws-samples/aws-incident-response-playbooks/blob/master/playbooks/IRP-CredCompromise.md)
- Named eventNames to review: `CreateAccessKey` (especially on unexpected principals), `ConsoleLogin` (unusual IP/UA), `GetCallerIdentity` (recon), `AssumeRole` (to unfamiliar/other accounts), `CreateUser`, role/policy/trust-policy changes (persistence), `GetSecretValue` and other secret/data access — [IRP-CredCompromise](https://github.com/aws-samples/aws-incident-response-playbooks/blob/master/playbooks/IRP-CredCompromise.md)
- Containment-phase checks that double as analysis cues: persistence = new access keys on *other* users, new roles trusting external accounts, Lambda/compute with attached roles; lateral movement = `AssumeRole` into other accounts — [IRP-CredCompromise](https://github.com/aws-samples/aws-incident-response-playbooks/blob/master/playbooks/IRP-CredCompromise.md)
- Eradication requires a root-cause statement from the analysis evidence: where access came from, **when unauthorized use began**, and how the credential was obtained (public exposure, secret access, phishing) — [IRP-CredCompromise](https://github.com/aws-samples/aws-incident-response-playbooks/blob/master/playbooks/IRP-CredCompromise.md)

**Companion Athena queries — `resources/athena-queries-credential-compromise.sql`** (all six filter on `userIdentity.accessKeyId` + a time window)
- Q1 full activity: selects `eventTime, eventName, awsRegion, sourceIPAddress, userAgent, requestParameters, responseElements, errorCode`, ordered by time — [athena-queries-credential-compromise.sql](https://raw.githubusercontent.com/aws-samples/aws-incident-response-playbooks/master/playbooks/resources/athena-queries-credential-compromise.sql)
- Q2 IP/UA profile: `GROUP BY sourceIPAddress, userAgent` with `COUNT(*)`, `MIN(eventTime)` first_seen, `MAX(eventTime)` last_seen — same source
- Q3 persistence, 17 eventNames: `CreateUser, CreateRole, CreateAccessKey, CreateLoginProfile, AttachUserPolicy, AttachRolePolicy, PutUserPolicy, PutRolePolicy, UpdateAssumeRolePolicy, CreateFunction, UpdateFunctionCode, AddPermission, CreateEventSourceMapping, PutBucketPolicy, CreateTrail, StopLogging, DeleteTrail` — same source
- Q4 data access: `eventSource IN (s3, dynamodb, secretsmanager, ssm)` × `eventName IN (GetObject, GetItem, BatchGetItem, GetSecretValue, GetParameter, GetParameters)` — same source
- Q5 cross-account: `eventName = AssumeRole`, returns `recipientAccountId`, `requestParameters`, `responseElements` — same source
- Q6 errors: `errorCode IS NOT NULL AND errorCode != ''`, returns `errorCode, errorMessage`; purpose given as surfacing "denied calls that may indicate reconnaissance or permission testing" — same source
- My reading of the file: `readOnly` and `sessionContext` are **not** used as filters in any of the six queries — same source

**AWS Security Blog — "Incident response guide for AWS CloudTrail investigations" Part 1 & Part 2 (dated 03 Sep 2026 on the page; Oscar Diaz, Jennifer Paz, Steve de Vera). Both pages were truncated on fetch; only the visible parts are reported. Example log timestamps are from Jan 2025.**
- Priority is "driven by three factors": containment urgency, data exposure/exfiltration, blast radius — [Part 1](https://aws.amazon.com/blogs/security/incident-response-guide-for-aws-cloudtrail-investigations-part-1/)
- Scenario 1 (cross-account S3 deletion) questions: how was the role obtained (trust policy, recent changes, authentication events, other sessions of the role)? were objects copied before deletion (`GetObject`/`CopyObject`)? why did those objects matter? The checklist also asks for earlier reconnaissance and when the trust relationship was created/last reviewed — [Part 1](https://aws.amazon.com/blogs/security/incident-response-guide-for-aws-cloudtrail-investigations-part-1/)
- Field readings in Part 1: the AssumedRole ARN shows which role; the session name is "attached at role assumption" and can be attacker-chosen; `principalId` = role unique ID + session label; `ListBuckets` treated as enumeration; a consistent `sourceIPAddress` used to find other activity; `userAgent` `aws-cli/...Linux` read as CLI automation, not console — [Part 1](https://aws.amazon.com/blogs/security/incident-response-guide-for-aws-cloudtrail-investigations-part-1/)
- "Attackers frequently use masquerading techniques, naming their sessions after common developer tasks"; validation was done by "cross-referencing this session name against the external source IP and historical deployment logs" (no authorized migration project existed) — [Part 1](https://aws.amazon.com/blogs/security/incident-response-guide-for-aws-cloudtrail-investigations-part-1/)
- Timing as evidence: "the precise timing suggested scripted execution rather than manual operations" (deletions 6–7 s apart). Selective targeting of high-value objects was read as planning based on earlier enumeration — [Part 1](https://aws.amazon.com/blogs/security/incident-response-guide-for-aws-cloudtrail-investigations-part-1/)
- Part 2 scenario: SSRF → IMDSv1 → EC2 role creds used externally → IAM permission testing → pivot to Bedrock → region hop us-east-1 → us-east-2. Events: `CreateUser` "adm1n" denied with `AccessDenied` (look-alike name), `ConsoleLogin` with `MFAUsed: No`, `ListFoundationModels` (read-only recon), `Converse` (model invocation) — [Part 2](https://aws.amazon.com/blogs/security/incident-response-guide-for-aws-cloudtrail-investigations-part-2/)
- Part 2 fields pivoted on: `userIdentity` (role, session name, EC2 instance ID as session name), `sessionIssuer.userName`, `sessionContext.attributes.mfaAuthenticated`, `ec2RoleDelivery` ("1.0" = IMDSv1), `eventName/eventSource/errorCode`, `readOnly` (separates recon from change/use), `awsRegion`, `sourceIPAddress`, `additionalEventData` (MFAUsed, token counts), `tlsDetails.clientProvidedHostHeader`, `sessionCredentialFromConsole`, `requestParameters.modelId` — [Part 2](https://aws.amazon.com/blogs/security/incident-response-guide-for-aws-cloudtrail-investigations-part-2/)
- "Whose credentials are these, and where did they come from?" is described as answering "the first question of any investigation". Missing MFA on console sign-in is called a "Critical gap" — [Part 2](https://aws.amazon.com/blogs/security/incident-response-guide-for-aws-cloudtrail-investigations-part-2/)
- `sessionCredentialFromConsole: "true"` ties a later API call to the earlier console session rather than to a fresh IMDS credential pull — [Part 2](https://aws.amazon.com/blogs/security/incident-response-guide-for-aws-cloudtrail-investigations-part-2/)

**AWS CloudTrail User Guide — `userIdentity` element reference (fetched 2026-11-02)**
- `type` values: `Root`, `IAMUser`, `AssumedRole` (incl. EC2 roles and cross-account), `Role`, `FederatedUser` (from `GetFederationToken`; `sessionIssuer` shows whether root or IAM user called it), `Directory`, `AWSAccount` (another account assumed your role), `AWSService` (an AWS-service-owned account assumed your role), `IdentityCenterUser`, `BuilderIdUser`, `Unknown`; plus `SAMLUser`/`WebIdentityUser` for `AssumeRoleWithSAML`/`AssumeRoleWithWebIdentity` — [CloudTrail userIdentity element](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html)
- `principalId` for temporary credentials "includes the session name that is passed to the `AssumeRole`, `AssumeRoleWithWebIdentity`, or `GetFederationToken` API call"; `accessKeyId` "might not be present, or might be displayed as an empty string" — same source
- `sessionContext.attributes.creationDate` = when the temporary credentials were issued; `mfaAuthenticated` = true only if the root/IAM user authenticated with MFA — same source
- `invokedBy`: "This field is only present when a request is made by an AWS service", including forward access sessions, service principals, service-linked roles, and service roles — same source; consistent with [Part 2](https://aws.amazon.com/blogs/security/incident-response-guide-for-aws-cloudtrail-investigations-part-2/)
- Other attribution fields: `invokedByDelegate.accountId` (product provider acting with delegated access), `inScopeOf` (Lambda/ECS credential context: `sourceArn`, `credentialsIssuedTo`), `sourceIdentity` (original human identity carried through role chaining, if the admin configured it), `signInSessionArn` (specific sign-in session), `assumedRoot` (privileged root task session), `ec2RoleDelivery` 1.0 = IMDSv1, 2.0 = IMDSv2 — same source
- `userName` = `HIDDEN_DUE_TO_SECURITY_REASONS` on console sign-in failures caused by a wrong user name — same source

**Other AWS CIRT material (not opened in full)**
- AWS CIRT published five public workshops that simulate credential-misuse events and investigate them with CloudTrail, GuardDuty and Athena — [AWS Security Blog: CIRT workshops](https://aws.amazon.com/blogs/security/aws-cirt-announces-the-release-of-five-publicly-available-workshops)
- The CIRT "unauthorized tactic spotlight" covers initial access through a third-party IdP including `GetFederationToken` — [AWS Security Blog](https://aws.amazon.com/blogs/security/unauthorized-tactic-spotlight-initial-access-through-a-third-party-identity-provider) (search snippet only, unverified)

### Candidate rules derived from Q1
| ID | Candidate rule (one line) | Support |
|---|---|---|
| R-01 | Start by stating *whose* credential this is: `userIdentity.type`, ARN, credential class (long-term key vs. STS session vs. console vs. federated), and issuer (`sessionContext.sessionIssuer`). | IRP step 1; CIRT Part 2 "first question of any investigation"; userIdentity reference |
| R-02 | Use `userIdentity.accessKeyId` (or role + session name for STS) as the primary pivot, and build the timeline from *all* case events of that key, ordered by `eventTime`. | Athena Q1; IRP step 5 |
| R-03 | Profile `(sourceIPAddress, userAgent)` pairs with count, first_seen, and last_seen, and flag pairs that appear only in the suspicious stretch. | Athena Q2; IRP step 6 |
| R-04 | Split events by `readOnly` into reconnaissance (true) and change/use (false) before judging. | CIRT Part 2 |
| R-05 | List every write that creates a new access path (17-event persistence list) and say whether each succeeded (empty `errorCode`) or failed. | Athena Q3; CIRT Part 2 (denied `CreateUser`) |
| R-06 | List data-access reads separately (S3 `GetObject`, DynamoDB `GetItem/BatchGetItem`, `GetSecretValue`, SSM `GetParameter(s)`) as possible collection or exfiltration. | Athena Q4; CIRT Part 1 |
| R-07 | For every `AssumeRole`, report the target role/account (`requestParameters.roleArn`, `recipientAccountId`); cross-account or unfamiliar targets are lateral-movement candidates. | Athena Q5; IRP containment |
| R-08 | Collect all events with a non-empty `errorCode` and read clusters as permission testing or recon, not harmless noise. | Athena Q6; CIRT Part 2 |
| R-09 | Never accept a session, user, or role name as evidence of legitimacy. Check for look-alikes (e.g. `adm1n`) and cross-check names against IP and UA. | CIRT Part 1 (masquerading quote); Part 2 |
| R-10 | Note region changes within the window, and read an unexpected `awsRegion` hop as possible evasion. | CIRT Part 2 |
| R-11 | If `invokedBy` (or `type: AWSService`) is present, the caller is an AWS service; do not attribute those events to the human or attacker without other evidence. | userIdentity reference; CIRT Part 2 |
| R-12 | For EC2 role sessions (session name `i-…`), check whether `sourceIPAddress` fits the instance. An external IP using an instance role is a credential-theft indicator (`ec2RoleDelivery` 1.0 = IMDSv1). | CIRT Part 2; userIdentity reference |
| R-13 | For `ConsoleLogin`, report `additionalEventData.MFAUsed` / `mfaAuthenticated`. No-MFA console access after API-key activity is an expansion of access. | CIRT Part 2 |
| R-14 | Use inter-event timing (regular gaps of a few seconds) as a scripted-vs-manual indicator and say which it suggests. | CIRT Part 1 |
| R-15 | State impact framing explicitly: containment urgency, data exposure, blast radius. | CIRT Part 1 |

### Inferences
- The official order maps cleanly onto an offline case. The case already is the "all calls for this principal" set, so the agent's work starts at the IP/UA profile and the four category sweeps (persistence, data access, cross-account, errors).
- The playbook leans on context an offline case will not contain (IAM policies, credential report, GuardDuty, trust policies, deployment logs). Rules should make the agent *name* such missing context as an open question rather than assume it either way.
- AWS's own Athena queries never use `readOnly`; the 2026 CIRT guide does. A `readOnly` rule is AWS-supported, but only by the newer material.

### Gaps
- The full text of CIRT CloudTrail guide Parts 1–2 (lessons learned, recommended detections, any report template) was truncated on fetch.
- The AWS Security Incident Response Guide whitepaper and the CIRT workshop step contents were not opened.

## Q2. Practitioner patterns (Invictus IR, SANS, Datadog, Permiso, Wiz, Unit 42, Expel, Rhino)

### Takeaway
Real intrusions documented by Unit 42, Datadog, and AWS CIRT follow a recognizable chain: **identity check (`GetCallerIdentity`) → service-specific enumeration (IAM, S3, SES, Bedrock) → failed writes (permission probing) → privilege change (role + `AdministratorAccess`) → persistence (new user/login profile/key, role trusting an external account, Lambda in all regions) → derived sessions (`GetFederationToken`/`GetSigninToken`/console) → impact or abuse**. Practitioners judge cases on the *sequence and its context* (credential type, UA family, IP type, timing, region spread), not on a single eventName.

### Cited Findings

**Unit 42 — "large-scale cloud extortion operation" (exposed `.env` files; published 2024-08-15, title updated 2024-09-03; Kelley, Johnstone, Gamazo, Quist)**
- Initial access was IAM keys from publicly exposed `.env` files, not a CloudTrail event — [Unit 42](https://unit42.paloaltonetworks.com/large-scale-cloud-extortion-operation/)
- Discovery: `GetCallerIdentity` run at the start of each discovery operation, then `ListUsers`, `ListBuckets`, and SES calls (`GetSendQuota`, `ListVerifiedEmailAddresses`, `GetAccountSendingEnabled`, `GetAccount`, `ListIdentities`) — same source
- Privilege escalation: `CreateRole` (`lambda-ex`) followed by `AttachRolePolicy` with the AWS-managed `AdministratorAccess` — same source
- Failed EC2 attempts (attributed to limited permissions): `CreateSecurityGroup` ("security"), `AuthorizeSecurityGroupIngress` (all ports from 0.0.0.0/0), `CreateKeyPair`, `RunInstances` — same source
- Execution: `CreateFunction20150331` (function "ex") replicated to every enabled region, then `CreateLogGroup`/`CreateLogStream` — same source
- Exfiltration via the S3 Browser tool, visible as a burst of `ListBuckets, GetBucketLocation, GetBucketLogging, GetBucketVersioning, GetBucketAcl, GetBucketPublicAccessBlock…`; then object deletion and a ransom note upload — same source
- Investigators used `eventName`, `userAgent` (to identify S3 Browser), `sourceIPAddress` classified as Tor/VPN/VPS/ISP/cloud, ARN/account/UserID, region spread, and timing: "All of these actions took place in under a minute, indicating a pre-scripted, automated activity." Advice: "Pay close attention to the source IP addresses, user agent and the ARNs for each event." — same source
- When S3 data events were missing, they inferred exfiltration from Cost and Usage Reports (GetObject bytes out, DeleteObject bytes) — same source
- The article cites ATT&CK *tactic* IDs only (TA0001, TA0007, TA0004, TA0002, TA0010, TA0040), no technique IDs — same source

**Datadog Security Labs — "Tales from the cloud trenches: Unwanted visitor" (Oren Margalit, 2024-12-11)**
- Sequence: long-term `AKIA` key → `GetFederationToken` (session "admin", allow-all policy) → `GetSigninToken` → `ConsoleLogin` as `federated-user/admin` without MFA → `CreateRole` `SupportAWS` trusting external account `713521355166` → `AttachRolePolicy` `AdministratorAccess` → `SwitchRole`/`AssumeRole` from the external account → `CreateUser supdev` + `CreateLoginProfile` + `AttachUserPolicy AdministratorAccess` → `ConsoleLogin` as `supdev` twice from two regions in a short period → SES enumeration (`GetAccount, ListEmailIdentities, ListIdentities, GetSendQuota`) → next day the same IP ran `GetAccount` across multiple regions with the original key — [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/tales-from-the-cloud-trenches-unwanted-visitor/)
- Derived-session problem: `GetFederationToken` credentials are "separate from the original compromised IAM identity", which makes tracing harder; the `federated-user/admin` ARN and the reused IP link them back — same source
- User-agent families shifted per stage: Boto3 (`GetFederationToken`), Python-urllib (`GetSigninToken`), Chrome-based browser (console) — same source
- ATT&CK mapping given: T1580, T1619 (Discovery); T1098.001, T1098.003 (Persistence); T1078.004 (Defense Evasion) — same source
- Detection advice includes: login-profile creation/modification, attachment of `AdministratorAccess`, console logins from multiple networks/regions in a short window, SES enumeration "especially from long-term access keys" (called "generally rare"), new roles trusting another account, roles assumed from external accounts, `GetFederationToken` with high-privilege policies — "assessed in the context of your environment" — same source
- A separate Datadog talk at fwd:cloudsec NA 2025, "Patience brings prey", reports lessons from a year of cloud threat hunting across thousands of environments — [conference listing](https://conference-intel.pages.dev/c/fwdcloudsec-2025/fcs25-013/) (listing only; content not reviewed)

**Elastic — prebuilt rule "AWS Suspicious User Agent Fingerprint" investigation guide (Elastic Security 8.19, package v8.19.20, rule v4; no date on the page)**
- Triage order: identify the actor (`user_identity.arn`, `access_key_id`) and whether it "normally uses CLI/SDK clients"; review the actions tied to the UA for IAM changes, data access, snapshot sharing, logging modification, and persistence; check `GetSessionToken`, `AssumeRole`, and privilege-escalation sequences; inspect source IP/geo/ASN against corporate/VPN/CI egress; decide whether usage looks "interactive, scripted, or scanner-driven"; correlate events from the same key or session before and after the alert — [Elastic rule](https://www.elastic.co/guide/en/security/current/prebuilt-rule-8-19-20-aws-suspicious-user-agent-fingerprint.html)
- Matched UA markers: `distrib#kali`, `+kali`, `kali-amd64`, `kali-arm64`, `TruffleHog`/`trufflehog`; "A shift from console access to offensive-distro CLI use, or a first-time TruffleHog run against the account, is a warning sign" (paraphrase of the guide) — same source

**Expel (marketing/blog-level only)**
- For an AWS alert, the analyst reviews the user's activity before and after the alert to see what changed; the decision is malicious vs. benign, and if malicious they declare an incident and scope the compromise — [Expel search results: lifecycle of a cloud alert](https://expel.com/blog/following-the-lifecycle-of-a-cloud-alert-in-expel-workbench/) (search summary, page not fetched)
- The "from CLI to console" incident report page returned only its title on fetch — [Expel](https://expel.com/blog/incident-report-from-cli-to-console-chasing-an-attacker-in-aws/) (content unverified)

**Invictus IR**
- `invictus-ir/aws-cheatsheet` lists 77 CloudTrail eventNames under 10 ATT&CK-style tactic headers (Initial Access … Impact), including defense-evasion and impact events such as `StopLogging, DeleteTrail, UpdateTrail, PutEventSelectors, DeleteFlowLogs, DeleteDetector, DeleteConfigRule, LeaveOrganization, DisassociateFromMasterAccount, StopMonitoringMembers`, and credential-access/discovery events such as `GetSecretValue, GetPasswordData, GetCallerIdentity, GetAccountAuthorizationDetails, ListBuckets`. The per-tactic grouping could not be recovered from the flattened page (the PNG/PDF holds the table) — [invictus-ir/aws-cheatsheet](https://github.com/invictus-ir/aws-cheatsheet)
- Invictus-AWS is a collection script that enumerates services, configs, logging status, and "easily found threats" in CloudTrail — [Invictus-AWS docs](https://invictus-aws.readthedocs.io/en/dev/)

### Candidate rules derived from Q2
| ID | Candidate rule (one line) | Support |
|---|---|---|
| R-16 | Treat `GetCallerIdentity` from a long-term key, followed within minutes by broad `List*/Get*` enumeration, as a stolen-key recon opening, not routine use. | Unit 42; IRP-CredCompromise |
| R-17 | Look for the privilege-change pair `CreateRole` + `AttachRolePolicy(AdministratorAccess)` (or `AttachUserPolicy`) and report it as one step, even when it is split across seconds. | Unit 42; Datadog |
| R-18 | Flag any role whose trust policy (`CreateRole`/`UpdateAssumeRolePolicy` `requestParameters`) names an account ID not seen elsewhere in the case as external-account persistence. | Datadog; IRP containment |
| R-19 | Track derived sessions: when the case has `GetFederationToken`, `GetSessionToken`, `AssumeRole`, or `GetSigninToken`, link later `federated-user/…` or `assumed-role/…` activity back to the originating key via IP/UA/time, and narrate it as one actor. | Datadog; userIdentity reference; Elastic |
| R-20 | Note when one principal's UA family changes across stages (SDK → urllib → browser, or console → CLI), and read it as a tooling or access-channel shift. | Datadog; Elastic |
| R-21 | Treat the same create action replicated across many regions in under a minute (e.g. Lambda in every region) as automated attacker tooling. | Unit 42 |
| R-22 | Read a burst of bucket-configuration `Get*` calls with a GUI-tool UA (e.g. S3 Browser) as staging for collection or exfiltration. | Unit 42 |
| R-23 | Treat failed writes followed by a pivot to another service (IAM denied → Bedrock/SES/EC2) as permission probing plus service pivoting, and narrate both. | CIRT Part 2; Unit 42 |
| R-24 | Classify `sourceIPAddress` by type where possible (cloud/VPS, VPN, Tor, ISP, AWS service name) and say what the classification implies. If the case gives no enrichment, say so. | Unit 42; Elastic; Datadog (VPN) |
| R-25 | Treat defense-evasion events (`StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors`, `DeleteFlowLogs`, `DeleteDetector`, `DeleteConfigRule`, `LeaveOrganization`) as high-severity on their own, and check what happened right after them. | Invictus cheatsheet; Athena Q3; Elastic |
| R-26 | When data events are absent, say that exfiltration can't be confirmed from management events alone. Don't infer "no exfiltration". | Unit 42 (CUR workaround) |
| R-27 | Review the principal's events *before and after* the flagged event, and state what changed (new IP/UA/region/service). | Expel; Elastic |

### Inferences
- The same chain shape (identity check → enumerate → probe → escalate → persist → abuse) appears in three independent writeups (Unit 42 2024, Datadog 2024, AWS CIRT 2026). It is a reasonable backbone for the agent's attack-flow narrative template.
- Datadog maps `ConsoleLogin`/valid-account use to T1078.004 under Defense Evasion, while Unit 42 gives tactic IDs only. Technique labeling varies by author, so the agent should take IDs from the ATT&CK lookup MCP rather than copy them from writeups.

### Gaps
- No SANS FOR509 public material, Permiso, Wiz IR writeup, or Rhino Security Labs post was retrieved. The Permiso/LUCR-3 search returned only Elastic pages. The Datadog fwd:cloudsec 2025 talk content was not reviewed.
- Expel's step-level CloudTrail runbook is not public; only marketing-level summaries were found.

## Q3. Telling legitimate admin activity from attacker activity for the same eventName (hard negatives)

### Takeaway
No source gives a single test. Analysts decide hard negatives by **context around the event**: (a) is this principal's channel (console/CLI/SDK/service/IaC) normal for it, (b) is the network known (corporate/CI egress) or VPN/VPS/Tor, (c) does the credential type fit the action (long-term key doing rare enumeration), (d) what came before and after (recon and denied calls before, persistence after), (e) is the target suspicious (external-account trust, `AdministratorAccess`, look-alike names), (f) MFA, (g) service-invoked vs. human, and (h) whether there is authorization evidence (change ticket, deployment logs, red-team scope), which an offline case usually lacks.

### Cited Findings
- Admins legitimately create trails. Elastic's CreateTrail guidance is to check whether the identity, user agent, or host *should* be making the change, treat unfamiliar actors as suspicious, and look for follow-on `PutEventSelectors`/`StartLogging` — [Elastic CreateTrail rule (detection.fyi mirror)](https://detection.fyi/elastic/detection-rules/integrations/aws/collection_cloudtrail_logging_created) (search snippet; page not fetched)
- Elastic's UA-fingerprint false-positive analysis: authorized red teams produce Kali-based CLI traffic ("Confirm scope, timing, and authorization"), and CI pipelines may run TruffleHog. "Limit exceptions to known roles, repositories, and egress IPs." — [Elastic rule](https://www.elastic.co/guide/en/security/current/prebuilt-rule-8-19-20-aws-suspicious-user-agent-fingerprint.html)
- The same guide asks whether the principal "normally uses CLI/SDK clients" and whether usage is "interactive, scripted, or scanner-driven" — [Elastic rule](https://www.elastic.co/guide/en/security/current/prebuilt-rule-8-19-20-aws-suspicious-user-agent-fingerprint.html)
- A plausible developer-style session name was disproved by cross-referencing it "against the external source IP and historical deployment logs" — [AWS CIRT Part 1](https://aws.amazon.com/blogs/security/incident-response-guide-for-aws-cloudtrail-investigations-part-1/)
- Long-term-key SES enumeration is "generally rare", and detections should be "assessed in the context of your environment" — [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/tales-from-the-cloud-trenches-unwanted-visitor/)
- AWS's playbook separates "known corporate usage" from unfamiliar sources by IP/UA, and uses out-of-hours activity from unfamiliar IPs as a cue — [IRP-CredCompromise](https://github.com/aws-samples/aws-incident-response-playbooks/blob/master/playbooks/IRP-CredCompromise.md)
- Service-originated calls are marked: `invokedBy` appears only for AWS-service requests, `type: AWSService` when a service assumes your role, `invokedByDelegate` for product-provider delegated access, `inScopeOf` for Lambda/ECS credential context, and `sourceIdentity` carries the original human through role chains — [CloudTrail userIdentity element](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html)
- Speed and breadth separate scripts from people: actions "in under a minute" meant "pre-scripted, automated activity", and later activity was manual — [Unit 42](https://unit42.paloaltonetworks.com/large-scale-cloud-extortion-operation/); 6–7 s regular spacing meant scripted execution — [AWS CIRT Part 1](https://aws.amazon.com/blogs/security/incident-response-guide-for-aws-cloudtrail-investigations-part-1/)
- Practitioner guidance (lower-quality source) recommends per-role baselines of normal services, API calls, IP ranges, and time-of-day, flagging calls new within a 30-day baseline and refreshing baselines monthly to avoid drift — [decryptiondigest practitioner guide](https://www.decryptiondigest.com/blog/cloudtrail-log-analysis-threat-hunting-guide) (unvetted vendor blog; treat as weak)
- Checking principals against a list of known service accounts and CI/CD pipelines is suggested as a false-positive filter — [getclawkit skill page](https://getclawkit.com/skills/official-anmolnagpal-cloudtrail-threat-detector) (weak source; search snippet only)

### Candidate rules derived from Q3
| ID | Candidate rule (one line) | Support |
|---|---|---|
| R-28 | Never decide on eventName alone. For any sensitive eventName, write down the context (channel, network, credential type, before/after, target, MFA, service-invoked) before giving a verdict. | Elastic; CIRT Part 1; Datadog |
| R-29 | Benign evidence must be *positive* (e.g. `invokedBy`/`AWSService`, a consistent historical IP/UA pattern for this principal inside the case, IaC/CI role naming *plus* matching UA and IP), not just the absence of attacker signs. | userIdentity reference; Elastic FP analysis |
| R-30 | Treat an identity whose channel changes mid-window (console-only principal suddenly on CLI/SDK, or a CI role suddenly in a browser console) as suspicious even if every single call is permitted. | Elastic; Datadog |
| R-31 | Raise suspicion when an admin-type change is *preceded* by recon or denied calls, or *followed* by persistence or logging changes. An isolated, well-formed change with consistent context leans benign. | CIRT Part 2; Unit 42; Elastic CreateTrail |
| R-32 | Treat targets as risk multipliers: trust to an account not otherwise seen, `AdministratorAccess`, new login profiles, and look-alike names raise severity regardless of who made the change. | Datadog; CIRT Part 2; Unit 42 |
| R-33 | Name authorization evidence you can't see (change tickets, deployment logs, red-team scope, known egress IPs) as an open question and lower confidence instead of assuming either way. (offline: open question) | CIRT Part 1; Elastic FP analysis |
| R-34 | Name offensive-tool UA markers (`kali`, `TruffleHog`, unusual GUI tools like S3 Browser) as evidence, but note that UAs are client-controlled and can be spoofed or legitimately used by red teams. | Elastic; Unit 42 |
| R-35 | Treat human-paced, single-region, business-hours activity from a stable IP/UA as weaker evidence of compromise than sub-minute, multi-region, or off-hours bursts. State which pattern the case shows. | Unit 42; CIRT Part 1; IRP |

### Inferences
- For the student's "hard negative" eval set, the sources suggest a natural construction: keep the eventName fixed (e.g. `CreateTrail`, `AttachRolePolicy`, `CreateAccessKey`) and vary the context features above. R-28 to R-35 can then be measured by whether the agent's verdict tracks context instead of eventName.
- Because an offline case lacks a long-term baseline, "baseline" rules can only compare *within the case* (earlier vs. later events of the same principal). That is weaker than the 30-day baseline practitioners use, and the rule wording should say so.

### Gaps
- No primary source found on separating Terraform/CloudFormation runs from attackers. The exact Terraform AWS provider UA format, and whether `sourceIPAddress`/`invokedBy` shows `cloudformation.amazonaws.com` for stack-driven calls, were **not verified** this pass. Check the AWS CloudTrail record-contents page and HashiCorp provider docs before using them in a rule.
- No quantitative false-positive rates per eventName were found.

## Q4. What a good analyst report contains (timeline, scoping, confidence, open questions)

### Takeaway
Across AWS's playbook, CIRT guide, and a security-specific brief template, a report needs: **a bottom line/verdict, a UTC timeline from first malicious event onward, scope (principals, resources, accounts, regions), root cause or initial-access hypothesis with facts separated from theories, data exposure stated as confirmed/potential/none, an explicit confidence level paired with "what we don't know", and indicators/ATT&CK mapping**.

### Cited Findings
- AWS playbook Part 5: build a timeline from initial compromise through recovery from CloudTrail and the IR ticket within 24–48 h; record affected resources, data impact, and accounts affected. Root cause covers where access came from, when unauthorized use began, and how the credential was obtained — [IRP-CredCompromise](https://github.com/aws-samples/aws-incident-response-playbooks/blob/master/playbooks/IRP-CredCompromise.md)
- AWS CIRT: frame priority by containment urgency, data exposure/exfiltration, and blast radius; scenarios are written as an annotated event timeline with "investigation frameworks with specific questions to ask" and lessons learned — [AWS CIRT Part 1](https://aws.amazon.com/blogs/security/incident-response-guide-for-aws-cloudtrail-investigations-part-1/)
- Lenny Zeltser's Incident Response Brief template (CC BY 4.0, undated): sections are Bottom Line (3–5 sentences: what happened, impact, status, planned response, decision needed); Quick Facts (incl. Detected time plus "estimated attacker access time if known", Affected Resources, Data Exposure = confirmed/potential/none, Root Cause "separating facts from theories", Confidence = preliminary/final with a rating "paired with the evidence still being gathered"); What's at Stake; Response Actions; **What We Don't Know** (open forensic work, scope, attribution, pending exfiltration confirmation); More Information — [Zeltser IR brief template](https://zeltser.com/media/archive/incident-response-brief-template.md)
- Datadog's and Unit 42's writeups both end with a stage-ordered event sequence, an ATT&CK mapping (Datadog: technique IDs; Unit 42: tactic IDs), and an IOC list (IPs, attacker account ID, created user/role names) — [Datadog](https://securitylabs.datadoghq.com/articles/tales-from-the-cloud-trenches-unwanted-visitor/); [Unit 42](https://unit42.paloaltonetworks.com/large-scale-cloud-extortion-operation/)
- A postmortem template recommends a timeline table with columns time / event / information available / source / confidence, normalized to UTC with original timestamps kept in the evidence — [OneUptime blameless postmortem template](https://oneuptime.com/blog/post/2026-07-30-blameless-postmortem-template/markdown) (search snippet only; SRE-oriented)
- Wiz says a security incident report should be detailed enough for another analyst to reproduce the investigation, and treats blast radius as its own section — [Wiz Academy: incident response report](https://www.wiz.io/academy/detection-and-response/incident-response-report) (search snippet only; vendor explainer)

### Candidate rules derived from Q4
| ID | Candidate rule (one line) | Support |
|---|---|---|
| R-36 | Open the report with a 3–5 sentence bottom line: verdict, what happened, and impact. | Zeltser |
| R-37 | Give the timeline as UTC rows `eventTime / eventID / eventName / outcome (errorCode) / why it matters`, starting at the first event judged malicious. | IRP Part 5; OneUptime; Datadog/Unit 42 format |
| R-38 | Every claim in the narrative must cite at least one `eventID` from the case. Claims without an event are labeled as inference. | Zeltser "facts vs theories"; Wiz reproducibility |
| R-39 | State scope explicitly: principals (incl. derived sessions), accounts (`recipientAccountId`, external IDs), regions, services, and resources touched. | IRP Part 5; CIRT blast radius |
| R-40 | State the initial-access hypothesis and "when unauthorized use began", marking each as observed or inferred. | IRP Part 4; Zeltser root cause |
| R-41 | State data exposure as confirmed / potential / none, and say whether data events were present in the case. | Zeltser; Unit 42 |
| R-42 | Give an overall confidence (high/medium/low) plus a "What we don't know" list of the specific missing evidence that would change the verdict. | Zeltser; AWS CIRT (validation via deployment logs) |
| R-43 | Map each stage to an ATT&CK tactic/technique from the lookup tool, and list IOCs (IPs, UAs, external account IDs, created principal names). | Datadog; Unit 42 |

### Inferences
- R-38 and R-42 are the most measurable report rules for the project. Evidence-ID citation can be checked automatically against the case, and an explicit "unknowns" list makes over-confident hallucination visible.
- Zeltser's brief is written for leaders, not for machine scoring. The student should take the *fields* (confidence, unknowns, facts vs. theories), not the business sections (What's at Stake, Notification).

### Gaps
- No public analyst report template specific to CloudTrail investigations (from AWS CIRT, SANS, or Invictus) was found. The CIRT guide's truncated tail may contain one.

## Q5. Consolidated candidate rule catalogue (for harness design)

### Takeaway
The 43 candidate rules above group into six harness stages: **Identify → Profile → Sweep → Chain → Discriminate → Report**. A small core (R-01, R-02, R-04, R-08, R-19, R-28, R-29, R-33, R-38, R-42) is backed by multiple independent sources and also fits the offline-case constraint. That makes it the most defensible starting set for an A/B test (rules vs. no rules).

### Cited Findings
Stage-to-rule mapping (each rule's sources are in its Q1–Q4 table):
- **Identify** (who and what credential): R-01, R-11, R-12, R-13 — [IRP-CredCompromise](https://github.com/aws-samples/aws-incident-response-playbooks/blob/master/playbooks/IRP-CredCompromise.md); [CloudTrail userIdentity element](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html); [AWS CIRT Part 2](https://aws.amazon.com/blogs/security/incident-response-guide-for-aws-cloudtrail-investigations-part-2/)
- **Profile** (IP/UA/region/timing): R-03, R-10, R-14, R-20, R-24, R-35 — [Athena queries](https://raw.githubusercontent.com/aws-samples/aws-incident-response-playbooks/master/playbooks/resources/athena-queries-credential-compromise.sql); [Unit 42](https://unit42.paloaltonetworks.com/large-scale-cloud-extortion-operation/); [Datadog](https://securitylabs.datadoghq.com/articles/tales-from-the-cloud-trenches-unwanted-visitor/)
- **Sweep** (category lists): R-04, R-05, R-06, R-07, R-08, R-25, R-26 — [Athena queries](https://raw.githubusercontent.com/aws-samples/aws-incident-response-playbooks/master/playbooks/resources/athena-queries-credential-compromise.sql); [invictus-ir/aws-cheatsheet](https://github.com/invictus-ir/aws-cheatsheet)
- **Chain** (sequence and derived sessions): R-02, R-16, R-17, R-18, R-19, R-21, R-22, R-23, R-27 — [Unit 42](https://unit42.paloaltonetworks.com/large-scale-cloud-extortion-operation/); [Datadog](https://securitylabs.datadoghq.com/articles/tales-from-the-cloud-trenches-unwanted-visitor/); [Elastic rule](https://www.elastic.co/guide/en/security/current/prebuilt-rule-8-19-20-aws-suspicious-user-agent-fingerprint.html)
- **Discriminate** (hard negatives): R-09, R-28 – R-35 — [AWS CIRT Part 1](https://aws.amazon.com/blogs/security/incident-response-guide-for-aws-cloudtrail-investigations-part-1/); [Elastic rule](https://www.elastic.co/guide/en/security/current/prebuilt-rule-8-19-20-aws-suspicious-user-agent-fingerprint.html)
- **Report**: R-15, R-36 – R-43 — [Zeltser IR brief template](https://zeltser.com/media/archive/incident-response-brief-template.md); [IRP-CredCompromise](https://github.com/aws-samples/aws-incident-response-playbooks/blob/master/playbooks/IRP-CredCompromise.md)

### Inferences
- **Multi-source core (my judgment):** R-01 (AWS playbook + CIRT + docs), R-02 (playbook + Athena), R-04 (CIRT), R-08 (Athena + CIRT + Unit 42), R-19 (Datadog + docs + Elastic), R-28/R-29 (Elastic + CIRT + Datadog + docs), R-33 (CIRT + Elastic), R-38/R-42 (Zeltser + Wiz + playbook).
- **Rules that need data the case may not have:** R-12 (instance IP), R-24 (IP enrichment), R-26 (data events), R-33 (authorization records). The harness should either give these fields or tell the agent to report them as unknown. Otherwise the rules can cause confident guessing.
- **Rule-count risk:** 43 rules is likely too many for one prompt. The stage grouping allows ablations (e.g. Report-only rules vs. Discriminate-only rules) to see which stage moves accuracy and evidence-citation quality.
- **Leakage caution for evaluation:** R-34 (UA markers like `kali`) can inflate scores if the test data was generated with tools that leave such UAs (e.g. Stratus-style simulations). Test with and without UA-based rules.

### Gaps
- None of the sources measured whether *writing these steps down* improves analyst accuracy. The value of the harness is unproven and is exactly what the student's experiment would test.
- ATT&CK technique IDs quoted from writeups (e.g. T1078.004 under Defense Evasion in Datadog's post) were not re-checked against the current ATT&CK release.
