# Interview Concepts — SOC, DFIR & Threat Hunting

A structured knowledge base for technical interview preparation and day-to-day analytical thinking across SOC operations, incident response, Windows/Linux security, network defense, SIEM, detection engineering, digital forensics, web security and MITRE ATT&CK.

The collection is designed primarily for **SOC Analyst Tier 1 / Tier 2**, with deeper material for **Threat Hunters, Incident Responders and Detection Engineers**. It combines foundational Q&A, interview question banks, answer keys, technical references and attack-detection playbooks.

> **How to use this directory:** Start with the broad SOC question-and-answer reference, build fundamentals with the 80-question concept bank, practise T2 reasoning with the 30-question interview, then use the Sysmon, web and MITRE references to deepen technical detection knowledge. Each document has a distinct purpose; the materials complement rather than replace one another.

---

## Contents

### 1. Core SOC interview knowledge

| Document | What it covers | Recommended use |
|---|---|---|
| [SOC Interview Questions.md](SOC%20Interview%20Questions.md) | Broad technical Q&A reference. Its first part covers 88 SOC/security/DFIR topics: SOC roles and workflow, security controls, MITRE ATT&CK, incident response, networking, Kerberos, web attacks, Linux, Windows persistence and artifacts, Sysmon, malware/forensic tools and SIEM concepts. It also includes a separate SOC T1 interview-preparation section with 107 questions across Windows, Linux, Network, CEH/PWK, Web, ELK and reporting. | Use as a wide-ranging reference and for foundational/intermediate interview revision. Notice that the file contains both a topic-answer reference and a separate T1 question set. |
| [SOC_T2_Interview_30_Questions.md](SOC_T2_Interview_30_Questions.md) | 30 concept-based and scenario-based T2 interview questions across SOC Operations, Incident Response, SIEM/Splunk, Windows/AD, Network Security, Threat Hunting, MITRE ATT&CK and complex incidents. | Practise explaining how you would investigate, correlate, scope and respond—not merely define terms. |
| [SOC_T2_Interview_30_Questions_Answer_Key.md](SOC_T2_Interview_30_Questions_Answer_Key.md) | Suggested answers to the 30-question T2 interview, including Event/Alert/Incident distinctions, severity and impact, triage, evidence, SIEM data quality, Windows/AD, network and scenario response. | Review after attempting the question bank. Compare your reasoning and evidence requirements with the suggested answer. |
| [SOC_T2_Concept_Based_Interview_Bank.md](SOC_T2_Concept_Based_Interview_Bank.md) | 80 concept-based questions arranged by knowledge domain: Network+ / CCNA; Security+ and SEC301/SEC401; Windows/MCSA; Linux/LPIC-1; Red Team and penetration testing; SEC503, SEC504, SEC511, SEC555, SEC542, FOR500 and FOR508-related domains; and integrated SOC scenarios. | Use as the main structured syllabus for broad T2 knowledge assessment. Questions emphasize concepts and scenarios rather than command memorization or hands-on labs. |
| [SOC_T2_Concept_Based_Interview_Bank_Answer_Key.md](SOC_T2_Concept_Based_Interview_Bank_Answer_Key.md) | Explanatory answer key for all 80 concept-based questions, following the same domain and question order. Includes networking, security architecture, Windows/AD, Linux, offensive-security concepts, network detection, incident handling, continuous monitoring, Splunk/SIEM, web security, forensics, threat hunting and integrated scenarios. | Study after attempting the matching question. Treat answers as interview models; adapt them to the environment, telemetry and response authority in the scenario. |

### 2. MITRE ATT&CK and detection engineering

| Document | What it covers | Recommended use |
|---|---|---|
| [MITRE_ATTACK_SOC_T2_Detection_Bank.md](MITRE_ATTACK_SOC_T2_Detection_Bank.md) | Extended SOC T2 detection bank: analyst mental model, telemetry and key Event IDs, selected Enterprise ATT&CK tactics and techniques, detection artifacts, Sigma/SPL examples, attack chains, triage and escalation, common interview mistakes, practical hunting exercises and study guidance. | Use to translate attacker behavior into observable evidence, detection logic, correlation and response decisions. It is a selected-technique guide, not a complete copy of the ATT&CK matrix. |

### 3. Windows telemetry and Sysmon

| Document | What it covers | Recommended use |
|---|---|---|
| [soc-sysmon-detection-guide.md](soc-sysmon-detection-guide.md) | Sysmon reference organized around event families: process execution, memory/process access and injection, network/DNS, files and alternate data streams, registry, advanced/evasion activity and attack-scenario correlation. Includes detection artifacts and examples such as ELK/KQL hunting. | Use as a practical event-family and detection-artifact reference when investigating Windows endpoints. |
| [sysmon-event-id-deep-dive-soc-t2.md](sysmon-event-id-deep-dive-soc-t2.md) | Conceptual deep dive into Sysmon: what it records, Process/Thread and correlation identifiers, important fields, visibility/configuration caveats, quick reference for Event IDs, detailed event explanations, attack reconstruction, SPL examples, alert-analysis workflow and T2 interview questions. | Use when you need to understand what an Event ID actually means, which fields matter, and how to correlate events into a defensible conclusion. |

**Sysmon study note:** An Event ID is not a verdict. Interpret it using its fields, process lineage, user and host context, timestamps, configuration and corroborating telemetry. Event generation depends on Sysmon version/configuration and collection coverage; absence of an event does not prove that the activity did not occur.

### 4. Web application attack detection

| Document | What it covers | Recommended use |
|---|---|---|
| [soc-web-threat-detection-owasp.md](soc-web-threat-detection-owasp.md) | Web attack reference mapped to OWASP categories, with attack variants and Detection Artifacts across Web/WAF, Network and Host/EDR. Topics include SQL Injection, XSS, Command Injection, SSTI, Broken Access Control, CSRF, authentication/session attacks, file inclusion/upload, SSRF, XXE, insecure deserialization, request smuggling and cache poisoning; includes correlation guidance. | Use to distinguish an attempted web attack from successful exploitation and to correlate WAF, application, database, network and endpoint evidence. |

---

## Suggested learning paths

### Path A — Build a complete SOC foundation
1. Read the foundational topics in [SOC Interview Questions.md](SOC%20Interview%20Questions.md).
2. Work through [SOC_T2_Concept_Based_Interview_Bank.md](SOC_T2_Concept_Based_Interview_Bank.md).
3. Review the corresponding [80-question answer key](SOC_T2_Concept_Based_Interview_Bank_Answer_Key.md).
4. Revisit weak domains using the dedicated technical references below.

### Path B — Prepare for a SOC Analyst T2 interview
1. Attempt [the 30-question T2 interview](SOC_T2_Interview_30_Questions.md) without consulting the answers.
2. Compare your responses with the [30-question answer key](SOC_T2_Interview_30_Questions_Answer_Key.md).
3. Use [the MITRE ATT&CK Detection Bank](MITRE_ATTACK_SOC_T2_Detection_Bank.md) to practise moving from TTP to telemetry, artifacts, correlation and response.
4. Use the Sysmon and web references to deepen the technical evidence behind your answers.

### Path C — Windows detection and threat hunting
1. Learn the event families and detection artifacts in [the Sysmon Detection Guide](soc-sysmon-detection-guide.md).
2. Study individual event semantics and important fields in [the Sysmon Event ID Deep Dive](sysmon-event-id-deep-dive-soc-t2.md).
3. Use the MITRE bank to connect endpoint observations to attacker techniques and multi-stage attack chains.
4. Practise building a timeline and validating benign explanations before declaring an incident.

### Path D — Web attack monitoring
1. Study attack classes and variants in [the OWASP/Web Detection Reference](soc-web-threat-detection-owasp.md).
2. Identify which evidence belongs to WAF/Web, Network, Application/Database and Host/EDR.
3. Correlate the request with its response and server-side effects; do not treat a suspicious payload or WAF alert alone as proof of successful exploitation.

---

## Common analytical framework

Use the same disciplined workflow across the documents:

1. **Observe:** State exactly what the telemetry shows, including source, timestamp, host, user and relevant fields.
2. **Hypothesize:** Consider both malicious and legitimate explanations.
3. **Validate:** Identify corroborating and contradictory evidence; check data quality and visibility.
4. **Correlate:** Connect events through time, identity, host, process lineage, network tuple or application/session context.
5. **Scope:** Determine affected users, endpoints, servers, services, data and time range.
6. **Assess:** Separate confidence in the finding from severity, priority and business impact.
7. **Respond:** Follow the playbook and authority model for containment, escalation, evidence preservation and recovery.
8. **Document:** Preserve the timeline, evidence sources, decisions, limitations and outstanding questions.

## Important interpretation notes

- **Event ≠ Alert ≠ Incident.** An event is an observation; an alert is a detection output; an incident requires validation and assessment.
- **Suspicious ≠ malicious by itself.** PowerShell, LSASS access, RDP, DNS, a public IP, a web payload or an Event ID can all have legitimate explanations.
- **No log ≠ no activity.** Check audit policy, Sysmon configuration, sensor placement, forwarding, parsing, retention, clock synchronization and ingestion health.
- **ATT&CK mapping is analytical context, not proof.** A technique mapping describes behavior; it does not establish actor attribution or successful compromise.
- **Detection examples are environment-dependent.** Validate field mappings, data sources, platform versions, thresholds, allowlists and false-positive behavior before production use.
- **Course references identify knowledge domains.** These documents are independent study and interview-preparation material, not official exam questions or reproductions of proprietary courseware.
- **The ATT&CK bank is selective.** Technique coverage and names can evolve; consult the official ATT&CK knowledge base when using the material for current detection engineering.

## Repository links

- [Repository root](https://github.com/archmmd/Threat-Hunting-Scenario)
- [Interview Concepts directory](https://github.com/archmmd/Threat-Hunting-Scenario/tree/main/Interview%20Concepts)

---

**Maintainer note:** Keep this README synchronized whenever a document is added, renamed or removed from this directory. Each entry should explain the actual scope of its corresponding file rather than simply listing its filename.
