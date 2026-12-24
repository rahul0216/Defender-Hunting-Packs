---
title: Microsoft Defender Hunting Packs
description: Microsoft Defender XDR and Sentinel hunting packs for threat hunting, investigation, and detection engineering
---

Welcome to Defender Hunting Packs.

This repository contains practical Microsoft Defender XDR and Sentinel hunting packs designed to support proactive threat hunting, investigation, and detection engineering workflows. Each pack includes focused KQL hunting rules and supporting documentation that you can tune for your environment.

## Hunting Packs

| Hunting pack | Focus area | Path |
|---|---|---|
| TeamPCP Threat Actor | Threat hunting for TeamPCP activity across supply chain compromise, CI/CD credential theft, cloud post-compromise discovery, and persistence behavior | [teampcp-threat-actor](teampcp-threat-actor) |
| TrapDoor Supply Chain | Threat hunting for TrapDoor supply chain activities across developer and package ecosystems | [trapdoor-supply-chain](trapdoor-supply-chain) |

## Research Reports

### Attack Techniques

| Report | Focus area | Path |
|---|---|---|
| Coding Agent Artifacts Attack Surface Analysis | Analysis of coding-agent transcripts, memory, credentials, hooks, and configuration as targets for theft and manipulation, including documented attacks, evidence limitations, and defensive guidance | [Coding Agent Artifacts Attack Surface Blog](research-reports/attack-techniques/coding-agents-threat-reaserach/Coding-Agent-Artifacts-Attack-Surface-Blog.md) |
| Console Named-Pipe Process Injection Analysis | Analysis of a Windows process injection technique that delivers payload bytes through redirected console input without VirtualAllocEx or WriteProcessMemory, including behavioral detection opportunities for Microsoft Defender XDR and Sentinel | [Console Named-Pipe Process Injection Threat Research](research-reports/attack-techniques/named-pipe-process-injection/Console-Named-Pipe-Process-Injection-Threat-Research.md) |
| OpenSUpdater Recompiled 7-Zip SFX Analysis | Analysis of OpenSUpdater malware hidden in recompiled 7-Zip self-extracting installers, including its reflective loading chain, indicators, ATT&CK mapping, and defensive guidance | [OpenSUpdater Recompiled 7-Zip SFX Threat Research](research-reports/attack-techniques/recomplied-7zip-sfx/OpenSUpdater-Recompiled-7Zip-SFX-Threat-Research.md) |
| Phishing Techniques Analysis | Analysis of recent phishing tradecraft across device code, adversary-in-the-middle, OAuth consent, QR, ClickFix, Teams and phone social engineering, and rogue RDP lures, with hunting guidance for Microsoft Defender XDR and Sentinel | [Phishing Techniques Research for Hunting Development](research-reports/attack-techniques/clickfix-phishing/phishing-techniques-hunting-research.md) |
| Slopsquatting and HalluSquatting Analysis | Threat analysis of AI package hallucination exploitation, terminology, attack prerequisites, ecosystem exposure, evidence gaps, mitigations, and defensive research opportunities | [Slopsquatting and HalluSquatting Threat Research](research-reports/attack-techniques/slopsquatting/Slopsquatting-Hallusquatting-Threat-Research.md) |

### Campaigns

| Report | Focus area | Path |
|---|---|---|
| CyberStrikeAI Campaign Analysis | Threat analysis of reported CyberStrikeAI-assisted education-sector intrusions, attacker-side LLM orchestration, Windows domain compromise, credential theft, indicators, ATT&CK mapping, evidence limitations, and defensive priorities | [CyberStrikeAI Campaign Threat Research](research-reports/campaigns/cyberstrikeai-campaign/cyberstrikeai-campaign-threat-research.md) |
| GhostAction Supply Chain Campaign Analysis | Threat analysis of GhostAction GitHub Actions credential theft, malicious workflow injection, secret exfiltration, reported campaign scope, ATT&CK techniques, and defensive guidance for Microsoft Defender XDR and Sentinel | [GhostAction Supply Chain Campaign Threat Research](research-reports/campaigns/ghostaction-campaign/GhostAction-Campaign-Threat-Research.md) |
| GlassWorm Campaign Analysis | Evidence-based analysis of GlassWorm software supply chain activity across Visual Studio Code and Open VSX extensions, npm packages, GitHub repositories, credential theft, propagation, indicators, and hunting hypotheses | [GlassWorm Campaign Threat Research and Hunting Hypotheses](research-reports/campaigns/glassworm-campaign/GlassWorm-Campaign-Threat-Research.md) |
| Meta GitHub Breach Analysis | Evidence-based analysis of the credential-based breach of Meta GitHub repositories, source-code theft, personal-data exposure affecting about 1,500 people, evidence limitations, and defensive lessons for repository security | [Meta GitHub Breach Research Report](research-reports/campaigns/meta-github-breach/Meta-GitHub-Breach-Research-Report.md) |
| NovaCookies Campaign Analysis | Analysis of the NovaCookies adversary-in-the-middle phishing service, attack flow, indicators, infrastructure, actor profile, ATT&CK techniques, and hunting hypotheses for Microsoft Defender XDR and Sentinel | [NovaCookies Campaign Hunting Research](research-reports/campaigns/novacookies-campaign/NovaCookies-Campaign-Hunting-Research.md) |
| Shai-Hulud Supply Chain Campaign Analysis | Analysis of Shai-Hulud software supply chain activity across npm packages, developer workstations, CI/CD runners, GitHub repositories, cloud environments, credential theft, persistence, propagation, and exfiltration | [Shai-Hulud Supply Chain Campaign Threat Research](research-reports/campaigns/shai-hulud-campaign/Shai-Hulud-Supply-Chain-Campaign-Threat-Research.md) |
| SkyW4lker Device Code Phishing Campaign Analysis | Source-grounded analysis of SkyW4lker Microsoft 365 device-code phishing, protected business-document lures, device authorization abuse, indicators, attribution limits, ATT&CK mapping, and defensive opportunities | [SkyW4lker Device Code Phishing Campaign Research](research-reports/campaigns/skyw4lker-campaign/SkyW4lker-Device-Code-Phishing-Campaign-Research.md) |

### Malware

| Report | Focus area | Path |
|---|---|---|
| Hugging Face GGUF Template Poisoning and ollie Malware Analysis | Source-grounded analysis of the Mir2k and timdedid campaigns, poisoned GGUF chat templates, user and agent execution prerequisites, ollie malware, indicators, evidence limitations, and defensive priorities | [Hugging Face GGUF Template Poisoning Threat Research](research-reports/malware/hugging-face-GGUF-template-poisoning/Hugging-Face-GGUF-Template-Poisoning-Threat-Research.md) |
| PromptSteal and LAMEHUG Malware Analysis | Threat analysis of APT28-associated PromptSteal and LAMEHUG malware, including runtime LLM-assisted command generation, attack flow, indicators, ATT&CK mappings, and hunting guidance for Microsoft Defender XDR and Sentinel | [PromptSteal and LAMEHUG Malware Research](research-reports/malware/promptsteal-malware/PromptSteal-LAMEHUG-Malware-Research.md) |
| XWorm Malware Analysis | Evidence-grounded analysis of XWorm RAT capabilities, observed campaigns, infection chains, indicators, ATT&CK mappings, detection opportunities, and response guidance | [XWorm Malware Research Report](research-reports/malware/xworm-rat/XWorm-Threat-Research-Report.md) |

### Phishing Kits

| Report | Focus area | Path |
|---|---|---|
| BlueMoon Exploit Kit Analysis | Evidence-based analysis of BlueMoon browser exploitation, targeted campaigns, Chromium and Windows vulnerabilities, evasion methods, indicators, ATT&CK mappings, and hunting hypotheses for Microsoft Defender XDR and Sentinel | [BlueMoon Exploit Kit Threat Research and Hunting Hypotheses](research-reports/phishing-kits/eviltokens-phishing-kit/BlueMoon-Exploit-Kit-Threat-Research.md) |
| EvilTokens Phishing Kit Analysis | Evidence-based analysis of EvilTokens phishing-as-a-service activity, device-code phishing, token theft, business email compromise preparation, evasion, ATT&CK mappings, and hunting hypotheses for Microsoft Defender XDR and Sentinel | [EvilTokens Phishing Kit Threat Research](research-reports/phishing-kits/eviltokens-phishing-kit/EvilTokens-Phishing-Kit-Threat-Research.md) |
| ROMULUS ClickFix Platform Analysis | Evidence-based analysis of the ROMULUS multi-payload delivery platform, ClickFix social engineering, malicious Custom GPT abuse, Stardock DLL sideloading, LegionLoader delivery, indicators, and defensive priorities | [ROMULUS ClickFix Platform Threat Research](research-reports/phishing-kits/romulus-clickfix-platform/ROMULUS-ClickFix-Platform-Threat-Research.md) |

### Ransomware

| Report | Focus area | Path |
|---|---|---|
| DeadLock Ransomware Analysis | Evidence-backed analysis of DeadLock ransomware operations, attack flow, indicators, actor profile, decentralized recovery infrastructure, and hunting hypotheses for Microsoft Defender XDR and Sentinel | [DeadLock Ransomware Hunting Research](research-reports/ransomware/deadlock-ransomware/DeadLock-Ransomware-Hunting-Research.md) |
| The Gentlemen RaaS Analysis | Evidence-backed analysis of The Gentlemen ransomware operations, attack flow, indicators, actor profile, propagation methods, and hunting hypotheses for Microsoft Defender XDR and Sentinel | [The Gentlemen Ransomware Hunting Research](research-reports/ransomware/gentlemen-raas/Gentlemen-Ransomware-Hunting-Research.md) |
| Medusa Ransomware Analysis | Evidence-backed analysis of Medusa ransomware operations, attack flow, indicators, actor profiles, and hunting hypotheses for Microsoft Defender XDR and Sentinel | [Medusa Ransomware Hunting Research](research-reports/ransomware/medusa-ransomware/Medusa-Ransomware-Hunting-Research.md) |

### Threat Actors

| Report | Focus area | Path |
|---|---|---|
| Lazarus Group Threat Actor Analysis | Cluster-aware analysis of Lazarus Group attack flows, campaigns, tooling, indicators, attribution boundaries, and hunting hypotheses for Microsoft Defender XDR and Sentinel | [Lazarus Group Threat Actor Hunting Research](research-reports/threat-actors/lazarus-group-threat-actor/Lazarus-Group-Hunting-Research.md) |
| Scattered Spider Threat Group Analysis | Evidence-based analysis of Scattered Spider identity-led attacks, social engineering, cloud and SaaS abuse, ransomware relationships, indicators, and hunting hypotheses for Microsoft Defender XDR and Sentinel | [Scattered Spider Threat Group Research and Hunting Hypotheses](research-reports/threat-actors/scattered-spider-threat-group/Scattered-Spider-Threat-Group-Research.md) |
| ShinyHunters Hacker Group Analysis | Behavior-focused analysis of ShinyHunters data theft, SaaS abuse, extortion, indicators, and hunting hypotheses for Microsoft Defender XDR and Sentinel | [ShinyHunters Hacker Group Hunting Research](research-reports/threat-actors/shiny-hunters-hacker-group/ShinyHunters-Hacker-Group-Hunting-Research.md) |
| Transparent Tribe APT36 Threat Actor Analysis | Analysis of Transparent Tribe threat actor covering targeting, attack flows, indicators, campaigns, tooling, and hunting hypotheses across Windows, Linux, and Android environments | [Transparent Tribe APT36 Threat Actor Hunting Research](research-reports/threat-actors/transparent-tribe-threat-actor/Transparent-Tribe-APT36-Hunting-Research.md) |
| Zirconium and Violet Typhoon Threat Actor Analysis | Evidence-based analysis of Zirconium and Violet Typhoon target profiles, attack flows, tooling, indicators, attribution boundaries, and hunting hypotheses for Microsoft Defender XDR and Sentinel | [Zirconium and Violet Typhoon Threat Actor Hunting Research](research-reports/threat-actors/zirconium-threat-group/Zirconium-Threat-Actor-Hunting-Research.md) |

### Tools

| Report | Focus area | Path |
|---|---|---|
| AI Pentesting Tools: ARTEX and Beyond | Threat landscape analysis of ten AI-assisted and autonomous pentesting tools, distinguishing documented malicious use from potential misuse, with capabilities, evidence limitations, and defensive implications | [AI Pentesting Tools: ARTEX and Beyond Blog](research-reports/tools/ai-pentesting-tools/AI-Pentesting-Tools-ARTEX-and-Beyond-Blog.md) |
| ARTEX AI Pentesting Tool Analysis | Technical assessment of ARTEX agentic AI architecture, observed threat actor use, cloud and identity attack paths, forensic artifacts, and defensive priorities | [ARTEX Threat Research Report](research-reports/tools/artex-ai-tool/ARTEX-Threat-Research-Report.md) |
| Cobalt Strike Tool Analysis | Evidence-backed analysis of adversary Cobalt Strike use, ATT&CK coverage, indicators, evasion methods, and hunting hypotheses for Microsoft Defender XDR and Sentinel | [Cobalt Strike Threat Hunting Research](research-reports/tools/cobalt-strike-tool/Cobalt-Strike-Threat-Hunting-Research.md) |
| Mimikatz Tool Analysis | Evidence-based research on Mimikatz capabilities, ATT&CK flows, actor and campaign use, evasion methods, and detection hypotheses for Microsoft Defender XDR and Sentinel | [Mimikatz Threat Research and Detection Hypotheses](research-reports/tools/mimikatz-tool/Mimikatz-Threat-Research-and-Detection-Hypotheses.md) |
| NetExec Tool Analysis | Evidence-based research on NetExec capabilities, observed threat use, credential access, enumeration, lateral movement, remote execution, and hunting hypotheses for Microsoft Defender XDR and Sentinel | [NetExec Threat Hunting Research](research-reports/tools/netexec-tool/NetExec-Threat-Hunting-Research.md) |
| RMM and Remote Access Tools Abuse Analysis | Evidence-based analysis of attacker abuse of prominent RMM and remote access tools, including attack flows, actor mappings, indicators, hunting hypotheses, and detection strategies | [Abuse of RMM and Remote Access Tools Threat Research](research-reports/tools/rmm-and-remote-access-tools/Abuse-of-RMM-and-Remote-Access-Tools-Threat-Research.md) |
| Rubeus Tool Analysis | Evidence-based research on Rubeus capabilities, Kerberos abuse, observed threat use, evasion, and hunting hypotheses for Microsoft Defender XDR and Sentinel | [Rubeus Threat Hunting Research](research-reports/tools/rubeus-tool/Rubeus-Threat-Hunting-Research.md) |

### Vulnerability Reports

| Report | Focus area | Path |
|---|---|---|
| Compaction Smuggling Vulnerability Analysis | Evidence-grounded analysis of researcher-reported protected reasoning disclosure through OpenAI conversation compaction, including information-access boundaries, evidence limitations, reported remediation, and defensive guidance | [Compaction Smuggling Threat Research Report](research-reports/vulnerability-reports/compaction-smuggling-vulnerability-report.md) |
| EchoLeak CVE-2025-32711 Vulnerability Analysis | Analysis of zero-click indirect prompt injection in Microsoft 365 Copilot, including the reported information-disclosure attack chain, impact, Microsoft-managed mitigation with no customer action required, and enterprise AI security lessons | [EchoLeak Threat Research Report](research-reports/vulnerability-reports/EchoLeak-Threat-Research-Report.md) |
| Java4Shell CVE-2026-114938 Vulnerability Analysis | Analysis of heap memory corruption in OpenJDK HotSpot's accelerated Base64 decoding path, including potential remote code execution, runtime and hardware prerequisites, exploitation status, remediation, and detection opportunities | [Java4Shell CVE-2026-114938 Vulnerability Research](research-reports/vulnerability-reports/Java4Shell-CVE-2026-114938-Vul-Research.md) |
| LMCache CVE-2026-105192 Vulnerability Analysis | Analysis of unauthenticated remote code execution through unsafe pickle deserialization in the LMCache multiprocess ZeroMQ transport, including affected versions, exploitation conditions, mitigations, and hunting guidance | [LMCache CVE-2026-105192 Vulnerability Report](research-reports/vulnerability-reports/LMCache-CVE-2026-105192-Vulnerability-Report.md) |
| NemesIIS CVE-2026-142748 Vulnerability Analysis | Source-grounded analysis of code injection in the ASP.NET runtime compilation pipeline on .NET Framework, observed exploitation, ARTEX activity, worm propagation, ransomware, indicators, remediation, and recovery priorities | [NemesIIS Vulnerability Research Report](research-reports/vulnerability-reports/NemesIIS-vulnerability-Research-Report.md) |
| Node2Shell Vulnerability Analysis | Analysis of CVE-2026-111497 in the Brotli decoder bundled with Node.js, including memory corruption, researcher-reported code execution, affected releases, remediation, and threat-hunting opportunities | [Node2Shell Threat Research and Vulnerability Report](research-reports/vulnerability-reports/Node2Shell-Threat-Research-Report.md) |
| Oracle Java eMudhra CVE-2026-91403 Vulnerability Analysis | Analysis of Java certificate impersonation risk from compromised eMudhra CA keys, including affected runtimes, the CVE-2026-114820 follow-up root-removal update, remediation, and defensive validation | [Oracle Java eMudhra Vulnerability Research](research-reports/vulnerability-reports/Oracle-Java-eMudhra-CVE-2026-91403-Vulnerability-Research.md) |
| PHP2Shell Vulnerability Analysis | Analysis of PHP runtime vulnerabilities CVE-2026-109618 and CVE-2026-109619, including remote code execution, memory disclosure, reported in-the-wild exploitation, affected runtimes, remediation, and investigation opportunities | [PHP2Shell Threat Research and Vulnerability Report](research-reports/vulnerability-reports/PHP2Shell-Threat-Research-Report.md) |
| phpAfterShell CVE-2026-126714 Vulnerability Analysis | Analysis of interrupted writes in PHP's file-based session handler, session corruption leading to object deserialization and conditional code execution, exploit prerequisites, affected releases, remediation, and hunting opportunities | [phpAfterShell CVE-2026-126714 Threat Research](research-reports/vulnerability-reports/phpAfterShell-CVE-2026-126714-Threat-Research.md) |
| Plugin4Shell Vulnerability Analysis | Evidence-grounded analysis of commit-pinning bypasses in Claude Code, OpenAI Codex, GitHub Copilot CLI, and Gemini CLI, including affected versions, exploitation conditions, remediation, and hunting opportunities | [Plugin4Shell Vulnerability Report](research-reports/vulnerability-reports/Plugin4Shell-Vulnerability-Report.md) |
| SSHole CVE-2026-123158 Vulnerability Analysis | Analysis of OpenSSH password-authentication bypass on qualifying musl-based Linux deployments without PAM, including affected configurations, known exploitation, patches, investigation guidance, and detection opportunities | [SSHole CVE-2026-123158 Threat Research Report](research-reports/vulnerability-reports/SSHole-CVE-2026-123158-Threat-Research-Report.md) |

## Disclaimer

These hunting packs are provided for research and detection engineering use. Query results can vary based on telemetry quality, connector coverage, and environment-specific behavior. Always validate, tune, and test queries in your own environment before operational use.
