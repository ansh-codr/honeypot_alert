# Graph Report - shadow_MESH  (2026-04-20)

## Corpus Check
- Corpus is ~6,805 words - fits in a single context window. You may not need a graph.

## Summary
- 129 nodes · 202 edges · 11 communities detected
- Extraction: 76% EXTRACTED · 24% INFERRED · 0% AMBIGUOUS · INFERRED: 48 edges (avg confidence: 0.8)
- Token cost: 0 input · 0 output

## Community Hubs (Navigation)
- [[_COMMUNITY_Community 0|Community 0]]
- [[_COMMUNITY_Community 1|Community 1]]
- [[_COMMUNITY_Community 2|Community 2]]
- [[_COMMUNITY_Community 3|Community 3]]
- [[_COMMUNITY_Community 4|Community 4]]
- [[_COMMUNITY_Community 5|Community 5]]
- [[_COMMUNITY_Community 6|Community 6]]
- [[_COMMUNITY_Community 7|Community 7]]
- [[_COMMUNITY_Community 8|Community 8]]
- [[_COMMUNITY_Community 9|Community 9]]
- [[_COMMUNITY_Community 10|Community 10]]

## God Nodes (most connected - your core abstractions)
1. `GeneralHoneypot` - 16 edges
2. `MySQLHoneypot` - 13 edges
3. `ShadowMeshTester` - 10 edges
4. `SSHHoneypot` - 9 edges
5. `TelegramAlerter` - 7 edges
6. `FTPHoneypot` - 6 edges
7. `PortManager` - 6 edges
8. `FirebaseLogger` - 6 edges
9. `ShadowMesh` - 5 edges
10. `LocalThreatAnalyzer` - 4 edges

## Surprising Connections (you probably didn't know these)
- `ShadowMesh Honeypot System` --includes--> `Advanced Analytics`  [EXTRACTED]
   →   _Bridges community 0 → community 7_
- `ShadowMesh Honeypot System` --includes--> `Security Features`  [EXTRACTED]
   →   _Bridges community 0 → community 8_

## Communities

### Community 0 - "Community 0"
Cohesion: 0.0
Nodes (23): index.js (Main Entry Point), Firebase Project with Firestore, firebase.js (Firestore Logging), FTP Honeypot, ftpHoneypot.js (FTP Honeypot), Gemini API Key, gemini.js (Threat Classification), General Port Honeypots (+15 more)

### Community 1 - "Community 1"
Cohesion: 0.0
Nodes (1): MySQLHoneypot

### Community 2 - "Community 2"
Cohesion: 0.0
Nodes (1): GeneralHoneypot

### Community 3 - "Community 3"
Cohesion: 0.0
Nodes (2): FTPHoneypot, TelegramAlerter

### Community 4 - "Community 4"
Cohesion: 0.0
Nodes (3): cleanupPorts(), ShadowMesh, PortManager

### Community 5 - "Community 5"
Cohesion: 0.0
Nodes (1): ShadowMeshTester

### Community 6 - "Community 6"
Cohesion: 0.0
Nodes (1): SSHHoneypot

### Community 7 - "Community 7"
Cohesion: 0.0
Nodes (6): Advanced Analytics, AI Classification Categories, AI Threat Classification (Gemini), Alert Trigger Rules, Firebase Firestore Integration, Telegram Alerts

### Community 8 - "Community 8"
Cohesion: 0.0
Nodes (6): Attempt Counting, Comprehensive Logging, Structured Log Entry Format, Pattern Recognition, Security Features, Session Tracking

### Community 9 - "Community 9"
Cohesion: 0.0
Nodes (1): LocalThreatAnalyzer

### Community 10 - "Community 10"
Cohesion: 0.0
Nodes (1): FirebaseLogger