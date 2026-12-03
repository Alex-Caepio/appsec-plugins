# Threat Dragon DFD & STRIDE Schema Alignment (`threat-model`)

Use this reference when aligning `threat-model` trust-boundary inventories with OWASP Threat Dragon v2 Data Flow Diagrams (DFDs) and Mermaid topology diagrams.

## 1. Threat Dragon Component Types (`tm.*`)

Map every discovered surface (`file:line`) to one of the four Threat Dragon v2 element types:

- **`tm.Actor`**: Human callers (`Anonymous User`, `Authenticated User`, `Tenant Admin`), external webhooks/IdPs, CI runners, AI/LLM clients.
- **`tm.Process`**: HTTP/GraphQL/gRPC servers, background queue workers, MCP tool servers, auth/token services.
- **`tm.Store`**: Primary SQL/NoSQL DBs, Redis/cache, S3/blob buckets, secret/key stores, external `state_dir` SQLite.
- **`tm.Boundary`**: Network/process/privilege crossings (`Internet -> Edge Gateway`, `Gateway -> Tenant Service`, `Host -> Sandbox / MCP Server`).

## 2. Minimal Threat Dragon-Compatible DFD & Mermaid Snippet

Include a concise Mermaid `flowchart LR` plus optional Threat Dragon JSON export (`<state_dir>/artifacts/threat-model-<scope>.td.json`) when architecture diagrams are requested:

```mermaid
flowchart LR
  User(["tm.Actor: Browser / API Client"]) -->|"HTTPS + JWT"| API["tm.Process: API Gateway (src/routes/index.ts:12)"]
  subgraph TB1["tm.Boundary: Trust Boundary - Tenant AuthZ"]
    API -->|"Parameterized SQL (tenant_id)"| DB[("tm.Store: Primary DB")]
  end
```

Minimal Threat Dragon v2 cell/threat fields:
```json
{
  "version": "2.2.0",
  "summary": { "title": "<Project / Scope>", "owner": "appsec-cockpit" },
  "detail": {
    "diagrams": [
      {
        "title": "Core Trust Boundaries",
        "diagramType": "STRIDE",
        "cells": [
          { "id": "actor-1", "shape": "actor", "data": { "type": "tm.Actor", "name": "External Client" } },
          { "id": "proc-1", "shape": "process", "data": { "type": "tm.Process", "name": "API Handler (file:line)", "threats": [{ "id": "TM-001", "title": "...", "type": "Elevation of privilege", "severity": "High", "status": "Open", "mitigation": "..." }] } }
        ]
      }
    ]
  }
}
```
