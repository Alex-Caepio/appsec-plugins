# Threat Dragon DFD & STRIDE Schema Alignment (`threat-model`)

Use this reference when aligning `threat-model` trust-boundary inventories with OWASP Threat Dragon v2 Data Flow Diagrams (DFDs) and Mermaid topology diagrams.

## 1. Threat Dragon Component Types (`tm.*`)

Map every discovered surface (`file:line`) to one of the five Threat Dragon v2 element types:

- **`tm.Actor`** (`shape: "actor"`): Human callers (`Anonymous User`, `Authenticated User`, `Tenant Admin`), external webhooks/IdPs, CI runners, AI/LLM clients.
- **`tm.Process`** (`shape: "process"`): HTTP/GraphQL/gRPC servers, background queue workers, MCP tool servers, auth/token services.
- **`tm.Store`** (`shape: "store"`): Primary SQL/NoSQL DBs, Redis/cache, S3/blob buckets, secret/key stores, external `state_dir` SQLite.
- **`tm.Flow`** (`shape: "flow"`): Data/control flows crossing boundaries (`HTTPS + JWT`, `gRPC`, `SQL query`, `MCP stdio JSON-RPC`), carrying protocol, encryption, and trust-crossing threats.
- **`tm.Boundary`** (`shape: "trust-boundary-box"` / `"trust-boundary-curve"`): Network/process/privilege crossings (`Internet -> Edge Gateway`, `Gateway -> Tenant Service`, `Host -> Sandbox / MCP Server`).

## 2. Threat Dragon v2.2.0-Compatible DFD & Mermaid Snippet

Include a concise Mermaid `flowchart LR` plus optional Threat Dragon v2.2.0 JSON export (`<state_dir>/artifacts/threat-model-<scope>.td.json`) when architecture diagrams are requested:

```mermaid
flowchart LR
  User(["tm.Actor: Browser / API Client"]) -->|"HTTPS + JWT"| API["tm.Process: API Gateway (src/routes/index.ts:12)"]
  subgraph TB1["tm.Boundary: Trust Boundary - Tenant AuthZ"]
    API -->|"Parameterized SQL (tenant_id)"| DB[("tm.Store: Primary DB")]
  end
```

Minimal OWASP Threat Dragon v2.2.0 JSON structure (`tm.Actor`, `tm.Process`, `tm.Store`, `tm.Flow`, `tm.Boundary`):
```json
{
  "version": "2.2.0",
  "summary": { "title": "<Project / Scope>", "owner": "appsec-cockpit" },
  "detail": {
    "contributors": [],
    "diagramTop": 1,
    "threatTop": 1,
    "diagrams": [
      {
        "id": 0,
        "title": "Core Trust Boundaries",
        "diagramType": "STRIDE",
        "cells": [
          {
            "id": "actor-1",
            "shape": "actor",
            "position": { "x": 80, "y": 140 },
            "size": { "width": 160, "height": 80 },
            "data": { "type": "tm.Actor", "name": "External Client", "hasOpenThreats": false, "threats": [] }
          },
          {
            "id": "proc-1",
            "shape": "process",
            "position": { "x": 360, "y": 140 },
            "size": { "width": 160, "height": 80 },
            "data": {
              "type": "tm.Process",
              "name": "API Handler (src/routes/index.ts:12)",
              "hasOpenThreats": true,
              "threats": [
                {
                  "id": "TM-001",
                  "number": 1,
                  "title": "Missing tenant check on order fetch",
                  "type": "Elevation of privilege",
                  "modelType": "STRIDE",
                  "severity": "High",
                  "status": "Open",
                  "description": "Attacker supplies arbitrary order_id across tenants.",
                  "mitigation": "Scope query by verified principal tenant_id."
                }
              ]
            }
          },
          {
            "id": "store-1",
            "shape": "store",
            "position": { "x": 640, "y": 140 },
            "size": { "width": 160, "height": 80 },
            "data": { "type": "tm.Store", "name": "Primary DB", "hasOpenThreats": false, "threats": [] }
          },
          {
            "id": "flow-1",
            "shape": "flow",
            "source": { "cell": "actor-1" },
            "target": { "cell": "proc-1" },
            "data": { "type": "tm.Flow", "name": "HTTPS + JWT", "protocol": "HTTPS", "isEncrypted": true, "hasOpenThreats": false, "threats": [] }
          },
          {
            "id": "tb-1",
            "shape": "trust-boundary-box",
            "position": { "x": 320, "y": 90 },
            "size": { "width": 520, "height": 180 },
            "data": { "type": "tm.Boundary", "name": "Tenant Service Boundary" }
          }
        ]
      }
    ]
  }
}
```
