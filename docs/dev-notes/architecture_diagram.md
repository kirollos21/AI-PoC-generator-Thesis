```mermaid
%%{init: {'flowchart': {'htmlLabels': true, 'curve': 'linear'}}}%%
flowchart TD
    classDef ioNode fill:#1A237E,stroke:#283593,color:#fff,font-weight:bold
    classDef orchNode fill:#4A148C,stroke:#7B1FA2,color:#fff
    classDef scraperNode fill:#1B5E20,stroke:#388E3C,color:#fff
    classDef analyzerNode fill:#BF360C,stroke:#E64A19,color:#fff
    classDef envNode fill:#006064,stroke:#00897B,color:#fff
    classDef genNode fill:#880E4F,stroke:#C2185B,color:#fff
    classDef valNode fill:#0D47A1,stroke:#1976D2,color:#fff
    classDef fbNode fill:#E65100,stroke:#FF6D00,color:#fff
    classDef repNode fill:#311B92,stroke:#512DA8,color:#fff
    classDef infraNode fill:#37474F,stroke:#607D8B,color:#fff

    CVE["CVE ID"]:::ioNode

    subgraph ORCH["Orchestration"]
        direction LR
        SM["Workflow State Machine<br/>8 sequential phases"]:::orchNode
        BUS["Redis Streams<br/>async agent message bus"]:::orchNode
    end

    subgraph S["① Scraper Agent"]
        direction LR
        S1["NVD API<br/>CVSS · CWE · version ranges"]:::scraperNode
        S2["GitHub<br/>advisories · PoC repos · patch commits"]:::scraperNode
        S3["References<br/>vendor write-ups · Exploit-DB"]:::scraperNode
        S4["Patch Diff Extractor<br/>unified diffs · pre-fix source files"]:::scraperNode
    end

    subgraph A["② Analyzer Agent"]
        A1["CVE Entity Extraction<br/>attack vectors · root causes · components"]:::analyzerNode
        A2["Patch Diff Analysis<br/>vulnerable functions · exploit primitives"]:::analyzerNode
        A3["AST Taint Analysis<br/>source-to-sink flow tracking"]:::analyzerNode
        A4["Vulnerability Localization<br/>CodeMap + LLM function ranking"]:::analyzerNode
        A5(["AnalysisResult<br/>vuln type · entry points · attack strategy"]):::analyzerNode
        A1 & A2 & A3 & A4 --> A5
    end

    subgraph E["③ Environment Agent"]
        direction LR
        E1["LLM Intel Gathering<br/>service type · versions · ports"]:::envNode
        E2["Strategy Engine<br/>Vulhub · PoC Import · Registry · Source Build · LLM Synth"]:::envNode
        E3["Setup Flow Wizard<br/>HTTP interactions · auth config · DB init"]:::envNode
        E4["Health Probe<br/>TCP check · version regex · endpoint validation"]:::envNode
        E1 --> E2 --> E3 --> E4
    end

    subgraph G["④ Generator Agent"]
        G0["Pre-Loop Recon<br/>target logs · NVD advisory · surface enumeration"]:::genNode
        G1["Domain Knowledge Library<br/>RCE · SQLi · SSRF · Auth Bypass · Path Traversal"]:::genNode
        G2["Multi-Step Agentic Loop<br/>iterative LLM with tool-use"]:::genNode
        G0 & G1 --> G2
    end

    subgraph V["⑤ Validator Agent"]
        direction LR
        V1["Docker-Isolated Execution<br/>sandboxed exploit run in target environment"]:::valNode
        V2["LLM-Driven Result Analysis<br/>semantic understanding · not keyword matching"]:::valNode
        V3["Confidence Scoring<br/>proof of exploitation · failure classification"]:::valNode
        V1 --> V2 --> V3
    end

    subgraph FB["↺ Refinement Loop"]
        FB1["LLM Failure Analyzer<br/>identify missing exploit elements"]:::fbNode
        FB2["Technique Tracker<br/>blacklist exhausted techniques per vuln type"]:::fbNode
        FB3["Seed Document Builder<br/>prior recon + dimensional score for fresh session"]:::fbNode
        FB1 --> FB2 --> FB3
    end

    subgraph R["⑥ Reporter Agent"]
        direction LR
        R1["Vulnerability Profile<br/>CVE · CVSS · CWE · affected versions"]:::repNode
        R2["Attack Surface and Methodology<br/>vectors · techniques · iterations"]:::repNode
        R3["Validation Evidence<br/>execution proof · stdout/stderr excerpts"]:::repNode
        R4["Remediation Guidance<br/>patches · workarounds · detection"]:::repNode
    end

    FINAL["📄 Final PoC Report<br/>Markdown + JSON"]:::ioNode

    CVE ==> ORCH ==> S ==> A ==> E ==> G ==> V ==> R ==> FINAL

    V3 -- "validation failed" --> FB
    FB3 --> G2

    DB[("PostgreSQL")]:::infraNode -.-> S & R
    DOCKER[("Docker Runtime")]:::infraNode -.-> E & V
    REDIS[("Redis")]:::infraNode -.-> ORCH

    style ORCH fill:#F3E5F5,stroke:#9C27B0
    style S fill:#E8F5E9,stroke:#43A047
    style A fill:#FBE9E7,stroke:#E64A19
    style E fill:#E0F7FA,stroke:#00ACC1
    style G fill:#FCE4EC,stroke:#E91E63
    style V fill:#E3F2FD,stroke:#1E88E5
    style FB fill:#FFF3E0,stroke:#FB8C00
    style R fill:#EDE7F6,stroke:#7E57C2
```
