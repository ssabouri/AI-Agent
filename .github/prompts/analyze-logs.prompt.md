---
description: "Analyze a folder of Access system logs, configs and spreadsheets and produce a troubleshooting report with root causes and a prioritized action plan"
agent: "Access Log Analyzer"
argument-hint: "Folder path, plus optional symptom / failure time"
---
Analyze this folder and all its subfolders: ${input:folder:Full path to the folder to analyze}

Known symptom, failure time, or other context (optional): ${input:context:e.g. run aborted around 14:30 on 2026-09-28}

Follow your full workflow and write the report.
