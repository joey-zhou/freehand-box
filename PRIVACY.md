# Privacy Policy — freehand-box

**Effective Date:** January 2, 2027  
**Maintainer:** JoeyZhou (`https://github.com/joey-zhou/freehand-box`)

## 1. Local-First Execution & Zero Telemetry

`freehand-box` is an open-source, locally executed sandboxed agent runtime distributed under the Apache-2.0 license.

- **No telemetry or analytics:** `freehand-box` does not collect, transmit, sell, or share usage telemetry, crash reports, device identifiers, or personal data with the maintainer or any third party.
- **No developer-operated servers:** The maintainer does not operate any backend service, cloud storage, or analytics endpoint for `freehand-box`.

## 2. Data Processed Locally

When you run `freehand-box`, all workspace and runtime artifacts remain strictly on your local machine under directories you explicitly configure:

- **Workspace files & commands:** Read, edited, or executed only inside your configured workspace allowlist and OS sandbox boundaries.
- **Checkpoints & task state:** File undo checkpoints (`.freehand-box/checkpoints/`) and resumable task state are stored locally on disk so you can roll back edits or resume interrupted runs.
- **Audit logs:** Append-only JSONL audit logs are written locally on your machine for your own inspection and replay.

## 3. Outbound Network Requests (User-Initiated Only)

`freehand-box` only initiates outbound network requests when explicitly configured by you—for example, sending prompts and tool context to a model provider endpoint (such as OpenAI, Anthropic, or a local Ollama/vLLM server) using your own API key and base URL. Data sent to any external model provider is governed by that provider's privacy policy.

## 4. Data Retention & Deletion

Because all data is stored locally on your device, you have full control over retention and deletion. You can delete checkpoints, task state, configuration files, and JSONL audit logs from your local workspace or config directory at any time.

## 5. Contact

For privacy questions or security reports, open an issue at:  
https://github.com/joey-zhou/freehand-box/issues
