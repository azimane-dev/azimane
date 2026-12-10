# Azimane Python SDK

Zero-dependency Python 3 client and tool guardrails for [Azimane](https://azimane.dev) (`LangGraph`, `CrewAI`, `AutoGen`, `OpenAI Agents`, `Hermes`).

## Install (editable / local)

```bash
pip install -e ./sdk/python
```

## Quick Start

```python
from azimane import AzimaneClient, guard_tool, AzimaneLangChainHandler

client = AzimaneClient(url="http://127.0.0.1:8787", harness="langgraph-crewai")

@guard_tool(client)
def run_shell(command: str):
    ...
```

The client automatically reads the ingest-only token from `AZIMANE_INGEST_TOKEN` or `~/.azimane/ingest.token`.
