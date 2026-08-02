# Grok LLM Provider (xAI API)

OpenAI-compatible wrapper for SpaceXAI's xAI Grok API.

## Supported Models

| Model | Description |
|-------|-------------|
| grok-4 | Latest — most capable |
| grok-3 | Balanced performance |
| grok-3-fast | Faster, lighter variant |

## Configuration

```ini
GROK_API_KEY=xai-...
GROK_MODEL=grok-4
GROK_BASE_URL=https://api.x.ai/v1
```

## Usage

```python
from LLMs.grok import GrokProvider
provider = GrokProvider(model="grok-4")
response = provider.create_completion(messages=[...])
```

## Session Log

| Date | Version | Changes |
|------|---------|---------|
| 2026-07-28 | 0.1.0 | Initial Grok provider |
| 2026-07-29 | 0.1.1 | Connected to ActiveCyberDefense LLMs package |
