# DeepSeek V4 LLM Provider

Pluggable provider wrapping OpenAI SDK for DeepSeek's API. Bridge between agent engine and AI model.

## Configuration (in LLMs/.env)

```ini
DEEPSEEK_API_KEY=sk-...
DEEPSEEK_MODEL=deepseek-v4-pro
DEEPSEEK_BASE_URL=https://api.deepseek.com
DEEPSEEK_MAX_TOKENS=384000
```

## Usage

```python
from LLMs.api import DeepSeekProvider
provider = DeepSeekProvider()
response = provider.create_completion(messages=[...])
```

## Features

- **1M context window** (total conversation)
- **384K max output** (hard API limit)
- **Thinking mode** — enabled for Pro, disabled for Flash
- **Tool calling** via OpenAI function-calling format
- **Streaming** — progressive text deltas

## Session Log

| Date | Version | Changes |
|------|---------|---------|
| 2026-07-28 | 0.1.0 | Initial DeepSeek V4 provider |
| 2026-07-29 | 0.1.1 | Connected to ActiveCyberDefense agentic tier |
| 2026-07-29 | 0.1.2 | .env moved into LLMs/ folder |
| 2026-08-02 | 0.2.0 | Thinking-mode reasoning captured (`thinking` stream) |
