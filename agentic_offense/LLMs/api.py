"""
ActiveCyberOffense — LLMs API
=============================
Single entry point for the offense agent's LLM provider.
Defaults to DeepSeek **Flash** for fast counter-strike turns.
"""

from .deepseek import DeepSeekProvider

__all__ = ["DeepSeekProvider"]
