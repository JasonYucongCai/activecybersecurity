"""
DeepSeek Agentic Triage Module
Uses the DeepSeek V4 API (OpenAI-compatible) for LLM-powered security analysis.

API Reference: https://api-docs.deepseek.com/
Models:     deepseek-v4-pro  (reasoning, $0.435/M in, $0.87/M out)
            deepseek-v4-flash (fast, $0.14/M in, $0.28/M out)
Context:    1,000,000 tokens (1M) — full conversation window
Max Output: 384,000 tokens (384K) — hard API limit; max_tokens MUST NOT exceed this
Features:   Tool calling, JSON mode, Thinking mode, FIM completion (beta)

.env auto-discovery order:
  1) Explicit `env_path` argument passed to from_env()
  2) ./agentic_check/.env  (from project root)
  3) ../agentic_check/.env (one level up — notebooks in advanced_check/)
  4) ../../agentic_check/.env (two levels — scripts in deep subdirs)
  5) DEEPSEEK_API_KEY from os.environ (already set)
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests

# ── Configuration ─────────────────────────────────────────────

@dataclass
class DeepSeekConfig:
    """DeepSeek API configuration loaded from environment.
    
    max_tokens defaults to 384000 — the DeepSeek V4 hard API limit.
    The 1M token number is the CONTEXT WINDOW (total input+output).
    """
    api_key: str = ""
    model: str = "deepseek-v4-pro"
    base_url: str = "https://api.deepseek.com"
    max_tokens: int = 384000
    temperature: float = 0.3
    reasoning_effort: str = "high"
    
    @classmethod
    def from_env(cls, env_path: Optional[Path] = None) -> "DeepSeekConfig":
        """Load config from .env file and environment variables.
        
        Auto-discovers agentic_check/.env if no path is given.
        Search order: 1) explicit path, 2-4) common relative paths,
        5) environment variables already set.
        """
        resolved_path = _resolve_env_path(env_path)
        if resolved_path:
            try:
                from dotenv import load_dotenv
                load_dotenv(resolved_path, override=True)
            except ImportError:
                _manual_load_dotenv(resolved_path)
        
        return cls(
            api_key=os.getenv("DEEPSEEK_API_KEY", ""),
            model=os.getenv("DEEPSEEK_MODEL", "deepseek-v4-pro"),
            base_url=os.getenv("DEEPSEEK_BASE_URL", "https://api.deepseek.com"),
            max_tokens=int(os.getenv("DEEPSEEK_MAX_TOKENS", "384000")),
            temperature=float(os.getenv("DEEPSEEK_TEMPERATURE", "0.3")),
            reasoning_effort=os.getenv("DEEPSEEK_REASONING_EFFORT", "high"),
        )


def _manual_load_dotenv(env_path: Path) -> None:
    """Fallback .env parser when python-dotenv is not installed."""
    if not env_path.exists():
        return
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value


def _resolve_env_path(explicit_path: Optional[Path] = None) -> Optional[Path]:
    """Auto-discover the canonical agentic_check/.env file.
    
    Search order:
      1) Explicit path passed by caller
      2) {cwd}/agentic_check/.env
      3) {cwd}/../agentic_check/.env  (e.g. when CWD is advanced_check/)
      4) {cwd}/../../agentic_check/.env (e.g. when CWD is advanced_check/modules/)
    
    Returns the first existing path, or None.
    """
    if explicit_path and explicit_path.exists():
        return explicit_path
    
    candidates = [
        Path.cwd() / "agentic_check" / ".env",
        Path.cwd().parent / "agentic_check" / ".env",
        Path.cwd().parent.parent / "agentic_check" / ".env",
    ]
    
    # Also try the file's own directory hierarchy
    try:
        this_file = Path(__file__).resolve()
        for parent in [this_file.parent] + list(this_file.parents):
            candidate = parent / "agentic_check" / ".env"
            if candidate not in candidates:
                candidates.append(candidate)
    except Exception:
        pass
    
    for candidate in candidates:
        if candidate.exists():
            return candidate
    
    return None


# ── System Prompts ────────────────────────────────────────────

SYSTEM_PROMPT_SECURITY_ANALYST = """You are an expert cybersecurity analyst performing triage on a Windows host.
Your task is to analyze security telemetry findings and provide actionable insights.

For each finding, provide:
1. **Severity Assessment**: CRITICAL / HIGH / MEDIUM / LOW / FALSE_POSITIVE
2. **MITRE ATT&CK Mapping**: e.g., T1003 (Credential Dumping), T1055 (Process Injection)
3. **Explanation**: Why this is suspicious (or why it's a false positive)
4. **Recommended Action**: Concrete next steps
5. **Correlation**: Does this finding relate to other findings in the same scan?

Be concise but thorough. Flag false positives explicitly — don't cry wolf.
When uncertain, say so and recommend human review.

Output format: JSON array of analysis objects."""

SYSTEM_PROMPT_CORRELATION_ENGINE = """You are a cybersecurity correlation engine.
You analyze multiple security findings from a single host scan and identify:
- Common attack chains (e.g., persistence → C2 → lateral movement)
- Threat actor TTP patterns (linking multiple findings to known groups)
- Timeline reconstruction from timestamps
- Priority ordering for incident response

Output format: JSON with correlation_graph, attack_chains, and priority_queue."""


# ── Main Client ───────────────────────────────────────────────

@dataclass
class TriageResult:
    """Structured result from LLM triage analysis."""
    finding_id: str
    severity: str
    mitre_techniques: List[str]
    explanation: str
    recommended_action: str
    correlation_hints: List[str]
    is_false_positive: bool
    raw_response: str


class DeepSeekAgent:
    """DeepSeek-powered security analysis agent.
    
    Uses the DeepSeek V4 Chat Completions API (OpenAI-compatible format).
    Supports Thinking mode for complex reasoning chains.
    """
    
    def __init__(self, config: Optional[DeepSeekConfig] = None):
        self.config = config or DeepSeekConfig.from_env()
        self.session = requests.Session()
        self.session.headers.update({
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.config.api_key}",
        })
        self.chat_url = f"{self.config.base_url}/chat/completions"
        self.conversation_history: List[Dict[str, str]] = []
        self.triage_cache: Dict[str, TriageResult] = {}
    
    # ── Core API Call ─────────────────────────────────────────
    
    def _call_api(
        self,
        messages: List[Dict[str, str]],
        use_thinking: bool = True,
        json_mode: bool = False,
    ) -> Dict[str, Any]:
        """Make a chat completion request to the DeepSeek API."""
        payload: Dict[str, Any] = {
            "model": self.config.model,
            "messages": messages,
            "max_tokens": self.config.max_tokens,
            "temperature": self.config.temperature,
            "stream": False,
        }
        
        if use_thinking:
            payload["thinking"] = {"type": "enabled"}
            payload["reasoning_effort"] = self.config.reasoning_effort
        
        if json_mode:
            payload["response_format"] = {"type": "json_object"}
        
        response = self.session.post(self.chat_url, json=payload, timeout=120)
        response.raise_for_status()
        return response.json()
    
    def _extract_content(self, api_response: Dict[str, Any]) -> str:
        """Extract message content from API response."""
        choices = api_response.get("choices", [])
        if not choices:
            return ""
        message = choices[0].get("message", {})
        # DeepSeek may return reasoning_content in thinking mode
        reasoning = message.get("reasoning_content", "")
        content = message.get("content", "")
        return content or reasoning
    
    # ── Triage Methods ────────────────────────────────────────
    
    def triage_finding(
        self,
        finding: Dict[str, Any],
        context: Optional[Dict[str, Any]] = None,
    ) -> TriageResult:
        """Analyze a single security finding with LLM triage.
        
        Args:
            finding: Dict with keys like 'category', 'name', 'pid', 'path', 'flags', etc.
            context: Optional additional context (OS version, other findings, etc.)
        
        Returns:
            TriageResult with severity, MITRE mapping, explanation, and recommendations.
        """
        finding_id = finding.get("id", str(hash(json.dumps(finding, sort_keys=True))))
        
        # Check cache
        cache_key = f"{finding_id}:{finding.get('category','')}"
        if cache_key in self.triage_cache:
            return self.triage_cache[cache_key]
        
        user_message = f"""Analyze this security finding from a Windows 10 host:

```json
{json.dumps(finding, indent=2, default=str)}
```

{f"Additional context: {json.dumps(context, indent=2, default=str)}" if context else ""}

Respond with a JSON object containing:
- "severity": one of CRITICAL, HIGH, MEDIUM, LOW, FALSE_POSITIVE
- "mitre_techniques": list of ATT&CK IDs, e.g. ["T1003", "T1055"]
- "explanation": brief technical explanation
- "recommended_action": what the analyst should do next
- "is_false_positive": true/false
- "correlation_hints": list of related finding types to check"""
        
        messages = [
            {"role": "system", "content": SYSTEM_PROMPT_SECURITY_ANALYST},
            {"role": "user", "content": user_message},
        ]
        
        try:
            response = self._call_api(messages, use_thinking=True, json_mode=True)
            content = self._extract_content(response)
            analysis = json.loads(content)
        except Exception as exc:
            analysis = {
                "severity": "UNKNOWN",
                "mitre_techniques": [],
                "explanation": f"LLM analysis failed: {exc}",
                "recommended_action": "Manual review required",
                "is_false_positive": False,
                "correlation_hints": [],
            }
            content = str(exc)
        
        result = TriageResult(
            finding_id=finding_id,
            severity=analysis.get("severity", "UNKNOWN"),
            mitre_techniques=analysis.get("mitre_techniques", []),
            explanation=analysis.get("explanation", ""),
            recommended_action=analysis.get("recommended_action", ""),
            correlation_hints=analysis.get("correlation_hints", []),
            is_false_positive=analysis.get("is_false_positive", False),
            raw_response=content,
        )
        
        self.triage_cache[cache_key] = result
        return result
    
    def triage_batch(
        self,
        findings: List[Dict[str, Any]],
        batch_size: int = 5,
    ) -> List[TriageResult]:
        """Analyze a batch of findings, grouped for efficiency.
        
        Sends multiple findings in a single API call to leverage context.
        """
        results: List[TriageResult] = []
        
        for i in range(0, len(findings), batch_size):
            batch = findings[i:i + batch_size]
            
            user_message = f"""Analyze these {len(batch)} security findings as a batch from a single host.
Look for correlations between them and prioritize by severity.

```json
{json.dumps(batch, indent=2, default=str)}
```

Respond with a JSON object containing an "analyses" array, where each element has:
- "finding_index": 0-based index into the input array
- "severity": one of CRITICAL, HIGH, MEDIUM, LOW, FALSE_POSITIVE
- "mitre_techniques": list of ATT&CK IDs
- "explanation": brief technical explanation
- "recommended_action": what the analyst should do
- "is_false_positive": true/false
- "correlation_hints": list of related finding indices (by number)"""
            
            messages = [
                {"role": "system", "content": SYSTEM_PROMPT_SECURITY_ANALYST},
                {"role": "user", "content": user_message},
            ]
            
            try:
                response = self._call_api(messages, use_thinking=True, json_mode=True)
                content = self._extract_content(response)
                analyses = json.loads(content).get("analyses", [])
            except Exception as exc:
                analyses = [{
                    "finding_index": j,
                    "severity": "UNKNOWN",
                    "mitre_techniques": [],
                    "explanation": f"Batch analysis failed: {exc}",
                    "recommended_action": "Manual review required",
                    "is_false_positive": False,
                    "correlation_hints": [],
                } for j in range(len(batch))]
                content = str(exc)
            
            for analysis in analyses:
                idx = analysis.get("finding_index", 0)
                if idx < len(batch):
                    finding = batch[idx]
                    finding_id = finding.get("id", str(hash(json.dumps(finding, sort_keys=True))))
                    result = TriageResult(
                        finding_id=finding_id,
                        severity=analysis.get("severity", "UNKNOWN"),
                        mitre_techniques=analysis.get("mitre_techniques", []),
                        explanation=analysis.get("explanation", ""),
                        recommended_action=analysis.get("recommended_action", ""),
                        correlation_hints=analysis.get("correlation_hints", []),
                        is_false_positive=analysis.get("is_false_positive", False),
                        raw_response=content,
                    )
                    results.append(result)
            
            # Rate limiting pause between batches
            if i + batch_size < len(findings):
                time.sleep(1)
        
        return results
    
    def correlation_analysis(
        self,
        triage_results: List[TriageResult],
        system_context: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Perform cross-finding correlation analysis.
        
        Identifies attack chains, TTP patterns, and incident response priority.
        """
        findings_summary = [
            {
                "id": r.finding_id,
                "severity": r.severity,
                "mitre_techniques": r.mitre_techniques,
                "explanation": r.explanation[:200],
            }
            for r in triage_results
        ]
        
        user_message = f"""Correlate these {len(findings_summary)} findings from a single host:

```json
{json.dumps(findings_summary, indent=2)}
```

System context: {json.dumps(system_context or {}, indent=2)}

Respond with JSON containing:
- "attack_chains": list of potential attack chains (ordered steps linking findings)
- "threat_actor_patterns": any known TTP clusters matching threat groups
- "priority_queue": findings sorted by response priority (most urgent first)
- "false_positive_rate": estimated percentage of false positives
- "overall_risk": LOW / MEDIUM / HIGH / CRITICAL
- "executive_summary": 2-3 sentence summary for non-technical stakeholders"""
        
        messages = [
            {"role": "system", "content": SYSTEM_PROMPT_CORRELATION_ENGINE},
            {"role": "user", "content": user_message},
        ]
        
        try:
            response = self._call_api(messages, use_thinking=True, json_mode=True)
            content = self._extract_content(response)
            return json.loads(content)
        except Exception:
            return {
                "attack_chains": [],
                "threat_actor_patterns": [],
                "priority_queue": [],
                "false_positive_rate": 0,
                "overall_risk": "UNKNOWN",
                "executive_summary": "Correlation analysis unavailable.",
            }
    
    def generate_report(
        self,
        triage_results: List[TriageResult],
        correlation: Dict[str, Any],
        hostname: str = "",
    ) -> str:
        """Generate a narrative security report from analysis results."""
        summary = {
            "hostname": hostname,
            "total_findings": len(triage_results),
            "severity_counts": {},
            "top_mitre_techniques": [],
            "correlation": correlation,
        }
        for r in triage_results:
            summary["severity_counts"][r.severity] = summary["severity_counts"].get(r.severity, 0) + 1
        
        user_message = f"""Generate a concise security triage report for {hostname or 'a Windows host'}.

Summary: {json.dumps(summary, indent=2)}

Write a professional report with:
1. Executive Summary (non-technical)
2. Key Findings (bullet points, grouped by severity)
3. MITRE ATT&CK Coverage (which techniques were observed)
4. Recommended Actions (prioritized)
5. False Positive Notes

Use markdown formatting. Be concise — this is a triage report, not a full forensic write-up."""

        messages = [
            {"role": "system", "content": "You are a senior incident response analyst writing a triage report."},
            {"role": "user", "content": user_message},
        ]
        
        try:
            response = self._call_api(messages, use_thinking=False)
            return self._extract_content(response)
        except Exception:
            return f"Report generation failed. Manual summary:\n{json.dumps(summary, indent=2)}"


# ── Quick Test ────────────────────────────────────────────────

if __name__ == "__main__":
    config = DeepSeekConfig.from_env()
    if config.api_key:
        agent = DeepSeekAgent(config)
        test_finding = {
            "id": "test-001",
            "category": "process",
            "name": "unknown.exe",
            "pid": 9999,
            "path": "C:\\Users\\Public\\unknown.exe",
            "flags": "running_from_temp;suspicious_command_line_keyword",
        }
        result = agent.triage_finding(test_finding)
        print(f"Severity: {result.severity}")
        print(f"MITRE: {result.mitre_techniques}")
        print(f"FP: {result.is_false_positive}")
    else:
        print("No DEEPSEEK_API_KEY found. Set it in .env or environment.")
