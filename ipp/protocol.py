"""
IPP — protocol.py : the algebraic core
======================================
IPP = (I, Φ, O). Every component is a pure information transform.

Key property — **compositional closure**: for IPPs A: I→M and B: M→O,
the composition B∘A is itself an IPP: I→O. This lets agents, tools,
knowledge graphs and references combine at arbitrary depth while
remaining a single uniform abstraction.

The "protocol" here means *processing procedure* (like an SOP), not a
wire protocol — the concrete implementation of Φ (local function, LLM
inference, subprocess RPC) is irrelevant to the abstraction.
"""

from __future__ import annotations

import abc
import inspect
from dataclasses import dataclass, field
from typing import Any, Dict, Generic, Optional, TypeVar

I = TypeVar("I")
M = TypeVar("M")
O = TypeVar("O")


@dataclass
class IPPInput:
    """Generic input envelope carried through the pipeline."""
    payload: Any = None
    meta: Dict[str, Any] = field(default_factory=dict)


@dataclass
class IPPOutput:
    """Generic output envelope — the result of a transform."""
    ok: bool = True
    payload: Any = None
    error: Optional[str] = None
    meta: Dict[str, Any] = field(default_factory=dict)

    @staticmethod
    def fail(message: str) -> "IPPOutput":
        return IPPOutput(ok=False, error=message)

    def __bool__(self) -> bool:
        return self.ok


class IPP(abc.ABC, Generic[I, O]):
    """The unified information-processing abstraction.

    Subclasses implement `compute(input) -> output`; the `__call__`
    wrapper provides validation + error capture so every IPP instance
    behaves identically when composed.
    """

    #: stable identifier used for registry discovery / audit
    name: str = "ipp"

    @abc.abstractmethod
    def compute(self, inp: IPPInput) -> IPPOutput:
        """The transform Φ: I → O."""

    def __call__(self, inp: IPPInput) -> IPPOutput:
        try:
            out = self.compute(inp)
            if out is None:
                return IPPOutput.fail(f"{self.name}: returned None")
            if not isinstance(out, IPPOutput):
                return IPPOutput(payload=out)
            return out
        except Exception as e:  # every IPP is exception-isolated
            return IPPOutput.fail(f"{self.name}: {e}")

    # ── Composition ──────────────────────────────────────────
    def compose(self, other: "IPP[M, O]") -> "IPP[I, O]":
        """Return B∘A — the composition of this IPP with `other`."""
        return compose(self, other)

    def __rshift__(self, other: "IPP[M, O]") -> "IPP[I, O]":
        """Pipe operator: A >> B == B∘A."""
        return compose(self, other)

    # ── Introspection ────────────────────────────────────────
    def describe(self) -> str:
        return f"{self.name}: {self.__class__.__module__}.{self.__class__.__name__}"

    def __repr__(self) -> str:
        return f"<IPP {self.name}>"


class Composition(IPP[I, O]):
    """B∘A — the composed transform (itself an IPP)."""

    def __init__(self, first: IPP[I, M], second: IPP[M, O]):
        self.first = first
        self.second = second
        self.name = f"{first.name}→{second.name}"

    def compute(self, inp: IPPInput) -> IPPOutput:
        mid = self.first(inp)
        if not mid.ok:
            return IPPOutput.fail(f"{self.first.name}: {mid.error}")
        return self.second(IPPInput(payload=mid.payload, meta=mid.meta))


def compose(first: IPP[I, M], second: IPP[M, O]) -> IPP[I, O]:
    """Free function for composition — closure property."""
    return Composition(first, second)


def is_ipp(obj: Any) -> bool:
    return isinstance(obj, IPP)
