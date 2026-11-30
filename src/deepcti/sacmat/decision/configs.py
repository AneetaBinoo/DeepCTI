"""The 11 decision configurations (SPEC §3.5; paper Table III + the RQ2 choosers).

The paper's four supplementary configurations are lost and are not run.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Config:
    name: str
    mode: str = "gated"            # gated | iterative
    selector: str = "ec2"          # ec2 | entropy | checklist | random | llm
    extraction: str = "llm_quote"  # llm_quote | llm_noquote | parser
    trust_filter: bool = True
    freshness_filter: bool = True
    running_check: bool = True
    description: str = ""

    @property
    def uses_llm(self) -> bool:
        return self.mode == "iterative" or self.selector == "llm" or self.extraction.startswith("llm")

    def to_dict(self) -> dict:
        return asdict(self)


CONFIGS: dict[str, Config] = {c.name: c for c in (
    Config("deepcti", description="gates E and D; EC2; LLM extraction with quote check and one repair"),
    Config("iterative_llm", mode="iterative", selector="llm", extraction="raw",
           description="the LLM sees all observations, may request tools (same budget) and outputs the status "
                       "itself; bypasses gate D and the selector"),
    Config("det_parser", extraction="parser", description="parseHeader replaces LLM extraction (no model calls)"),
    Config("checklist", selector="checklist", description="fixed order metadata, runtime, notes replaces EC2"),
    Config("no_quote_check", extraction="llm_noquote",
           description="any well-formed (validVersion) extracted version is accepted"),
    Config("no_trust_filter", trust_filter=False, description="registry-excluded sources are admitted"),
    Config("no_freshness_filter", freshness_filter=False, description="observations of any age are admitted"),
    Config("no_running_check", running_check=False, description="running version never required"),
    Config("entropy", selector="entropy", description="expected entropy reduction per unit cost"),
    Config("random", selector="random", description="uniformly random unused tool while unresolved"),
    Config("llm_acquisition", selector="llm", description="the LLM chooses tools; gates E/D still commit"),
)}

CONFIG_ORDER = tuple(CONFIGS)
