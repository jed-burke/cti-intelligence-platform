from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class DomainConfig:
    slug: str
    label: str
    description: str
    output_dir: Path
    data_dir: Path
    log_dir: Path
    briefings_dir: Path
    default_keywords: list[str]
    topic_keywords: dict[str, list[str]]
    top_story_priority: list[tuple[str, int]]
    secondary_highlight_topics: set[str]
    feeds: dict[str, str] = field(default_factory=dict)
    page_sources: dict[str, str] = field(default_factory=dict)
    analyst_watchlists: list[str] = field(default_factory=list)
    featured_watchlists: list[str] = field(default_factory=list)
    always_include_topics: list[str] = field(default_factory=list)
    research_sources: list[tuple[str, str]] = field(default_factory=list)
    filter_to_topics: bool = False
    anchor_keywords: list[str] = field(default_factory=list)
    default_window_hours: int = 24
    sparse_min_items: int = 0
    sparse_window_hours: list[int] = field(default_factory=list)
    dataset_mode: str = ""


CTI_DOMAIN = DomainConfig(
    slug="cti",
    label="CTI",
    description="Cyber threat intelligence reporting, analysis, and briefing workflow.",
    output_dir=Path("summaries"),
    data_dir=Path("data"),
    log_dir=Path("logs"),
    briefings_dir=Path("Briefings"),
    default_keywords=[
        "ransomware",
        "phishing",
        "zero-day",
        "botnet",
        "breach",
        "malware",
        "vulnerability",
        "china",
        "chinese",
        "critical infrastructure",
        "power grid",
        "telecom",
        "water utility",
        "pipeline",
    ],
    topic_keywords={
        "China": ["china", "chinese", "china-linked", "china-nexus"],
        "Iran Conflict": ["iran", "iran-linked", "iranian", "middle east conflict", "israel", "strait of hormuz"],
        "Ransomware": ["ransomware"],
        "Phishing": ["phishing"],
        "Zero-Day": ["zero-day", "0day", "zero day"],
        "Botnet": ["botnet", "ddos"],
        "Breach": ["breach", "data leak", "data exposure"],
        "Malware": ["malware", "wiper", "trojan", "backdoor"],
        "Vulnerability": ["vulnerability", "flaw", "cve", "exploit"],
        "Critical Infrastructure": [
            "critical infrastructure",
            "power grid",
            "telecom",
            "water utility",
            "pipeline",
            "hospital",
            "energy sector",
        ],
    },
    top_story_priority=[
        ("China", 100),
        ("Iran Conflict", 95),
        ("Critical Infrastructure", 90),
        ("Ransomware", 80),
        ("Zero-Day", 75),
        ("Vulnerability", 70),
        ("Malware", 65),
        ("Phishing", 60),
        ("Breach", 55),
        ("Botnet", 50),
    ],
    secondary_highlight_topics={"China", "Critical Infrastructure", "Iran Conflict"},
    feeds={
        "The Hacker News": "https://feeds.feedburner.com/TheHackersNews",
        "Krebs on Security": "https://krebsonsecurity.com/feed/",
        "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
        "The Record": "https://therecord.media/feed/",
        "Dark Reading": "https://www.darkreading.com/rss.xml",
        "Help Net Security": "https://www.helpnetsecurity.com/feed/",
        "Microsoft Security Blog": "https://www.microsoft.com/en-us/security/blog/feed/",
        "SecurityWeek": "https://feeds.feedburner.com/securityweek",
        "Google Threat Intelligence": "https://feeds.feedburner.com/threatintelligence/pvexyqv7v0v",
    },
    analyst_watchlists=["China", "Iran Conflict", "Critical Infrastructure", "Ransomware"],
    featured_watchlists=["China", "Iran Conflict", "Critical Infrastructure"],
    always_include_topics=["China"],
    default_window_hours=24,
    sparse_min_items=0,
    sparse_window_hours=[24],
)


AI_RISK_DOMAIN = DomainConfig(
    slug="ai-risk",
    label="AI Risk",
    description="AI incidents, enterprise AI exposure, model safety, and governance reporting.",
    output_dir=Path("summaries") / "ai-risk",
    data_dir=Path("data") / "ai-risk",
    log_dir=Path("logs") / "ai-risk",
    briefings_dir=Path("Briefings") / "ai-risk",
    default_keywords=[
        "ai",
        "artificial intelligence",
        "ai safety",
        "model misuse",
        "ai incident",
        "llm",
        "large language model",
        "agentic",
        "enterprise ai",
        "ai governance",
        "red teaming",
        "frontier model",
        "copilot",
        "prompt injection",
        "jailbreak",
        "shadow ai",
        "ai identity",
        "machine identity",
    ],
    topic_keywords={
        "AI Incidents": ["ai incident", "ai harm", "model failure", "model misuse", "ai misuse", "ai abuse"],
        "Enterprise AI Exposure": ["enterprise ai", "copilot", "shadow ai", "ai adoption", "ai identity", "machine identity", "ai assistant"],
        "Model Safety": ["model safety", "alignment", "eval", "red team", "red teaming", "frontier model", "safety report"],
        "Governance": ["ai governance", "ai framework", "ai policy", "ai regulation", "nist ai", "ai act"],
        "AI Security": ["prompt injection", "data leakage", "model theft", "jailbreak", "model exploit", "llm", "agentic", "artificial intelligence", "ai"],
    },
    top_story_priority=[
        ("AI Incidents", 100),
        ("Model Safety", 90),
        ("Enterprise AI Exposure", 85),
        ("AI Security", 80),
        ("Governance", 70),
    ],
    secondary_highlight_topics={"AI Incidents", "Model Safety"},
    feeds={
        "The Hacker News": "https://feeds.feedburner.com/TheHackersNews",
        "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
        "The Record": "https://therecord.media/feed/",
        "Dark Reading": "https://www.darkreading.com/rss.xml",
        "Help Net Security": "https://www.helpnetsecurity.com/feed/",
        "Microsoft Security Blog": "https://www.microsoft.com/en-us/security/blog/feed/",
        "SecurityWeek": "https://feeds.feedburner.com/securityweek",
        "Google Threat Intelligence": "https://feeds.feedburner.com/threatintelligence/pvexyqv7v0v",
    },
    page_sources={
        "AI Incident Database": "https://incidentdatabase.ai/",
        "Microsoft AI Threats": "https://www.microsoft.com/en-us/security/blog/threat-intelligence/ai-threats/",
        "Cloud Security Alliance Research": "https://cloudsecurityalliance.org/research/",
    },
    analyst_watchlists=["AI Incidents", "Enterprise AI Exposure", "Model Safety"],
    featured_watchlists=["AI Incidents", "Enterprise AI Exposure", "Model Safety"],
    research_sources=[
        ("NIST AI Risk Management Framework", "https://www.nist.gov/itl/ai-risk-management-framework"),
        ("AI Incident Database", "https://incidentdatabase.ai/"),
        ("Anthropic Safety / Red Teaming", "https://red.anthropic.com/"),
        ("CyberScoop AI", "https://cyberscoop.com/news/ai/"),
        ("The Record Technology", "https://therecord.media/news/technology"),
        ("Microsoft AI Threats", "https://www.microsoft.com/en-us/security/blog/threat-intelligence/ai-threats/"),
        ("Cloud Security Alliance Research", "https://cloudsecurityalliance.org/research/"),
        ("CSET Cyber + AI", "https://cset.georgetown.edu/research-topic/cyberai/"),
    ],
    filter_to_topics=True,
    anchor_keywords=[
        "ai",
        "artificial intelligence",
        "llm",
        "large language model",
        "model",
        "agentic",
        "copilot",
        "prompt injection",
        "jailbreak",
        "shadow ai",
        "ai identity",
        "machine identity",
        "anthropic",
        "claude",
        "openai",
        "gemini",
    ],
    default_window_hours=168,
    sparse_min_items=8,
    sparse_window_hours=[168],
    dataset_mode="aiid_snapshot",
)


COMPUTE_DOMAIN = DomainConfig(
    slug="compute",
    label="Compute",
    description="Compute competition, infrastructure concentration, and dependency risk reporting.",
    output_dir=Path("summaries") / "compute",
    data_dir=Path("data") / "compute",
    log_dir=Path("logs") / "compute",
    briefings_dir=Path("Briefings") / "compute",
    default_keywords=[
        "gpu",
        "nvidia",
        "hbm",
        "semiconductor",
        "chip",
        "compute",
        "ai infrastructure",
        "ai data center",
        "cloud capacity",
        "virtualization",
        "export controls",
        "power",
        "infrastructure",
        "dependency risk",
    ],
    topic_keywords={
        "Compute Concentration": [
            "compute concentration",
            "hyperscaler",
            "cloud concentration",
            "dependency risk",
            "single provider",
            "cloud capacity",
            "capacity constraint",
        ],
        "AI Infrastructure": [
            "ai infrastructure",
            "ai data center",
            "training cluster",
            "inference cluster",
            "model training",
            "inference capacity",
            "supercomputer",
            "trainium",
            "hyperpod",
            "gb200",
            "gb300",
        ],
        "Semiconductors": [
            "chip",
            "gpu",
            "semiconductor",
            "foundry",
            "fab",
            "accelerator",
            "hbm",
            "nvidia",
            "amd",
            "tsmc",
        ],
        "Infrastructure Constraints": [
            "power constraint",
            "power demand",
            "cooling",
            "capacity",
            "data center",
            "datacenter",
            "network bottleneck",
            "grid",
            "energy demand",
        ],
        "Export Controls": [
            "export control",
            "export controls",
            "chip restriction",
            "entity list",
            "sanction",
            "china chip",
            "advanced chips",
        ],
        "Cloud and Virtualization": [
            "virtualization",
            "cloud",
            "control plane",
            "hypervisor",
            "cluster",
            "kubernetes",
            "cloud dependency",
        ],
    },
    top_story_priority=[
        ("Compute Concentration", 100),
        ("AI Infrastructure", 98),
        ("Semiconductors", 95),
        ("Infrastructure Constraints", 90),
        ("Export Controls", 85),
        ("Cloud and Virtualization", 75),
    ],
    secondary_highlight_topics={"Compute Concentration", "AI Infrastructure", "Infrastructure Constraints"},
    feeds={
        "AWS Machine Learning Blog": "https://aws.amazon.com/blogs/machine-learning/feed/",
        "AWS Architecture Blog": "https://aws.amazon.com/blogs/architecture/feed/",
        "AWS News Blog": "https://aws.amazon.com/blogs/aws/feed/",
        "Azure Blog": "https://azure.microsoft.com/en-us/blog/feed/",
        "Microsoft Official Blog": "https://blogs.microsoft.com/feed/",
        "SemiAnalysis": "https://semianalysis.com/feed/",
    },
    analyst_watchlists=[
        "Compute Concentration",
        "AI Infrastructure",
        "Semiconductors",
        "Infrastructure Constraints",
        "Export Controls",
    ],
    featured_watchlists=["Compute Concentration", "AI Infrastructure", "Semiconductors"],
    research_sources=[
        ("Stanford HAI", "https://hai.stanford.edu/"),
        ("Azure Blog", "https://azure.microsoft.com/en-us/blog/"),
        ("AWS Blogs", "https://aws.amazon.com/blogs/"),
        ("Reuters AI", "https://www.reuters.com/technology/artificial-intelligence/"),
        ("Financial Times Technology", "https://www.ft.com/technology"),
        ("SemiAnalysis", "https://semianalysis.com/"),
        ("CNAS Technology and National Security", "https://www.cnas.org/research/technology-and-national-security"),
        ("RAND Cyber and Data Sciences", "https://www.rand.org/topics/cyber-and-data-sciences.html"),
    ],
    filter_to_topics=True,
    anchor_keywords=[
        "compute",
        "gpu",
        "nvidia",
        "hbm",
        "chip",
        "semiconductor",
        "accelerator",
        "ai infrastructure",
        "ai data center",
        "training cluster",
        "inference",
        "trainium",
        "hyperpod",
        "gb200",
        "gb300",
        "cloud capacity",
        "data center",
        "datacenter",
        "power demand",
        "power constraint",
        "cooling",
        "export control",
        "export controls",
        "virtualization",
        "control plane",
    ],
    default_window_hours=168,
    sparse_min_items=8,
    sparse_window_hours=[168],
)


DOMAIN_CONFIGS = {
    CTI_DOMAIN.slug: CTI_DOMAIN,
    AI_RISK_DOMAIN.slug: AI_RISK_DOMAIN,
    COMPUTE_DOMAIN.slug: COMPUTE_DOMAIN,
}


def get_domain_config(slug: str) -> DomainConfig:
    return DOMAIN_CONFIGS.get(slug, CTI_DOMAIN)
