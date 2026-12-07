"""Data models and safety constants for claude-env-shield."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


VALID_CLEANUP_SCOPES = (
    "identity",
    "telemetry",
    "sessions",
    "third-party",
    "proxy-logs",
    "browser",
)

# Fields inside ~/.claude.json that carry cross-session device/account identity
# rather than harmless editor/UI preferences.
CLAUDE_JSON_IDENTITY_FIELDS = (
    "userID",
    "machineID",
    "anonymousId",
    "accountUuid",
    "organizationUuid",
    "clientId",
    "oauthAccount",
    "cachedStatsigGates",
    "cachedDynamicConfigs",
    "cachedGrowthBookFeatures",
    "cachedGrowthBookFeaturesAt",
    "cachedFeatureFlags",
    "cachedFeatureFlagsAt",
    "cachedExperimentData",
    "cachedExperimentFeatures",
    "cachedUsageUtilization",
    "cachedExtraUsageDisabledReason",
    "cachedArtifactRoster",
    "cachedChromeExtensionInstalled",
    "claudeCodeFirstTokenDate",
    "firstStartTime",
    "firstStartVersion",
    "s1mAccessCache",
    "groveConfigCache",
    "groveChoiceSeenAt",
    "passesEligibilityCache",
    "passesLastSeenByOrg",
    "passesLastSeenRemaining",
    "passesUpsellSeenCount",
    "hasVisitedPasses",
    "orgModelDefaultCache",
    "modelAccessCache",
    "apiCreditLinkStatusCache",
    "additionalModelCostsCache",
    "additionalModelOptionsCache",
    "additionalModelOptionsAnsweredAt",
    "autoCompactWindowsCache",
    "autoModeClassifierBillingNoticeAcknowledgedAt",
    "clientDataCacheSlots",
    "privacyCheckupCache",
    "trainingConsentSettledAt",
    "feedbackSurveyState",
    "announcementImpressions",
    "claudeAiMcpEverConnected",
    "claudeInChromeDefaultEnabled",
    "hasCompletedClaudeInChromeOnboarding",
    "githubRepoPaths",
    "numStartups",
)

# Paths inside ~/.claude that MUST NEVER be touched by default cleanup.
PROTECTED_USER_ASSET_NAMES = frozenset(
    {
        "skills",
        "commands",
        "hooks",
        "agents",
        "plugins",
        "CLAUDE.md",
        "mcp.json",
        "keybindings.json",
    }
)


@dataclass
class AuditFinding:
    """Single item discovered during read-only environment audit."""

    scope: str
    kind: str  # "file" | "dir" | "json-fields" | "env-var" | "browser-pref"
    target: str
    action: str  # "recycle" | "scrub-fields" | "quarantine" | "manual-review"
    reason: str
    details: Dict[str, Any] = field(default_factory=dict)
    size_bytes: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scope": self.scope,
            "kind": self.kind,
            "target": self.target,
            "action": self.action,
            "reason": self.reason,
            "details": self.details,
            "size_bytes": self.size_bytes,
        }


@dataclass
class CleanupReport:
    """Structured result of an audit or apply run."""

    mode: str  # "audit" | "apply"
    platform: str
    scopes: List[str]
    running_claude_processes: List[str]
    findings: List[AuditFinding] = field(default_factory=list)
    backup_dir: Optional[str] = None
    applied_actions: List[Dict[str, Any]] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "mode": self.mode,
            "platform": self.platform,
            "scopes": self.scopes,
            "running_claude_processes": self.running_claude_processes,
            "finding_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "backup_dir": self.backup_dir,
            "applied_count": len(self.applied_actions),
            "applied_actions": self.applied_actions,
            "warnings": self.warnings,
        }
