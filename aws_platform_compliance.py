"""
AWS Platform Compliance — CloudFormation drift detection, security group audit,
IAM least-privilege analysis, and mandatory tag enforcement for enterprise AWS governance.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Set


class ComplianceStatus(Enum):
    COMPLIANT = "COMPLIANT"
    NON_COMPLIANT = "NON_COMPLIANT"
    WARNING = "WARNING"


class DriftStatus(Enum):
    IN_SYNC = "IN_SYNC"
    DRIFTED = "DRIFTED"
    NOT_CHECKED = "NOT_CHECKED"
    DELETED = "DELETED"


class GateDecision(Enum):
    PASS = "PASS"
    BLOCK = "BLOCK"
    WARN = "WARN"


MANDATORY_TAGS = {"Environment", "Owner", "CostCentre", "Project"}
ALLOWED_INBOUND_PORTS = {22, 80, 443, 8080, 8443}
WILDCARD_CIDR = "0.0.0.0/0"


@dataclass
class AWSResource:
    resource_id: str
    resource_type: str
    region: str
    tags: Dict[str, str] = field(default_factory=dict)
    configuration: Dict[str, object] = field(default_factory=dict)


@dataclass
class TagComplianceResult:
    resource_id: str
    missing_tags: List[str]
    status: ComplianceStatus
    message: str


@dataclass
class SecurityGroupFinding:
    sg_id: str
    rule_description: str
    port: int
    cidr: str
    severity: str  # "CRITICAL", "HIGH", "MEDIUM"
    recommendation: str


@dataclass
class IAMPolicyFinding:
    policy_name: str
    action: str
    resource: str
    severity: str  # "CRITICAL", "HIGH", "MEDIUM"
    finding: str


@dataclass
class StackDriftRecord:
    stack_name: str
    resource_id: str
    resource_type: str
    expected_value: str
    actual_value: str
    drift_status: DriftStatus


@dataclass
class ComplianceReport:
    total_resources: int
    compliant: int
    non_compliant: int
    warnings: int
    tag_findings: List[TagComplianceResult]
    sg_findings: List[SecurityGroupFinding]
    iam_findings: List[IAMPolicyFinding]
    drift_records: List[StackDriftRecord]
    gate_decision: GateDecision
    summary: str


# ---------------------------------------------------------------------------
# Tag Compliance Checker
# ---------------------------------------------------------------------------

class TagComplianceChecker:
    """Enforces mandatory tag policy across AWS resources."""

    def __init__(self, required_tags: Optional[Set[str]] = None) -> None:
        self.required_tags = required_tags or MANDATORY_TAGS

    def check(self, resource: AWSResource) -> TagComplianceResult:
        missing = [t for t in sorted(self.required_tags) if t not in resource.tags]
        if not missing:
            status = ComplianceStatus.COMPLIANT
            message = f"All required tags present on {resource.resource_id}"
        else:
            status = ComplianceStatus.NON_COMPLIANT
            message = f"{resource.resource_id} missing tags: {', '.join(missing)}"
        return TagComplianceResult(
            resource_id=resource.resource_id,
            missing_tags=missing,
            status=status,
            message=message,
        )

    def check_batch(self, resources: List[AWSResource]) -> List[TagComplianceResult]:
        return [self.check(r) for r in resources]


# ---------------------------------------------------------------------------
# Security Group Auditor
# ---------------------------------------------------------------------------

class SecurityGroupAuditor:
    """Identifies overly permissive security group rules."""

    def audit(self, sg_id: str, inbound_rules: List[Dict]) -> List[SecurityGroupFinding]:
        """
        Each rule: {"port": int, "cidr": str, "protocol": str}
        """
        findings: List[SecurityGroupFinding] = []
        for rule in inbound_rules:
            port = rule.get("port", 0)
            cidr = rule.get("cidr", "")
            protocol = rule.get("protocol", "tcp")

            if cidr == WILDCARD_CIDR and port not in ALLOWED_INBOUND_PORTS:
                if port == 0 or protocol == "-1":
                    severity = "CRITICAL"
                    rec = "Remove all-traffic allow rule or restrict to specific CIDR ranges."
                elif port in (3306, 5432, 1433, 27017):
                    severity = "CRITICAL"
                    rec = f"Port {port} (database) must not be open to 0.0.0.0/0. Restrict to VPC CIDR."
                else:
                    severity = "HIGH"
                    rec = f"Port {port} open to 0.0.0.0/0. Restrict to known IP ranges or VPC CIDR."
                findings.append(SecurityGroupFinding(
                    sg_id=sg_id,
                    rule_description=f"{protocol}:{port} from {cidr}",
                    port=port,
                    cidr=cidr,
                    severity=severity,
                    recommendation=rec,
                ))
            elif cidr == WILDCARD_CIDR and port in (22, 3389):
                findings.append(SecurityGroupFinding(
                    sg_id=sg_id,
                    rule_description=f"{protocol}:{port} from {cidr}",
                    port=port,
                    cidr=cidr,
                    severity="HIGH",
                    recommendation=f"Port {port} (SSH/RDP) open to 0.0.0.0/0. Use bastion host or restrict CIDR.",
                ))
        return findings


# ---------------------------------------------------------------------------
# IAM Policy Analyser
# ---------------------------------------------------------------------------

WILDCARD_ACTIONS = {"*", "iam:*", "s3:*", "ec2:*", "sts:AssumeRole"}
SENSITIVE_ACTIONS = {"iam:PassRole", "iam:CreatePolicyVersion", "sts:AssumeRoleWithWebIdentity"}


class IAMPolicyAnalyser:
    """Detects over-privileged IAM policies violating least-privilege principle."""

    def analyse(self, policy_name: str, statements: List[Dict]) -> List[IAMPolicyFinding]:
        """
        Each statement: {"Effect": str, "Action": str|list, "Resource": str}
        """
        findings: List[IAMPolicyFinding] = []
        for stmt in statements:
            if stmt.get("Effect") != "Allow":
                continue
            actions = stmt.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]
            resource = stmt.get("Resource", "")

            for action in actions:
                if action in WILDCARD_ACTIONS and resource == "*":
                    findings.append(IAMPolicyFinding(
                        policy_name=policy_name,
                        action=action,
                        resource=resource,
                        severity="CRITICAL",
                        finding=f"Wildcard action '{action}' on all resources ('*') violates least-privilege.",
                    ))
                elif action in SENSITIVE_ACTIONS:
                    findings.append(IAMPolicyFinding(
                        policy_name=policy_name,
                        action=action,
                        resource=resource,
                        severity="HIGH",
                        finding=f"Sensitive action '{action}' detected — verify this is intentional and scoped.",
                    ))
                elif action.endswith(":*") and resource == "*":
                    findings.append(IAMPolicyFinding(
                        policy_name=policy_name,
                        action=action,
                        resource=resource,
                        severity="HIGH",
                        finding=f"Service-wide wildcard '{action}' on all resources — too broad.",
                    ))
        return findings


# ---------------------------------------------------------------------------
# CloudFormation Drift Detector
# ---------------------------------------------------------------------------

class CloudFormationDriftDetector:
    """Simulates CloudFormation stack drift detection comparing expected vs actual config."""

    def detect_drift(self, stack_name: str,
                     expected: Dict[str, Dict],
                     actual: Dict[str, Dict]) -> List[StackDriftRecord]:
        """
        expected/actual: {resource_id: {"type": str, "config_key": config_value}}
        """
        records: List[StackDriftRecord] = []

        for resource_id, exp_config in expected.items():
            if resource_id not in actual:
                records.append(StackDriftRecord(
                    stack_name=stack_name,
                    resource_id=resource_id,
                    resource_type=exp_config.get("type", "Unknown"),
                    expected_value="exists",
                    actual_value="deleted",
                    drift_status=DriftStatus.DELETED,
                ))
                continue

            act_config = actual[resource_id]
            for key, exp_val in exp_config.items():
                if key == "type":
                    continue
                act_val = act_config.get(key)
                if act_val != exp_val:
                    records.append(StackDriftRecord(
                        stack_name=stack_name,
                        resource_id=resource_id,
                        resource_type=exp_config.get("type", "Unknown"),
                        expected_value=str(exp_val),
                        actual_value=str(act_val),
                        drift_status=DriftStatus.DRIFTED,
                    ))

        return records


# ---------------------------------------------------------------------------
# Compliance Gate
# ---------------------------------------------------------------------------

class PlatformComplianceGate:
    """
    Aggregates tag, security group, IAM, and drift findings to produce
    a PASS / WARN / BLOCK gate decision for deployment approval.
    """

    def __init__(self) -> None:
        self.tag_checker = TagComplianceChecker()
        self.sg_auditor = SecurityGroupAuditor()
        self.iam_analyser = IAMPolicyAnalyser()
        self.drift_detector = CloudFormationDriftDetector()

    def evaluate(self, resources: List[AWSResource],
                 sg_rules: Dict[str, List[Dict]],
                 iam_policies: Dict[str, List[Dict]],
                 cf_expected: Optional[Dict] = None,
                 cf_actual: Optional[Dict] = None,
                 stack_name: str = "main-stack") -> ComplianceReport:

        tag_results = self.tag_checker.check_batch(resources)
        sg_findings: List[SecurityGroupFinding] = []
        for sg_id, rules in sg_rules.items():
            sg_findings.extend(self.sg_auditor.audit(sg_id, rules))
        iam_findings: List[IAMPolicyFinding] = []
        for policy_name, stmts in iam_policies.items():
            iam_findings.extend(self.iam_analyser.analyse(policy_name, stmts))
        drift_records: List[StackDriftRecord] = []
        if cf_expected and cf_actual:
            drift_records = self.drift_detector.detect_drift(stack_name, cf_expected, cf_actual)

        non_compliant = sum(1 for r in tag_results if r.status == ComplianceStatus.NON_COMPLIANT)
        warnings = sum(1 for r in tag_results if r.status == ComplianceStatus.WARNING)
        compliant = len(resources) - non_compliant - warnings

        critical_sg = sum(1 for f in sg_findings if f.severity == "CRITICAL")
        critical_iam = sum(1 for f in iam_findings if f.severity == "CRITICAL")
        drifted_count = len(drift_records)

        if critical_sg > 0 or critical_iam > 0:
            decision = GateDecision.BLOCK
            summary = (
                f"BLOCKED: {critical_sg} critical security group finding(s), "
                f"{critical_iam} critical IAM finding(s). Resolve before deployment."
            )
        elif non_compliant > 0 or drifted_count > 0:
            decision = GateDecision.WARN
            summary = (
                f"WARNING: {non_compliant} resource(s) missing mandatory tags, "
                f"{drifted_count} CloudFormation drift record(s). Review before proceeding."
            )
        else:
            decision = GateDecision.PASS
            summary = f"All {len(resources)} resources compliant. No critical security or drift findings."

        return ComplianceReport(
            total_resources=len(resources),
            compliant=compliant,
            non_compliant=non_compliant,
            warnings=warnings,
            tag_findings=tag_results,
            sg_findings=sg_findings,
            iam_findings=iam_findings,
            drift_records=drift_records,
            gate_decision=decision,
            summary=summary,
        )
