"""
CI/CD Pipeline Manager — stage execution tracking, deployment quality gates
(test/coverage/security/performance), PROCEED/BLOCK/WARN decisions, and
environment promotion logic for enterprise cloud-native delivery.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional


class PipelineStage(Enum):
    BUILD = "BUILD"
    UNIT_TEST = "UNIT_TEST"
    SECURITY_SCAN = "SECURITY_SCAN"
    INTEGRATION_TEST = "INTEGRATION_TEST"
    PERFORMANCE_TEST = "PERFORMANCE_TEST"
    DEPLOY_STAGING = "DEPLOY_STAGING"
    SMOKE_TEST = "SMOKE_TEST"
    DEPLOY_PROD = "DEPLOY_PROD"


class StageStatus(Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    PASSED = "PASSED"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"
    BLOCKED = "BLOCKED"


class PromotionDecision(Enum):
    PROCEED = "PROCEED"
    BLOCK = "BLOCK"
    WARN_PROCEED = "WARN_PROCEED"


class Environment(Enum):
    DEV = "DEV"
    STAGING = "STAGING"
    PROD = "PROD"


@dataclass
class StageResult:
    stage: PipelineStage
    status: StageStatus
    duration_seconds: float
    metrics: Dict[str, float] = field(default_factory=dict)
    error_message: Optional[str] = None


@dataclass
class QualityGateThresholds:
    min_test_pass_rate: float = 0.95       # 95% tests must pass
    min_coverage_pct: float = 70.0         # 70% code coverage
    max_critical_vulnerabilities: int = 0  # Zero critical CVEs
    max_high_vulnerabilities: int = 5      # Max 5 high CVEs
    max_p95_latency_ms: float = 500.0      # p95 response time
    max_error_rate_pct: float = 1.0        # Max 1% error rate


@dataclass
class QualityGateResult:
    decision: PromotionDecision
    passed_checks: List[str]
    failed_checks: List[str]
    warnings: List[str]
    summary: str


@dataclass
class PipelineRun:
    run_id: str
    branch: str
    commit_sha: str
    environment: Environment
    stage_results: List[StageResult] = field(default_factory=list)
    triggered_by: str = "ci"

    def add_stage_result(self, result: StageResult) -> None:
        self.stage_results.append(result)

    def get_stage(self, stage: PipelineStage) -> Optional[StageResult]:
        for r in self.stage_results:
            if r.stage == stage:
                return r
        return None

    def overall_status(self) -> StageStatus:
        if any(r.status == StageStatus.FAILED for r in self.stage_results):
            return StageStatus.FAILED
        if any(r.status == StageStatus.BLOCKED for r in self.stage_results):
            return StageStatus.BLOCKED
        if all(r.status in (StageStatus.PASSED, StageStatus.SKIPPED) for r in self.stage_results):
            return StageStatus.PASSED
        return StageStatus.RUNNING


@dataclass
class EnvironmentPromotion:
    run_id: str
    from_env: Environment
    to_env: Environment
    decision: PromotionDecision
    gate_result: QualityGateResult
    rollback_available: bool
    previous_version: Optional[str]


# ---------------------------------------------------------------------------
# Quality Gate Engine
# ---------------------------------------------------------------------------

class DeploymentQualityGate:
    """
    Evaluates test, coverage, security, and performance metrics against
    configurable thresholds to produce a promotion decision.
    """

    def __init__(self, thresholds: Optional[QualityGateThresholds] = None) -> None:
        self.thresholds = thresholds or QualityGateThresholds()

    def evaluate(self, pipeline_run: PipelineRun) -> QualityGateResult:
        passed: List[str] = []
        failed: List[str] = []
        warnings: List[str] = []

        # --- Test pass rate ---
        test_stage = pipeline_run.get_stage(PipelineStage.UNIT_TEST)
        if test_stage and test_stage.status == StageStatus.PASSED:
            pass_rate = test_stage.metrics.get("pass_rate", 1.0)
            if pass_rate >= self.thresholds.min_test_pass_rate:
                passed.append(f"Unit test pass rate {pass_rate:.1%} >= {self.thresholds.min_test_pass_rate:.1%}")
            else:
                failed.append(f"Unit test pass rate {pass_rate:.1%} < {self.thresholds.min_test_pass_rate:.1%}")
        elif test_stage and test_stage.status == StageStatus.FAILED:
            failed.append("Unit test stage FAILED")

        # --- Code coverage ---
        if test_stage:
            coverage = test_stage.metrics.get("coverage_pct", 0.0)
            if coverage >= self.thresholds.min_coverage_pct:
                passed.append(f"Coverage {coverage:.1f}% >= {self.thresholds.min_coverage_pct:.1f}%")
            elif coverage > 0:
                warnings.append(f"Coverage {coverage:.1f}% < {self.thresholds.min_coverage_pct:.1f}% threshold")

        # --- Security scan ---
        sec_stage = pipeline_run.get_stage(PipelineStage.SECURITY_SCAN)
        if sec_stage and sec_stage.status == StageStatus.PASSED:
            critical_vulns = int(sec_stage.metrics.get("critical_vulnerabilities", 0))
            high_vulns = int(sec_stage.metrics.get("high_vulnerabilities", 0))
            if critical_vulns > self.thresholds.max_critical_vulnerabilities:
                failed.append(f"{critical_vulns} critical CVE(s) found — max allowed: {self.thresholds.max_critical_vulnerabilities}")
            else:
                passed.append(f"Security scan: {critical_vulns} critical CVEs (within threshold)")
            if high_vulns > self.thresholds.max_high_vulnerabilities:
                warnings.append(f"{high_vulns} high CVEs found — max recommended: {self.thresholds.max_high_vulnerabilities}")
            else:
                passed.append(f"Security scan: {high_vulns} high CVEs (within threshold)")
        elif sec_stage and sec_stage.status == StageStatus.FAILED:
            failed.append("Security scan stage FAILED — cannot determine vulnerability count")

        # --- Performance ---
        perf_stage = pipeline_run.get_stage(PipelineStage.PERFORMANCE_TEST)
        if perf_stage and perf_stage.status == StageStatus.PASSED:
            p95 = perf_stage.metrics.get("p95_latency_ms", 0.0)
            error_rate = perf_stage.metrics.get("error_rate_pct", 0.0)
            if p95 <= self.thresholds.max_p95_latency_ms:
                passed.append(f"p95 latency {p95:.0f}ms <= {self.thresholds.max_p95_latency_ms:.0f}ms")
            else:
                warnings.append(f"p95 latency {p95:.0f}ms > {self.thresholds.max_p95_latency_ms:.0f}ms threshold")
            if error_rate <= self.thresholds.max_error_rate_pct:
                passed.append(f"Error rate {error_rate:.2f}% <= {self.thresholds.max_error_rate_pct:.2f}%")
            else:
                failed.append(f"Error rate {error_rate:.2f}% > {self.thresholds.max_error_rate_pct:.2f}% threshold")

        # Gate decision
        if failed:
            decision = PromotionDecision.BLOCK
            summary = f"BLOCKED: {len(failed)} quality check(s) failed — " + "; ".join(failed[:2])
        elif warnings:
            decision = PromotionDecision.WARN_PROCEED
            summary = f"WARN_PROCEED: All critical checks passed with {len(warnings)} warning(s) — " + "; ".join(warnings[:2])
        else:
            decision = PromotionDecision.PROCEED
            summary = f"PROCEED: All {len(passed)} quality checks passed."

        return QualityGateResult(
            decision=decision,
            passed_checks=passed,
            failed_checks=failed,
            warnings=warnings,
            summary=summary,
        )


# ---------------------------------------------------------------------------
# Pipeline Manager
# ---------------------------------------------------------------------------

class CICDPipelineManager:
    """
    Manages CI/CD pipeline runs: stage tracking, quality gate evaluation,
    and environment promotion decisions with rollback awareness.
    """

    def __init__(self, gate: Optional[DeploymentQualityGate] = None) -> None:
        self.gate = gate or DeploymentQualityGate()
        self._runs: Dict[str, PipelineRun] = {}
        self._version_history: Dict[Environment, List[str]] = {e: [] for e in Environment}

    def create_run(self, run_id: str, branch: str, commit_sha: str,
                   environment: Environment) -> PipelineRun:
        run = PipelineRun(run_id=run_id, branch=branch, commit_sha=commit_sha, environment=environment)
        self._runs[run_id] = run
        return run

    def record_stage(self, run_id: str, stage: PipelineStage,
                     status: StageStatus, duration_seconds: float,
                     metrics: Optional[Dict[str, float]] = None,
                     error: Optional[str] = None) -> StageResult:
        run = self._runs[run_id]
        result = StageResult(
            stage=stage,
            status=status,
            duration_seconds=duration_seconds,
            metrics=metrics or {},
            error_message=error,
        )
        run.add_stage_result(result)
        return result

    def evaluate_promotion(self, run_id: str,
                           from_env: Environment,
                           to_env: Environment,
                           previous_version: Optional[str] = None) -> EnvironmentPromotion:
        run = self._runs[run_id]
        gate_result = self.gate.evaluate(run)

        rollback_available = bool(self._version_history.get(to_env))
        if gate_result.decision == PromotionDecision.PROCEED:
            self._version_history[to_env].append(run.commit_sha)

        return EnvironmentPromotion(
            run_id=run_id,
            from_env=from_env,
            to_env=to_env,
            decision=gate_result.decision,
            gate_result=gate_result,
            rollback_available=rollback_available,
            previous_version=previous_version or (
                self._version_history[to_env][-2]
                if len(self._version_history[to_env]) >= 2 else None
            ),
        )

    def get_run(self, run_id: str) -> PipelineRun:
        if run_id not in self._runs:
            raise KeyError(f"Pipeline run '{run_id}' not found")
        return self._runs[run_id]

    def rollback_environment(self, environment: Environment) -> Optional[str]:
        """Returns the previous version SHA to roll back to, or None if unavailable."""
        history = self._version_history.get(environment, [])
        if len(history) >= 2:
            # Remove current, return previous
            self._version_history[environment].pop()
            return self._version_history[environment][-1]
        return None
