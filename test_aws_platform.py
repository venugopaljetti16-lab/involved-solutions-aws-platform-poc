"""
Test suite for the Involved Solutions AWS Platform Engineer POC.
Covers: AWS platform compliance, CI/CD pipeline manager.
"""

import pytest

from aws_platform_compliance import (
    AWSResource,
    CloudFormationDriftDetector,
    ComplianceStatus,
    DriftStatus,
    GateDecision,
    IAMPolicyAnalyser,
    PlatformComplianceGate,
    SecurityGroupAuditor,
    TagComplianceChecker,
)
from cicd_pipeline_manager import (
    CICDPipelineManager,
    DeploymentQualityGate,
    Environment,
    PipelineStage,
    PromotionDecision,
    QualityGateThresholds,
    StageStatus,
)


# ===========================================================================
# Fixtures
# ===========================================================================

@pytest.fixture
def tagged_resource():
    return AWSResource(
        resource_id="i-001",
        resource_type="AWS::EC2::Instance",
        region="eu-west-1",
        tags={"Environment": "prod", "Owner": "platform-team", "CostCentre": "infra-01", "Project": "transform"},
    )


@pytest.fixture
def untagged_resource():
    return AWSResource(
        resource_id="i-002",
        resource_type="AWS::EC2::Instance",
        region="eu-west-1",
        tags={"Environment": "dev"},
    )


@pytest.fixture
def pipeline():
    return CICDPipelineManager()


@pytest.fixture
def run_with_passing_stages(pipeline):
    run = pipeline.create_run("run-001", "main", "abc123", Environment.STAGING)
    pipeline.record_stage("run-001", PipelineStage.UNIT_TEST, StageStatus.PASSED, 45.0,
                          {"pass_rate": 0.98, "coverage_pct": 82.0})
    pipeline.record_stage("run-001", PipelineStage.SECURITY_SCAN, StageStatus.PASSED, 30.0,
                          {"critical_vulnerabilities": 0, "high_vulnerabilities": 2})
    pipeline.record_stage("run-001", PipelineStage.PERFORMANCE_TEST, StageStatus.PASSED, 60.0,
                          {"p95_latency_ms": 320.0, "error_rate_pct": 0.2})
    return run


@pytest.fixture
def run_with_failing_security(pipeline):
    run = pipeline.create_run("run-002", "main", "def456", Environment.PROD)
    pipeline.record_stage("run-002", PipelineStage.UNIT_TEST, StageStatus.PASSED, 45.0,
                          {"pass_rate": 0.97, "coverage_pct": 75.0})
    pipeline.record_stage("run-002", PipelineStage.SECURITY_SCAN, StageStatus.PASSED, 30.0,
                          {"critical_vulnerabilities": 3, "high_vulnerabilities": 8})
    return run


# ===========================================================================
# Tag Compliance Tests
# ===========================================================================

class TestTagComplianceChecker:
    def test_fully_tagged_resource_compliant(self, tagged_resource):
        checker = TagComplianceChecker()
        result = checker.check(tagged_resource)
        assert result.status == ComplianceStatus.COMPLIANT
        assert result.missing_tags == []

    def test_partially_tagged_resource_non_compliant(self, untagged_resource):
        checker = TagComplianceChecker()
        result = checker.check(untagged_resource)
        assert result.status == ComplianceStatus.NON_COMPLIANT
        missing = set(result.missing_tags)
        assert "Owner" in missing
        assert "CostCentre" in missing
        assert "Project" in missing

    def test_batch_check_counts(self, tagged_resource, untagged_resource):
        checker = TagComplianceChecker()
        results = checker.check_batch([tagged_resource, untagged_resource])
        assert len(results) == 2
        statuses = [r.status for r in results]
        assert ComplianceStatus.COMPLIANT in statuses
        assert ComplianceStatus.NON_COMPLIANT in statuses

    def test_custom_required_tags(self):
        checker = TagComplianceChecker(required_tags={"Team", "Service"})
        resource = AWSResource("r-1", "AWS::S3::Bucket", "eu-west-1", tags={"Team": "infra"})
        result = checker.check(resource)
        assert result.status == ComplianceStatus.NON_COMPLIANT
        assert "Service" in result.missing_tags


# ===========================================================================
# Security Group Auditor Tests
# ===========================================================================

class TestSecurityGroupAuditor:
    def test_critical_all_traffic_wildcard(self):
        auditor = SecurityGroupAuditor()
        rules = [{"port": 0, "cidr": "0.0.0.0/0", "protocol": "-1"}]
        findings = auditor.audit("sg-001", rules)
        assert any(f.severity == "CRITICAL" for f in findings)

    def test_critical_database_port_open(self):
        auditor = SecurityGroupAuditor()
        rules = [{"port": 3306, "cidr": "0.0.0.0/0", "protocol": "tcp"}]
        findings = auditor.audit("sg-002", rules)
        assert len(findings) == 1
        assert findings[0].severity == "CRITICAL"

    def test_high_ssh_open_to_world(self):
        auditor = SecurityGroupAuditor()
        rules = [{"port": 22, "cidr": "0.0.0.0/0", "protocol": "tcp"}]
        findings = auditor.audit("sg-003", rules)
        assert any(f.severity == "HIGH" for f in findings)

    def test_compliant_https_allowed(self):
        auditor = SecurityGroupAuditor()
        rules = [{"port": 443, "cidr": "0.0.0.0/0", "protocol": "tcp"}]
        findings = auditor.audit("sg-004", rules)
        assert len(findings) == 0

    def test_restricted_cidr_no_finding(self):
        auditor = SecurityGroupAuditor()
        rules = [{"port": 8080, "cidr": "10.0.0.0/8", "protocol": "tcp"}]
        findings = auditor.audit("sg-005", rules)
        assert len(findings) == 0


# ===========================================================================
# IAM Policy Analyser Tests
# ===========================================================================

class TestIAMPolicyAnalyser:
    def test_wildcard_action_on_all_resources_critical(self):
        analyser = IAMPolicyAnalyser()
        stmts = [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
        findings = analyser.analyse("admin-policy", stmts)
        assert any(f.severity == "CRITICAL" for f in findings)

    def test_sensitive_action_flagged_high(self):
        analyser = IAMPolicyAnalyser()
        stmts = [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "arn:aws:iam::*:role/*"}]
        findings = analyser.analyse("deploy-policy", stmts)
        assert any(f.severity == "HIGH" for f in findings)

    def test_deny_statements_ignored(self):
        analyser = IAMPolicyAnalyser()
        stmts = [{"Effect": "Deny", "Action": "*", "Resource": "*"}]
        findings = analyser.analyse("deny-policy", stmts)
        assert len(findings) == 0

    def test_scoped_action_no_finding(self):
        analyser = IAMPolicyAnalyser()
        stmts = [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::my-bucket/*"}]
        findings = analyser.analyse("read-policy", stmts)
        assert len(findings) == 0

    def test_service_wildcard_on_all_resources_flagged(self):
        analyser = IAMPolicyAnalyser()
        # ec2:* on Resource:* should produce a HIGH or CRITICAL finding
        stmts = [{"Effect": "Allow", "Action": "lambda:*", "Resource": "*"}]
        findings = analyser.analyse("lambda-admin", stmts)
        assert len(findings) > 0
        assert any(f.severity in ("HIGH", "CRITICAL") for f in findings)


# ===========================================================================
# CloudFormation Drift Detector Tests
# ===========================================================================

class TestCloudFormationDriftDetector:
    def test_no_drift_when_configs_match(self):
        detector = CloudFormationDriftDetector()
        expected = {"sg-01": {"type": "AWS::EC2::SecurityGroup", "vpc_id": "vpc-abc"}}
        actual = {"sg-01": {"type": "AWS::EC2::SecurityGroup", "vpc_id": "vpc-abc"}}
        records = detector.detect_drift("test-stack", expected, actual)
        assert len(records) == 0

    def test_detects_deleted_resource(self):
        detector = CloudFormationDriftDetector()
        expected = {"sg-01": {"type": "AWS::EC2::SecurityGroup", "vpc_id": "vpc-abc"}}
        actual = {}
        records = detector.detect_drift("test-stack", expected, actual)
        assert len(records) == 1
        assert records[0].drift_status == DriftStatus.DELETED

    def test_detects_value_change(self):
        detector = CloudFormationDriftDetector()
        expected = {"ec2-01": {"type": "AWS::EC2::Instance", "instance_type": "t3.medium"}}
        actual = {"ec2-01": {"type": "AWS::EC2::Instance", "instance_type": "t3.xlarge"}}
        records = detector.detect_drift("test-stack", expected, actual)
        assert len(records) == 1
        assert records[0].drift_status == DriftStatus.DRIFTED
        assert records[0].expected_value == "t3.medium"
        assert records[0].actual_value == "t3.xlarge"


# ===========================================================================
# Platform Compliance Gate Tests
# ===========================================================================

class TestPlatformComplianceGate:
    def test_all_compliant_produces_pass(self, tagged_resource):
        gate = PlatformComplianceGate()
        report = gate.evaluate(
            resources=[tagged_resource],
            sg_rules={"sg-01": [{"port": 443, "cidr": "0.0.0.0/0", "protocol": "tcp"}]},
            iam_policies={"read-policy": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::bucket/*"}]},
        )
        assert report.gate_decision == GateDecision.PASS

    def test_critical_sg_blocks(self, tagged_resource):
        gate = PlatformComplianceGate()
        report = gate.evaluate(
            resources=[tagged_resource],
            sg_rules={"sg-01": [{"port": 3306, "cidr": "0.0.0.0/0", "protocol": "tcp"}]},
            iam_policies={},
        )
        assert report.gate_decision == GateDecision.BLOCK

    def test_missing_tags_warns(self, untagged_resource):
        gate = PlatformComplianceGate()
        report = gate.evaluate(
            resources=[untagged_resource],
            sg_rules={"sg-01": [{"port": 443, "cidr": "0.0.0.0/0", "protocol": "tcp"}]},
            iam_policies={},
        )
        assert report.gate_decision == GateDecision.WARN


# ===========================================================================
# CI/CD Pipeline Manager Tests
# ===========================================================================

class TestDeploymentQualityGate:
    def test_all_passing_produces_proceed(self, run_with_passing_stages, pipeline):
        gate = DeploymentQualityGate()
        result = gate.evaluate(run_with_passing_stages)
        assert result.decision == PromotionDecision.PROCEED
        assert len(result.failed_checks) == 0

    def test_critical_vulns_blocks(self, run_with_failing_security, pipeline):
        gate = DeploymentQualityGate()
        result = gate.evaluate(run_with_failing_security)
        assert result.decision == PromotionDecision.BLOCK
        assert any("critical" in c.lower() for c in result.failed_checks)

    def test_low_coverage_warns(self, pipeline):
        run = pipeline.create_run("run-003", "feature/x", "ghi789", Environment.STAGING)
        pipeline.record_stage("run-003", PipelineStage.UNIT_TEST, StageStatus.PASSED, 30.0,
                              {"pass_rate": 0.96, "coverage_pct": 55.0})
        pipeline.record_stage("run-003", PipelineStage.SECURITY_SCAN, StageStatus.PASSED, 20.0,
                              {"critical_vulnerabilities": 0, "high_vulnerabilities": 1})
        gate = DeploymentQualityGate()
        result = gate.evaluate(run)
        assert result.decision in (PromotionDecision.WARN_PROCEED, PromotionDecision.PROCEED)

    def test_high_error_rate_blocks(self, pipeline):
        run = pipeline.create_run("run-004", "main", "jkl012", Environment.PROD)
        pipeline.record_stage("run-004", PipelineStage.UNIT_TEST, StageStatus.PASSED, 40.0,
                              {"pass_rate": 0.97, "coverage_pct": 80.0})
        pipeline.record_stage("run-004", PipelineStage.SECURITY_SCAN, StageStatus.PASSED, 25.0,
                              {"critical_vulnerabilities": 0, "high_vulnerabilities": 0})
        pipeline.record_stage("run-004", PipelineStage.PERFORMANCE_TEST, StageStatus.PASSED, 60.0,
                              {"p95_latency_ms": 300.0, "error_rate_pct": 5.0})
        gate = DeploymentQualityGate()
        result = gate.evaluate(run)
        assert result.decision == PromotionDecision.BLOCK


class TestCICDPipelineManager:
    def test_create_run(self, pipeline):
        run = pipeline.create_run("r-001", "main", "sha1", Environment.DEV)
        assert run.run_id == "r-001"
        assert run.environment == Environment.DEV

    def test_get_run_missing_raises(self, pipeline):
        with pytest.raises(KeyError):
            pipeline.get_run("nonexistent")

    def test_record_and_retrieve_stage(self, pipeline):
        pipeline.create_run("r-002", "main", "sha2", Environment.STAGING)
        pipeline.record_stage("r-002", PipelineStage.BUILD, StageStatus.PASSED, 10.0)
        run = pipeline.get_run("r-002")
        stage = run.get_stage(PipelineStage.BUILD)
        assert stage is not None
        assert stage.status == StageStatus.PASSED

    def test_overall_status_failed_when_any_fail(self, pipeline):
        pipeline.create_run("r-003", "main", "sha3", Environment.STAGING)
        pipeline.record_stage("r-003", PipelineStage.UNIT_TEST, StageStatus.PASSED, 30.0)
        pipeline.record_stage("r-003", PipelineStage.SECURITY_SCAN, StageStatus.FAILED, 20.0)
        run = pipeline.get_run("r-003")
        assert run.overall_status() == StageStatus.FAILED

    def test_environment_promotion_proceed(self, run_with_passing_stages, pipeline):
        promotion = pipeline.evaluate_promotion("run-001", Environment.STAGING, Environment.PROD)
        assert promotion.decision == PromotionDecision.PROCEED

    def test_environment_promotion_block_on_critical_vulns(self, run_with_failing_security, pipeline):
        promotion = pipeline.evaluate_promotion("run-002", Environment.STAGING, Environment.PROD)
        assert promotion.decision == PromotionDecision.BLOCK

    def test_rollback_returns_previous_version(self, pipeline):
        pipeline.create_run("r-v1", "main", "sha-v1", Environment.PROD)
        pipeline.record_stage("r-v1", PipelineStage.UNIT_TEST, StageStatus.PASSED, 40.0,
                              {"pass_rate": 0.98, "coverage_pct": 80.0})
        pipeline.record_stage("r-v1", PipelineStage.SECURITY_SCAN, StageStatus.PASSED, 25.0,
                              {"critical_vulnerabilities": 0, "high_vulnerabilities": 0})
        pipeline.evaluate_promotion("r-v1", Environment.STAGING, Environment.PROD)

        pipeline.create_run("r-v2", "main", "sha-v2", Environment.PROD)
        pipeline.record_stage("r-v2", PipelineStage.UNIT_TEST, StageStatus.PASSED, 40.0,
                              {"pass_rate": 0.98, "coverage_pct": 80.0})
        pipeline.record_stage("r-v2", PipelineStage.SECURITY_SCAN, StageStatus.PASSED, 25.0,
                              {"critical_vulnerabilities": 0, "high_vulnerabilities": 0})
        pipeline.evaluate_promotion("r-v2", Environment.STAGING, Environment.PROD)

        prev = pipeline.rollback_environment(Environment.PROD)
        assert prev == "sha-v1"

    def test_rollback_returns_none_if_no_history(self, pipeline):
        result = pipeline.rollback_environment(Environment.PROD)
        assert result is None
