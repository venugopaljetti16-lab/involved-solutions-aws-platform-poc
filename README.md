# AWS Platform Engineer POC

Production-grade AWS platform engineering toolkit demonstrating Terraform IaC compliance, CI/CD deployment gate management, and cloud security governance — built for the AWS Platform Engineer contract role (£500-600/day, Outside IR35).

## What It Demonstrates

| Component | Capability |
|-----------|-----------|
| **AWS Platform Compliance** | CloudFormation drift detection, security group auditing (critical/high/medium findings), IAM least-privilege analysis, mandatory tag enforcement, PASS/WARN/BLOCK compliance gate |
| **CI/CD Pipeline Manager** | Stage execution tracking (BUILD/TEST/SECURITY/PERF), deployment quality gates (test pass rate/coverage/CVE count/latency/error rate), PROCEED/WARN_PROCEED/BLOCK decisions, environment promotion with rollback |

## Architecture

```
aws_platform_compliance.py   — Tag enforcement, SG audit, IAM analysis, CF drift detection, compliance gate
cicd_pipeline_manager.py     — Pipeline stage tracking, quality gates, environment promotion, rollback
test_aws_platform.py         — 32 tests covering all modules (100% pass)
```

## Key Patterns

**Compliance Gate:**
```python
gate = PlatformComplianceGate()
report = gate.evaluate(
    resources=[...],
    sg_rules={"sg-01": [{"port": 3306, "cidr": "0.0.0.0/0", "protocol": "tcp"}]},
    iam_policies={"admin-policy": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]},
)
# gate_decision: BLOCK (critical security group + IAM findings)
```

**CI/CD Deployment Gate:**
```python
manager = CICDPipelineManager()
run = manager.create_run("run-001", "main", "sha123", Environment.PROD)
manager.record_stage("run-001", PipelineStage.SECURITY_SCAN, StageStatus.PASSED, 30.0,
                     {"critical_vulnerabilities": 0, "high_vulnerabilities": 2})
promotion = manager.evaluate_promotion("run-001", Environment.STAGING, Environment.PROD)
# decision: PROCEED | WARN_PROCEED | BLOCK
```

**Environment Rollback:**
```python
prev_sha = manager.rollback_environment(Environment.PROD)
# Returns previous commit SHA to deploy
```

## Tests

```
pytest test_aws_platform.py -v
# 32 passed in 0.50s
```

## Tech Stack

Python · dataclasses/enums · pytest · Pure-Python (no AWS SDK required)

## Maps To Production

| This POC | Production Equivalent |
|----------|-----------------------|
| `TagComplianceChecker` | AWS Config managed rules + Config Rules auto-remediation |
| `SecurityGroupAuditor` | AWS Security Hub + Inspector findings |
| `IAMPolicyAnalyser` | AWS IAM Access Analyzer |
| `CloudFormationDriftDetector` | CloudFormation drift detection API |
| `CICDPipelineManager` | GitLab CI / Jenkins / AWS CodePipeline with quality gates |
| `rollback_environment()` | AWS CodeDeploy rollback / EKS blue-green switch |
