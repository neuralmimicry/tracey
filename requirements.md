Overview: Improve Tracey through the Conductor execution loop.

Delivery Context:
- Current stage: development
- Validated stages: none
- Rollout strategy: canary

Requirements Register:
- REQ-001: Inspect and record current repository, runtime, or job evidence before selecting an operation.
- REQ-002: Implement only the scoped change, job update, or progress-monitoring action supported by that evidence.
- REQ-003: Preserve secure, resilient behaviour and avoid destructive commands.
- REQ-004: Update or add tests covering the changed path, or provide the relevant live operational check.
- REQ-005: Run verification commands and report the outcome.
- REQ-006: Leave unrelated files untouched.
- REQ-007: Record rollback/recovery steps and the acceptance signal proving the gap is closed.
- REQ-008: Preserve staged progression and rollout governance metadata.
- REQ-013: When runtime rollout or restart work is needed, use the available Ansible automation context: {"ansible_root":"/srv/swarmhpc/ansible","config_path":"/srv/swarmhpc/ansible/ansible.cfg","host_targets":["centriq2400","pi3b","rk1","sm_amd64","tracey"],"hosts":["cortex","n1sdp","qc00","qc01","qc02","qc03","qc04","qc05","sm00","sm01","spirit","vega"],"inventory_path":"/srv/swarmhpc/ansible/inventory/hosts.ini","playbooks":["pi3bsite.yml","rk1site.yml","tracey_site.yml"],"repo_root":"/srv/swarmhpc","roles_path":"/srv/swarmhpc/ansible/roles","secrets_root":"/srv/swarmhpc/ansible/.secrets"}.

Work Item Summary:
Tracey shows a sustained worsening telemetry trend across 24 samples. Focus on the highest-pressure signals before the adaptive loop starts making poorer placement decisions. Current headline: continuum_readiness_score=0.66 (worsening), continuum_overall_score=0.65 (worsening), continuum_placement_score=0.57 (worsening)

Authoritative delivery constraints (mandatory; implement and verify these, do not merely describe them):
- No structured delivery constraints were supplied; follow the work-item summary exactly.

Plan JSON:
{"action":"stabilize_tracey_trend","finding_id":"f2c44582-a349-406f-b69e-d2fb81c00b67","finding_key":"tracey_worsening_trend","headline":"tracey trend is worsening via continuum_readiness_score (0.66 latest, -0.10 slope).","metrics":[{"average":0.7750478706456146,"direction":"worsening","latest":0.6631508135042916,"metric_name":"continuum_readiness_score","slope":-0.10213012006400546},{"average":0.7577538106475545,"direction":"worsening","latest":0.6534497634262674,"metric_name":"continuum_overall_score","slope":-0.09503768057662698},{"average":0.6500398928743033,"direction":"worsening","latest":0.5662306465775439,"metric_name":"continuum_placement_score","slope":-0.0784886551060775},{"average":0.6329166666666666,"direction":"improving","latest":0.57,"metric_name":"forecast_15m_pressure","slope":-0.04000000000000003},{"average":0.07570827529090972,"direction":"stable","latest":0.0,"metric_name":"network_queue_pressure","slope":-0.00462481816221871},{"average":0.05000000000000002,"direction":"stable","latest":0.05,"metric_name":"capability_count","slope":0.0},{"average":0.040000000000000015,"direction":"stable","latest":0.04,"metric_name":"dependency_count","slope":0.0},{"average":0.0,"direction":"stable","latest":0.0,"metric_name":"health_severity","slope":0.0},{"average":1.0,"direction":"stable","latest":1.0,"metric_name":"network_latency_pressure","slope":0.0},{"average":1.0,"direction":"stable","latest":1.0,"metric_name":"pressure_score","slope":0.0}],"sample_count":24}