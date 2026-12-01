# Rollback Plan for Tracey

## Context
- **System**: Tracey
- **Issue**: Worsening telemetry trend (continuum_readiness_score: 0.66, slope: -0.10)
- **Stage**: Development
- **Rollout Strategy**: Canary

## Rollback Steps
1. Revert recent changes to `continuum_loop` and `continuum_telemetry` modules.
2. Restore previous version of data ingestion pipeline.
3. Re-deploy using Ansible playbook `tracey_site.yml` with previous configuration.

## Recovery Steps
1. Monitor telemetry scores after rollback.
2. Verify `continuum_readiness_score` stabilizes.
3. If stable, proceed with root cause analysis.

## Acceptance Signal
- `continuum_readiness_score` > 0.70 for 3 consecutive samples.
- `continuum_overall_score` > 0.75 for 3 consecutive samples.
- `continuum_placement_score` > 0.65 for 3 consecutive samples.

## Ansible Context
- **ansible_root**: `/srv/swarmhpc/ansible`
- **playbook**: `tracey_site.yml`
- **hosts**: `centriq2400`, `pi3b`, `rk1`, `sm_amd64`, `tracey`
