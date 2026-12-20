### Changed
- CI: a new `redis` job runs the state store tests against a real Redis 7.4 service container (pinned by digest); with `AGENTSEC_REQUIRE_REDIS=1` a missing server fails the job instead of skipping the Redis cases.
