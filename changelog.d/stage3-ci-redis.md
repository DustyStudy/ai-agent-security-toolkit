### Changed
- CI: a new `redis` job runs every test marked `redis` (each test on the `redis` backend parameter, marked by `tests/conftest.py`) against a real Redis 7.4 service container (pinned by digest); with `AGENTSEC_REQUIRE_REDIS=1` a missing server fails the job instead of skipping the Redis cases.
