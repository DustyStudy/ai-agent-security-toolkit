#!/bin/bash
# Remove every container, network and volume the kit created (all carry the agentsec-staging label).
docker rm -f $(docker ps -aq --filter label=agentsec-staging=1) 2>/dev/null
docker network rm stg-edge stg-backend 2>/dev/null; docker volume rm stg-data stg-data-b stg-state 2>/dev/null; true
