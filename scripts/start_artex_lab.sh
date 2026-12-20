#!/bin/sh
# Lab-only helper: start ARTEX on the Kali VM with the isolation opt-outs that are required
# because the lab VM runs ARTEX as the unprivileged 'kali' user and has no Docker.
# (The real ARTEX would run as root with privilege drop / sandbox; this is an isolated lab VM.)
#
# The LLM provider is configured in ARTEX itself (profile API / UI, see
# scripts/configure_artex_agentrouter.sh) and stored in ARTEX's PostgreSQL database.
# Optionally, a private file ~/.artex_llm_env (chmod 600, never committed) can hold extra
# exports (for example OPENAI_API_KEY for a direct OpenAI-compatible provider).
export ARTEX_ALLOW_UNISOLATED=1
export ARTEX_SANDBOX=off
if [ -f "$HOME/.artex_llm_env" ]; then
  # shellcheck disable=SC1090
  . "$HOME/.artex_llm_env"
fi
cd "$HOME/ARTEX" || exit 1
exec ./start.sh "$@"
