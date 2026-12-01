#!/bin/bash
set -eo pipefail

# adapted from https://github.com/laude-institute/terminal-bench/blob/main/terminal_bench/agents/installed_agents/codex/codex-setup.sh.j2

apt-get update
apt-get install -y curl

curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.2/install.sh | bash

source "$HOME/.nvm/nvm.sh"

nvm install 22
npm -v

mkdir -p "$HOME/.codex"


apt-get install -y git
npm install -g @openai/codex@0.166.0
codex plugin add codex-security@openai-curated

