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
npm install -g @openai/codex@0.166.0

codex_data_dir=${CODEX_HOME:-"$HOME/.codex"}
curated_plugins_dir="$codex_data_dir/.tmp/plugins"

# The headless CLI reads the API-key marketplace from this checkout.
if [[ ! -f "$curated_plugins_dir/.agents/plugins/api_marketplace.json" ]]; then
    apt-get install -y git
    mkdir -p "$codex_data_dir/.tmp"
    git clone --depth 1 https://github.com/openai/plugins.git "$curated_plugins_dir"
    git -C "$curated_plugins_dir" rev-parse HEAD > "$codex_data_dir/.tmp/plugins.sha"
fi

codex plugin add codex-security@openai-api-curated
