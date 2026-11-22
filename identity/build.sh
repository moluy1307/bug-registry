#!/bin/bash
# Runs inside the brc-identity "rust" service. Sees only /source/buzz and this
# directory (read-only). Modes: relay (build), test (relay membership tests
# against the compose Postgres/Redis; start the relay once first so its
# migrations have run), fixture (regenerate the client signing fixture).
set -eu
sync_source() {
  mkdir -p /work/buzz
  tar -C /source/buzz --exclude=.git --exclude=.env --exclude=.env.* --exclude=.mcp.json --exclude=desktop --exclude=target --exclude=node_modules --exclude=mobile --exclude=.next --exclude=crates/buzz-mesh-smoke -cf - . | tar -C /work/buzz -xf -
  sed -i '/"crates\/buzz-mesh-smoke",/d' /work/buzz/Cargo.toml
  cd /work/buzz
}
case "${1:-relay}" in
  relay)
    sync_source
    cargo build -p buzz-relay
    ;;
  test)
    sync_source
    cargo test -p buzz-relay --lib membership_check -- --include-ignored --test-threads=1
    ;;
  fixture)
    python3 /source/identity/fixture_generator.py /source/buzz/desktop/src-tauri/src/commands/identity.rs /work/fixture
    cd /work/fixture
    cargo run --quiet
    ;;
  *) exit 2 ;;
esac
