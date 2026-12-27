# .pengj-templates/just/rust-workspace.just — Rust 多 crate 工作区常用任务（rust-workspace 层托管）
# 由 justfile 主入口按层条件 import；项目若有自己的编排，请在 manifest 里设
# options["just_recipes"] = "none"，把这些配方留给项目专属区。

# 全工作区构建（Windows 走全局排队 + Idle 优先级）
[windows]
build *ARGS:
    @$d = if (Get-Command pengj-templates-cli -ErrorAction SilentlyContinue) { pengj-templates-cli worktree target-dir --dir . 2>$null }; $env:CARGO_TARGET_DIR = if ($LASTEXITCODE -eq 0 -and $d) { $d } elseif ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'target' }; bque run -- cargo build --workspace {{ARGS}}
    @if (Get-Command pengj-templates-cli -ErrorAction SilentlyContinue) { pengj-templates-cli target prune --auto --dir . }
[unix]
build *ARGS:
    CARGO_TARGET_DIR="$(command -v pengj-templates-cli >/dev/null 2>&1 && pengj-templates-cli worktree target-dir --dir . 2>/dev/null || printf '%s' "${CARGO_TARGET_DIR:-target}")" cargo build --workspace {{ARGS}}
    @command -v pengj-templates-cli >/dev/null 2>&1 && pengj-templates-cli target prune --auto --dir . || true

# 全工作区检查（clippy 警告视为错误）
[windows]
check *ARGS:
    @$d = if (Get-Command pengj-templates-cli -ErrorAction SilentlyContinue) { pengj-templates-cli worktree target-dir --dir . 2>$null }; $env:CARGO_TARGET_DIR = if ($LASTEXITCODE -eq 0 -and $d) { $d } elseif ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'target' }; bque run -- cargo clippy --no-deps --workspace --all-targets --all-features -- -D warnings {{ARGS}}
    @if (Get-Command pengj-templates-cli -ErrorAction SilentlyContinue) { pengj-templates-cli target prune --auto --dir . }
[unix]
check *ARGS:
    CARGO_TARGET_DIR="$(command -v pengj-templates-cli >/dev/null 2>&1 && pengj-templates-cli worktree target-dir --dir . 2>/dev/null || printf '%s' "${CARGO_TARGET_DIR:-target}")" cargo clippy --no-deps --workspace --all-targets --all-features -- -D warnings {{ARGS}}
    @command -v pengj-templates-cli >/dev/null 2>&1 && pengj-templates-cli target prune --auto --dir . || true

# 全工作区测试（cargo-nextest）
[windows]
test *ARGS:
    @$d = if (Get-Command pengj-templates-cli -ErrorAction SilentlyContinue) { pengj-templates-cli worktree target-dir --dir . 2>$null }; $env:CARGO_TARGET_DIR = if ($LASTEXITCODE -eq 0 -and $d) { $d } elseif ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'target' }; bque run -- cargo nextest run --workspace --all-features {{ARGS}}
    @if (Get-Command pengj-templates-cli -ErrorAction SilentlyContinue) { pengj-templates-cli target prune --auto --dir . }
[unix]
test *ARGS:
    CARGO_TARGET_DIR="$(command -v pengj-templates-cli >/dev/null 2>&1 && pengj-templates-cli worktree target-dir --dir . 2>/dev/null || printf '%s' "${CARGO_TARGET_DIR:-target}")" cargo nextest run --workspace --all-features {{ARGS}}
    @command -v pengj-templates-cli >/dev/null 2>&1 && pengj-templates-cli target prune --auto --dir . || true

# 全工作区文档测试（仅用于 doctest；cargo-nextest 不执行文档测试）
[windows]
test-doc *ARGS:
    @$d = if (Get-Command pengj-templates-cli -ErrorAction SilentlyContinue) { pengj-templates-cli worktree target-dir --dir . 2>$null }; $env:CARGO_TARGET_DIR = if ($LASTEXITCODE -eq 0 -and $d) { $d } elseif ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'target' }; bque run -- cargo test --workspace --doc --all-features {{ARGS}}
[unix]
test-doc *ARGS:
    CARGO_TARGET_DIR="$(command -v pengj-templates-cli >/dev/null 2>&1 && pengj-templates-cli worktree target-dir --dir . 2>/dev/null || printf '%s' "${CARGO_TARGET_DIR:-target}")" cargo test --workspace --doc --all-features {{ARGS}}

# 专项基准测试（自动挂起后台编译，提供纯净 CPU 环境）
[windows]
bench *ARGS:
    @$d = if (Get-Command pengj-templates-cli -ErrorAction SilentlyContinue) { pengj-templates-cli worktree target-dir --dir . 2>$null }; $env:CARGO_TARGET_DIR = if ($LASTEXITCODE -eq 0 -and $d) { $d } elseif ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'target' }; bque bench -- cargo bench --workspace {{ARGS}}
[unix]
bench *ARGS:
    CARGO_TARGET_DIR="$(command -v pengj-templates-cli >/dev/null 2>&1 && pengj-templates-cli worktree target-dir --dir . 2>/dev/null || printf '%s' "${CARGO_TARGET_DIR:-target}")" cargo bench --workspace {{ARGS}}


# 代码就地格式化（轻量，不排队）
fmt:
    cargo fmt

# 格式化检查（CI 校验用，不修改文件）
fmt-check:
    cargo fmt --check

# 仅格式化相对 origin/main 变动的 Rust 文件（存在 rustfmt.toml 时显式指定）
[windows]
fmt-diff:
    @$files = @(git diff --name-only --diff-filter=ACMR origin/main..HEAD -- '*.rs' | Where-Object { $_ -and (Test-Path $_) }); if ($files.Count -eq 0) { exit 0 }; if (Test-Path rustfmt.toml) { rustfmt --config-path rustfmt.toml @files } else { rustfmt @files }
[unix]
fmt-diff:
    @files=$(git diff --name-only --diff-filter=ACMR origin/main..HEAD -- '*.rs'); if [ -z "$files" ]; then exit 0; fi; if [ -f rustfmt.toml ]; then printf '%s\n' "$files" | xargs rustfmt --config-path rustfmt.toml; else printf '%s\n' "$files" | xargs rustfmt; fi

# 仅校验相对 origin/main 变动 Rust 文件的格式（存在 rustfmt.toml 时显式指定）
[windows]
fmt-diff-check:
    @$files = @(git diff --name-only --diff-filter=ACMR origin/main..HEAD -- '*.rs' | Where-Object { $_ -and (Test-Path $_) }); if ($files.Count -eq 0) { exit 0 }; if (Test-Path rustfmt.toml) { rustfmt --check --config-path rustfmt.toml @files } else { rustfmt --check @files }
[unix]
fmt-diff-check:
    @files=$(git diff --name-only --diff-filter=ACMR origin/main..HEAD -- '*.rs'); if [ -z "$files" ]; then exit 0; fi; if [ -f rustfmt.toml ]; then printf '%s\n' "$files" | xargs rustfmt --check --config-path rustfmt.toml; else printf '%s\n' "$files" | xargs rustfmt --check; fi

# 同步 cargo-hakari workspace-hack 依赖特性（存在 .config/hakari.toml 时生效）
[windows]
hakari:
    @if (-not (Test-Path .config/hakari.toml)) { Write-Host 'No .config/hakari.toml found; skipping hakari.'; exit 0 }; cargo hakari generate; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; cargo hakari manage-deps -y; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; cargo hakari verify
[unix]
hakari:
    @if [ ! -f .config/hakari.toml ]; then echo 'No .config/hakari.toml found; skipping hakari.'; exit 0; fi; cargo hakari generate && cargo hakari manage-deps -y && cargo hakari verify

# 只读校验 cargo-hakari workspace-hack 是否同步
[windows]
hakari-check:
    @if (-not (Test-Path .config/hakari.toml)) { Write-Host 'No .config/hakari.toml found; skipping hakari-check.'; exit 0 }; cargo hakari generate --diff; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; cargo hakari manage-deps --dry-run; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; cargo hakari verify
[unix]
hakari-check:
    @if [ ! -f .config/hakari.toml ]; then echo 'No .config/hakari.toml found; skipping hakari-check.'; exit 0; fi; cargo hakari generate --diff && cargo hakari manage-deps --dry-run && cargo hakari verify

# 校验 cargo-hakari workspace-hack 一致性（hakari-check 别名）
hakari-verify: hakari-check

# 修剪陈旧的 target/ 编译产物（保留近期已编译依赖；支持 --dry-run / --keep-days / --max-size）
clean-stale *ARGS:
    pengj-templates-cli target prune --dir . {{ARGS}}

# 一键全检查（CI 用；各子命令各自取锁，bque 原生防重入穿透）
ci: fmt-check check test