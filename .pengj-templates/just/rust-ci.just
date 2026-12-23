# .pengj-templates/just/rust-ci.just — 本机声明式测试分区配方（rust-ci 层托管）
# 列出所有声明式测试分区及其包含的 crate
list-partitions:
    @pengj-templates-cli test-part list --dir .

# 执行单个声明式测试分区（例如 just test-part core）
[windows]
test-part NAME *ARGS:
    @pengj-templates-cli test-part run --dir . --partition {{NAME}} --profile default -- {{ARGS}}
[unix]
test-part NAME *ARGS:
    @pengj-templates-cli test-part run --dir . --partition {{NAME}} --profile default -- {{ARGS}}

# PR 快测门禁：基于精确受影响 crate 与模块映射运行 [profile.pr] 快测，并自动放行本次 PR 新增/修改的测试
[windows]
test-pr *ARGS:
    @pengj-templates-cli test-part affected --dir . --profile pr {{ARGS}}
[unix]
test-pr *ARGS:
    @pengj-templates-cli test-part affected --dir . --profile pr {{ARGS}}

# 按需测试：基于 Cargo 反向依赖图精确只跑受本地改动影响的 crate（支持 --dry-run / --base <ref> / --partition-level / --with-doc）
[windows]
test-affected *ARGS:
    @pengj-templates-cli test-part affected --dir . --profile pr {{ARGS}}
[unix]
test-affected *ARGS:
    @pengj-templates-cli test-part affected --dir . --profile pr {{ARGS}}

# 按需静态检查：基于 Cargo 反向依赖图仅对精确受本地改动影响的 crate 执行 clippy --no-deps（支持 --dry-run / --base <ref>）
[windows]
clippy-affected *ARGS:
    @pengj-templates-cli test-part clippy-affected --dir . {{ARGS}}
[unix]
clippy-affected *ARGS:
    @pengj-templates-cli test-part clippy-affected --dir . {{ARGS}}