# .pengj-templates/just/delta-release.just — 本地增量更新清单打包与校验配方（delta-release 层托管，模板更新整页覆盖）
# 需要 PATH 中已安装 `unbound-updater`。额外参数（如 `--prev-manifest`、`--prev-dir`、`--immutable-components`、`--delta-targets`）直接通过 `*ARGS` 透传。

# 将扁平应用根目录打包为 update-manifest.json、单文件归档及可选差分补丁
delta-pack root version platform asset_base_url out_dir *ARGS:
    @unbound-updater pack-manifest --root "{{root}}" --version "{{version}}" --platform "{{platform}}" --asset-base-url "{{asset_base_url}}" --out-dir "{{out_dir}}" {{ARGS}}

# 离线校验 update-manifest.json（可选核验产物目录或本地应用目录演练更新计划）
delta-verify manifest *ARGS:
    @unbound-updater verify-manifest --manifest "{{manifest}}" {{ARGS}}