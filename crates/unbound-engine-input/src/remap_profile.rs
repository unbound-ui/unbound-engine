use unbound_engine_core::{Blake3Hasher, DeterministicHasher};

use crate::InputRuntime;
use crate::action_map::{
    ActionBinding, ActionKind, ActionMap, BindingConflict, BindingOverride, BindingPatch,
    BindingSource, InputContextId, RonParser, escape_ron_string, fmt_action_kind,
    fmt_binding_source_ron,
};
use crate::error::InputError;
use crate::types::{ActionId, InputSourceKind};

pub const REMAP_PROFILE_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq)]
pub struct RemapProfile {
    schema_version: u32,
    profile_name: String,
    defaults: ActionMap,
    overrides: BindingPatch,
    active: ActionMap,
}

impl RemapProfile {
    pub fn new(profile_name: impl Into<String>, defaults: ActionMap) -> Result<Self, InputError> {
        let name = validate_profile_name(profile_name.into(), 1)?;
        Ok(Self {
            schema_version: REMAP_PROFILE_SCHEMA_VERSION,
            profile_name: name,
            active: defaults.clone(),
            defaults,
            overrides: BindingPatch::default(),
        })
    }

    pub fn from_overrides(
        profile_name: impl Into<String>,
        defaults: ActionMap,
        overrides: BindingPatch,
    ) -> Result<Self, InputError> {
        let name = validate_profile_name(profile_name.into(), 1)?;
        let mut active = defaults.clone();
        active.apply_patch(&overrides);
        let canonical_overrides = active.diff_against(&defaults);
        Ok(Self {
            schema_version: REMAP_PROFILE_SCHEMA_VERSION,
            profile_name: name,
            defaults,
            overrides: canonical_overrides,
            active,
        })
    }

    #[must_use]
    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    #[must_use]
    pub fn profile_name(&self) -> &str {
        &self.profile_name
    }

    pub fn set_profile_name(&mut self, profile_name: impl Into<String>) -> Result<(), InputError> {
        self.profile_name = validate_profile_name(profile_name.into(), 1)?;
        Ok(())
    }

    #[must_use]
    pub const fn defaults(&self) -> &ActionMap {
        &self.defaults
    }

    #[must_use]
    pub const fn active(&self) -> &ActionMap {
        &self.active
    }

    #[must_use]
    pub const fn overrides(&self) -> &BindingPatch {
        &self.overrides
    }

    #[must_use]
    pub fn override_count(&self) -> usize {
        self.overrides.overrides.len()
    }

    #[must_use]
    pub fn is_customized(&self) -> bool {
        !self.overrides.overrides.is_empty()
    }

    #[must_use]
    pub fn detect_conflicts(
        &self,
        context_id: InputContextId,
        action: ActionId,
        slot: usize,
        new_source: BindingSource,
    ) -> Vec<BindingConflict> {
        self.active
            .detect_rebind_conflicts(context_id, action, slot, new_source)
    }

    #[must_use]
    pub fn detect_same_context_conflicts(
        &self,
        context_id: InputContextId,
    ) -> Vec<BindingConflict> {
        self.active.detect_context_conflicts(context_id)
    }

    #[must_use]
    pub fn detect_all_same_context_conflicts(&self) -> Vec<BindingConflict> {
        let mut all = Vec::new();
        for &context_id in self.active.contexts().keys() {
            all.extend(self.active.detect_context_conflicts(context_id));
        }
        all.sort();
        all.dedup();
        all
    }

    pub fn rebind(
        &mut self,
        context_id: InputContextId,
        action: ActionId,
        kind: ActionKind,
        slot: usize,
        new_source: BindingSource,
    ) -> Result<(), InputError> {
        self.active
            .rebind_action(context_id, action, kind, slot, new_source)?;
        self.sync_overrides();
        Ok(())
    }

    #[must_use]
    pub fn bindings_for_action(
        &self,
        context_id: InputContextId,
        action: ActionId,
    ) -> Vec<(usize, &ActionBinding)> {
        self.active.bindings_for_action(context_id, action)
    }

    #[must_use]
    pub fn bindings_for_action_on_device(
        &self,
        context_id: InputContextId,
        action: ActionId,
        device: InputSourceKind,
    ) -> Vec<(usize, &ActionBinding)> {
        self.active
            .bindings_for_action_on_device(context_id, action, device)
    }

    pub fn rebind_force(
        &mut self,
        context_id: InputContextId,
        action: ActionId,
        kind: ActionKind,
        slot: usize,
        new_source: BindingSource,
    ) -> Result<Vec<BindingConflict>, InputError> {
        let conflicts = self
            .active
            .rebind_action_force(context_id, action, kind, slot, new_source)?;
        self.sync_overrides();
        Ok(conflicts)
    }

    pub fn rebind_swap(
        &mut self,
        context_id: InputContextId,
        action: ActionId,
        kind: ActionKind,
        slot: usize,
        new_source: BindingSource,
    ) -> Result<Option<BindingConflict>, InputError> {
        let swapped = self
            .active
            .rebind_action_swap(context_id, action, kind, slot, new_source)?;
        self.sync_overrides();
        Ok(swapped)
    }

    pub fn rebind_clear_conflicts(
        &mut self,
        context_id: InputContextId,
        action: ActionId,
        kind: ActionKind,
        slot: usize,
        new_source: BindingSource,
    ) -> Result<Vec<BindingConflict>, InputError> {
        let cleared = self
            .active
            .rebind_action_clear_conflicts(context_id, action, kind, slot, new_source)?;
        self.sync_overrides();
        Ok(cleared)
    }

    pub fn rebind_for_device(
        &mut self,
        context_id: InputContextId,
        action: ActionId,
        kind: ActionKind,
        new_source: BindingSource,
    ) -> Result<usize, InputError> {
        let slot = self
            .active
            .rebind_action_for_device(context_id, action, kind, new_source)?;
        self.sync_overrides();
        Ok(slot)
    }

    pub fn unbind(
        &mut self,
        context_id: InputContextId,
        action: ActionId,
        slot: usize,
    ) -> Result<bool, InputError> {
        let removed = self.active.unbind_action(context_id, action, slot)?;
        if removed {
            self.sync_overrides();
        }
        Ok(removed)
    }

    pub fn apply_overrides(&mut self, patch: &BindingPatch) {
        self.active = self.defaults.clone();
        self.active.apply_patch(patch);
        self.sync_overrides();
    }

    pub fn apply_overrides_checked(&mut self, patch: &BindingPatch) -> Result<(), InputError> {
        for ov in &patch.overrides {
            if self.defaults.context(ov.context_id).is_none() {
                return Err(InputError::ContextNotFound(ov.context_id));
            }
        }
        let mut candidate = self.defaults.clone();
        candidate.apply_patch(patch);
        let mut conflicts = Vec::new();
        for &context_id in candidate.contexts().keys() {
            conflicts.extend(candidate.detect_context_conflicts(context_id));
        }
        conflicts.sort();
        conflicts.dedup();
        if !conflicts.is_empty() {
            return Err(InputError::BindingConflict { conflicts });
        }
        self.active = candidate;
        self.sync_overrides();
        Ok(())
    }

    pub fn restore_defaults(&mut self) {
        self.active.restore_defaults(&self.defaults);
        self.overrides.overrides.clear();
    }

    pub fn restore_context_defaults(&mut self, context_id: InputContextId) -> bool {
        let restored = self
            .active
            .restore_context_defaults(context_id, &self.defaults);
        if restored {
            self.sync_overrides();
        }
        restored
    }

    pub fn restore_device_defaults(
        &mut self,
        context_id: InputContextId,
        device: InputSourceKind,
    ) -> bool {
        let restored = self
            .active
            .restore_device_defaults(context_id, device, &self.defaults);
        if restored {
            self.sync_overrides();
        }
        restored
    }

    pub fn restore_action_defaults(
        &mut self,
        context_id: InputContextId,
        action: ActionId,
    ) -> Result<bool, InputError> {
        let Some(default_ctx) = self.defaults.context(context_id) else {
            return Err(InputError::ContextNotFound(context_id));
        };
        let Some(active_ctx) = self.active.context_mut(context_id) else {
            return Err(InputError::ContextNotFound(context_id));
        };
        let default_bindings: Vec<_> = default_ctx
            .bindings
            .iter()
            .filter(|b| b.action == action)
            .cloned()
            .collect();
        let before = active_ctx.bindings.clone();
        active_ctx.bindings.retain(|b| b.action != action);
        active_ctx.bindings.extend(default_bindings);
        let changed = active_ctx.bindings != before;
        if changed {
            self.sync_overrides();
        }
        Ok(changed)
    }

    pub fn apply_to_runtime(&self, runtime: &mut InputRuntime) {
        runtime.action_map = self.active.clone();
    }

    #[must_use]
    pub fn to_ron(&self) -> String {
        let mut out = String::from("RemapProfile(\n");
        out.push_str(&format!("    schema_version: {},\n", self.schema_version));
        out.push_str(&format!(
            "    profile_name: \"{}\",\n",
            escape_ron_string(&self.profile_name)
        ));
        out.push_str("    overrides: [\n");
        for ov in &self.overrides.overrides {
            format_override_ron(ov, &mut out);
        }
        out.push_str("    ],\n");
        out.push_str(")\n");
        out
    }

    pub fn from_ron(defaults: ActionMap, input: &str) -> Result<Self, InputError> {
        let parsed = parse_remap_profile_ron(input)?;
        if parsed.schema_version != REMAP_PROFILE_SCHEMA_VERSION {
            return Err(InputError::UnsupportedRemapProfileVersion {
                found: parsed.schema_version,
                expected: REMAP_PROFILE_SCHEMA_VERSION,
            });
        }
        let patch = BindingPatch {
            overrides: parsed.overrides,
        };
        Self::from_overrides(parsed.profile_name, defaults, patch)
    }

    pub fn from_ron_checked(defaults: ActionMap, input: &str) -> Result<Self, InputError> {
        let parsed = parse_remap_profile_ron(input)?;
        if parsed.schema_version != REMAP_PROFILE_SCHEMA_VERSION {
            return Err(InputError::UnsupportedRemapProfileVersion {
                found: parsed.schema_version,
                expected: REMAP_PROFILE_SCHEMA_VERSION,
            });
        }
        let patch = BindingPatch {
            overrides: parsed.overrides,
        };
        let mut profile = Self::new(parsed.profile_name, defaults)?;
        profile.apply_overrides_checked(&patch)?;
        Ok(profile)
    }

    pub fn from_ron_checked_or_default(
        defaults: ActionMap,
        fallback_name: impl Into<String>,
        input: &str,
    ) -> Result<(Self, Option<InputError>), InputError> {
        match Self::from_ron_checked(defaults.clone(), input) {
            Ok(profile) => Ok((profile, None)),
            Err(err) => {
                let fallback = Self::new(fallback_name, defaults)?;
                Ok((fallback, Some(err)))
            }
        }
    }

    #[must_use]
    pub fn state_hash_u64(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u32(self.schema_version);
        hasher.write_bytes(self.profile_name.as_bytes());
        let ron = self.to_ron();
        hasher.write_bytes(ron.as_bytes());
        hasher.finish()
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.schema_version);
        hasher.write_str(&self.profile_name);
        self.defaults.write_blake3(hasher);
        self.active.write_blake3(hasher);
        hasher.write_str(&self.to_ron());
    }

    #[must_use]
    pub fn state_hash_blake3(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.write_blake3(&mut hasher);
        hasher.finalize()
    }

    fn sync_overrides(&mut self) {
        self.overrides = self.active.diff_against(&self.defaults);
    }
}

struct ParsedRemapProfile {
    schema_version: u32,
    profile_name: String,
    overrides: Vec<BindingOverride>,
}

fn validate_profile_name(raw: String, line: usize) -> Result<String, InputError> {
    if raw.trim().is_empty() {
        return Err(InputError::InvalidRonConfig {
            line,
            reason: String::from("profile_name must not be empty"),
        });
    }
    Ok(raw)
}

fn format_override_ron(ov: &BindingOverride, out: &mut String) {
    out.push_str("        BindingOverride(\n");
    out.push_str(&format!(
        "            context_id: InputContextId({}),\n",
        ov.context_id.0
    ));
    out.push_str(&format!("            action: ActionId({}),\n", ov.action.0));
    out.push_str(&format!(
        "            kind: {},\n",
        fmt_action_kind(ov.kind)
    ));
    out.push_str(&format!("            slot: {},\n", ov.slot));
    let source_ron = match ov.new_source {
        None => String::from("None"),
        Some(src) => format!("Some({})", fmt_binding_source_ron(src)),
    };
    out.push_str(&format!("            new_source: {source_ron},\n"));
    out.push_str("        ),\n");
}

fn parse_remap_profile_ron(input: &str) -> Result<ParsedRemapProfile, InputError> {
    let mut parser = RonParser::new(input);
    parser.expect_ident("RemapProfile")?;
    parser.expect_char(b'(')?;

    let mut schema_version: Option<u32> = None;
    let mut profile_name: Option<String> = None;
    let mut overrides: Option<Vec<BindingOverride>> = None;

    loop {
        parser.skip_ws_and_comments();
        if parser.peek() == Some(b')') {
            break;
        }
        let field = parser.parse_ident()?;
        parser.expect_char(b':')?;
        match field {
            "schema_version" => {
                if schema_version.is_some() {
                    return Err(parser.err("duplicate `schema_version` field in RemapProfile"));
                }
                schema_version = Some(parser.parse_u32()?);
            }
            "profile_name" => {
                if profile_name.is_some() {
                    return Err(parser.err("duplicate `profile_name` field in RemapProfile"));
                }
                let raw_name = parser.parse_string()?;
                if raw_name.trim().is_empty() {
                    return Err(parser.err("`profile_name` must not be empty"));
                }
                profile_name = Some(raw_name);
            }
            "overrides" => {
                if overrides.is_some() {
                    return Err(parser.err("duplicate `overrides` field in RemapProfile"));
                }
                parser.expect_char(b'[')?;
                let mut list = Vec::new();
                loop {
                    parser.skip_ws_and_comments();
                    if parser.peek() == Some(b']') {
                        break;
                    }
                    list.push(parser.parse_binding_override()?);
                    parser.consume_optional_comma();
                }
                parser.expect_char(b']')?;
                overrides = Some(list);
            }
            other => {
                return Err(parser.err(format!("unknown RemapProfile field `{other}`")));
            }
        }
        parser.consume_optional_comma();
    }

    parser.expect_char(b')')?;
    parser.expect_eof()?;

    let Some(schema_version) = schema_version else {
        return Err(parser.err("missing required `schema_version` field in RemapProfile"));
    };
    let Some(profile_name) = profile_name else {
        return Err(parser.err("missing required `profile_name` field in RemapProfile"));
    };
    let Some(overrides) = overrides else {
        return Err(parser.err("missing required `overrides` field in RemapProfile"));
    };

    Ok(ParsedRemapProfile {
        schema_version,
        profile_name,
        overrides,
    })
}

#[cfg(test)]
mod tests {
    use crate::action_map::{
        ActionBinding, ActionKind, ActionMap, BindingSource, DigitalBinding, InputContext,
        InputContextId, PhysicalInput,
    };
    use crate::error::InputError;
    use crate::remap_profile::{REMAP_PROFILE_SCHEMA_VERSION, RemapProfile};
    use crate::types::{ActionId, GamepadButton, KeyCode};

    fn sample_defaults() -> (ActionMap, InputContextId, ActionId, ActionId) {
        let ctx_id = InputContextId(1);
        let jump = ActionId::from_name("jump");
        let dash = ActionId::from_name("dash");
        let mut ctx = InputContext::new(ctx_id, "gameplay", 0, false);
        ctx.add_binding(ActionBinding::key(jump, KeyCode::Space));
        ctx.add_binding(ActionBinding::gamepad_button(jump, GamepadButton::South));
        ctx.add_binding(ActionBinding::key(dash, KeyCode::ShiftLeft));
        let mut map = ActionMap::new();
        map.insert_context(ctx);
        (map, ctx_id, jump, dash)
    }

    #[test]
    fn ron_roundtrip_overlay_and_restore_defaults() {
        let (defaults, ctx_id, jump, dash) = sample_defaults();
        let mut profile = RemapProfile::new("player_alpha", defaults.clone())
            .unwrap_or_else(|err| panic!("new failed: {err}"));
        assert_eq!(profile.schema_version(), REMAP_PROFILE_SCHEMA_VERSION);
        assert!(!profile.is_customized());

        assert!(
            profile
                .rebind(
                    ctx_id,
                    jump,
                    ActionKind::Digital,
                    0,
                    BindingSource::Digital(DigitalBinding::Key(KeyCode::KeyK)),
                )
                .is_ok()
        );
        assert!(
            profile
                .rebind(
                    ctx_id,
                    dash,
                    ActionKind::Digital,
                    0,
                    BindingSource::Digital(DigitalBinding::GamepadButton(
                        GamepadButton::RightBumper
                    )),
                )
                .is_ok()
        );
        assert_eq!(profile.override_count(), 2);

        let ron = profile.to_ron();
        assert!(ron.contains("schema_version: 1"));
        assert!(ron.contains("profile_name: \"player_alpha\""));

        let parsed = RemapProfile::from_ron_checked(defaults.clone(), &ron)
            .unwrap_or_else(|err| panic!("from_ron_checked failed: {err}"));
        assert_eq!(parsed, profile);
        assert_eq!(parsed.state_hash_blake3(), profile.state_hash_blake3());

        profile.restore_defaults();
        assert!(!profile.is_customized());
        assert_eq!(profile.active(), &defaults);
    }

    #[test]
    fn same_context_conflict_detection_and_bad_ron_diagnostics() {
        let (defaults, ctx_id, jump, dash) = sample_defaults();
        let mut profile = RemapProfile::new("conflict_check", defaults.clone())
            .unwrap_or_else(|err| panic!("new failed: {err}"));

        let err = profile.rebind(
            ctx_id,
            dash,
            ActionKind::Digital,
            0,
            BindingSource::Digital(DigitalBinding::Key(KeyCode::Space)),
        );
        assert!(matches!(
            err,
            Err(InputError::BindingConflict { ref conflicts })
                if conflicts.len() == 1
                    && conflicts[0].existing_action == jump
                    && conflicts[0].conflicting_input
                        == PhysicalInput::Digital(DigitalBinding::Key(KeyCode::Space))
        ));

        let bad_version = r#"RemapProfile(
            schema_version: 99,
            profile_name: "future",
            overrides: [],
        )"#;
        assert!(matches!(
            RemapProfile::from_ron(defaults.clone(), bad_version),
            Err(InputError::UnsupportedRemapProfileVersion {
                found: 99,
                expected: 1
            })
        ));

        let missing_field = r#"RemapProfile(
            schema_version: 1,
            overrides: [],
        )"#;
        assert!(matches!(
            RemapProfile::from_ron(defaults, missing_field),
            Err(InputError::InvalidRonConfig { line: 4, .. })
        ));
    }

    #[test]
    fn multi_device_rebind_swap_clear_and_fallback_to_defaults() {
        use crate::types::InputSourceKind;

        let (defaults, ctx_id, jump, dash) = sample_defaults();
        let mut profile = RemapProfile::new("multi_device", defaults.clone())
            .unwrap_or_else(|err| panic!("new failed: {err}"));

        let dash_pad_slot = profile
            .rebind_for_device(
                ctx_id,
                dash,
                ActionKind::Digital,
                BindingSource::Digital(DigitalBinding::GamepadButton(GamepadButton::East)),
            )
            .unwrap_or_else(|err| panic!("rebind_for_device failed: {err}"));
        assert_eq!(dash_pad_slot, 1);
        assert_eq!(
            profile
                .bindings_for_action_on_device(ctx_id, dash, InputSourceKind::KeyboardMouse)
                .len(),
            1
        );
        assert_eq!(
            profile
                .bindings_for_action_on_device(ctx_id, dash, InputSourceKind::Gamepad)
                .len(),
            1
        );

        let swapped = profile
            .rebind_swap(
                ctx_id,
                dash,
                ActionKind::Digital,
                0,
                BindingSource::Digital(DigitalBinding::Key(KeyCode::Space)),
            )
            .unwrap_or_else(|err| panic!("rebind_swap failed: {err}"));
        assert!(swapped.is_some());
        assert!(profile.detect_all_same_context_conflicts().is_empty());
        assert_eq!(
            profile.bindings_for_action(ctx_id, dash)[0].1.source,
            BindingSource::Digital(DigitalBinding::Key(KeyCode::Space))
        );
        assert_eq!(
            profile.bindings_for_action(ctx_id, jump)[0].1.source,
            BindingSource::Digital(DigitalBinding::Key(KeyCode::ShiftLeft))
        );

        let cleared = profile
            .rebind_clear_conflicts(
                ctx_id,
                dash,
                ActionKind::Digital,
                1,
                BindingSource::Digital(DigitalBinding::GamepadButton(GamepadButton::South)),
            )
            .unwrap_or_else(|err| panic!("rebind_clear_conflicts failed: {err}"));
        assert_eq!(cleared.len(), 1);
        assert_eq!(cleared[0].existing_action, jump);
        assert!(
            profile
                .bindings_for_action_on_device(ctx_id, jump, InputSourceKind::Gamepad)
                .is_empty()
        );

        let ron = profile.to_ron();
        let (reloaded, fallback_err) =
            RemapProfile::from_ron_checked_or_default(defaults.clone(), "fallback", &ron)
                .unwrap_or_else(|err| panic!("from_ron_checked_or_default failed: {err}"));
        assert!(fallback_err.is_none());
        assert_eq!(reloaded, profile);

        let (fallback_profile, err_opt) = RemapProfile::from_ron_checked_or_default(
            defaults.clone(),
            "safe_default",
            "RemapProfile(broken",
        )
        .unwrap_or_else(|err| panic!("fallback failed: {err}"));
        assert!(matches!(err_opt, Some(InputError::InvalidRonConfig { .. })));
        assert_eq!(fallback_profile.profile_name(), "safe_default");
        assert_eq!(fallback_profile.active(), &defaults);
        assert!(!fallback_profile.is_customized());

        assert!(profile.restore_device_defaults(ctx_id, InputSourceKind::Gamepad));
        assert_eq!(
            profile
                .bindings_for_action_on_device(ctx_id, jump, InputSourceKind::Gamepad)
                .len(),
            1
        );
        assert_eq!(
            profile.bindings_for_action(ctx_id, dash)[0].1.source,
            BindingSource::Digital(DigitalBinding::Key(KeyCode::Space))
        );
    }
}
