use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use chascript::ast::{
    BinaryOperator, Block, CallTarget, CompoundAssignOperator, Expression, ForExpression,
    FunctionCall, IterSource, Literal, SpannedExpression, SpannedStatement, Statement,
    UnaryOperator,
};
use chascript::execution::parse_script_fragment_from_text;
use unbound_engine_core::{Blake3Hasher, DeterministicHash, hash_to_hex};

use crate::script_sandbox::{
    ScriptCapability, ScriptExecutionContext, ScriptFloat, ScriptHostBridge, ScriptInstruction,
    ScriptInvocationResult, ScriptPieRollbackReport, ScriptPolicy, ScriptProgram,
    ScriptSandboxError, ScriptValue,
};

pub const CHASCRIPT_BACKEND_SCHEMA_VERSION: u32 = 1;
pub const CHASCRIPT_SOURCE_DIGEST_DOMAIN: &[u8] = b"unbound-engine:chascript-source:v1\0";
pub const CHASCRIPT_MAX_LOOP_UNROLL: u64 = 10_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChaScriptCompileError {
    EmptyScriptId,
    ParseFailed { message: String },
    UnsupportedStatement { kind: String },
    UnsupportedExpression { kind: String },
    InvalidIntrinsicCall { name: String, reason: String },
    InvalidLiteral { reason: String },
    UnknownSubroutine { name: String },
    LoopBoundExceeded { limit: u64, attempted: u64 },
    NonFiniteFloat,
}

impl fmt::Display for ChaScriptCompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyScriptId => f.write_str("script_id must not be empty"),
            Self::ParseFailed { message } => write!(f, "chascript parse failed: {message}"),
            Self::UnsupportedStatement { kind } => {
                write!(f, "unsupported chascript statement: {kind}")
            }
            Self::UnsupportedExpression { kind } => {
                write!(f, "unsupported chascript expression: {kind}")
            }
            Self::InvalidIntrinsicCall { name, reason } => {
                write!(f, "invalid chascript intrinsic `{name}`: {reason}")
            }
            Self::InvalidLiteral { reason } => write!(f, "invalid chascript literal: {reason}"),
            Self::UnknownSubroutine { name } => {
                write!(f, "unknown chascript subroutine `{name}`")
            }
            Self::LoopBoundExceeded { limit, attempted } => {
                write!(
                    f,
                    "chascript loop unroll limit exceeded: attempted {attempted} > limit {limit}"
                )
            }
            Self::NonFiniteFloat => f.write_str("non-finite float literal in chascript source"),
        }
    }
}

impl Error for ChaScriptCompileError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChaScriptCompiledModule {
    pub script_id: String,
    pub revision: u64,
    pub source_hash: [u8; 32],
    pub program: ScriptProgram,
}

impl ChaScriptCompiledModule {
    #[must_use]
    pub fn source_hash_hex(&self) -> String {
        hash_to_hex(&self.source_hash)
    }

    #[must_use]
    pub fn program_hash(&self) -> [u8; 32] {
        self.program.program_hash()
    }

    #[must_use]
    pub fn program_hash_hex(&self) -> String {
        hash_to_hex(&self.program_hash())
    }
}

impl DeterministicHash for ChaScriptCompiledModule {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(CHASCRIPT_BACKEND_SCHEMA_VERSION);
        hasher.write_str(&self.script_id);
        hasher.write_u64(self.revision);
        hasher.write_bytes(&self.source_hash);
        self.program.deterministic_hash(hasher);
    }
}

#[must_use]
pub fn hash_chascript_source(source: &str) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(CHASCRIPT_SOURCE_DIGEST_DOMAIN);
    hasher.write_str(source);
    hasher.finalize()
}

pub fn compile_chascript_source(
    script_id: impl Into<String>,
    source: &str,
) -> Result<ScriptProgram, ChaScriptCompileError> {
    let script_id = script_id.into();
    if script_id.trim().is_empty() {
        return Err(ChaScriptCompileError::EmptyScriptId);
    }
    let fragment = parse_script_fragment_from_text(source).map_err(|err| {
        ChaScriptCompileError::ParseFailed {
            message: err.to_string(),
        }
    })?;
    let mut lowerer = ChaScriptLowerer::default();
    let mut instructions = Vec::new();
    lowerer.lower_statements(&fragment.StatementList, &mut instructions)?;
    if let Some(tail) = &fragment.tail_expression {
        lowerer.lower_tail_expression(tail, &mut instructions)?;
    }
    Ok(ScriptProgram::new(script_id, instructions))
}

pub fn compile_chascript_module(
    script_id: impl Into<String>,
    source: &str,
    revision: u64,
) -> Result<ChaScriptCompiledModule, ChaScriptCompileError> {
    let script_id = script_id.into();
    let program = compile_chascript_source(script_id.clone(), source)?;
    let source_hash = hash_chascript_source(source);
    Ok(ChaScriptCompiledModule {
        script_id,
        revision,
        source_hash,
        program,
    })
}

#[derive(Default)]
struct ChaScriptLowerer {
    subroutines: BTreeMap<String, Vec<ScriptInstruction>>,
}

impl ChaScriptLowerer {
    fn lower_statements(
        &mut self,
        statements: &[SpannedStatement],
        out: &mut Vec<ScriptInstruction>,
    ) -> Result<(), ChaScriptCompileError> {
        for spanned in statements {
            self.lower_statement(&spanned.Statement, out)?;
        }
        Ok(())
    }

    fn lower_statement(
        &mut self,
        statement: &Statement,
        out: &mut Vec<ScriptInstruction>,
    ) -> Result<(), ChaScriptCompileError> {
        match statement {
            Statement::EmptyStatement => Ok(()),
            Statement::FunctionDeclaration(func) => {
                if !func.signature.parameter_list.is_empty() {
                    return Err(ChaScriptCompileError::InvalidIntrinsicCall {
                        name: func.signature.name.clone(),
                        reason: "subroutines must take zero parameters".to_owned(),
                    });
                }
                let mut body_instructions = Vec::new();
                self.lower_block(&func.function_body, &mut body_instructions)?;
                self.subroutines
                    .insert(func.signature.name.clone(), body_instructions);
                Ok(())
            }
            Statement::VariableDeclaration(decl) => {
                let init = decl.initialization.as_ref().ok_or_else(|| {
                    ChaScriptCompileError::UnsupportedStatement {
                        kind: format!("uninitialized variable `{}`", decl.Identifier),
                    }
                })?;
                self.lower_binding(&decl.Identifier, &init.Expression, out)
            }
            Statement::Return(ret) => {
                if let Some(expr) = &ret.Value {
                    self.lower_return_expr(&expr.Expression, out)
                } else {
                    Ok(())
                }
            }
            Statement::ExpressionStatement(spanned) => {
                self.lower_expr_statement(&spanned.Expression, out)
            }
            other => Err(ChaScriptCompileError::UnsupportedStatement {
                kind: other.to_string(),
            }),
        }
    }

    fn lower_block(
        &mut self,
        block: &Block,
        out: &mut Vec<ScriptInstruction>,
    ) -> Result<(), ChaScriptCompileError> {
        self.lower_statements(&block.StatementList, out)?;
        if let Some(tail) = &block.tail_expression {
            self.lower_tail_expression(tail, out)?;
        }
        Ok(())
    }

    fn lower_tail_expression(
        &mut self,
        expr: &SpannedExpression,
        out: &mut Vec<ScriptInstruction>,
    ) -> Result<(), ChaScriptCompileError> {
        match &expr.Expression {
            Expression::Identifier(name) => {
                out.push(ScriptInstruction::ReturnLocal { name: name.clone() });
                Ok(())
            }
            Expression::Literal(_) | Expression::Unary(_) => {
                let value = eval_literal_value(&expr.Expression)?;
                out.push(ScriptInstruction::SetLocal {
                    name: "__chascript_return".to_owned(),
                    value,
                });
                out.push(ScriptInstruction::ReturnLocal {
                    name: "__chascript_return".to_owned(),
                });
                Ok(())
            }
            other => self.lower_expr_statement(other, out),
        }
    }

    fn lower_return_expr(
        &mut self,
        expr: &Expression,
        out: &mut Vec<ScriptInstruction>,
    ) -> Result<(), ChaScriptCompileError> {
        match expr {
            Expression::Identifier(name) => {
                out.push(ScriptInstruction::ReturnLocal { name: name.clone() });
                Ok(())
            }
            Expression::Literal(_) | Expression::Unary(_) => {
                let value = eval_literal_value(expr)?;
                out.push(ScriptInstruction::SetLocal {
                    name: "__chascript_return".to_owned(),
                    value,
                });
                out.push(ScriptInstruction::ReturnLocal {
                    name: "__chascript_return".to_owned(),
                });
                Ok(())
            }
            other => Err(ChaScriptCompileError::UnsupportedExpression {
                kind: other.to_string(),
            }),
        }
    }

    fn lower_binding(
        &mut self,
        dst: &str,
        expr: &Expression,
        out: &mut Vec<ScriptInstruction>,
    ) -> Result<(), ChaScriptCompileError> {
        match expr {
            Expression::Literal(_) | Expression::Unary(_) => {
                let value = eval_literal_value(expr)?;
                out.push(ScriptInstruction::SetLocal {
                    name: dst.to_owned(),
                    value,
                });
                Ok(())
            }
            Expression::Binary(bin) => {
                let lhs_name = match &bin.lhs_2.Expression {
                    Expression::Identifier(name) => name.clone(),
                    other => {
                        return Err(ChaScriptCompileError::UnsupportedExpression {
                            kind: format!("binary lhs must be identifier, got {other}"),
                        });
                    }
                };
                let rhs_val = eval_literal_value(&bin.rhs.Expression)?;
                match (&bin.operators, rhs_val) {
                    (BinaryOperator::Add, ScriptValue::Int(delta)) => {
                        out.push(ScriptInstruction::AddInt {
                            dst: dst.to_owned(),
                            lhs: lhs_name,
                            delta,
                        });
                        Ok(())
                    }
                    (BinaryOperator::Subtract, ScriptValue::Int(delta)) => {
                        let neg = delta.checked_neg().ok_or_else(|| {
                            ChaScriptCompileError::InvalidLiteral {
                                reason: "integer negation overflow".to_owned(),
                            }
                        })?;
                        out.push(ScriptInstruction::AddInt {
                            dst: dst.to_owned(),
                            lhs: lhs_name,
                            delta: neg,
                        });
                        Ok(())
                    }
                    (BinaryOperator::Add, ScriptValue::Float(delta)) => {
                        out.push(ScriptInstruction::AddFloat {
                            dst: dst.to_owned(),
                            lhs: lhs_name,
                            delta,
                        });
                        Ok(())
                    }
                    (BinaryOperator::Subtract, ScriptValue::Float(delta)) => {
                        let neg = ScriptFloat::new(-delta.get())
                            .map_err(|_| ChaScriptCompileError::NonFiniteFloat)?;
                        out.push(ScriptInstruction::AddFloat {
                            dst: dst.to_owned(),
                            lhs: lhs_name,
                            delta: neg,
                        });
                        Ok(())
                    }
                    (op, _) => Err(ChaScriptCompileError::UnsupportedExpression {
                        kind: format!("unsupported binary operator `{op}`"),
                    }),
                }
            }
            Expression::Call(call) => self.lower_call(Some(dst), call, out),
            other => Err(ChaScriptCompileError::UnsupportedExpression {
                kind: other.to_string(),
            }),
        }
    }

    fn lower_expr_statement(
        &mut self,
        expr: &Expression,
        out: &mut Vec<ScriptInstruction>,
    ) -> Result<(), ChaScriptCompileError> {
        match expr {
            Expression::Reassignment(reassign) => {
                if reassign.is_dereference {
                    return Err(ChaScriptCompileError::UnsupportedExpression {
                        kind: "dereference reassignment".to_owned(),
                    });
                }
                self.lower_binding(&reassign.Identifier, &reassign.Value.Expression, out)
            }
            Expression::CompoundAssignment(ca) => {
                let rhs_val = eval_literal_value(&ca.Value.Expression)?;
                match (&ca.operators, rhs_val) {
                    (CompoundAssignOperator::Add, ScriptValue::Int(delta)) => {
                        out.push(ScriptInstruction::AddInt {
                            dst: ca.Identifier.clone(),
                            lhs: ca.Identifier.clone(),
                            delta,
                        });
                        Ok(())
                    }
                    (CompoundAssignOperator::Subtract, ScriptValue::Int(delta)) => {
                        let neg = delta.checked_neg().ok_or_else(|| {
                            ChaScriptCompileError::InvalidLiteral {
                                reason: "integer negation overflow".to_owned(),
                            }
                        })?;
                        out.push(ScriptInstruction::AddInt {
                            dst: ca.Identifier.clone(),
                            lhs: ca.Identifier.clone(),
                            delta: neg,
                        });
                        Ok(())
                    }
                    (CompoundAssignOperator::Add, ScriptValue::Float(delta)) => {
                        out.push(ScriptInstruction::AddFloat {
                            dst: ca.Identifier.clone(),
                            lhs: ca.Identifier.clone(),
                            delta,
                        });
                        Ok(())
                    }
                    (CompoundAssignOperator::Subtract, ScriptValue::Float(delta)) => {
                        let neg = ScriptFloat::new(-delta.get())
                            .map_err(|_| ChaScriptCompileError::NonFiniteFloat)?;
                        out.push(ScriptInstruction::AddFloat {
                            dst: ca.Identifier.clone(),
                            lhs: ca.Identifier.clone(),
                            delta: neg,
                        });
                        Ok(())
                    }
                    (op, _) => Err(ChaScriptCompileError::UnsupportedExpression {
                        kind: format!("unsupported compound assign `{op}`"),
                    }),
                }
            }
            Expression::Call(call) => self.lower_call(None, call, out),
            Expression::Block(block) => {
                let mut nested = Vec::new();
                self.lower_block(block, &mut nested)?;
                out.push(ScriptInstruction::CallSubroutine {
                    instructions: nested,
                });
                Ok(())
            }
            Expression::IterationLoop(for_loop) => self.lower_for_loop(for_loop, out),
            other => Err(ChaScriptCompileError::UnsupportedExpression {
                kind: other.to_string(),
            }),
        }
    }

    fn lower_for_loop(
        &mut self,
        for_loop: &ForExpression,
        out: &mut Vec<ScriptInstruction>,
    ) -> Result<(), ChaScriptCompileError> {
        let range = match &for_loop.iteration_source {
            IterSource::Range(range) => range,
            IterSource::Array(_) => {
                return Err(ChaScriptCompileError::UnsupportedExpression {
                    kind: "array iteration loop".to_owned(),
                });
            }
        };
        let start = range
            .start_3
            .as_deref()
            .ok_or_else(|| ChaScriptCompileError::UnsupportedExpression {
                kind: "unbounded range start".to_owned(),
            })
            .and_then(|e| eval_i64_literal(&e.Expression))?;
        let end = range
            .end_2
            .as_deref()
            .ok_or_else(|| ChaScriptCompileError::UnsupportedExpression {
                kind: "unbounded range end".to_owned(),
            })
            .and_then(|e| eval_i64_literal(&e.Expression))?;

        let iterations: u64 = if range.contains_tail {
            if end < start {
                0
            } else {
                end.abs_diff(start).saturating_add(1)
            }
        } else if end <= start {
            0
        } else {
            end.abs_diff(start)
        };

        if iterations > CHASCRIPT_MAX_LOOP_UNROLL {
            return Err(ChaScriptCompileError::LoopBoundExceeded {
                limit: CHASCRIPT_MAX_LOOP_UNROLL,
                attempted: iterations,
            });
        }

        let mut body_template = Vec::new();
        self.lower_block(&for_loop.function_body, &mut body_template)?;
        for _ in 0..iterations {
            out.extend(body_template.iter().cloned());
        }
        Ok(())
    }

    fn lower_call(
        &self,
        dst: Option<&str>,
        call: &FunctionCall,
        out: &mut Vec<ScriptInstruction>,
    ) -> Result<(), ChaScriptCompileError> {
        let callee = match &call.CallTarget {
            CallTarget::Direct(name) => name.as_str(),
            CallTarget::Qualified { Function, .. } => Function.as_str(),
        };
        let args = &call.parameter_list;
        match callee {
            "query_world" => {
                let key = expect_single_string_arg(callee, args)?;
                out.push(ScriptInstruction::QueryWorld {
                    dst: dst.unwrap_or("_discard").to_owned(),
                    query_key: key,
                });
                Ok(())
            }
            "read_localization" => {
                let key = expect_single_string_arg(callee, args)?;
                out.push(ScriptInstruction::ReadLocalization {
                    dst: dst.unwrap_or("_discard").to_owned(),
                    locale_key: key,
                });
                Ok(())
            }
            "read_component" => {
                if args.len() != 2 {
                    return Err(ChaScriptCompileError::InvalidIntrinsicCall {
                        name: callee.to_owned(),
                        reason: "expected 2 arguments (entity_id, component_name)".to_owned(),
                    });
                }
                let entity_id = eval_u64_literal(&args[0].Expression)?;
                let component_name = eval_string_literal(&args[1].Expression)?;
                out.push(ScriptInstruction::ReadRestrictedComponent {
                    dst: dst.unwrap_or("_discard").to_owned(),
                    entity_id,
                    component_name,
                });
                Ok(())
            }
            "emit_event" => {
                if args.len() != 2 {
                    return Err(ChaScriptCompileError::InvalidIntrinsicCall {
                        name: callee.to_owned(),
                        reason: "expected 2 arguments (channel, local_ident)".to_owned(),
                    });
                }
                let channel = eval_string_literal(&args[0].Expression)?;
                let value_local = match &args[1].Expression {
                    Expression::Identifier(name) => name.clone(),
                    other => {
                        return Err(ChaScriptCompileError::InvalidIntrinsicCall {
                            name: callee.to_owned(),
                            reason: format!(
                                "second argument must be a local identifier, got {other}"
                            ),
                        });
                    }
                };
                out.push(ScriptInstruction::EmitEvent {
                    channel,
                    value_local,
                });
                Ok(())
            }
            "allocate_bytes" => {
                if args.len() != 1 {
                    return Err(ChaScriptCompileError::InvalidIntrinsicCall {
                        name: callee.to_owned(),
                        reason: "expected 1 integer argument (bytes)".to_owned(),
                    });
                }
                let bytes = eval_u64_literal(&args[0].Expression)?;
                out.push(ScriptInstruction::AllocateBytes { bytes });
                Ok(())
            }
            "release_bytes" => {
                if args.len() != 1 {
                    return Err(ChaScriptCompileError::InvalidIntrinsicCall {
                        name: callee.to_owned(),
                        reason: "expected 1 integer argument (bytes)".to_owned(),
                    });
                }
                let bytes = eval_u64_literal(&args[0].Expression)?;
                out.push(ScriptInstruction::ReleaseBytes { bytes });
                Ok(())
            }
            "probe_capability" => {
                if args.len() != 2 {
                    return Err(ChaScriptCompileError::InvalidIntrinsicCall {
                        name: callee.to_owned(),
                        reason: "expected 2 string arguments (capability, target)".to_owned(),
                    });
                }
                let cap_name = eval_string_literal(&args[0].Expression)?;
                let target = eval_string_literal(&args[1].Expression)?;
                let capability = parse_capability(&cap_name).ok_or_else(|| {
                    ChaScriptCompileError::InvalidIntrinsicCall {
                        name: callee.to_owned(),
                        reason: format!("unknown capability `{cap_name}`"),
                    }
                })?;
                out.push(ScriptInstruction::RequestCapabilityProbe { capability, target });
                Ok(())
            }
            other => {
                if !args.is_empty() {
                    return Err(ChaScriptCompileError::InvalidIntrinsicCall {
                        name: other.to_owned(),
                        reason: "subroutine calls must take zero arguments".to_owned(),
                    });
                }
                let body = self.subroutines.get(other).ok_or_else(|| {
                    ChaScriptCompileError::UnknownSubroutine {
                        name: other.to_owned(),
                    }
                })?;
                out.push(ScriptInstruction::CallSubroutine {
                    instructions: body.clone(),
                });
                Ok(())
            }
        }
    }
}

fn expect_single_string_arg(
    name: &str,
    args: &[SpannedExpression],
) -> Result<String, ChaScriptCompileError> {
    if args.len() != 1 {
        return Err(ChaScriptCompileError::InvalidIntrinsicCall {
            name: name.to_owned(),
            reason: "expected 1 string argument".to_owned(),
        });
    }
    eval_string_literal(&args[0].Expression)
}

fn eval_string_literal(expr: &Expression) -> Result<String, ChaScriptCompileError> {
    match expr {
        Expression::Literal(Literal::String(text)) => Ok(text.clone()),
        other => Err(ChaScriptCompileError::InvalidLiteral {
            reason: format!("expected string literal, got {other}"),
        }),
    }
}

fn eval_i64_literal(expr: &Expression) -> Result<i64, ChaScriptCompileError> {
    match eval_literal_value(expr)? {
        ScriptValue::Int(v) => Ok(v),
        other => Err(ChaScriptCompileError::InvalidLiteral {
            reason: format!("expected integer literal, got {other:?}"),
        }),
    }
}

fn eval_u64_literal(expr: &Expression) -> Result<u64, ChaScriptCompileError> {
    let signed = eval_i64_literal(expr)?;
    u64::try_from(signed).map_err(|_| ChaScriptCompileError::InvalidLiteral {
        reason: format!("expected non-negative integer literal, got {signed}"),
    })
}

fn eval_literal_value(expr: &Expression) -> Result<ScriptValue, ChaScriptCompileError> {
    match expr {
        Expression::Literal(lit) => match lit {
            Literal::I8(v) => Ok(ScriptValue::Int(i64::from(*v))),
            Literal::I16(v) => Ok(ScriptValue::Int(i64::from(*v))),
            Literal::I32(v) => Ok(ScriptValue::Int(i64::from(*v))),
            Literal::I64(v) => Ok(ScriptValue::Int(*v)),
            Literal::I128(v) => i64::try_from(*v).map(ScriptValue::Int).map_err(|_| {
                ChaScriptCompileError::InvalidLiteral {
                    reason: "i128 literal out of i64 range".to_owned(),
                }
            }),
            Literal::U8(v) => Ok(ScriptValue::Int(i64::from(*v))),
            Literal::U16(v) => Ok(ScriptValue::Int(i64::from(*v))),
            Literal::U32(v) => Ok(ScriptValue::Int(i64::from(*v))),
            Literal::U64(v) => i64::try_from(*v).map(ScriptValue::Int).map_err(|_| {
                ChaScriptCompileError::InvalidLiteral {
                    reason: "u64 literal out of i64 range".to_owned(),
                }
            }),
            Literal::U128(v) => i64::try_from(*v).map(ScriptValue::Int).map_err(|_| {
                ChaScriptCompileError::InvalidLiteral {
                    reason: "u128 literal out of i64 range".to_owned(),
                }
            }),
            Literal::F32(v) => {
                ScriptValue::float(f64::from(*v)).map_err(|_| ChaScriptCompileError::NonFiniteFloat)
            }
            Literal::F64(v) => {
                ScriptValue::float(*v).map_err(|_| ChaScriptCompileError::NonFiniteFloat)
            }
            Literal::Boolean(v) => Ok(ScriptValue::Bool(*v)),
            Literal::Char(c) => Ok(ScriptValue::Text(c.to_string())),
            Literal::String(s) => Ok(ScriptValue::Text(s.clone())),
            other => Err(ChaScriptCompileError::InvalidLiteral {
                reason: format!("unsupported literal {other}"),
            }),
        },
        Expression::Unary(unary) => {
            let inner = eval_literal_value(&unary.operand.Expression)?;
            match (&unary.operators, inner) {
                (UnaryOperator::Negative, ScriptValue::Int(v)) => v
                    .checked_neg()
                    .map(ScriptValue::Int)
                    .ok_or_else(|| ChaScriptCompileError::InvalidLiteral {
                        reason: "integer negation overflow".to_owned(),
                    }),
                (UnaryOperator::Negative, ScriptValue::Float(v)) => {
                    ScriptValue::float(-v.get()).map_err(|_| ChaScriptCompileError::NonFiniteFloat)
                }
                (UnaryOperator::Non, ScriptValue::Bool(v)) => Ok(ScriptValue::Bool(!v)),
                (op, _) => Err(ChaScriptCompileError::UnsupportedExpression {
                    kind: format!("unsupported unary operator `{op}`"),
                }),
            }
        }
        other => Err(ChaScriptCompileError::UnsupportedExpression {
            kind: other.to_string(),
        }),
    }
}

fn parse_capability(name: &str) -> Option<ScriptCapability> {
    match name {
        "read_world_query" => Some(ScriptCapability::ReadWorldQuery),
        "emit_deterministic_event" => Some(ScriptCapability::EmitDeterministicEvent),
        "read_localization_key" => Some(ScriptCapability::ReadLocalizationKey),
        "read_restricted_component" => Some(ScriptCapability::ReadRestrictedComponent),
        "filesystem_access" => Some(ScriptCapability::FilesystemAccess),
        "network_access" => Some(ScriptCapability::NetworkAccess),
        "system_clock_access" => Some(ScriptCapability::SystemClockAccess),
        "non_deterministic_random" => Some(ScriptCapability::NonDeterministicRandom),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChaScriptHotReloadError {
    CompileFailed(ChaScriptCompileError),
    SandboxFailed(ScriptSandboxError),
}

impl fmt::Display for ChaScriptHotReloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CompileFailed(err) => write!(f, "chascript hot-reload compile failed: {err}"),
            Self::SandboxFailed(err) => write!(f, "chascript hot-reload sandbox failed: {err}"),
        }
    }
}

impl Error for ChaScriptHotReloadError {}

impl From<ChaScriptCompileError> for ChaScriptHotReloadError {
    fn from(value: ChaScriptCompileError) -> Self {
        Self::CompileFailed(value)
    }
}

impl From<ScriptSandboxError> for ChaScriptHotReloadError {
    fn from(value: ScriptSandboxError) -> Self {
        Self::SandboxFailed(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChaScriptHotReloadReport {
    pub script_id: String,
    pub previous_revision: u64,
    pub active_revision: u64,
    pub previous_program_hash: [u8; 32],
    pub active_program_hash: [u8; 32],
    pub state_hash: [u8; 32],
    pub committed: bool,
    pub rolled_back: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChaScriptHotReloadSession {
    context: ScriptExecutionContext,
    active_module: ChaScriptCompiledModule,
    reload_history: Vec<ChaScriptHotReloadReport>,
}

impl ChaScriptHotReloadSession {
    pub fn new(
        script_id: impl Into<String>,
        initial_source: &str,
        policy: ScriptPolicy,
    ) -> Result<Self, ChaScriptHotReloadError> {
        let context = ScriptExecutionContext::new(policy)?;
        let active_module = compile_chascript_module(script_id, initial_source, 1)?;
        Ok(Self {
            context,
            active_module,
            reload_history: Vec::new(),
        })
    }

    #[must_use]
    pub const fn context(&self) -> &ScriptExecutionContext {
        &self.context
    }

    #[must_use]
    pub const fn active_module(&self) -> &ChaScriptCompiledModule {
        &self.active_module
    }

    #[must_use]
    pub const fn active_revision(&self) -> u64 {
        self.active_module.revision
    }

    #[must_use]
    pub fn reload_history(&self) -> &[ChaScriptHotReloadReport] {
        &self.reload_history
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        self.context.compute_state_hash()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    pub fn enter_pie_session(&mut self) -> Result<[u8; 32], ScriptSandboxError> {
        self.context.enter_pie_session()
    }

    pub fn exit_pie_session(&mut self) -> Result<ScriptPieRollbackReport, ScriptSandboxError> {
        self.context.exit_pie_session()
    }

    pub fn step_tick<H: ScriptHostBridge>(
        &mut self,
        host: &mut H,
    ) -> Result<ScriptInvocationResult, ScriptSandboxError> {
        let snapshot = self.context.clone();
        self.context.advance_tick();
        match self.context.execute(&self.active_module.program, host) {
            Ok(result) => Ok(result),
            Err(err) => {
                self.context = snapshot;
                Err(err)
            }
        }
    }

    pub fn hot_reload_at_safepoint<H: ScriptHostBridge>(
        &mut self,
        candidate_source: &str,
        host: &mut H,
    ) -> Result<ChaScriptHotReloadReport, ChaScriptHotReloadError> {
        let previous_revision = self.active_module.revision;
        let previous_program_hash = self.active_module.program_hash();
        let next_revision = previous_revision.saturating_add(1);

        let candidate = match compile_chascript_module(
            self.active_module.script_id.clone(),
            candidate_source,
            next_revision,
        ) {
            Ok(module) => module,
            Err(err) => {
                let report = ChaScriptHotReloadReport {
                    script_id: self.active_module.script_id.clone(),
                    previous_revision,
                    active_revision: previous_revision,
                    previous_program_hash,
                    active_program_hash: previous_program_hash,
                    state_hash: self.state_hash(),
                    committed: false,
                    rolled_back: true,
                };
                self.reload_history.push(report);
                return Err(ChaScriptHotReloadError::CompileFailed(err));
            }
        };

        let mut probe_context = self.context.clone();
        probe_context.advance_tick();
        if let Err(err) = probe_context.execute(&candidate.program, host) {
            let report = ChaScriptHotReloadReport {
                script_id: self.active_module.script_id.clone(),
                previous_revision,
                active_revision: previous_revision,
                previous_program_hash,
                active_program_hash: previous_program_hash,
                state_hash: self.state_hash(),
                committed: false,
                rolled_back: true,
            };
            self.reload_history.push(report);
            return Err(ChaScriptHotReloadError::SandboxFailed(err));
        }

        let active_program_hash = candidate.program_hash();
        self.active_module = candidate;
        let report = ChaScriptHotReloadReport {
            script_id: self.active_module.script_id.clone(),
            previous_revision,
            active_revision: self.active_module.revision,
            previous_program_hash,
            active_program_hash,
            state_hash: self.state_hash(),
            committed: true,
            rolled_back: false,
        };
        self.reload_history.push(report.clone());
        Ok(report)
    }
}
