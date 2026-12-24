//! `unbound-engine-macros`：L0 静态元数据过程宏空壳，承载 `#[derive(Inspectable)]` 占位入口。

use proc_macro::TokenStream;

/// `Inspectable` 静态元数据派生宏占位实现，完整代码生成在后续工单落地。
#[proc_macro_derive(Inspectable)]
pub fn derive_inspectable(_input: TokenStream) -> TokenStream {
    TokenStream::new()
}
