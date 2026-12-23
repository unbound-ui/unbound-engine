/// 返回空白模板仓库的默认问候输出。
fn greeting() -> &'static str {
    "hello pengj-templates"
}

fn main() {
    println!("{}", greeting());
}

#[cfg(test)]
mod tests {
    use super::greeting;

    #[test]
    fn greeting_returns_expected_message() {
        assert_eq!(greeting(), "hello pengj-templates");
    }
}
