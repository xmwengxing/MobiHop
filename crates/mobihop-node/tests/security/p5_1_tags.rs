//! P5.1：本机标签配置校验（`validate_tags`）。
//!
//! 标签会进**签名描述符**随 Gossip 扩散，所以必须有上界；字符集必须收窄，
//! 否则「策略里写标签」会变成注入面（shell / JSON / 日志）。

use mobihop_node::config::{validate_tags, MAX_TAGS, MAX_TAG_LEN};

#[test]
fn accepts_reasonable_tags() {
    assert!(validate_tags(&[]).is_ok());
    assert!(validate_tags(&["admin".into(), "prod-cn".into(), "a_1.x".into()]).is_ok());
}

#[test]
fn rejects_too_many_tags() {
    let tags: Vec<String> = (0..=MAX_TAGS).map(|i| format!("t{i}")).collect();
    let err = validate_tags(&tags).unwrap_err();
    assert!(err.contains("最多"), "错误信息应说明数量上界：{err}");
}

#[test]
fn rejects_overlong_tag() {
    let long = "a".repeat(MAX_TAG_LEN + 1);
    assert!(validate_tags(&[long]).is_err());
    // 恰好上界仍可接受。
    assert!(validate_tags(&["a".repeat(MAX_TAG_LEN)]).is_ok());
}

#[test]
fn rejects_illegal_characters() {
    for bad in ["ad min", "admin;rm -rf", "标签", "a/b", "a$b"] {
        assert!(
            validate_tags(&[bad.to_string()]).is_err(),
            "应拒绝非法标签：{bad}"
        );
    }
    assert!(validate_tags(&["".to_string()]).is_err(), "空标签应被拒绝");
}

#[test]
fn rejects_duplicates_case_insensitively() {
    assert!(validate_tags(&["admin".into(), "Admin".into()]).is_err());
}
