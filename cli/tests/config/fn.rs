use super::*;

#[test]
fn test_parse_args_defaults_to_help_without_command_tokens() {
    let recognised: bool = args().any(|item: String| {
        matches!(
            item.as_str(),
            "-h" | "--help" | "-v" | "--version" | "watch" | "new" | "template" | "fmt"
        )
    });
    if recognised {
        return;
    }
    let args: Args = Args::parse_args();
    assert_eq!(args.command, CommandType::Help);
    assert!(args.project_name.is_none());
    assert!(args.template_type.is_none());
    assert!(args.model_sub_type.is_none());
    assert!(args.component_name.is_none());
    assert!(!args.fmt_check);
    assert!(args.fmt_path.is_none());
}

#[test]
fn test_parse_args_returns_populated_args() {
    let args: Args = Args::parse_args();
    let command: CommandType = args.command;
    assert!(matches!(
        command,
        CommandType::Watch
            | CommandType::New
            | CommandType::Template
            | CommandType::Fmt
            | CommandType::Help
            | CommandType::Version
    ));
}

#[test]
fn test_args_default_values() {
    let args: Args = Args {
        command: CommandType::Help,
        project_name: None,
        template_type: None,
        model_sub_type: None,
        component_name: None,
        fmt_check: false,
        fmt_path: None,
    };
    assert!(args.project_name.is_none());
    assert!(args.template_type.is_none());
    assert!(args.model_sub_type.is_none());
    assert!(args.component_name.is_none());
    assert!(!args.fmt_check);
    assert!(args.fmt_path.is_none());
}

#[test]
fn test_args_with_values() {
    let args: Args = Args {
        command: CommandType::New,
        project_name: Some("test-project".to_string()),
        template_type: None,
        model_sub_type: None,
        component_name: None,
        fmt_check: false,
        fmt_path: None,
    };
    assert_eq!(args.project_name, Some("test-project".to_string()));
}

#[test]
fn test_args_with_model_subtype() {
    let args: Args = Args {
        command: CommandType::Template,
        project_name: None,
        template_type: Some(TemplateType::Model),
        model_sub_type: Some(ModelSubType::Request),
        component_name: Some("user".to_string()),
        fmt_check: false,
        fmt_path: None,
    };
    assert_eq!(args.template_type, Some(TemplateType::Model));
    assert_eq!(args.model_sub_type, Some(ModelSubType::Request));
    assert_eq!(args.component_name, Some("user".to_string()));
}

#[test]
fn test_command_type_enum_values() {
    let _: CommandType = CommandType::Watch;
    let _: CommandType = CommandType::New;
    let _: CommandType = CommandType::Template;
    let _: CommandType = CommandType::Fmt;
    let _: CommandType = CommandType::Help;
    let _: CommandType = CommandType::Version;
}

#[test]
fn test_args_clone() {
    let args: Args = Args {
        command: CommandType::Template,
        project_name: Some("test-project".to_string()),
        template_type: Some(TemplateType::Controller),
        model_sub_type: None,
        component_name: Some("test".to_string()),
        fmt_check: false,
        fmt_path: None,
    };
    let cloned: Args = args.clone();
    assert_eq!(cloned.project_name, args.project_name);
    assert_eq!(cloned.template_type, args.template_type);
    assert_eq!(cloned.component_name, args.component_name);
}

#[test]
fn test_parse_args_from_fmt_flags() {
    let parsed: Args = Args::parse_args_from(&[
        "hyperlane".to_string(),
        "fmt".to_string(),
        "--check".to_string(),
        "--path".to_string(),
        "src".to_string(),
    ]);
    assert_eq!(parsed.get_command(), CommandType::Fmt);
    assert!(parsed.get_fmt_check());
    assert_eq!(parsed.get_fmt_path(), Some(PathBuf::from("src")));
}

#[test]
fn test_parse_args_from_all_commands_and_edge_cases() {
    let help_short: Args = Args::parse_args_from(&["hyperlane".to_string(), "-h".to_string()]);
    assert_eq!(help_short.get_command(), CommandType::Help);
    let help_long: Args = Args::parse_args_from(&["hyperlane".to_string(), "--help".to_string()]);
    assert_eq!(help_long.get_command(), CommandType::Help);
    let ver_short: Args = Args::parse_args_from(&["hyperlane".to_string(), "-v".to_string()]);
    assert_eq!(ver_short.get_command(), CommandType::Version);
    let ver_long: Args = Args::parse_args_from(&["hyperlane".to_string(), "--version".to_string()]);
    assert_eq!(ver_long.get_command(), CommandType::Version);
    let watch_args: Args = Args::parse_args_from(&[
        "hyperlane".to_string(),
        "watch".to_string(),
        "fmt".to_string(),
        "--check".to_string(),
        "--path".to_string(),
        "ignored".to_string(),
        "new".to_string(),
        "template".to_string(),
        "watch".to_string(),
    ]);
    assert_eq!(watch_args.get_command(), CommandType::Watch);
    assert!(!watch_args.get_fmt_check());
    assert!(watch_args.get_fmt_path().is_none());
    let fmt_trailing_path: Args = Args::parse_args_from(&[
        "hyperlane".to_string(),
        "fmt".to_string(),
        "--path".to_string(),
    ]);
    assert_eq!(fmt_trailing_path.get_command(), CommandType::Fmt);
    assert!(fmt_trailing_path.get_fmt_path().is_none());
    let fmt_positional: Args = Args::parse_args_from(&[
        "hyperlane".to_string(),
        "fmt".to_string(),
        "-x".to_string(),
        "dir_a".to_string(),
        "dir_b".to_string(),
    ]);
    assert_eq!(fmt_positional.get_fmt_path(), Some(PathBuf::from("dir_a")));
    let new_ok: Args = Args::parse_args_from(&[
        "hyperlane".to_string(),
        "new".to_string(),
        "my-app".to_string(),
    ]);
    assert_eq!(new_ok.get_command(), CommandType::New);
    assert_eq!(new_ok.get_project_name(), Some("my-app".to_string()));
    let new_empty: Args = Args::parse_args_from(&["hyperlane".to_string(), "new".to_string()]);
    assert_eq!(new_empty.get_command(), CommandType::New);
    assert!(new_empty.get_project_name().is_none());
    let new_flag: Args =
        Args::parse_args_from(&["hyperlane".to_string(), "new".to_string(), "-v".to_string()]);
    assert_eq!(new_flag.get_command(), CommandType::Version);
    assert!(new_flag.get_project_name().is_none());
    let tpl_ctrl: Args = Args::parse_args_from(&[
        "hyperlane".to_string(),
        "template".to_string(),
        "controller".to_string(),
        "user".to_string(),
    ]);
    assert_eq!(tpl_ctrl.get_command(), CommandType::Template);
    assert_eq!(tpl_ctrl.get_template_type(), Some(TemplateType::Controller));
    assert_eq!(tpl_ctrl.get_component_name(), Some("user".to_string()));
    let tpl_model: Args = Args::parse_args_from(&[
        "hyperlane".to_string(),
        "template".to_string(),
        "model".to_string(),
        "request".to_string(),
        "order".to_string(),
    ]);
    assert_eq!(tpl_model.get_template_type(), Some(TemplateType::Model));
    assert_eq!(tpl_model.get_model_sub_type(), Some(ModelSubType::Request));
    assert_eq!(tpl_model.get_component_name(), Some("order".to_string()));
    let tpl_empty: Args = Args::parse_args_from(&["hyperlane".to_string(), "template".to_string()]);
    assert!(tpl_empty.get_template_type().is_none());
    let tpl_flag: Args = Args::parse_args_from(&[
        "hyperlane".to_string(),
        "template".to_string(),
        "-h".to_string(),
    ]);
    assert!(tpl_flag.get_template_type().is_none());
    let tpl_model_eof: Args = Args::parse_args_from(&[
        "hyperlane".to_string(),
        "template".to_string(),
        "model".to_string(),
    ]);
    assert_eq!(tpl_model_eof.get_template_type(), Some(TemplateType::Model));
    assert!(tpl_model_eof.get_model_sub_type().is_none());
    let tpl_model_flag: Args = Args::parse_args_from(&[
        "hyperlane".to_string(),
        "template".to_string(),
        "model".to_string(),
        "-v".to_string(),
    ]);
    assert_eq!(
        tpl_model_flag.get_template_type(),
        Some(TemplateType::Model)
    );
    assert!(tpl_model_flag.get_model_sub_type().is_none());
    let tpl_model_sub_flag: Args = Args::parse_args_from(&[
        "hyperlane".to_string(),
        "template".to_string(),
        "model".to_string(),
        "application".to_string(),
        "-h".to_string(),
    ]);
    assert_eq!(
        tpl_model_sub_flag.get_model_sub_type(),
        Some(ModelSubType::Application)
    );
    assert!(tpl_model_sub_flag.get_component_name().is_none());
    let tpl_ctrl_eof: Args = Args::parse_args_from(&[
        "hyperlane".to_string(),
        "template".to_string(),
        "controller".to_string(),
    ]);
    assert!(tpl_ctrl_eof.get_component_name().is_none());
    let unknown: Args = Args::parse_args_from(&["hyperlane".to_string(), "unknown".to_string()]);
    assert_eq!(unknown.get_command(), CommandType::Help);
}
