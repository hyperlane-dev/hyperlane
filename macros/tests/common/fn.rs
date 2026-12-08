use super::*;

#[test]
fn signature_finds_context_and_stream_in_any_parameter_position() {
    let signatures: [Signature; 3] = [
        parse_quote!(fn handle(stream: &mut Stream, context: &mut Context)),
        parse_quote!(fn handle(self, value: u8, context: &Context, stream: &Stream)),
        parse_quote!(fn handle(context: &mut ::hyperlane::Context, stream: &mut ::hyperlane::Stream)),
    ];
    for signature in signatures {
        assert_eq!(parse_context_from_signature(&signature).unwrap(), "context");
        assert_eq!(parse_stream_from_signature(&signature).unwrap(), "stream");
    }
}

#[test]
fn signature_keeps_the_first_matching_parameter() {
    let signature: Signature =
        parse_quote!(fn handle(first: &Context, second: &Context, stream: &Stream));
    assert_eq!(parse_context_from_signature(&signature).unwrap(), "first");
}

#[test]
fn signature_accepts_wildcard_parameters() {
    let signature: Signature = parse_quote!(fn handle(_: &mut Context, _: &mut Stream));
    assert_eq!(parse_context_from_signature(&signature).unwrap(), "_");
    assert_eq!(parse_stream_from_signature(&signature).unwrap(), "_");
}

#[test]
fn signature_rejects_owned_and_unrelated_types() {
    let signatures: [Signature; 3] = [
        parse_quote!(fn handle(context: Context, stream: Stream)),
        parse_quote!(fn handle(context: &other::Context, stream: &other::Stream)),
        parse_quote!(fn handle(value: usize)),
    ];
    for signature in signatures {
        assert!(parse_context_from_signature(&signature).is_err());
        assert!(parse_stream_from_signature(&signature).is_err());
    }
}

#[test]
fn signature_rejects_destructured_context_and_stream_patterns() {
    let context: Signature = parse_quote!(fn handle((left, right): &Context));
    let stream: Signature = parse_quote!(fn handle((left, right): &Stream));
    assert!(parse_context_from_signature(&context).is_err());
    assert!(parse_stream_from_signature(&stream).is_err());
}

#[test]
fn order_expression_accepts_integer_and_signed_string_literals() {
    let values: [(Expr, &str); 4] = [
        (parse_quote!(0), "Some(0isize)"),
        (parse_quote!(37), "Some(37isize)"),
        (parse_quote!("-7"), "Some(-7isize)"),
        (parse_quote!("19"), "Some(19isize)"),
    ];
    for (value, expected) in values {
        let tokens: TokenStream = expr_to_isize(&Some(value));
        let _: Expr = parse2(tokens.clone()).unwrap();
        assert_eq!(tokens.to_string().replace(' ', ""), expected);
    }
}

#[test]
fn order_expression_ignores_missing_and_unsupported_values() {
    assert_eq!(expr_to_isize(&None).to_string(), "None");
    let values: [Expr; 3] = [parse_quote!(true), parse_quote!(value), parse_quote!(1 + 2)];
    for value in values {
        assert_eq!(expr_to_isize(&Some(value)).to_string(), "None");
    }
}

#[test]
fn context_leak_generation_preserves_the_unsafe_mode() {
    let context: Ident = Ident::new("ctx", Span::call_site());
    assert_eq!(
        leak_context(false, &context).to_string(),
        quote!(unsafe { ctx.leak() }).to_string()
    );
    assert_eq!(
        leak_context(true, &context).to_string(),
        quote!(ctx.leak()).to_string()
    );
    assert_eq!(
        leak_mut_context(false, &context).to_string(),
        quote!(unsafe { ctx.leak_mut() }).to_string()
    );
    assert_eq!(
        leak_mut_context(true, &context).to_string(),
        quote!(ctx.leak_mut()).to_string()
    );
}

#[test]
fn order_expression_accepts_negative_integer_literal() {
    let neg: Expr = parse_quote!(-120);
    let tokens: TokenStream = expr_to_isize(&Some(neg));
    let _: Expr = parse2(tokens.clone()).unwrap();
    assert_eq!(tokens.to_string().replace(' ', ""), "Some(-120isize)");
}

#[test]
fn signature_ignores_non_path_references_and_other_hyperlane_types() {
    let signature: Signature = parse_quote!(fn handle(
        bytes: &[u8],
        other: &hyperlane::Other,
        context: &mut Context,
        stream: &mut Stream
    ));
    assert_eq!(parse_context_from_signature(&signature).unwrap(), "context");
    assert_eq!(parse_stream_from_signature(&signature).unwrap(), "stream");
}

#[test]
fn order_expression_reports_overflow_and_invalid_literals() {
    let overflow: Expr = parse_quote!(99999999999999999999999999999999999999);
    assert!(
        expr_to_isize(&Some(overflow))
            .to_string()
            .contains("compile_error")
    );
    let neg_overflow: Expr = parse_quote!(-99999999999999999999999999999999999999);
    assert!(
        expr_to_isize(&Some(neg_overflow))
            .to_string()
            .contains("compile_error")
    );
    let neg_ident: Expr = parse_quote!(-value);
    assert_eq!(expr_to_isize(&Some(neg_ident)).to_string(), "None");
    let bad_str: Expr = parse_quote!("not_an_int");
    assert!(
        expr_to_isize(&Some(bad_str))
            .to_string()
            .contains("compile_error")
    );
}

#[test]
fn order_attr_parses_empty_expression_and_rejects_invalid_tokens() {
    let empty: OrderAttr = parse2(quote!()).unwrap();
    assert!(empty.order.is_none());
    let ordered: OrderAttr = parse2(quote!(42)).unwrap();
    assert!(ordered.order.is_some());
    assert!(parse2::<OrderAttr>(quote!(fn)).is_err());
}

#[test]
fn inject_prologue_and_epilogue_handle_errors_and_all_tail_shapes() {
    let valid_fn: TokenStream = quote!(
        async fn handle(stream: &mut Stream, ctx: &mut Context) -> Status {
            Status::Continue
        }
    );
    let missing_ctx: TokenStream = quote!(
        async fn handle(stream: &mut Stream) -> Status {
            Status::Continue
        }
    );
    let missing_stream: TokenStream = quote!(
        async fn handle(ctx: &mut Context) -> Status {
            Status::Continue
        }
    );
    let not_a_fn: TokenStream = quote!(
        struct NotAFn;
    );
    let hook = |_: &Ident, _: &Ident| -> TokenStream { quote!(let _x: usize = 1;) };
    assert!(
        inject(Position::Prologue, valid_fn.clone(), hook)
            .to_string()
            .contains("let _x")
    );
    assert!(
        inject(Position::Prologue, not_a_fn.clone(), hook)
            .to_string()
            .contains("compile_error")
    );
    assert!(
        inject(Position::Prologue, missing_ctx.clone(), hook)
            .to_string()
            .contains("compile_error")
    );
    assert!(
        inject(Position::Prologue, missing_stream.clone(), hook)
            .to_string()
            .contains("compile_error")
    );
    assert!(
        inject(Position::Epilogue, not_a_fn, hook)
            .to_string()
            .contains("compile_error")
    );
    assert!(
        inject(Position::Epilogue, missing_ctx, hook)
            .to_string()
            .contains("compile_error")
    );
    assert!(
        inject(Position::Epilogue, missing_stream, hook)
            .to_string()
            .contains("compile_error")
    );
    let empty_body: TokenStream = quote!(
        async fn handle(stream: &mut Stream, ctx: &mut Context) {}
    );
    assert!(
        inject(Position::Epilogue, empty_body, hook)
            .to_string()
            .contains("let _x")
    );
    let semi_body: TokenStream = quote!(
        async fn handle(stream: &mut Stream, ctx: &mut Context) {
            work();
        }
    );
    assert!(
        inject(Position::Epilogue, semi_body, hook)
            .to_string()
            .contains("work () ;")
    );
    let default_return_tail: TokenStream = quote!(
        async fn handle(stream: &mut Stream, ctx: &mut Context) {
            work()
        }
    );
    assert!(
        inject(Position::Epilogue, default_return_tail, hook)
            .to_string()
            .contains("work () ;")
    );
    let lit_tail: TokenStream = quote!(
        async fn handle(stream: &mut Stream, ctx: &mut Context) -> usize {
            7
        }
    );
    assert!(
        !inject(Position::Epilogue, lit_tail, hook)
            .to_string()
            .contains("__hyperlane_epilogue_result")
    );
    let qualified_tail: TokenStream = quote!(
        async fn handle(stream: &mut Stream, ctx: &mut Context) -> Status {
            if true {}
            let a: usize = 1;
            Status::Continue
        }
    );
    let qualified_out: String = inject(Position::Epilogue, qualified_tail, hook).to_string();
    assert!(qualified_out.contains("if true { } ;"));
    assert!(!qualified_out.contains("__hyperlane_epilogue_result"));
    let local_ident_tail: TokenStream = quote!(
        async fn handle(stream: &mut Stream, ctx: &mut Context) -> Status {
            let res: Status = Status::Continue;
            res
        }
    );
    assert!(
        inject(Position::Epilogue, local_ident_tail, hook)
            .to_string()
            .contains("__hyperlane_epilogue_result")
    );
    let call_tail: TokenStream = quote!(
        async fn handle(stream: &mut Stream, ctx: &mut Context) -> Status {
            compute()
        }
    );
    assert!(
        inject(Position::Epilogue, call_tail, hook)
            .to_string()
            .contains("__hyperlane_epilogue_result")
    );
    let ref_lit: Expr = parse_quote!(&"hello");
    assert!(is_context_independent_expr(&ref_lit));
    let dyn_ident: Expr = parse_quote!(dynamic_key);
    assert!(!is_context_independent_expr(&dyn_ident));
    assert!(
        str_ref_expr_tokens(&dyn_ident)
            .to_string()
            .contains("AsRef")
    );
    let lit_expr: Expr = parse_quote!("static_key");
    assert!(!str_ref_expr_tokens(&lit_expr).to_string().contains("AsRef"));
    assert!(
        INJECTABLE_MACROS
            .windows(2)
            .all(|pair: &[InjectableMacro]| pair[0].name < pair[1].name)
    );
}
