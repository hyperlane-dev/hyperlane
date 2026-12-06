use super::*;

/// Tries to send data via stream after function execution.
///
/// If an attribute argument is provided, it is used as the data to send.
/// If no argument is provided, the response is built from the context automatically.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - Optional attribute containing the data expression to send.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with try send operation.
pub(crate) fn try_send_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let data_expr: Option<Expr> = if attr.is_empty() {
        None
    } else {
        let data: SendData = match parse2(attr) {
            Ok(data) => data,
            Err(err) => return err.to_compile_error(),
        };
        Some(data.data)
    };
    inject(
        position,
        item,
        |context: &Ident, stream: &Ident| match data_expr {
            Some(expr) => {
                quote! {
                    let _: ::std::result::Result<(), ::hyperlane::ResponseError> = #stream.try_send(#expr).await;
                }
            }
            None => {
                quote! {
                    let _: ::std::result::Result<(), ::hyperlane::ResponseError> = #context.try_send_response(#stream).await;
                }
            }
        },
    )
}

/// Sends data via stream after function execution, panics on failure.
///
/// If an attribute argument is provided, it is used as the data to send.
/// If no argument is provided, the response is built from the context automatically.
///
/// # Arguments
///
/// - `proc_macro2::TokenStream` - Optional attribute containing the data expression to send.
/// - `proc_macro2::TokenStream` - The input token stream to process.
/// - `Position` - The position to inject the code.
///
/// # Returns
///
/// - `proc_macro2::TokenStream` - The expanded token stream with send operation that panics on failure.
pub(crate) fn send_macro(
    attr: proc_macro2::TokenStream,
    item: proc_macro2::TokenStream,
    position: Position,
) -> proc_macro2::TokenStream {
    let data_expr: Option<Expr> = if attr.is_empty() {
        None
    } else {
        let data: SendData = match parse2(attr) {
            Ok(data) => data,
            Err(err) => return err.to_compile_error(),
        };
        Some(data.data)
    };
    inject(
        position,
        item,
        |context: &Ident, stream: &Ident| match data_expr {
            Some(expr) => {
                quote! {
                    #stream.send(#expr).await;
                }
            }
            None => {
                quote! {
                    let _: () = #context.try_send_response(#stream).await.unwrap();
                }
            }
        },
    )
}
