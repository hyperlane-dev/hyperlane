use super::*;

/// Parses `param(name = "...", location = "...", required = true, description = "...")`.
impl Parse for OpenApiParamSpec {
    /// Parses a parenthesized OpenAPI parameter descriptor.
    ///
    /// # Arguments
    ///
    /// - `ParseStream` - Token stream inside `param(...)`.
    ///
    /// # Returns
    ///
    /// - `Result<Self>` - Parsed parameter descriptor or syntax error.
    fn parse(input: ParseStream) -> Result<Self> {
        let mut name: Option<String> = None;
        let mut location: String = OA_LOC_QUERY.to_owned();
        let mut required: Option<bool> = None;
        let mut description: Option<String> = None;
        while !input.is_empty() {
            let key: Ident = input.call(Ident::parse_any)?;
            let key_str: String = key.to_string();
            let _: Token![=] = input.parse()?;
            match key_str.as_str() {
                OA_KEY_NAME => {
                    let lit: LitStr = input.parse()?;
                    name = Some(lit.value());
                }
                OA_KEY_LOCATION | "in" => {
                    let lit: LitStr = input.parse()?;
                    location = lit.value().to_ascii_lowercase();
                }
                OA_KEY_REQUIRED => {
                    let lit: LitBool = input.parse()?;
                    required = Some(lit.value());
                }
                OA_KEY_DESCRIPTION => {
                    let lit: LitStr = input.parse()?;
                    description = Some(lit.value());
                }
                _ => {
                    return Err(Error::new(
                        key.span(),
                        format!("unknown openapi param key `{key_str}`"),
                    ));
                }
            }
            if input.peek(Token![,]) {
                let _: Token![,] = input.parse()?;
            }
        }
        let final_name: String = name.ok_or_else(|| {
            Error::new(input.span(), "openapi param(...) requires `name = \"...\"`")
        })?;
        let final_required: bool = required.unwrap_or_else(|| location == OA_KEY_PATH);
        Ok(Self {
            name: final_name,
            location,
            required: final_required,
            description,
        })
    }
}

/// Parses `response(status = 200, description = "OK", content_type = "application/json", schema = MyResp)`.
impl Parse for OpenApiResponseSpec {
    /// Parses a parenthesized OpenAPI response descriptor.
    ///
    /// # Arguments
    ///
    /// - `ParseStream` - Token stream inside `response(...)`.
    ///
    /// # Returns
    ///
    /// - `Result<Self>` - Parsed response descriptor or syntax error.
    fn parse(input: ParseStream) -> Result<Self> {
        let mut status: Option<u16> = None;
        let mut description: Option<String> = None;
        let mut content_type: Option<String> = None;
        let mut schema: Option<OpenApiSchemaSource> = None;
        while !input.is_empty() {
            let key: Ident = input.parse()?;
            let key_str: String = key.to_string();
            let _: Token![=] = input.parse()?;
            match key_str.as_str() {
                OA_KEY_STATUS => {
                    let lit: LitInt = input.parse()?;
                    status = Some(lit.base10_parse::<u16>()?);
                }
                OA_KEY_DESCRIPTION => {
                    let lit: LitStr = input.parse()?;
                    description = Some(lit.value());
                }
                OA_KEY_CONTENT_TYPE => {
                    let lit: LitStr = input.parse()?;
                    content_type = Some(lit.value());
                }
                OA_KEY_SCHEMA => {
                    let ty: Type = input.parse()?;
                    schema = Some(OpenApiSchemaSource::Type(Box::new(ty)));
                }
                OA_KEY_SCHEMA_JSON => {
                    let lit: LitStr = input.parse()?;
                    schema = Some(OpenApiSchemaSource::Json(lit.value()));
                }
                _ => {
                    return Err(Error::new(
                        key.span(),
                        format!("unknown openapi response key `{key_str}`"),
                    ));
                }
            }
            if input.peek(Token![,]) {
                let _: Token![,] = input.parse()?;
            }
        }
        let code: u16 = status.ok_or_else(|| {
            Error::new(
                input.span(),
                "openapi response(...) requires `status = 200`",
            )
        })?;
        let desc: String =
            description.unwrap_or_else(|| default_status_description(code).to_owned());
        if content_type.is_none() && schema.is_some() {
            content_type = Some(OA_CONTENT_JSON.to_owned());
        }
        Ok(Self {
            status: code,
            description: desc,
            content_type,
            schema,
        })
    }
}

/// Parses top-level arguments supplied to `#[openapi(...)]`.
impl Parse for OpenApiAttrArgs {
    /// Parses comma-separated OpenAPI metadata key-value and nested list entries.
    ///
    /// # Arguments
    ///
    /// - `ParseStream` - Attribute argument token stream.
    ///
    /// # Returns
    ///
    /// - `Result<Self>` - Parsed `OpenApiAttrArgs` or syntax error.
    fn parse(input: ParseStream) -> Result<Self> {
        let mut out: Self = Self::default();
        while !input.is_empty() {
            let key: Ident = input.parse()?;
            let key_str: String = key.to_string();
            match key_str.as_str() {
                OA_KEY_PATH => {
                    let _: Token![=] = input.parse()?;
                    out.path = Some(input.parse::<Expr>()?);
                }
                OA_KEY_METHOD => {
                    let _: Token![=] = input.parse()?;
                    let lit: LitStr = input.parse()?;
                    out.methods.push(lit.value().trim().to_ascii_lowercase());
                }
                OA_KEY_METHODS => {
                    let content: ParseBuffer<'_>;
                    let _: Paren = parenthesized!(content in input);
                    let list: Punctuated<LitStr, Comma> = Punctuated::parse_terminated(&content)?;
                    for lit in list {
                        out.methods.push(lit.value().trim().to_ascii_lowercase());
                    }
                }
                OA_KEY_SUMMARY => {
                    let _: Token![=] = input.parse()?;
                    let lit: LitStr = input.parse()?;
                    out.summary = Some(lit.value());
                }
                OA_KEY_DESCRIPTION => {
                    let _: Token![=] = input.parse()?;
                    let lit: LitStr = input.parse()?;
                    out.description = Some(lit.value());
                }
                OA_KEY_OPERATION_ID => {
                    let _: Token![=] = input.parse()?;
                    let lit: LitStr = input.parse()?;
                    out.operation_id = Some(lit.value());
                }
                OA_KEY_TAG => {
                    let _: Token![=] = input.parse()?;
                    let lit: LitStr = input.parse()?;
                    out.tags.push(lit.value());
                }
                OA_KEY_TAGS => {
                    let content: ParseBuffer<'_>;
                    let _: Paren = parenthesized!(content in input);
                    let list: Punctuated<LitStr, Comma> = Punctuated::parse_terminated(&content)?;
                    for lit in list {
                        out.tags.push(lit.value());
                    }
                }
                OA_KEY_DEPRECATED => {
                    if input.peek(Token![=]) {
                        let _: Token![=] = input.parse()?;
                        let lit: LitBool = input.parse()?;
                        out.deprecated = Some(lit.value());
                    } else {
                        out.deprecated = Some(true);
                    }
                }
                OA_KEY_REQUEST_BODY => {
                    let _: Token![=] = input.parse()?;
                    let lit: LitStr = input.parse()?;
                    out.request_body = Some(lit.value());
                }
                OA_KEY_REQUEST_SCHEMA => {
                    let _: Token![=] = input.parse()?;
                    let ty: Type = input.parse()?;
                    out.request_schema = Some(OpenApiSchemaSource::Type(Box::new(ty)));
                }
                OA_KEY_REQUEST_SCHEMA_JSON => {
                    let _: Token![=] = input.parse()?;
                    let lit: LitStr = input.parse()?;
                    out.request_schema = Some(OpenApiSchemaSource::Json(lit.value()));
                }
                OA_KEY_PARAM => {
                    let content: ParseBuffer<'_>;
                    let _: Paren = parenthesized!(content in input);
                    out.params.push(content.parse::<OpenApiParamSpec>()?);
                }
                OA_KEY_RESPONSE => {
                    let content: ParseBuffer<'_>;
                    let _: Paren = parenthesized!(content in input);
                    out.responses.push(content.parse::<OpenApiResponseSpec>()?);
                }
                _ => {
                    return Err(Error::new(
                        key.span(),
                        format!("unknown #[openapi] option `{key_str}`"),
                    ));
                }
            }
            if input.peek(Token![,]) {
                let _: Token![,] = input.parse()?;
            }
        }
        Ok(out)
    }
}
