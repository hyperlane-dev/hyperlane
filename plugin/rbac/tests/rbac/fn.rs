use super::*;

struct OkHandler;

impl ServerHook for OkHandler {
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        ctx.get_mut_response()
            .set_status_code(HttpStatus::Ok.code())
            .set_body(b"ok".as_slice());
        let data: Vec<u8> = ctx.build_response();
        let _: Result<(), ResponseError> = stream.try_send(data).await;
        Status::Continue
    }
}

fn make_ctx(
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    queries: &[(&str, &str)],
) -> Context {
    let mut ctx: Context = Context::default();
    let req: &mut Request = ctx.get_mut_request();
    req.set_method(method)
        .set_path(path.to_owned())
        .set_version(HttpVersion::Http1_1);
    for &(k, v) in headers {
        let mut vals: VecDeque<String> = VecDeque::new();
        vals.push_back(v.to_owned());
        let _: Option<VecDeque<String>> =
            req.get_mut_headers().insert(k.to_ascii_lowercase(), vals);
    }
    for &(k, v) in queries {
        let mut vals: VecDeque<String> = VecDeque::new();
        vals.push_back(v.to_owned());
        let _: Option<VecDeque<String>> = req.get_mut_querys().insert(k.to_owned(), vals);
    }
    ctx
}

#[test]
fn permission_set_operations_and_bounds() {
    let mut a: PermissionSet = PermissionSet::empty();
    assert!(a.is_empty());
    a.insert(0);
    a.insert(63);
    a.insert(64);
    a.insert(128);
    a.insert(255);
    a.insert(256);
    assert!(!a.is_empty());
    assert!(a.contains(0));
    assert!(a.contains(63));
    assert!(a.contains(64));
    assert!(a.contains(128));
    assert!(a.contains(255));
    assert!(!a.contains(1));
    assert!(!a.contains(256));
    let mut b: PermissionSet = PermissionSet::empty();
    b.insert(64);
    b.insert(200);
    assert!(a.intersects(b));
    assert!(!a.contains_all(b));
    assert!(a.union_in_place(b));
    assert!(!a.union_in_place(b));
    assert!(a.contains_all(b));
    let mut deny: PermissionSet = PermissionSet::empty();
    deny.insert(64);
    let diff: PermissionSet = a.difference(deny);
    assert!(!diff.contains(64));
    assert!(diff.contains(200));
    assert!(!diff.intersects(deny));
}

#[test]
fn compile_validation_errors_and_display() {
    let e_role: RbacError = RbacPlugin::compile(
        RbacConfig::default().with_role(RoleDefinition::new("   ").allow("read")),
    )
    .err()
    .unwrap();
    assert_eq!(e_role, RbacError::EmptyRoleName);
    assert!(!e_role.to_string().is_empty());
    let e_perm_allow: RbacError =
        RbacPlugin::compile(RbacConfig::default().with_role(RoleDefinition::new("r").allow(" ")))
            .err()
            .unwrap();
    assert_eq!(e_perm_allow, RbacError::EmptyPermission);
    assert!(!e_perm_allow.to_string().is_empty());
    let e_perm_deny: RbacError =
        RbacPlugin::compile(RbacConfig::default().with_role(RoleDefinition::new("r").deny("")))
            .err()
            .unwrap();
    assert_eq!(e_perm_deny, RbacError::EmptyPermission);
    let e_perm_route_req: RbacError = RbacPlugin::compile(
        RbacConfig::default().with_route(RoutePolicy::exact("/a").require_permission("")),
    )
    .err()
    .unwrap();
    assert_eq!(e_perm_route_req, RbacError::EmptyPermission);
    let e_perm_route_any: RbacError = RbacPlugin::compile(
        RbacConfig::default().with_route(RoutePolicy::exact("/a").require_any_permission("  ")),
    )
    .err()
    .unwrap();
    assert_eq!(e_perm_route_any, RbacError::EmptyPermission);
    let e_path: RbacError = RbacPlugin::compile(
        RbacConfig::default().with_route(RoutePolicy::exact("   ").require_permission("read")),
    )
    .err()
    .unwrap();
    assert_eq!(e_path, RbacError::EmptyRoutePath);
    assert!(!e_path.to_string().is_empty());
    let mut cfg: RbacConfig = RbacConfig::default();
    let mut role: RoleDefinition = RoleDefinition::new("mega");
    for idx in 0..=MAX_RBAC_PERMISSIONS {
        role = role.allow(format!("p{idx}"));
    }
    cfg = cfg.with_role(role);
    let e_many: RbacError = RbacPlugin::compile(cfg).err().unwrap();
    assert_eq!(e_many, RbacError::TooManyPermissions);
    assert!(!e_many.to_string().is_empty());
}

#[test]
fn transitive_dag_closure_diamond_cycles_and_deny_overrides() {
    let config: RbacConfig = RbacConfig::default()
        .with_role(RoleDefinition::new("viewer").allow("docs:read"))
        .with_role(
            RoleDefinition::new("editor")
                .inherits("viewer")
                .inherits("unknown_parent")
                .allow("docs:write"),
        )
        .with_role(
            RoleDefinition::new("auditor")
                .inherits("viewer")
                .allow("audit:read")
                .deny("docs:delete"),
        )
        .with_role(
            RoleDefinition::new("admin")
                .inherits("editor")
                .inherits("auditor")
                .allow("docs:delete"),
        )
        .with_role(RoleDefinition::new("deny_only_parent").deny("docs:purge"))
        .with_role(RoleDefinition::new("deny_only_child").inherits("deny_only_parent"))
        .with_role(RoleDefinition::new("cyc_a").inherits("cyc_b").allow("x"))
        .with_role(RoleDefinition::new("cyc_b").inherits("cyc_a").allow("y"))
        .with_route(
            RoutePolicy::exact("/docs")
                .with_methods(METHOD_GET)
                .require_permission("docs:read"),
        )
        .with_route(
            RoutePolicy::exact("/docs")
                .with_methods(METHOD_DELETE)
                .require_permission("docs:delete"),
        )
        .with_route(
            RoutePolicy::exact("/either")
                .with_methods(METHOD_POST)
                .require_any_permission("docs:write")
                .require_any_permission("docs:delete"),
        );
    let plugin: RbacPlugin = RbacPlugin::compile(config).unwrap();
    let read_bit: usize = plugin.permission_bit("docs:read").unwrap();
    let write_bit: usize = plugin.permission_bit("docs:write").unwrap();
    let del_bit: usize = plugin.permission_bit("docs:delete").unwrap();
    let x_bit: usize = plugin.permission_bit("x").unwrap();
    let y_bit: usize = plugin.permission_bit("y").unwrap();
    assert!(plugin.permission_bit("missing").is_none());
    let (admin_allow, admin_deny): (PermissionSet, PermissionSet) =
        plugin.role_permissions("admin").unwrap();
    assert!(admin_allow.contains(read_bit));
    assert!(admin_allow.contains(write_bit));
    assert!(admin_allow.contains(del_bit));
    assert!(admin_deny.contains(del_bit));
    assert!(plugin.role_permissions("nonexistent").is_none());
    let (cyc_allow, _): (PermissionSet, PermissionSet) = plugin.role_permissions("cyc_a").unwrap();
    assert!(cyc_allow.contains(x_bit));
    assert!(cyc_allow.contains(y_bit));
    let mut ctx_ok: Context = make_ctx(Method::Get, "/docs", &[("x-roles", "admin")], &[]);
    assert_eq!(plugin.evaluate(&mut ctx_ok), RbacDecision::Allowed);
    assert_eq!(RbacPlugin::decision(&ctx_ok), Some(RbacDecision::Allowed));
    let mut ctx_explicit: Context = make_ctx(Method::Delete, "/docs", &[("x-roles", "admin")], &[]);
    assert_eq!(
        plugin.evaluate(&mut ctx_explicit),
        RbacDecision::DeniedExplicit
    );
    let mut ctx_forbid: Context = make_ctx(Method::Delete, "/docs", &[("x-roles", "viewer")], &[]);
    assert_eq!(
        plugin.evaluate(&mut ctx_forbid),
        RbacDecision::DeniedForbidden
    );
    let mut ctx_unauth: Context = make_ctx(Method::Get, "/docs", &[], &[]);
    assert_eq!(
        plugin.evaluate(&mut ctx_unauth),
        RbacDecision::DeniedUnauthenticated
    );
    let mut ctx_any_ok: Context = make_ctx(Method::Post, "/either", &[("x-roles", "editor")], &[]);
    assert_eq!(plugin.evaluate(&mut ctx_any_ok), RbacDecision::Allowed);
    let mut ctx_any_deny_explicit: Context = make_ctx(
        Method::Post,
        "/either",
        &[("x-roles", "auditor, admin")],
        &[],
    );
    assert_eq!(
        plugin.evaluate(&mut ctx_any_deny_explicit),
        RbacDecision::Allowed
    );
    let mut ctx_any_only_denied: Context =
        make_ctx(Method::Post, "/either", &[("x-roles", "viewer")], &[]);
    assert_eq!(
        plugin.evaluate(&mut ctx_any_only_denied),
        RbacDecision::DeniedForbidden
    );
}

#[test]
fn explicit_deny_on_any_permissions_and_abac_predicates() {
    let mut abac_methods: u16 = METHOD_GET;
    abac_methods |= METHOD_PUT;
    abac_methods |= METHOD_PATCH;
    abac_methods |= METHOD_HEAD;
    abac_methods |= METHOD_OPTIONS;
    let config: RbacConfig = RbacConfig::default()
        .with_roles_header("X-Custom-Roles")
        .with_tenant_header("X-Org-Id")
        .with_exempt_prefix("/healthz")
        .with_exempt_prefix("  ")
        .with_exempt_prefix("public/")
        .with_role(RoleDefinition::new("blocked_any").allow("p:a").deny("p:a"))
        .with_role(RoleDefinition::new("member").allow("profile:read"))
        .with_route(
            RoutePolicy::exact("/only-any")
                .with_methods(METHOD_GET)
                .require_any_permission("p:a"),
        )
        .with_route(
            RoutePolicy::prefix("/users")
                .with_methods(abac_methods)
                .require_permission("profile:read")
                .with_abac(AbacCondition::HeaderEquals {
                    header: "X-Env".to_owned(),
                    expected: "prod".to_owned(),
                })
                .with_abac(AbacCondition::QueryEquals {
                    key: "scope".to_owned(),
                    expected: "self".to_owned(),
                })
                .with_abac(AbacCondition::TenantMatches {
                    expected: "acme".to_owned(),
                })
                .with_abac(AbacCondition::PathParamMatchesHeader {
                    param_index: 1,
                    header: "X-Subject-Id".to_owned(),
                }),
        )
        .with_route(
            RoutePolicy::prefix("/users/special")
                .with_methods(METHOD_GET)
                .with_require_authenticated(true),
        );
    let plugin: RbacPlugin = RbacPlugin::compile(config).unwrap();
    let mut ctx_exp: Context = make_ctx(
        Method::Get,
        "/only-any",
        &[("x-custom-roles", "blocked_any")],
        &[],
    );
    assert_eq!(plugin.evaluate(&mut ctx_exp), RbacDecision::DeniedExplicit);
    let mut ctx_exempt1: Context = make_ctx(Method::Get, "/healthz", &[], &[]);
    assert_eq!(plugin.evaluate(&mut ctx_exempt1), RbacDecision::Bypassed);
    let mut ctx_exempt2: Context = make_ctx(Method::Get, "/public/docs", &[], &[]);
    assert_eq!(plugin.evaluate(&mut ctx_exempt2), RbacDecision::Bypassed);
    let mut ctx_not_prefix: Context = make_ctx(Method::Get, "/users2/alice", &[], &[]);
    assert_eq!(plugin.evaluate(&mut ctx_not_prefix), RbacDecision::Bypassed);
    let mut ctx_abac_ok: Context = make_ctx(
        Method::Get,
        "/users/alice",
        &[
            ("x-custom-roles", " , member , "),
            ("x-env", "prod"),
            ("x-org-id", "acme"),
            ("x-subject-id", "alice"),
        ],
        &[("scope", "self")],
    );
    assert_eq!(plugin.evaluate(&mut ctx_abac_ok), RbacDecision::Allowed);
    let mut ctx_bad_hdr: Context = make_ctx(
        Method::Put,
        "/users/alice",
        &[
            ("x-custom-roles", "member"),
            ("x-env", "dev"),
            ("x-org-id", "acme"),
            ("x-subject-id", "alice"),
        ],
        &[("scope", "self")],
    );
    assert_eq!(
        plugin.evaluate(&mut ctx_bad_hdr),
        RbacDecision::DeniedForbidden
    );
    let mut ctx_bad_query: Context = make_ctx(
        Method::Patch,
        "/users/alice",
        &[
            ("x-custom-roles", "member"),
            ("x-env", "prod"),
            ("x-org-id", "acme"),
            ("x-subject-id", "alice"),
        ],
        &[("scope", "other")],
    );
    assert_eq!(
        plugin.evaluate(&mut ctx_bad_query),
        RbacDecision::DeniedForbidden
    );
    let mut ctx_bad_tenant: Context = make_ctx(
        Method::Head,
        "/users/alice",
        &[
            ("x-custom-roles", "member"),
            ("x-env", "prod"),
            ("x-org-id", "beta"),
            ("x-subject-id", "alice"),
        ],
        &[("scope", "self")],
    );
    assert_eq!(
        plugin.evaluate(&mut ctx_bad_tenant),
        RbacDecision::DeniedForbidden
    );
    let mut ctx_bad_param: Context = make_ctx(
        Method::Options,
        "/users/bob",
        &[
            ("x-custom-roles", "member"),
            ("x-env", "prod"),
            ("x-org-id", "acme"),
            ("x-subject-id", "alice"),
        ],
        &[("scope", "self")],
    );
    assert_eq!(
        plugin.evaluate(&mut ctx_bad_param),
        RbacDecision::DeniedForbidden
    );
    let mut ctx_short_path: Context = make_ctx(
        Method::Get,
        "/users",
        &[
            ("x-custom-roles", "member"),
            ("x-env", "prod"),
            ("x-org-id", "acme"),
            ("x-subject-id", "alice"),
        ],
        &[("scope", "self")],
    );
    assert_eq!(
        plugin.evaluate(&mut ctx_short_path),
        RbacDecision::DeniedForbidden
    );
    let mut ctx_special_unauth: Context = make_ctx(Method::Get, "/users/special/1", &[], &[]);
    assert_eq!(
        plugin.evaluate(&mut ctx_special_unauth),
        RbacDecision::DeniedUnauthenticated
    );
    let mut ctx_special_subj: Context = make_ctx(Method::Get, "/users/special/1", &[], &[]);
    RbacPlugin::attach_subject(
        &mut ctx_special_subj,
        RbacSubject::new(["", "member", "unknown"]),
    );
    assert_eq!(
        plugin.evaluate(&mut ctx_special_subj),
        RbacDecision::Allowed
    );
    let mut ctx_wrong_attr: Context = make_ctx(Method::Get, "/users/special/1", &[], &[]);
    ctx_wrong_attr.set_attribute(ATTR_RBAC_SUBJECT, 42u32);
    assert_eq!(
        plugin.evaluate(&mut ctx_wrong_attr),
        RbacDecision::DeniedUnauthenticated
    );
    let snap: RbacMetricsSnapshot = plugin.stats();
    assert_eq!(snap.get_allowed(), 2);
    assert_eq!(snap.get_denied_unauthenticated(), 2);
    assert_eq!(snap.get_denied_forbidden(), 5);
    assert_eq!(snap.get_denied_explicit(), 1);
    assert_eq!(snap.get_bypassed(), 3);
}

#[test]
fn default_deny_and_monitor_mode_and_unknown_methods() {
    let cfg: RbacConfig = RbacConfig::default()
        .with_default_policy(DefaultPolicy::Deny)
        .with_mode(RbacMode::Monitor)
        .with_role(RoleDefinition::new("user").allow("a"))
        .with_route(RoutePolicy::exact("/open").with_methods(METHOD_GET));
    let plugin: RbacPlugin = RbacPlugin::compile(cfg).unwrap();
    let mut ctx_unmatched_no_role: Context = make_ctx(Method::Get, "/unknown", &[], &[]);
    assert_eq!(
        plugin.evaluate(&mut ctx_unmatched_no_role),
        RbacDecision::DeniedUnauthenticated
    );
    let mut ctx_unmatched_with_role: Context =
        make_ctx(Method::Get, "/unknown", &[("x-roles", "user")], &[]);
    assert_eq!(
        plugin.evaluate(&mut ctx_unmatched_with_role),
        RbacDecision::DeniedForbidden
    );
    let mut ctx_open_no_auth: Context = make_ctx(Method::Get, "/open", &[], &[]);
    assert_eq!(
        plugin.evaluate(&mut ctx_open_no_auth),
        RbacDecision::Allowed
    );
    let mut ctx_unknown_method: Context =
        make_ctx(Method::Connect, "/open", &[("x-roles", "user")], &[]);
    assert_eq!(
        plugin.evaluate(&mut ctx_unknown_method),
        RbacDecision::DeniedForbidden
    );
    let mut ctx_trace_method: Context =
        make_ctx(Method::Trace, "/open", &[("x-roles", "user")], &[]);
    assert_eq!(
        plugin.evaluate(&mut ctx_trace_method),
        RbacDecision::DeniedForbidden
    );
    let mut ctx_custom_method: Context = make_ctx(
        Method::Unknown("CUSTOM".to_owned()),
        "/open",
        &[("x-roles", "user")],
        &[],
    );
    assert_eq!(
        plugin.evaluate(&mut ctx_custom_method),
        RbacDecision::DeniedForbidden
    );
    let mut ctx_mon_block: Context = make_ctx(Method::Get, "/unknown", &[], &[]);
    assert!(plugin.try_authorize_sync(&mut ctx_mon_block));
    assert_eq!(
        reject_code_for_decision(RbacDecision::Allowed),
        REJECT_CODE_FORBIDDEN
    );
    let root_plugin: RbacPlugin = RbacPlugin::compile(
        RbacConfig::default()
            .with_exempt_prefix("/")
            .with_route(RoutePolicy::prefix("/").with_require_authenticated(true)),
    )
    .unwrap();
    let mut ctx_root: Context = make_ctx(Method::Get, "/anything", &[], &[]);
    assert_eq!(root_plugin.evaluate(&mut ctx_root), RbacDecision::Bypassed);
    let root_route_plugin: RbacPlugin = RbacPlugin::compile(
        RbacConfig::default().with_route(RoutePolicy::prefix("/").with_require_authenticated(true)),
    )
    .unwrap();
    let mut ctx_root_route: Context = make_ctx(Method::Get, "/anything", &[], &[]);
    assert_eq!(
        root_route_plugin.evaluate(&mut ctx_root_route),
        RbacDecision::DeniedUnauthenticated
    );
    let mut ctx_missing_query: Context = make_ctx(Method::Get, "/q", &[("x-roles", "user")], &[]);
    let q_plugin: RbacPlugin = RbacPlugin::compile(
        RbacConfig::default()
            .with_role(RoleDefinition::new("user").allow("a"))
            .with_route(RoutePolicy::exact("/q").require_permission("a").with_abac(
                AbacCondition::QueryEquals {
                    key: "k".to_owned(),
                    expected: "v".to_owned(),
                },
            )),
    )
    .unwrap();
    assert_eq!(
        q_plugin.evaluate(&mut ctx_missing_query),
        RbacDecision::DeniedForbidden
    );
    assert_eq!(find_comma_simd(b"role_alpha_0123456789,role_beta"), 21);
    assert_eq!(find_comma_simd(b"role_without_any_comma_0123456789"), 33);
    let mut ka_ctx: Context = make_ctx(
        Method::Get,
        "/q",
        &[("x-roles", "role_a_0123456789, user, role_b_0123456789")],
        &[],
    );
    assert!(take_rbac_reject(&mut ka_ctx).is_none());
    let _: RbacDecision = q_plugin.evaluate(&mut ka_ctx);
    let _: RbacDecision = q_plugin.evaluate(&mut ka_ctx);
    let shared_d: ArcAnySendSync = Arc::clone(
        ka_ctx
            .get_attributes()
            .get(ATTR_RBAC_DECISION_MAP_KEY)
            .unwrap(),
    );
    let _: RbacDecision = q_plugin.evaluate(&mut ka_ctx);
    drop(shared_d);
    ka_ctx
        .get_mut_attributes()
        .insert(ATTR_RBAC_DECISION_MAP_KEY.to_owned(), Arc::new(1u8));
    let _: RbacDecision = q_plugin.evaluate(&mut ka_ctx);
    store_rbac_reject(&mut ka_ctx, REJECT_CODE_FORBIDDEN);
    store_rbac_reject(&mut ka_ctx, REJECT_CODE_EXPLICIT);
    assert_eq!(take_rbac_reject(&mut ka_ctx), Some(REJECT_CODE_EXPLICIT));
    assert!(take_rbac_reject(&mut ka_ctx).is_none());
    let shared_r: ArcAnySendSync = Arc::clone(
        ka_ctx
            .get_attributes()
            .get(ATTR_RBAC_REJECT_MAP_KEY)
            .unwrap(),
    );
    assert!(take_rbac_reject(&mut ka_ctx).is_none());
    store_rbac_reject(&mut ka_ctx, REJECT_CODE_UNAUTHENTICATED);
    drop(shared_r);
    assert_eq!(
        take_rbac_reject(&mut ka_ctx),
        Some(REJECT_CODE_UNAUTHENTICATED)
    );
    ka_ctx
        .get_mut_attributes()
        .insert(ATTR_RBAC_REJECT_MAP_KEY.to_owned(), Arc::new(1u8));
    assert!(take_rbac_reject(&mut ka_ctx).is_none());
    store_rbac_reject(&mut ka_ctx, REJECT_CODE_FORBIDDEN);
    assert_eq!(take_rbac_reject(&mut ka_ctx), Some(REJECT_CODE_FORBIDDEN));
}

#[test]
fn concurrent_32_stripe_telemetry() {
    let plugin: RbacPlugin = RbacPlugin::compile(
        RbacConfig::default()
            .with_role(RoleDefinition::new("viewer").allow("r"))
            .with_route(RoutePolicy::exact("/r").require_permission("r")),
    )
    .unwrap();
    let mut handles: Vec<thread::JoinHandle<()>> = Vec::new();
    for _ in 0..8usize {
        let p: RbacPlugin = plugin.clone();
        handles.push(thread::spawn(move || {
            for _ in 0..50usize {
                let mut ctx: Context = make_ctx(Method::Get, "/r", &[("x-roles", "viewer")], &[]);
                assert_eq!(p.evaluate(&mut ctx), RbacDecision::Allowed);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(plugin.stats().get_allowed(), 400);
}

async fn run_hook_direct(mut ctx: Context) -> (Status, String) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client_task: tokio::task::JoinHandle<Vec<u8>> = tokio::spawn(async move {
        let mut c: TcpStream = TcpStream::connect(addr).await.unwrap();
        let mut out: Vec<u8> = Vec::new();
        let _: io::Result<usize> = c.read_to_end(&mut out).await;
        out
    });
    let (srv_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let mut stream: Stream = Stream::new(srv_tcp, Default::default(), false);
    let hook: RbacHook = RbacHook::new(&mut stream, &mut ctx).await;
    let status: Status = hook.handle(&mut stream, &mut ctx).await;
    drop(stream);
    let wire: Vec<u8> = client_task.await.unwrap();
    (status, from_utf8(&wire).unwrap_or_default().to_owned())
}

async fn send_raw(addr: SocketAddr, raw: &[u8]) -> String {
    let mut s: TcpStream = TcpStream::connect(addr).await.unwrap();
    s.write_all(raw).await.unwrap();
    let mut buf: Vec<u8> = vec![0u8; 2048];
    let n: usize = s.read(&mut buf).await.unwrap();
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

#[tokio::test]
async fn end_to_end_wire_hook_uninitialized_and_enforced() {
    let (uninit_status, _): (Status, String) =
        run_hook_direct(make_ctx(Method::Get, "/secret", &[], &[])).await;
    assert_eq!(uninit_status, Status::Continue);
    let probe: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = probe.local_addr().unwrap();
    drop(probe);
    let mut scfg: ServerConfig = ServerConfig::default();
    scfg.set_address(addr.to_string());
    let mut server: Server = Server::default();
    server
        .server_config(scfg)
        .request_middleware::<RbacHook>()
        .route::<OkHandler>("/secret")
        .route::<OkHandler>("/public")
        .route::<OkHandler>("/explicit");
    let control: ServerControlHook = server.run().await.unwrap();
    let resp_uninit: String = send_raw(
        addr,
        b"GET /secret HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp_uninit.starts_with("HTTP/1.1 200"));
    let plugin: &'static RbacPlugin = RbacPlugin::init(
        RbacConfig::default()
            .with_exempt_prefix("/public")
            .with_role(RoleDefinition::new("viewer").allow("read"))
            .with_role(
                RoleDefinition::new("banned")
                    .inherits("viewer")
                    .deny("read"),
            )
            .with_route(RoutePolicy::exact("/secret").require_permission("read"))
            .with_route(RoutePolicy::exact("/explicit").require_permission("read")),
    )
    .unwrap();
    assert!(RbacPlugin::get().is_some());
    let resp_401: String = send_raw(
        addr,
        b"GET /secret HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp_401.starts_with("HTTP/1.1 401"));
    assert!(resp_401.contains("missing required roles"));
    let resp_403: String = send_raw(
        addr,
        b"GET /secret HTTP/1.1\r\nHost: localhost\r\nX-Roles: unknown_role\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp_403.starts_with("HTTP/1.1 403"));
    assert!(resp_403.contains("insufficient permissions"));
    let resp_exp: String = send_raw(
        addr,
        b"GET /explicit HTTP/1.1\r\nHost: localhost\r\nX-Roles: banned\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp_exp.starts_with("HTTP/1.1 403"));
    assert!(resp_exp.contains("explicitly denied"));
    let resp_head: String = send_raw(
        addr,
        b"HEAD /secret HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp_head.starts_with("HTTP/1.1 401"));
    let resp_head_403: String = send_raw(
        addr,
        b"HEAD /secret HTTP/1.1\r\nHost: localhost\r\nX-Roles: unknown_role\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp_head_403.starts_with("HTTP/1.1 403"));
    let resp_head_exp: String = send_raw(
        addr,
        b"HEAD /explicit HTTP/1.1\r\nHost: localhost\r\nX-Roles: banned\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp_head_exp.starts_with("HTTP/1.1 403"));
    let resp_ok: String = send_raw(
        addr,
        b"GET /secret HTTP/1.1\r\nHost: localhost\r\nX-Roles: viewer\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp_ok.starts_with("HTTP/1.1 200"));
    assert!(resp_ok.ends_with("ok"));
    let resp_pub: String = send_raw(
        addr,
        b"GET /public HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp_pub.starts_with("HTTP/1.1 200"));
    let (direct_ok_status, _): (Status, String) = run_hook_direct(make_ctx(
        Method::Get,
        "/secret",
        &[("x-roles", "viewer")],
        &[],
    ))
    .await;
    assert_eq!(direct_ok_status, Status::Continue);
    let mut ctx_h2: Context = make_ctx(Method::Get, "/secret", &[], &[]);
    ctx_h2.get_mut_request().set_version(HttpVersion::Http2);
    let (h2_status, h2_wire): (Status, String) = run_hook_direct(ctx_h2).await;
    assert_eq!(h2_status, Status::Reject);
    assert!(h2_wire.contains("401"));
    let snap: RbacMetricsSnapshot = plugin.stats();
    assert!(snap.get_allowed() >= 2);
    assert!(snap.get_denied_unauthenticated() >= 3);
    assert!(snap.get_denied_forbidden() >= 2);
    assert!(snap.get_denied_explicit() >= 2);
    assert!(snap.get_bypassed() >= 1);
    control.shutdown().await;
    control.wait().await;
}

#[test]
fn test_wave14_branch_coverage() {
    assert_eq!(nth_path_segment("/", 0), None);
    let mut cfg: RbacConfig = RbacConfig::default()
        .with_route(RoutePolicy::prefix("/api").require_permission("p0"))
        .with_exempt_prefix("/health");
    for i in 0..10usize {
        cfg = cfg.with_role(RoleDefinition::new(format!("role_{i}")).allow(format!("p{i}")));
    }
    let plugin: RbacPlugin = RbacPlugin::compile(cfg).unwrap();
    let mut ctx_short: Context = make_ctx(Method::Get, "/", &[], &[]);
    assert_eq!(plugin.evaluate(&mut ctx_short), RbacDecision::Bypassed);
    let mut ctx_miss_exempt: Context = make_ctx(Method::Get, "/home", &[], &[]);
    assert_eq!(
        plugin.evaluate(&mut ctx_miss_exempt),
        RbacDecision::Bypassed
    );
    let mut ctx_empty_roles: Context = make_ctx(Method::Get, "/api/x", &[("x-roles", "   ")], &[]);
    assert_eq!(
        plugin.evaluate(&mut ctx_empty_roles),
        RbacDecision::DeniedUnauthenticated
    );
    let mut ctx_large: Context = make_ctx(Method::Get, "/api/x", &[("x-roles", "role_0")], &[]);
    for i in 0..20usize {
        ctx_large
            .get_mut_request()
            .get_mut_headers()
            .insert(format!("x-h-{i}"), VecDeque::from(["1".to_owned()]));
        ctx_large
            .get_mut_request()
            .get_mut_querys()
            .insert(format!("q-{i}"), VecDeque::from(["1".to_owned()]));
        ctx_large.set_attribute(format!("a-{i}"), i);
    }
    assert_eq!(plugin.evaluate(&mut ctx_large), RbacDecision::Allowed);
    assert_eq!(
        request_query_back(ctx_large.get_request(), "q-5"),
        Some("1")
    );
    assert_eq!(request_query_back(ctx_large.get_request(), "missing"), None);
    let ctx_small_q: Context = make_ctx(Method::Get, "/api/x", &[], &[("other", "1")]);
    assert_eq!(request_query_back(ctx_small_q.get_request(), "k"), None);
    store_rbac_reject(&mut ctx_large, REJECT_CODE_FORBIDDEN);
    assert_eq!(
        take_rbac_reject(&mut ctx_large),
        Some(REJECT_CODE_FORBIDDEN)
    );
    assert!(find_attr_ref(ctx_large.get_attributes(), ATTR_RBAC_SUBJECT_MAP_KEY).is_none());
    let mut ctx_subj: Context = make_ctx(Method::Get, "/api/x", &[], &[]);
    RbacPlugin::attach_subject(&mut ctx_subj, RbacSubject::new(["role_0"]));
    RbacPlugin::attach_subject(&mut ctx_subj, RbacSubject::new(["role_0"]));
    let shared_subj: ArcAnySendSync = Arc::clone(
        ctx_subj
            .get_attributes()
            .get(ATTR_RBAC_SUBJECT_MAP_KEY)
            .unwrap(),
    );
    RbacPlugin::attach_subject(&mut ctx_subj, RbacSubject::new(["role_0"]));
    drop(shared_subj);
    let _: Option<ArcAnySendSync> = ctx_subj
        .get_mut_attributes()
        .insert(ATTR_RBAC_SUBJECT_MAP_KEY.to_owned(), Arc::new(1u8));
    RbacPlugin::attach_subject(&mut ctx_subj, RbacSubject::new(["role_0"]));
    assert_eq!(plugin.evaluate(&mut ctx_subj), RbacDecision::Allowed);

    assert!(!prefix_mask_may_match("/", &[0u64; 4], false));
    assert!(!prefix_mask_may_match("", &[0u64; 4], false));

    let mut big_cfg: RbacConfig = RbacConfig::default()
        .with_default_policy(DefaultPolicy::Deny)
        .with_route(
            RoutePolicy::exact("/")
                .require_permission("p0")
                .with_methods(method_to_bit(&Method::Get)),
        )
        .with_route(
            RoutePolicy::exact("/exact/post")
                .require_permission("p0")
                .with_methods(method_to_bit(&Method::Post)),
        );
    for i in 0..20usize {
        big_cfg = big_cfg
            .with_role(RoleDefinition::new(format!("r_{i}")).allow(format!("p{i}")))
            .with_route(
                RoutePolicy::exact(format!("/exact/{i}"))
                    .require_permission(format!("p{i}"))
                    .with_methods(method_to_bit(&Method::Get)),
            );
    }
    let big_plugin: RbacPlugin = RbacPlugin::compile(big_cfg).unwrap();
    let mut ctx_hit: Context = make_ctx(Method::Get, "/exact/5", &[("x-roles", "r_5")], &[]);
    assert_eq!(big_plugin.evaluate(&mut ctx_hit), RbacDecision::Allowed);
    let mut ctx_method_miss: Context =
        make_ctx(Method::Post, "/exact/5", &[("x-roles", "r_5")], &[]);
    assert_ne!(
        big_plugin.evaluate(&mut ctx_method_miss),
        RbacDecision::Allowed
    );
    let mut ctx_path_miss: Context = make_ctx(Method::Get, "/exact/99", &[("x-roles", "r_5")], &[]);
    assert_ne!(
        big_plugin.evaluate(&mut ctx_path_miss),
        RbacDecision::Allowed
    );
    let mut ctx_root: Context = make_ctx(Method::Get, "/", &[("x-roles", "r_0")], &[]);
    assert_eq!(big_plugin.evaluate(&mut ctx_root), RbacDecision::Allowed);
    let mut ctx_bad_role: Context = make_ctx(Method::Get, "/exact/5", &[("x-roles", "r_99")], &[]);
    assert_eq!(
        big_plugin.evaluate(&mut ctx_bad_role),
        RbacDecision::DeniedForbidden
    );
    let mut ctx_mask_role: Context = make_ctx(Method::Get, "/exact/5", &[("x-roles", "zzz")], &[]);
    assert_eq!(
        big_plugin.evaluate(&mut ctx_mask_role),
        RbacDecision::DeniedForbidden
    );

    let small_rbac: RbacPlugin = RbacPlugin::compile(
        RbacConfig::default()
            .with_default_policy(DefaultPolicy::Deny)
            .with_exempt_prefix("/health")
            .with_exempt_prefix("/healthz-long")
            .with_role(RoleDefinition::new("admin").allow("read"))
            .with_route(
                RoutePolicy::exact("/item")
                    .require_permission("read")
                    .with_methods(method_to_bit(&Method::Get)),
            )
            .with_route(
                RoutePolicy::exact("/items")
                    .require_permission("read")
                    .with_methods(method_to_bit(&Method::Post)),
            )
            .with_route(
                RoutePolicy::prefix("/api")
                    .require_permission("read")
                    .with_methods(method_to_bit(&Method::Get)),
            )
            .with_route(
                RoutePolicy::prefix("/app")
                    .require_permission("read")
                    .with_methods(method_to_bit(&Method::Get)),
            )
            .with_route(
                RoutePolicy::prefix("/api/v2")
                    .require_permission("read")
                    .with_methods(method_to_bit(&Method::Get)),
            ),
    )
    .unwrap();
    let mut ctx_role_miss: Context = make_ctx(Method::Get, "/item", &[("x-roles", "alpha")], &[]);
    assert_eq!(
        small_rbac.evaluate(&mut ctx_role_miss),
        RbacDecision::DeniedForbidden
    );
    let mut ctx_role_short: Context = make_ctx(Method::Get, "/item", &[("x-roles", "x")], &[]);
    assert_eq!(
        small_rbac.evaluate(&mut ctx_role_short),
        RbacDecision::DeniedForbidden
    );
    let mut ctx_ex_small_miss: Context =
        make_ctx(Method::Get, "/ixyz", &[("x-roles", "admin")], &[]);
    assert_eq!(
        small_rbac.evaluate(&mut ctx_ex_small_miss),
        RbacDecision::DeniedForbidden
    );
    let mut ctx_ex_method_miss: Context =
        make_ctx(Method::Post, "/item", &[("x-roles", "admin")], &[]);
    assert_eq!(
        small_rbac.evaluate(&mut ctx_ex_method_miss),
        RbacDecision::DeniedForbidden
    );
    let mut ctx_ex_short_exempt: Context =
        make_ctx(Method::Get, "/h", &[("x-roles", "admin")], &[]);
    assert_eq!(
        small_rbac.evaluate(&mut ctx_ex_short_exempt),
        RbacDecision::DeniedForbidden
    );
    let mut ctx_ex_exempt_miss: Context =
        make_ctx(Method::Get, "/h_other", &[("x-roles", "admin")], &[]);
    assert_eq!(
        small_rbac.evaluate(&mut ctx_ex_exempt_miss),
        RbacDecision::DeniedForbidden
    );
    let mut ctx_ex_pref_miss: Context =
        make_ctx(Method::Get, "/apx/1", &[("x-roles", "admin")], &[]);
    assert_eq!(
        small_rbac.evaluate(&mut ctx_ex_pref_miss),
        RbacDecision::DeniedForbidden
    );
    let mut csr_cfg: RbacConfig = RbacConfig::default()
        .with_mode(RbacMode::Block)
        .with_default_policy(DefaultPolicy::Deny);
    for i in 0..20usize {
        csr_cfg = csr_cfg.with_role(RoleDefinition::new(format!("role{i:02}")).allow("p:ok"));
    }
    csr_cfg = csr_cfg.with_role(RoleDefinition::new("longrole00").allow("p:ok"));
    for i in 0..20usize {
        csr_cfg = csr_cfg.with_route(
            RoutePolicy::exact(format!("/exact-{i:02}"))
                .require_permission("p:ok")
                .with_methods(METHOD_GET),
        );
    }
    csr_cfg = csr_cfg
        .with_route(
            RoutePolicy::exact("/ex")
                .require_permission("p:ok")
                .with_methods(METHOD_GET),
        )
        .with_route(
            RoutePolicy::prefix("/alpha")
                .require_permission("p:ok")
                .with_methods(METHOD_GET),
        )
        .with_route(RoutePolicy::prefix("/beta").require_permission("p:ok"))
        .with_route(RoutePolicy::prefix("/gamma").require_permission("p:ok"))
        .with_route(RoutePolicy::prefix("/delta").require_permission("p:ok"))
        .with_route(RoutePolicy::prefix("/epsilon").require_permission("p:ok"))
        .with_route(
            RoutePolicy::prefix("/")
                .require_permission("p:ok")
                .with_methods(METHOD_GET),
        );
    let csr_rbac: RbacPlugin = RbacPlugin::compile(csr_cfg).unwrap();
    let mut c_csr1: Context = make_ctx(
        Method::Get,
        "/exact-05",
        &[("x-other", "v"), ("x-roles", "role05")],
        &[],
    );
    assert_eq!(csr_rbac.evaluate(&mut c_csr1), RbacDecision::Allowed);
    assert_eq!(csr_rbac.evaluate(&mut c_csr1), RbacDecision::Allowed);
    store_rbac_decision(&mut c_csr1, RbacDecision::DeniedForbidden);
    assert_eq!(
        RbacPlugin::decision(&c_csr1),
        Some(RbacDecision::DeniedForbidden)
    );
    let mut c_csr2: Context = make_ctx(Method::Get, "/exact-99", &[("x-roles", "x")], &[]);
    assert_eq!(
        csr_rbac.evaluate(&mut c_csr2),
        RbacDecision::DeniedForbidden
    );
    let mut c_csr3: Context = make_ctx(Method::Get, "/exact-99", &[("x-roles", "role05")], &[]);
    assert_eq!(csr_rbac.evaluate(&mut c_csr3), RbacDecision::Allowed);
    let mut c_csr4: Context = make_ctx(Method::Post, "/exact-05", &[("x-roles", "role05")], &[]);
    assert_eq!(
        csr_rbac.evaluate(&mut c_csr4),
        RbacDecision::DeniedForbidden
    );
    let mut c_csr5: Context = make_ctx(Method::Get, "/alpha/1", &[("x-roles", "role05")], &[]);
    assert_eq!(csr_rbac.evaluate(&mut c_csr5), RbacDecision::Allowed);
    let mut c_csr5_m: Context = make_ctx(Method::Post, "/alpha/1", &[("x-roles", "role05")], &[]);
    assert_eq!(
        csr_rbac.evaluate(&mut c_csr5_m),
        RbacDecision::DeniedForbidden
    );
    let mut c_csr6: Context = make_ctx(Method::Get, "/alpha_miss", &[("x-roles", "role05")], &[]);
    assert_eq!(csr_rbac.evaluate(&mut c_csr6), RbacDecision::Allowed);
    let mut c_csr7: Context = make_ctx(Method::Get, "/", &[("x-roles", "role05")], &[]);
    assert_eq!(csr_rbac.evaluate(&mut c_csr7), RbacDecision::Allowed);
    let mut c_csr8: Context = make_ctx(Method::Get, "/exact-05", &[("x-roles", "zzz999")], &[]);
    assert_eq!(
        csr_rbac.evaluate(&mut c_csr8),
        RbacDecision::DeniedForbidden
    );
    let mut c_csr9: Context = make_ctx(Method::Get, "/exact-05", &[("x-roles", "midrole0")], &[]);
    assert_eq!(
        csr_rbac.evaluate(&mut c_csr9),
        RbacDecision::DeniedForbidden
    );
    let mut c_csr9_long: Context = make_ctx(
        Method::Get,
        "/exact-05",
        &[("x-roles", "very_long_role_name_exceeds_max")],
        &[],
    );
    assert_eq!(
        csr_rbac.evaluate(&mut c_csr9_long),
        RbacDecision::DeniedForbidden
    );
    let mut c_csr10: Context = make_ctx(Method::Post, "/", &[("x-roles", "role05")], &[]);
    assert_eq!(
        csr_rbac.evaluate(&mut c_csr10),
        RbacDecision::DeniedForbidden
    );
    let mut c_csr11: Context = make_ctx(Method::Get, "/exxx", &[("x-roles", "role05")], &[]);
    assert_eq!(csr_rbac.evaluate(&mut c_csr11), RbacDecision::Allowed);
    let mut c_csr12: Context = make_ctx(Method::Get, "/zzzzzzzz", &[("x-roles", "role05")], &[]);
    assert_eq!(csr_rbac.evaluate(&mut c_csr12), RbacDecision::Allowed);
    let root_only_csr: RbacPlugin = RbacPlugin::compile(
        RbacConfig::default()
            .with_role(RoleDefinition::new("r").allow("p:ok"))
            .with_route(RoutePolicy::prefix("/").require_permission("p:ok"))
            .with_route(RoutePolicy::prefix("/").require_permission("p:ok"))
            .with_route(RoutePolicy::prefix("/").require_permission("p:ok"))
            .with_route(RoutePolicy::prefix("/").require_permission("p:ok"))
            .with_route(RoutePolicy::prefix("/").require_permission("p:ok")),
    )
    .unwrap();
    let mut c_ro_csr: Context = make_ctx(Method::Get, "/z", &[("x-roles", "r")], &[]);
    assert_eq!(root_only_csr.evaluate(&mut c_ro_csr), RbacDecision::Allowed);
    assert!(!path_mix_may_match("/a", &[0u64; 4], 3, false));
    let mut attr_ctx: Context = Context::default();
    let same_len_attr: String = "x".repeat(ATTR_RBAC_SUBJECT_MAP_KEY.len());
    let _: Option<ArcAnySendSync> = attr_ctx
        .get_mut_attributes()
        .insert(same_len_attr, Arc::new(1u8));
    assert!(find_attr_ref(attr_ctx.get_attributes(), ATTR_RBAC_SUBJECT_MAP_KEY).is_none());
    assert!(find_attr_mut(attr_ctx.get_mut_attributes(), ATTR_RBAC_SUBJECT_MAP_KEY).is_none());
    assert!(prefix_mask_may_match("/any", &[0u64; 4], true));
    assert!(!prefix_mask_may_match("/", &[u64::MAX; 4], false));
    assert!(prefix_mask_may_match("/a", &[u64::MAX; 4], false));
    assert!(!prefix_mask_may_match("/a", &[0u64; 4], false));
    let mut ctx_ex_he_miss: Context =
        make_ctx(Method::Get, "/healthx", &[("x-roles", "admin")], &[]);
    assert_eq!(
        small_rbac.evaluate(&mut ctx_ex_he_miss),
        RbacDecision::DeniedForbidden
    );
}
